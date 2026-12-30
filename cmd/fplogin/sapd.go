package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/hyperion-cs/appleseum/applekit"
)

const sapdMaxBody = 8 << 20

type sapdServer struct {
	mu         sync.Mutex
	options    applekit.AuthenticatorOptions
	storefront string
	refresh    time.Duration
	signer     *applekit.StoreSAPSigner
	created    time.Time
	lastErr    error
	auth       *applekit.Authenticator
}

// anisetteJSON serves the software-ADI Type-1 GrandSlam anisette header set
// (X-Apple-I-MD*, X-Mme-Device-Id, X-Apple-I-SRL-NO, ... plus the provider
// identity helpers) to the on-device AuthKit shim.
func (s *sapdServer) anisetteJSON(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	attemptCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	headers, err := s.auth.AnisetteHeaders(attemptCtx)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err
		s.mu.Unlock()
		http.Error(w, "anisette: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	s.lastErr = nil
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(headers)
}

// signerFor returns a live SAP signer, (re)establishing the SAP session when
// it is missing, older than --refresh, or the previous attempt failed.
func (s *sapdServer) signerFor(ctx context.Context) (*applekit.StoreSAPSigner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signer != nil && time.Since(s.created) < s.refresh {
		return s.signer, nil
	}
	if s.signer != nil {
		s.signer.Close()
		s.signer = nil
	}
	attemptCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	signer, err := s.auth.StoreSAPSigner(attemptCtx, s.storefront)
	if err != nil {
		s.lastErr = err
		return nil, err
	}
	s.signer = signer
	s.created = time.Now()
	s.lastErr = nil
	fmt.Printf("sapd: SAP session ready (storefront=%s, refresh=%s)\n", s.storefront, s.refresh)
	return signer, nil
}

func (s *sapdServer) refreshLoop(ctx context.Context) {
	for {
		refreshCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		_, err := s.signerFor(refreshCtx)
		cancel()
		if err != nil && ctx.Err() == nil {
			fmt.Printf("sapd: SAP session not ready yet: %v\n", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (s *sapdServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		s.anisetteJSON(w, r)
	})
	mux.HandleFunc("/anisette", s.anisetteJSON)
	mux.HandleFunc("/v1/headers", s.anisetteJSON)
	mux.HandleFunc("/store", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		attemptCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		headers, err := s.auth.StoreAMDHeaders(attemptCtx)
		if err != nil {
			http.Error(w, "store amd: "+err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(headers)
	})
	// Store AMD (Type-2) provisioning, for Apple's X-Apple-AMD-Action: SP flow.
	// The stock AMSAnisetteProvisionTask performs Apple's start/finish HTTP
	// exchanges itself; the two CoreADI crypto steps come from here.
	mux.HandleFunc("/store/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		spim, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read: "+err.Error(), http.StatusBadRequest)
			return
		}
		clientData, sessionID, err := s.auth.StoreAMDBegin(spim)
		if err != nil {
			http.Error(w, "store amd start: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"cpim":       base64.StdEncoding.EncodeToString(clientData),
			"session_id": sessionID,
		})
	})
	mux.HandleFunc("/store/finish", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		id, err := strconv.ParseUint(r.URL.Query().Get("session_id"), 10, 32)
		if err != nil || id == 0 {
			http.Error(w, "store amd finish: invalid session_id", http.StatusBadRequest)
			return
		}
		var body struct {
			SettingInfo  string `json:"settingInfo"`
			TransportKey string `json:"transportKey"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, sapdMaxBody)).Decode(&body); err != nil {
			http.Error(w, "store amd finish: "+err.Error(), http.StatusBadRequest)
			return
		}
		ptm, err := base64.StdEncoding.DecodeString(body.SettingInfo)
		if err != nil {
			http.Error(w, "store amd finish: invalid settingInfo", http.StatusBadRequest)
			return
		}
		tk, err := base64.StdEncoding.DecodeString(body.TransportKey)
		if err != nil {
			http.Error(w, "store amd finish: invalid transportKey", http.StatusBadRequest)
			return
		}
		if err := s.auth.StoreAMDFinish(uint32(id), ptm, tk); err != nil {
			http.Error(w, "store amd finish: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}\n")
	})
	mux.HandleFunc("/store/erase", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := s.auth.StoreAMDErase(); err != nil {
			http.Error(w, "store amd erase: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}\n")
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		ready := s.signer != nil && time.Since(s.created) < s.refresh
		lastErr := s.lastErr
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		if ready {
			io.WriteString(w, "ready\n")
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		if lastErr != nil {
			fmt.Fprintf(w, "not ready: %v\n", lastErr)
		} else {
			io.WriteString(w, "not ready\n")
		}
	})
	mux.HandleFunc("/sign", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, sapdMaxBody))
		if err != nil {
			http.Error(w, "read: "+err.Error(), http.StatusBadRequest)
			return
		}
		signer, err := s.signerFor(r.Context())
		if err != nil {
			http.Error(w, "sap setup: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		sig, err := signer.Sign(body)
		if err != nil {
			http.Error(w, "sign: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(sig)
	})
	return mux
}

func runSAPD(args []string) int {
	fs := flag.NewFlagSet("sapd", flag.ContinueOnError)
	state := fs.String("state", filepath.Join(baseDir(), "sapd-device.json"), "device identity file for the software-ADI SAP session")
	listen := fs.String("listen", "127.0.0.1:8099", "loopback address for POST /sign")
	storefront := fs.String("storefront", "", "AMS storefront (default: device/state storefront)")
	refresh := fs.Duration("refresh", 20*time.Minute, "how long to keep a SAP session before establishing a new one")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := os.MkdirAll(filepath.Dir(*state), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "sapd: state dir: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sapd: listen %s: %v\n", *listen, err)
		return 1
	}
	auth, err := applekit.NewAuthenticator(applekit.AuthenticatorOptions{StatePath: *state})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sapd: device state: %v\n", err)
		return 1
	}
	srv := &sapdServer{
		options:    applekit.AuthenticatorOptions{StatePath: *state},
		storefront: *storefront,
		refresh:    *refresh,
		auth:       auth,
	}
	go srv.refreshLoop(ctx)
	httpSrv := &http.Server{Handler: srv.handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		httpSrv.Shutdown(shutdownCtx)
	}()
	fmt.Printf("sapd: listening on http://%s (state %s)\n", ln.Addr(), *state)
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "sapd: serve: %v\n", err)
		return 1
	}
	srv.mu.Lock()
	if srv.signer != nil {
		srv.signer.Close()
	}
	srv.mu.Unlock()
	return 0
}
