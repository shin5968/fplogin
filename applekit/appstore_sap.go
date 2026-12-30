package applekit

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/adi"
	"github.com/hyperion-cs/appleseum/applekit/internal/ams"
	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
	"github.com/hyperion-cs/appleseum/applekit/internal/sap"
	"github.com/hyperion-cs/appleseum/applekit/internal/storekit"
)

// StoreSAPSigner signs arbitrary store action data with a Configurator-class
// SAP session (the 501-byte Configurator SAP signature format Apple's
// CoreFP/CommerceKit produces for iTunes store requests). It provisions the
// software ADI (IDMS) device state on first use; no Apple ID sign-in is
// required. Used by the on-device App Store shim's local sapd (listen
// 127.0.0.1:8099, POST /sign).
type StoreSAPSigner struct {
	signer sap.ActionSigner
}

// NewStoreSAPSigner loads/creates the device state at the authenticator's
// store, provisions IDMS when missing, fetches the AMS bag and establishes a
// SAP setup session with Apple.
func NewStoreSAPSigner(ctx context.Context, options AuthenticatorOptions, storefront string) (*StoreSAPSigner, error) {
	a, err := NewAuthenticator(options)
	if err != nil {
		return nil, err
	}
	return a.StoreSAPSigner(ctx, storefront)
}

// StoreSAPSigner establishes the SAP setup session on an existing
// authenticator, so the anisette headers and the SAP signer share one device
// identity and one provisioned IDMS state.
func (a *Authenticator) StoreSAPSigner(ctx context.Context, storefront string) (*StoreSAPSigner, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.loadState(); err != nil {
		return nil, err
	}
	client := storekit.NewSessionHttpClientWithTransport(a.transport)
	a.transport = client.Transport

	var provisionErr error
	for attempt := 0; attempt < 8; attempt++ {
		if provisionErr = provisionIdms(ctx, client, a.state, a.options, a.now); provisionErr == nil {
			break
		}
		if !isTransientProvisioningStatus(provisionErr) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	if provisionErr != nil {
		return nil, storekit.NewLoginError("idms_provisioning", provisionErr)
	}
	if err := saveInstallation(a.options.Store, a.state); err != nil {
		return nil, err
	}

	now := a.now().UTC()
	storefront = cmp.Or(storefront, a.state.Storefront, a.options.Storefront)
	if storefront == "" {
		storefront = DefStorefront
	}
	meta := ams.RequestContext{
		Actor:            ams.Accounts,
		Storefront:       storefront,
		Language:         a.options.Language,
		UtcOffsetSeconds: utcOffset(a.options.TimeZone, now),
		Platform:         a.options.platform(),
	}
	bag, err := ams.FetchBag(ctx, client, meta)
	if err != nil {
		return nil, err
	}
	if bag.SAPSetupURL == "" || bag.SAPCertificateURL == "" {
		return nil, errors.New("AMS bag has no SAP setup endpoints")
	}
	hardwareId, err := hex.DecodeString(a.state.guid())
	if err != nil || len(hardwareId) == 0 {
		return nil, errors.New("invalid hardware identifier")
	}
	headers, err := meta.Headers()
	if err != nil {
		return nil, err
	}
	signer, err := sap.NewPureSigner(httpx.WithProfile(ctx, httpx.Accounts), sap.Config{
		SetupUrl:       bag.SAPSetupURL,
		CertificateUrl: bag.SAPCertificateURL,
		Version:        sap.ConfiguratorProtocolVersion,
		HardwareId:     hardwareId,
		RequestHeaders: headers,
		HttpClient:     client,
	})
	if err != nil {
		return nil, err
	}
	return &StoreSAPSigner{signer: signer}, nil
}

// AnisetteHeaders returns a fresh Type-1 GrandSlam anisette header set for the
// software-ADI device state (X-Apple-I-MD* etc.), provisioning IDMS if needed.
// Used by the on-device AuthKit shim through `fplogin sapd` GET /anisette.
func (a *Authenticator) AnisetteHeaders(ctx context.Context) (map[string]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.loadState(); err != nil {
		return nil, err
	}
	client := storekit.NewSessionHttpClientWithTransport(a.transport)
	a.transport = client.Transport
	wasProvisioned := a.isProvisioned()
	var provisionErr error
	for attempt := 0; attempt < 8; attempt++ {
		if provisionErr = provisionIdms(ctx, client, a.state, a.options, a.now); provisionErr == nil {
			break
		}
		if !isTransientProvisioningStatus(provisionErr) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	if provisionErr != nil {
		return nil, storekit.NewLoginError("idms_provisioning", provisionErr)
	}
	if !wasProvisioned {
		if err := saveInstallation(a.options.Store, a.state); err != nil {
			return nil, err
		}
	}
	device, err := a.state.snapshot(a.options, a.now().UTC().Truncate(time.Second))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(device.Cpd)+4)
	for key, value := range device.Cpd {
		switch v := value.(type) {
		case string:
			out[key] = v
		case uint64:
			out[key] = strconv.FormatUint(v, 10)
		case int:
			out[key] = strconv.Itoa(v)
		case bool:
			out[key] = strconv.FormatBool(v)
		}
	}
	out["X-MMe-Client-Info"] = device.ClientInfo
	out["X-Redwood-GSA-Client-Info"] = device.ClientInfo
	out["X-Redwood-Store-Guid"] = a.state.guid()
	if id, ok := out["X-Mme-Device-Id"]; ok {
		out["X-Redwood-GSA-Device-Id"] = id
		out["X-Apple-I-Provisioning-Device-Id"] = id
	}
	return out, nil
}

// ErrStoreAMDNotProvisioned means the device state has no Type-2 Store AMD
// record yet (it is provisioned by the store's X-Apple-AMD-Action: SP flow).
var ErrStoreAMDNotProvisioned = errors.New("store AMD is not provisioned")

// amdPendingExchange is one in-flight Store AMD (Type-2) provisioning exchange
// started by Apple's X-Apple-AMD-Action: SP, kept with the provider instance
// whose record Finish commits.
type amdPendingExchange struct {
	provider *adi.Amd
	session  adi.AmdProvisioningSession
}

// ErrStoreAMDNoSession means a finish referred to an unknown or superseded
// provisioning session.
var ErrStoreAMDNoSession = errors.New("store amd: unknown provisioning session")

// StoreAMDBegin starts a Store AMD provisioning exchange from Apple's SPIM
// challenge (X-Apple-AMD-Data of X-Apple-AMD-Action: SP) and returns the
// client data (cpim) plus the session id the finish call refers to.
func (a *Authenticator) StoreAMDBegin(spim []byte) ([]byte, uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.loadState(); err != nil {
		return nil, 0, err
	}
	provider, err := a.state.amdProvider()
	if err != nil {
		return nil, 0, err
	}
	session, err := provider.BeginAmd(spim, a.now().UTC())
	if err != nil {
		return nil, 0, err
	}
	clientData := session.ClientData()
	if len(clientData) == 0 {
		session.Abort()
		return nil, 0, errors.New("store amd: provider returned no client data")
	}
	if a.amdPending == nil {
		a.amdPending = make(map[uint32]amdPendingExchange)
	}
	for id, old := range a.amdPending {
		old.session.Abort()
		delete(a.amdPending, id)
	}
	a.amdNext++
	if a.amdNext == 0 {
		a.amdNext = 1
	}
	id := a.amdNext
	a.amdPending[id] = amdPendingExchange{provider: provider, session: session}
	return clientData, id, nil
}

// StoreAMDFinish completes the exchange with Apple's settingInfo (PTM) and
// transport key, then persists the provisioned AMD record to the state file.
func (a *Authenticator) StoreAMDFinish(sessionID uint32, settingInfo, transportKey []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.loadState(); err != nil {
		return err
	}
	pending, ok := a.amdPending[sessionID]
	if !ok {
		return ErrStoreAMDNoSession
	}
	delete(a.amdPending, sessionID)
	if err := pending.session.Finish(settingInfo, transportKey); err != nil {
		return err
	}
	raw, err := pending.provider.MarshalBinary()
	if err != nil {
		return err
	}
	if _, err := adi.ParseAmd(raw); err != nil {
		return err
	}
	a.state.Amd = raw
	return saveInstallation(a.options.Store, a.state)
}

// StoreAMDErase forgets the provisioned AMD record (Apple's RP action and the
// retry after an SM sync failure) and aborts pending exchanges.
func (a *Authenticator) StoreAMDErase() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.loadState(); err != nil {
		return err
	}
	provider, err := a.state.amdProvider()
	if err != nil {
		return err
	}
	if err := provider.EraseAmd(); err != nil {
		return err
	}
	raw, err := provider.MarshalBinary()
	if err != nil {
		return err
	}
	a.state.Amd = raw
	for id, old := range a.amdPending {
		old.session.Abort()
		delete(a.amdPending, id)
	}
	return saveInstallation(a.options.Store, a.state)
}

// StoreAMDHeaders returns the Type-2 Store AMD header set (X-Apple-AMD,
// X-Apple-AMD-M) for the software-ADI device state, when provisioned.
func (a *Authenticator) StoreAMDHeaders(ctx context.Context) (map[string]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.loadState(); err != nil {
		return nil, err
	}
	if len(a.state.Amd) <= adi.AmdStateHeaderSize {
		return nil, ErrStoreAMDNotProvisioned
	}
	provider, err := a.state.amdProvider()
	if err != nil {
		return nil, err
	}
	values, err := provider.HeadersAmd(a.now().UTC())
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"X-Apple-AMD":   base64.StdEncoding.EncodeToString(values.Otp),
		"X-Apple-AMD-M": base64.StdEncoding.EncodeToString(values.MachineId),
	}, nil
}

// Sign returns the SAP signature (501 bytes) for input.
func (s *StoreSAPSigner) Sign(input []byte) ([]byte, error) {
	if s == nil || s.signer == nil {
		return nil, errors.New("SAP signer is not ready")
	}
	return s.signer.Sign(input)
}

func (s *StoreSAPSigner) Close() error {
	if s == nil || s.signer == nil {
		return nil
	}
	return s.signer.Close()
}

var _ = http.MethodPost
