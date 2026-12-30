// Command fplogin signs in to an Apple ID from the terminal (password + 2FA),
// tests the App Store session, runs FairPlay machine authorization, and saves
// the account's FairPlay keyring and 16-byte credentials. Optionally it invokes
// the Python offline decryptor on an IPA to test the whole chain.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hyperion-cs/appleseum/applekit"
	"golang.org/x/sys/unix"
)

const toolVersion = "fplogin 1.1 (applekit from appleseum v1.3.3)"

var stdin = bufio.NewReader(os.Stdin)

type savedEnrollment struct {
	DSID        string            `json:"dsid"`
	User        string            `json:"user"`
	KeyIDs      []uint32          `json:"key_ids"`
	KeyringFile string            `json:"keyring_file"`
	Credentials map[string]string `json:"credentials"`
}

type keyringKey struct {
	ID  uint32 `json:"id"`
	Key string `json:"key"`
}

type keyringDoc struct {
	V     int          `json:"v"`
	DSID  string       `json:"dsid"`
	User  string       `json:"user"`
	Keys  []keyringKey `json:"keys"`
	Label string       `json:"label,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func usage() {
	fmt.Fprintf(os.Stderr, `%s

Usage:
  fplogin [login] [flags]        Apple ID login, 2FA, store test, FairPlay enrollment
  fplogin get <adamID> [flags]   acquire a free app (price 0), then enroll/download/decrypt
  fplogin selftest               offline test of keyring/credential writing
  fplogin version

Shorthand:
  fplogin get <adamID> [login flags]  ==  fplogin login --acquire --app <adamID> [login flags]

Login flags:
`, toolVersion)
	fs := newLoginFlags()
	fs.SetOutput(os.Stderr)
	fs.PrintDefaults()
}

func baseDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "."
	}
	return filepath.Join(home, ".local", "share", "fplogin")
}

func newLoginFlags() *flag.FlagSet {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.String("state", filepath.Join(baseDir(), "apple-device.json"), "persistent Apple device identity file")
	fs.String("out", filepath.Join(baseDir(), "out"), "output directory for keyring.json and credentials/")
	fs.String("email", "", "Apple ID email (prompted when omitted)")
	fs.String("code", "", "6-digit 2FA code (prompted when required and omitted)")
	fs.Bool("sms", false, "request the 2FA code by SMS to a trusted phone number instead of trusted-device push")
	fs.String("machine-name", "", "machine name for machine authorization (default generated)")
	fs.Bool("skip-apps", false, "skip listing owned apps (store session test)")
	fs.Int("apps-limit", 8, "how many owned apps to print")
	fs.String("ipa", "", "optional encrypted IPA to test-decrypt after enrollment")
	fs.Int64("app", 0, "download this owned App Store ID (adam ID) as an encrypted IPA, then test-decrypt it")
	fs.Bool("acquire", false, "acquire the free app given by --app before FairPlay enrollment (App Store buyProduct, price 0)")
	fs.Bool("get", false, "alias for --acquire")
	fs.String("python", "python3", "Python interpreter for the offline decryptor")
	fs.String("decrypt-script", "", "path to fairplay.py (default: search ~/fairplay-lab)")
	fs.Duration("timeout", 10*time.Minute, "overall login/enrollment timeout")
	return fs
}

func run(args []string) int {
	if len(args) > 0 && args[0] == "get" {
		rest := args[1:]
		positional := ""
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			positional = rest[0]
			rest = rest[1:]
		}
		loginArgs := []string{"login", "--acquire"}
		if positional != "" {
			if id, err := strconv.ParseInt(positional, 10, 64); err != nil || id <= 0 {
				fmt.Fprintln(os.Stderr, "usage: fplogin get <numeric App Store ID> [login flags]")
				return 2
			}
			loginArgs = append(loginArgs, "--app", positional)
		}
		args = append(loginArgs, rest...)
	}
	if len(args) > 0 {
		switch args[0] {
		case "selftest":
			return runSelftest()
		case "version", "--version", "-v":
			fmt.Println(toolVersion)
			return 0
		case "help", "-h", "--help":
			usage()
			return 0
		case "login":
			args = args[1:]
		}
	}
	fs := newLoginFlags()
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	return runLogin(fs)
}

func ask(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// askHidden turns terminal echo off; on a pipe it falls back to a plain line.
func askHidden(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err == nil {
		updated := *old
		updated.Lflag &^= unix.ECHO
		updated.Lflag |= unix.ICANON | unix.ISIG
		updated.Iflag |= unix.ICRNL
		if setErr := unix.IoctlSetTermios(fd, unix.TCSETS, &updated); setErr == nil {
			line, readErr := stdin.ReadString('\n')
			_ = unix.IoctlSetTermios(fd, unix.TCSETS, old)
			fmt.Fprintln(os.Stderr)
			if readErr != nil && line == "" {
				return "", readErr
			}
			return strings.TrimSpace(line), nil
		}
	}
	line, readErr := stdin.ReadString('\n')
	if readErr != nil && line == "" {
		return "", readErr
	}
	return strings.TrimSpace(line), nil
}

func step(index, total int, name string) {
	fmt.Printf("\n[%d/%d] %s\n", index, total, name)
}

func explainLoginError(err error) string {
	switch {
	case errors.Is(err, applekit.ErrTwoFactorRequired):
		return "two-factor verification code required"
	case errors.Is(err, applekit.ErrPasswordRejected):
		return "Apple rejected the password"
	case errors.Is(err, applekit.ErrCredentialsRejected):
		return "Apple rejected the Apple ID or password"
	case errors.Is(err, applekit.ErrAccountLocked):
		return "account locked"
	case errors.Is(err, applekit.ErrVerificationCodeRejected):
		return "verification code rejected"
	case errors.Is(err, applekit.ErrVerificationCodeLimit):
		return "verification code request limit reached"
	case errors.Is(err, applekit.ErrVerificationCodeUnavailable):
		return "verification code could not be requested"
	case errors.Is(err, applekit.ErrVerificationExpired):
		return "verification expired; run again"
	default:
		return err.Error()
	}
}

func runLogin(fs *flag.FlagSet) int {
	statePath := fs.Lookup("state").Value.String()
	outDir := fs.Lookup("out").Value.String()
	email := fs.Lookup("email").Value.String()
	code := fs.Lookup("code").Value.String()
	useSMS := fs.Lookup("sms").Value.(flag.Getter).Get().(bool)
	machineName := fs.Lookup("machine-name").Value.String()
	skipApps := fs.Lookup("skip-apps").Value.(flag.Getter).Get().(bool)
	appsLimit := fs.Lookup("apps-limit").Value.(flag.Getter).Get().(int)
	ipaPath := fs.Lookup("ipa").Value.String()
	appID := fs.Lookup("app").Value.(flag.Getter).Get().(int64)
	acquire := fs.Lookup("acquire").Value.(flag.Getter).Get().(bool) || fs.Lookup("get").Value.(flag.Getter).Get().(bool)
	python := fs.Lookup("python").Value.String()
	decryptScript := fs.Lookup("decrypt-script").Value.String()
	timeout := fs.Lookup("timeout").Value.(flag.Getter).Get().(time.Duration)

	if acquire && appID <= 0 {
		fmt.Fprintln(os.Stderr, "--acquire/--get requires --app <numeric App Store ID> (or use: fplogin get <App Store ID>)")
		return 2
	}
	fmt.Printf("== %s ==\nstate: %s\nout:   %s\n", toolVersion, statePath, outDir)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "prepare state dir: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	auth, err := applekit.NewAuthenticator(applekit.AuthenticatorOptions{StatePath: statePath, PreferSMS: useSMS})
	if err != nil {
		fmt.Fprintf(os.Stderr, "device identity: %v\n", err)
		return 1
	}
	if useSMS {
		fmt.Println("2FA mode: SMS to a trusted phone number (--sms)")
	}

	// ------------------------------------------------------------------ sign in
	step(1, 6, "Apple ID sign-in")
	if strings.TrimSpace(email) == "" {
		email, err = ask("Apple ID email: ")
		if err != nil || !strings.Contains(email, "@") {
			fmt.Fprintln(os.Stderr, "an Apple ID email is required")
			return 1
		}
	}
	password, err := askHidden("Apple ID password: ")
	if err != nil || password == "" {
		fmt.Fprintln(os.Stderr, "password is required")
		return 1
	}
	client, err := auth.SignIn(ctx, email, password, "")
	if errors.Is(err, applekit.ErrTwoFactorRequired) {
		if useSMS {
			fmt.Println("PASS code request: Apple accepted the SMS request")
		}
		if strings.TrimSpace(code) == "" {
			prompt := "6-digit verification code: "
			if useSMS {
				prompt = "6-digit SMS verification code: "
			}
			code, err = ask(prompt)
			if err != nil {
				fmt.Fprintf(os.Stderr, "read verification code: %v\n", err)
				return 1
			}
		}
		client, err = auth.SignIn(ctx, email, password, strings.TrimSpace(code))
	}
	if err != nil {
		fmt.Printf("FAIL sign-in: %s\n", explainLoginError(err))
		return 1
	}
	account := client.Account()
	ownerID := client.OwnerId()
	fmt.Printf("PASS sign-in: email=%s name=%q storefront=%s country=%s dsid=%s\n",
		account.Email, account.Name, account.StoreFront, account.Country, ownerID)
	if device, devErr := auth.Device(); devErr == nil {
		fmt.Printf("     device: model=%s os=%s machine=%q\n", device.Model, device.OsVersion, device.MachineName)
	} else {
		fmt.Printf("     device: (profile unavailable: %v)\n", devErr)
	}

	failures := 0

	// ------------------------------------------------------------------ store
	step(2, 6, "Store session test")
	if skipApps {
		fmt.Println("SKIP owned-app listing (--skip-apps)")
	} else {
		apps, appsErr := client.Apps(ctx)
		if appsErr != nil {
			fmt.Printf("FAIL owned-app listing: %v\n", appsErr)
			failures++
		} else {
			fmt.Printf("PASS owned apps: %d\n", len(apps))
			limit := appsLimit
			if limit < 0 {
				limit = 0
			}
			if limit > len(apps) {
				limit = len(apps)
			}
			for _, app := range apps[:limit] {
				fmt.Printf("     %d  %s (%s)\n", app.Id, app.Name, app.Kind)
			}
			if len(apps) > limit && limit > 0 {
				fmt.Printf("     ... %d more\n", len(apps)-limit)
			}
		}
	}

	// ------------------------------------------------------------------ acquire
	step(3, 6, "Acquire free app (App Store buyProduct, price 0)")
	if !acquire {
		fmt.Println("SKIP (pass --acquire/--get with --app, or use: fplogin get <adamID>)")
	} else {
		fmt.Printf("requesting free license for App Store ID %d\n", appID)
		acquisition, acquireErr := client.AcquireFree(ctx, appID)
		if acquireErr != nil {
			switch {
			case errors.Is(acquireErr, applekit.ErrPaidApp):
				fmt.Println("FAIL acquire: this app is paid; only free apps (price 0) can be acquired.")
				fmt.Println("     Buy it, use Family Sharing, or use the Apple ID that already owns it.")
			case errors.Is(acquireErr, applekit.ErrAppNotFound):
				fmt.Println("FAIL acquire: the app is not in this account's storefront (delisted, wrong region, or invalid ID).")
			case errors.Is(acquireErr, applekit.ErrTermsAcceptanceRequired):
				fmt.Println("FAIL acquire: Apple still requires App Store terms acceptance after automatic acceptance.")
				fmt.Println("     Open the App Store on an Apple device, accept the current terms, then retry.")
			case errors.Is(acquireErr, applekit.ErrSubscriptionRequired):
				fmt.Println("FAIL acquire: Apple says a subscription is required for this app.")
			case errors.Is(acquireErr, applekit.ErrSessionExpired):
				fmt.Println("FAIL acquire: Store session expired; run the command again.")
			default:
				fmt.Printf("FAIL acquire: %v\n", acquireErr)
			}
			return 1
		}
		if acquisition.TermsAccepted {
			fmt.Println("PASS accepted current App Store terms")
		}
		if acquisition.AlreadyOwned {
			fmt.Printf("PASS already owned: %d %s\n", acquisition.AppID, acquisition.Name)
		} else {
			fmt.Printf("PASS acquired free app: %d %s\n", acquisition.AppID, acquisition.Name)
		}
	}

	// ------------------------------------------------------------------ ipa download helper
	encryptedIPA := strings.TrimSpace(ipaPath)
	decryptedIPA := filepath.Join(outDir, "decrypted.ipa")
	downloadAttempted := false
	downloadOwnedApp := func() {
		if appID <= 0 || downloadAttempted {
			return
		}
		downloadAttempted = true
		downloadPath := filepath.Join(outDir, fmt.Sprintf("%d.encrypted.ipa", appID))
		decryptedIPA = filepath.Join(outDir, fmt.Sprintf("%d.decrypted.ipa", appID))
		fmt.Printf("downloading owned app %d -> %s\n", appID, downloadPath)
		lastBucket := -2
		path, downloadErr := client.Download(ctx, appID, "", downloadPath, func(progress applekit.DownloadProgress) {
			if progress.Total <= 0 {
				return
			}
			bucket := int(progress.Received * 10 / progress.Total)
			if bucket != lastBucket {
				lastBucket = bucket
				fmt.Printf("     %3d%% %s\n", int(progress.Received*100/progress.Total), progress.Stage)
			}
		})
		if downloadErr != nil {
			fmt.Printf("FAIL download: %v\n", downloadErr)
			failures++
			encryptedIPA = ""
		} else {
			fmt.Printf("PASS encrypted IPA: %s\n", path)
			encryptedIPA = path
		}
	}

	// ------------------------------------------------------------------ FairPlay
	step(4, 6, "FairPlay machine authorization (commerce/machine/authorize)")
	keys, err := auth.FetchFairPlayKeys(ctx, client, machineName)
	if errors.Is(err, applekit.ErrAccountDrmKeysAbsent) && appID > 0 && !downloadAttempted {
		// A brand-new account can own a license yet still have no keybag.
		// Request one real download with this session, then retry authorization
		// a few times in case Apple provisions the DRM keybag lazily.
		fmt.Println("     Apple accepted authorization but returned no keybag;")
		fmt.Println("     downloading the encrypted IPA once, then retrying authorization...")
		downloadOwnedApp()
		for attempt := 1; attempt <= 3; attempt++ {
			wait := time.NewTimer(time.Duration(attempt*3) * time.Second)
			select {
			case <-ctx.Done():
				wait.Stop()
				break
			case <-wait.C:
			}
			if ctx.Err() != nil {
				break
			}
			fmt.Printf("     retry FairPlay authorization %d/3...\n", attempt)
			keys, err = auth.FetchFairPlayKeys(ctx, client, machineName)
			if !errors.Is(err, applekit.ErrAccountDrmKeysAbsent) {
				break
			}
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, applekit.ErrMachineAuthorizationLimit):
			fmt.Println("FAIL enrollment: maximum authorized computers reached (failureType 2015/3005/5002).")
			fmt.Println("     Deauthorize an old computer for this Apple ID and retry with the same --state file.")
		case errors.Is(err, applekit.ErrAccountDrmKeysAbsent):
			fmt.Println("FAIL enrollment: Apple accepted authorization but returned no FairPlay keybag.")
			fmt.Println("     Even after a real download, Apple has not issued DRM keys for this account yet.")
			if encryptedIPA != "" {
				fmt.Println("     The encrypted IPA was downloaded; rerun later with the same --state file.")
			} else {
				fmt.Println("     Rerun later with the same --state file, or install a free app once from")
				fmt.Println("     the App Store on a real Apple device with this Apple ID.")
			}
		case errors.Is(err, applekit.ErrSessionExpired):
			fmt.Println("FAIL enrollment: Store session expired; run login again.")
		default:
			fmt.Printf("FAIL enrollment: %v\n", err)
		}
		return 1
	}
	defer keys.Clear()
	userHex := fmt.Sprintf("%08x", keys.User)
	fmt.Printf("PASS enrollment: dsid=%d user=%s keys=%d\n", keys.Dsid, userHex, len(keys.Keys))

	// ------------------------------------------------------------------ save
	step(5, 6, "Save FairPlay keyring and 16-byte credentials")
	enrollment, err := writeEnrollment(outDir, keys.Dsid, keys.User, keys.Keys)
	if err != nil {
		fmt.Printf("FAIL save: %v\n", err)
		return 1
	}
	fmt.Printf("PASS saved keyring: %s (0600)\n", enrollment.KeyringFile)
	for _, id := range enrollment.KeyIDs {
		key := strconv.FormatUint(uint64(id), 10)
		path := enrollment.Credentials[key]
		fmt.Printf("     key_id=%d credential=%s (16 bytes, 0600)\n", id, path)
	}
	fmt.Printf("     model keys are NOT printed; credential = model_key XOR 0x30\n")

	// ------------------------------------------------------------------ ipa
	step(6, 6, "Download / decrypt test IPA")
	downloadOwnedApp()
	if encryptedIPA == "" {
		if appID <= 0 {
			fmt.Println("SKIP (no --ipa or --app). To test decryption of an App Store IPA you own:")
			key := strconv.FormatUint(uint64(enrollment.KeyIDs[0]), 10)
			fmt.Printf("  python3 fairplay.py decrypt App.ipa App.decrypted.ipa --credential %s\n", enrollment.Credentials[key])
			fmt.Println("  or rerun with --app <adam id> to download an owned app and decrypt it automatically")
			fmt.Println("  to acquire a free app first: fplogin get <adam id>")
		}
	} else {
		if decryptScript == "" {
			decryptScript = findDecryptScript()
		}
		if decryptScript == "" {
			fmt.Println("FAIL: fairplay.py not found; pass --decrypt-script /path/to/fairplay.py")
			return 1
		}
		args := []string{decryptScript, "decrypt", encryptedIPA, decryptedIPA, "--force"}
		for _, id := range enrollment.KeyIDs {
			args = append(args, "--credential", enrollment.Credentials[strconv.FormatUint(uint64(id), 10)])
		}
		cmd := exec.CommandContext(ctx, python, args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if runErr := cmd.Run(); runErr != nil {
			fmt.Printf("FAIL test-decrypt: %v\n", runErr)
			failures++
		} else {
			fmt.Printf("PASS test-decrypt: %s\n", decryptedIPA)
		}
	}

	if failures > 0 {
		fmt.Printf("\nDONE with %d failed check(s)\n", failures)
		return 1
	}
	fmt.Println("\nDONE all stages passed")
	return 0
}

func findDecryptScript() string {
	if value := os.Getenv("FAIRPLAY_LAB"); value != "" {
		candidate := filepath.Join(value, "fairplay.py")
		if fileExists(candidate) {
			return candidate
		}
	}
	candidates := []string{"fairplay-lab/fairplay.py", "fairplay.py"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append([]string{filepath.Join(home, "fairplay-lab", "fairplay.py")}, candidates...)
	}
	for _, candidate := range candidates {
		if fileExists(candidate) {
			return candidate
		}
	}
	return ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func writeFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".fplogin-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func credentialFromModelKey(modelKey [16]byte) [16]byte {
	var credential [16]byte
	for i := range modelKey {
		credential[i] = modelKey[i] ^ 0x30
	}
	return credential
}

// writeEnrollment saves keyring.json (Appleseum portable format) and one
// 16-byte credential file per key id. It never returns secret bytes.
func writeEnrollment(outDir string, dsid uint64, user uint32, keys []applekit.FairPlayKey) (savedEnrollment, error) {
	if len(keys) == 0 {
		return savedEnrollment{}, errors.New("no FairPlay keys returned")
	}
	sorted := append([]applekit.FairPlayKey(nil), keys...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].KeyId < sorted[j].KeyId })
	userHex := fmt.Sprintf("%08x", user)
	doc := keyringDoc{
		V:     1,
		DSID:  strconv.FormatUint(dsid, 10),
		User:  userHex,
		Label: "fplogin",
	}
	credentialsDir := filepath.Join(outDir, "credentials")
	if err := os.MkdirAll(credentialsDir, 0o700); err != nil {
		return savedEnrollment{}, err
	}
	saved := savedEnrollment{
		DSID:        doc.DSID,
		User:        userHex,
		KeyringFile: filepath.Join(outDir, "keyring.json"),
		Credentials: make(map[string]string, len(sorted)),
	}
	for _, key := range sorted {
		modelHex := hex.EncodeToString(key.ModelKey[:])
		doc.Keys = append(doc.Keys, keyringKey{ID: key.KeyId, Key: modelHex})
		credential := credentialFromModelKey(key.ModelKey)
		credentialPath := filepath.Join(credentialsDir, fmt.Sprintf("credential_%s_%08x.bin", userHex, key.KeyId))
		if err := writeFile0600(credentialPath, credential[:]); err != nil {
			return savedEnrollment{}, err
		}
		saved.KeyIDs = append(saved.KeyIDs, key.KeyId)
		saved.Credentials[strconv.FormatUint(uint64(key.KeyId), 10)] = credentialPath
	}
	keyringRaw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return savedEnrollment{}, err
	}
	keyringRaw = append(keyringRaw, '\n')
	if err := writeFile0600(saved.KeyringFile, keyringRaw); err != nil {
		return savedEnrollment{}, err
	}
	summaryRaw, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return savedEnrollment{}, err
	}
	summaryRaw = append(summaryRaw, '\n')
	if err := writeFile0600(filepath.Join(outDir, "enrollment.json"), summaryRaw); err != nil {
		return savedEnrollment{}, err
	}
	return saved, nil
}

func runSelftest() int {
	fmt.Printf("== %s selftest ==\n", toolVersion)
	temp, err := os.MkdirTemp("", "fplogin-selftest-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "selftest: %v\n", err)
		return 1
	}
	defer os.RemoveAll(temp)
	var modelA, modelB [16]byte
	for i := range modelA {
		modelA[i] = byte(0x10 + i)
		modelB[i] = byte(0x80 + i)
	}
	keys := []applekit.FairPlayKey{
		{KeyId: 7, ModelKey: modelA},
		{KeyId: 5, ModelKey: modelB},
	}
	enrollment, err := writeEnrollment(temp, 1234567890, 0xaabbccdd, keys)
	if err != nil {
		fmt.Printf("FAIL writeEnrollment: %v\n", err)
		return 1
	}
	checks := 0
	pass := func(name string, condition bool, detail any) bool {
		if !condition {
			fmt.Printf("FAIL %s: %v\n", name, detail)
			return false
		}
		fmt.Printf("PASS %s\n", name)
		checks++
		return true
	}
	ok := true
	ok = pass("key ids sorted", len(enrollment.KeyIDs) == 2 && enrollment.KeyIDs[0] == 5 && enrollment.KeyIDs[1] == 7, enrollment.KeyIDs) && ok
	expectedA := credentialFromModelKey(modelA)
	expectedB := credentialFromModelKey(modelB)
	bytesA, errA := os.ReadFile(enrollment.Credentials["7"])
	bytesB, errB := os.ReadFile(enrollment.Credentials["5"])
	ok = pass("credential for key 7 = model_key XOR 0x30", errA == nil && string(bytesA) == string(expectedA[:]), errA) && ok
	ok = pass("credential for key 5 = model_key XOR 0x30", errB == nil && string(bytesB) == string(expectedB[:]), errB) && ok
	ok = pass("credential length 16", len(bytesA) == 16 && len(bytesB) == 16, []int{len(bytesA), len(bytesB)}) && ok
	info, statErr := os.Stat(enrollment.Credentials["7"])
	ok = pass("credential mode 0600", statErr == nil && info.Mode().Perm() == 0o600, statErr) && ok
	raw, readErr := os.ReadFile(enrollment.KeyringFile)
	var decoded keyringDoc
	jsonErr := json.Unmarshal(raw, &decoded)
	ok = pass("keyring JSON v1", readErr == nil && jsonErr == nil && decoded.V == 1, jsonErr) && ok
	ok = pass("keyring carries model keys in order", len(decoded.Keys) == 2 && decoded.Keys[0].ID == 5 && decoded.Keys[0].Key == hex.EncodeToString(modelB[:]) && decoded.Keys[1].ID == 7 && decoded.Keys[1].Key == hex.EncodeToString(modelA[:]), decoded.Keys) && ok
	ok = pass("keyring label and selectors", decoded.Label == "fplogin" && decoded.User == "aabbccdd" && decoded.DSID == "1234567890", decoded) && ok
	summary, summaryErr := os.ReadFile(filepath.Join(temp, "enrollment.json"))
	ok = pass("enrollment summary written", summaryErr == nil && strings.Contains(string(summary), `"key_ids"`), summaryErr) && ok
	if !ok {
		return 1
	}
	fmt.Printf("ALL PASS (%d checks)\n", checks)
	return 0
}
