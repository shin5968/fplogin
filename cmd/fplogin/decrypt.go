package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func defaultDecryptedPath(encrypted string) string {
	if strings.HasSuffix(encrypted, ".encrypted.ipa") {
		return strings.TrimSuffix(encrypted, ".encrypted.ipa") + ".decrypted.ipa"
	}
	return encrypted + ".decrypted.ipa"
}

// runDecrypt decrypts an already downloaded (encrypted) IPA with the saved
// keyring/credentials, without any network sign-in. Useful when the login
// enrollment is already on the device and only decryption needs re-running.
func runDecrypt(args []string) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.String("out", filepath.Join(baseDir(), "out"), "directory holding enrollment.json and credentials/")
	fs.String("ipa", "", "encrypted IPA to decrypt (required)")
	fs.String("decrypted", "", "output decrypted IPA (default: --ipa with .decrypted.ipa)")
	fs.Bool("install", false, "run hakios-appinst install on the decrypted IPA")
	fs.String("appinst", "/redwood/bin/hakios-appinst", "path to hakios-appinst for --install")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	outDir := fs.Lookup("out").Value.String()
	ipaPath := strings.TrimSpace(fs.Lookup("ipa").Value.String())
	if ipaPath == "" {
		fmt.Fprintln(os.Stderr, "usage: fplogin decrypt --ipa PATH [--out DIR] [--decrypted PATH] [--install]")
		return 2
	}
	enrollmentPath := filepath.Join(outDir, "enrollment.json")
	raw, err := os.ReadFile(enrollmentPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", enrollmentPath, err)
		return 1
	}
	var enrollment savedEnrollment
	if err := json.Unmarshal(raw, &enrollment); err != nil {
		fmt.Fprintf(os.Stderr, "parse %s: %v\n", enrollmentPath, err)
		return 1
	}
	credentials, err := loadCredentials(enrollment)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load credentials: %v\n", err)
		return 1
	}
	output := fs.Lookup("decrypted").Value.String()
	if output == "" {
		output = defaultDecryptedPath(ipaPath)
	}
	fmt.Printf("decrypting %s -> %s (%d credential(s))\n", ipaPath, output, len(credentials))
	report, err := decryptIPAFile(ipaPath, output, credentials, true)
	if err != nil {
		fmt.Printf("FAIL decrypt: %v\n", err)
		return 1
	}
	fmt.Printf("PASS decrypt: binaries=%d pages=%d -> %s\n", report.Binaries, report.Pages, output)

	failures := 0
	verify, verifyErr := verifyPlaintextIPA(output)
	if verifyErr != nil {
		fmt.Printf("FAIL verify: %v\n", verifyErr)
		failures++
	} else {
		fmt.Printf("PASS verify: binaries=%d/%d pages=%d mismatched=%d\n",
			verify.VerifiedBinaries, verify.Binaries, verify.Pages, verify.MismatchedPages)
		if verify.MismatchedPages != 0 {
			fmt.Printf("FAIL verify: %d pages do not match Apple's pre-encryption hashes\n", verify.MismatchedPages)
			failures++
		} else if verify.VerifiedBinaries == 0 {
			fmt.Println("WARN verify: no pre-encryption hash tables found")
		}
	}

	if fs.Lookup("install").Value.(flag.Getter).Get().(bool) {
		appinstPath := fs.Lookup("appinst").Value.String()
		if st, statErr := os.Stat(appinstPath); statErr != nil {
			fmt.Printf("FAIL install: %s not found: %v\n", appinstPath, statErr)
			failures++
		} else if st.IsDir() {
			fmt.Printf("FAIL install: %s is a directory\n", appinstPath)
			failures++
		} else {
			cmd := exec.Command(appinstPath, "install", output)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if runErr := cmd.Run(); runErr != nil {
				fmt.Printf("FAIL install: %v\n", runErr)
				failures++
			} else {
				fmt.Println("PASS install: hakios-appinst install finished")
			}
		}
	}

	if failures > 0 {
		fmt.Printf("\nDONE with %d failed check(s)\n", failures)
		return 1
	}
	fmt.Println("\nDONE all stages passed")
	return 0
}
