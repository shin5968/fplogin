# Verification record

**English** | [한국어](ko/verification.md)

Live verification against Apple servers, performed on Termux (Android, arm64) on
2026-12-30. Account identifiers, storefronts, app names/IDs, bundle IDs, file
sizes, and page counts from the test accounts are intentionally omitted.

## 1. Live flow

### 1.1 Fresh 0-app account

| Run | Observation |
| --- | --- |
| 1st | `PASS sign-in` → `PASS owned apps: 0` → `buyProduct` redirected to the terms page → `PASS accepted current App Store terms` → `PASS acquired free app` (first free-app license on the account) |
| 2nd | `PASS owned apps: 1` → `PASS already owned` for the same app → `machine/authorize` returned `status=0` but no keybag (`returned no FairPlay keybag`) |
| 3rd | No keybag → real encrypted IPA download with the same session → `PASS enrollment: ... keys=1` on `retry FairPlay authorization 1/3` → keyring/credential saved → `PASS test-decrypt` |

Key finding: for a fresh account, the license alone did not produce a keybag.
**After one real download request (`volumeStoreDownloadProduct`)**, the first
authorization retry returned the keybag.

### 1.2 Established account

- An established account that already had a working FairPlay enrollment also
  completed `login` → enrollment → keyring save → `--app` download/decrypt.

### 1.3 2FA

- Default: trusted-device push.
- `--sms`: `PUT gsa.apple.com/auth/verify/phone` (mode `sms`; retried with the
  account's SMS-capable trusted phone number on HTTP 412) →
  `/auth/verify/phone/securitycode`.

## 2. Decryption artifact verification

Multiple real App Store IPAs downloaded by two test accounts were verified:

- `zipfile.testzip()` returned `None` (ZIP integrity OK) and all `SC_Info`
  entries were preserved.
- Every FairPlay-encrypted Mach-O slice changed
  `LC_ENCRYPTION_INFO_64.cryptid` from `1` to `0`.
- Binaries that were already `cryptid=0` in the original IPA (e.g. some bundled
  SDK frameworks) were correctly left untouched.
- `verify_plaintext.py` checked every binary with a CodeDirectory pre-encrypt
  hash table across thin and FAT slices: **0 mismatched pages**.
- Verification was repeated on the actual output files, not only in unit tests.

*Specific app names, App Store IDs, bundle IDs, versions, sizes, binary counts,
and page counts are withheld to avoid linking the test accounts to particular
App Store downloads.*

## 3. Credential verification

- `credential = model_key XOR 0x30`, 16 bytes, file mode 0600.
- DSID, user, and key_id in `keyring.json` / `enrollment.json` match the
  credential filename and contents.
- **Cross-account rejection**: using account A's credential to unwrap a SINF
  from account B fails with
  `credential does not decode this SINF priv record`; the reverse direction
  also fails.
- **Deterministic re-decryption**: decrypting the same IPA again with the
  correct credential produces an identical SHA-256.
- Permissions: state/output directories 0700; IPA, keyring, and credential
  files 0600.

## 4. Automated tests

| Test | Result |
| --- | --- |
| `go vet ./...` (applekit + cmd/fplogin + root module) | pass |
| `go test ./... -count=1` (all applekit packages) | all pass |
| `storekit` `TestAcquireFree*` tests | pass — price-0 guard, paid-app block, terms acceptance/retry, storefront correction, Arcade fallback, session expiry, etc. |
| `./fplogin selftest` | 9/9 PASS |
| `fairplay-lab/lab.py selftest` | 19/19 PASS |
| `fplogin` binary SHA-256 == clean rebuild from source | match |

## 5. Limits

- Apple server responses and policies may change.
- `verify_plaintext.py` only verifies Mach-O binaries that contain a
  pre-encrypt hash table; older binaries need another verification method.
- **Not verified — actual installation and launch on the XCover 5 iOS 16.5
  port.** This repository's verification covers only license acquisition,
  FairPlay enrollment, IPA download, offline decryption, and plaintext hash
  verification. The `install`/`launch` steps in `fairplay-lab` are mock checks
  against a synthetic fixture, not real-device installation or launch.
