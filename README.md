# fplogin — App Store free-app acquisition and offline FairPlay decryption (Termux)

**English** | [한국어](README.ko.md)

A research toolkit and technical write-up for running the App Store flow from a
regular Android **Termux** device — Apple ID sign-in, free-app license
acquisition, FairPlay machine enrollment, encrypted IPA download, and offline
FairPlay decryption — without a Mac, a jailbroken iPhone, or an SEP.

The current binary (fplogin 1.3) also runs inside the XCover 5 iOS 16.5 guest:
free-app acquisition (`get` / `--acquire`), in-process Go decryption (`decrypt`
subcommand, `--install`) and the local `sapd` SAP/anisette/Store-AMD signer are
documented in [`docs/xcover5-ios16-port.md`](docs/xcover5-ios16-port.md).

The complete chain below was verified against live Apple servers from Termux:

```
Apple ID sign-in (password + 2FA, SMS supported)
  → Store session (DSID / X-Token / Storefront / Pod)
  → automatic App Store terms acceptance
  → free-app license acquisition (buyProduct, price=0)
  → real download request to trigger FairPlay keybag issuance
  → commerce/machine/authorize → keybag → SIDB → 16-byte credential
  → encrypted IPA download
  → offline FairPlay decryption → cryptid=0
  → verify plaintext pages against CodeDirectory pre-encryption hashes
```

> **Scope**: only free apps (price 0) are acquired for the signed-in account.
> Paid apps are blocked at the public lookup step and **no purchase request is
> sent**. Follow Apple's terms of service and applicable local law. This
> repository contains no Apple app binaries, IPA files, IPSW files, account
> secrets, or FairPlay keys.

---

## Verification summary (Termux)

- **Fresh 0-app account**: starting from `owned apps: 0`, the account had not
  accepted the current App Store terms. The automatic terms flow
  (`terms/info` + `terms-check`) succeeded, and `buyProduct` acquired its first
  free app (`owned apps: 0 → 1`).
- **FairPlay keybag**: immediately after acquisition,
  `commerce/machine/authorize` returned `status=0` without a keybag. One real
  IPA download request with the same session caused Apple to issue the keybag
  on the **first authorization retry**, after which enrollment and decryption
  succeeded.
- **Decryption verification**: multiple real App Store IPAs downloaded by two
  test accounts were decrypted offline. Every encrypted Mach-O slice changed
  `LC_ENCRYPTION_INFO_64.cryptid` from `1` to `0`, ZIP integrity checks passed,
  and every page checked against Apple's CodeDirectory pre-encryption hash
  matched (**0 mismatched pages**).
- **Credential checks**: credential = `model_key XOR 0x30` (16 bytes, mode
  0600). A credential from a different account was rejected at the SINF step;
  re-decryption with the correct credential was byte-for-byte deterministic.
  See [`docs/verification.md`](docs/verification.md).
- **Not verified — installation/launch**: actual installation and launch of the
  decrypted IPA on the XCover 5 iOS 16.5 port have **not** been verified. This
  repository covers only license acquisition, FairPlay enrollment, IPA
  download, offline decryption, and plaintext hash verification.

*Specific App Store IDs, app names, bundle IDs, file sizes, page counts, account
storefronts, and account identifiers from these tests are intentionally not
included.*

---

## Repository layout

| Path | Purpose |
| --- | --- |
| `applekit/` | Go library based on `hyperion-cs/appleseum` v1.3.3. Adds free-app acquisition (`AcquireFree`), automatic terms acceptance, and download-triggered FairPlay keybag retry |
| `cmd/fplogin/` | CLI: `login`, `get <adamID>`, `selftest`, `version` |
| `fairplay-lab/` | Python offline FairPlay decryptor (`fairplay.py`), CodeDirectory plaintext verifier (`verify_plaintext.py`), synthetic fixture and self-test (`fixture.py`, `lab.py`) |
| `docs/architecture.md` | End-to-end architecture and data flow |
| `docs/appstore-acquisition.md` | `buyProduct` request/response handling and automatic terms acceptance |
| `docs/fairplay-enrollment.md` | kbsync → machine authorize → keybag/SIDB → credential, lazy keybag issuance |
| `docs/offline-decryption.md` | SINF/SUPF layout, page-key derivation, page AES-CBC decryption, pre-encrypt hash verification |
| `docs/verification.md` | Live verification scenarios, artifact checks, tests |
| `docs/privacy-audit.md` | Privacy/secret absence audit scope and results |
| `README-FPLOGIN.md` | CLI options and error reference |
| `docs/ko/` | Korean translations of the `docs/` pages |

---

## Build and run

Requirements: Go 1.27+ (Termux), Python 3.9+ with `cryptography`.

```sh
go build -o fplogin ./cmd/fplogin
./fplogin selftest

# offline synthetic fixture test
python3 fairplay-lab/lab.py selftest

# real Apple ID login + 2FA + FairPlay keyring/credential save
./fplogin login --sms --email <your-apple-id> --timeout 30m

# acquire a free app → keybag issuance → download encrypted IPA → decrypt
./fplogin get <adamID> --sms --email <your-apple-id> --timeout 30m

# decrypt an existing IPA with a saved credential
python3 fairplay-lab/fairplay.py decrypt App.encrypted.ipa App.decrypted.ipa \
  --credential credential_<user>_<keyid>.bin
python3 fairplay-lab/verify_plaintext.py App.decrypted.ipa
```

> **Security note**: `~/.local/share/fplogin/apple-device.json`, `keyring.json`,
> `enrollment.json`, `credentials/`, and `*.ipa` are account secrets and Apple
> app binaries. Never commit or share them. `.gitignore` excludes them.

---

## License and sources

- `applekit` is based on [hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum)
  v1.3.3 and follows the Apache License 2.0 (`LICENSE`, `NOTICE`).
- Changes in this repository: free-app acquisition (`buyProduct` price-0 guard
  and response handling), automatic App Store terms acceptance,
  download-triggered FairPlay keybag retry, the `fplogin` CLI, and the
  `fairplay-lab` offline decryptor/plaintext verifier.
- Protocol/algorithm references: public FairPlay app-encryption research
  (`fairplay-decrypt`, `ipadecrypt`, `iOSStore`), `majd/ipatool`, and
  `apple-auth/apple-auth`.
- Use this only with your own accounts/devices, and do not send excessive
  requests to Apple's servers.
