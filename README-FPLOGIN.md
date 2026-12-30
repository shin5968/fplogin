# fplogin — terminal Apple ID login + FairPlay enrollment test

**English** | [한국어](README-FPLOGIN.ko.md)

Built on `appleseum` v1.3.3 `applekit`. Runs on Termux (Go binary) or in the
XCover 5 iOS 16.5 guest, no Mac, no jailbroken iPhone, no SEP. It performs the
real Apple login flow when you run `login`; `selftest` is offline.

Current version (fplogin 1.3) also includes the XCover 5 iOS 16.5 port:
in-process Go FairPlay decryption and CodeDirectory verification (`decrypt`
subcommand, `--install` via hakios-appinst), `fplogin sapd` (loopback SAP
signer + software-ADI anisette and Store AMD provider for the stock App Store
shim), `put`/`putb64` + `--password-file`/`--code-file` for consoles without
an interactive stdin, and the iOS cross-build scripts (`build_ios.sh`,
`patch_go_runtime.py`). See [`docs/xcover5-ios16-port.md`](docs/xcover5-ios16-port.md).

Architecture, protocol and algorithm notes are in [`README.md`](README.md) and
`docs/` ([`architecture.md`](docs/architecture.md),
[`appstore-acquisition.md`](docs/appstore-acquisition.md),
[`fairplay-enrollment.md`](docs/fairplay-enrollment.md),
[`offline-decryption.md`](docs/offline-decryption.md),
[`verification.md`](docs/verification.md),
[`privacy-audit.md`](docs/privacy-audit.md)).

## Commands

```sh
cd ~/fplogin

./fplogin version
./fplogin selftest                       # offline: keyring + credential writer + FairPlay fixture (10 checks)
./fplogin login                          # real Apple ID login + 2FA + enrollment
./fplogin login --sms                    # request the 2FA code by SMS instead of trusted-device push
./fplogin login --ipa /path/to/App.ipa   # + test-decrypt that IPA with the new credentials
./fplogin login --sms --app 999000001   # download owned app (adam ID from step 2) and decrypt it
./fplogin get 999000001 --sms           # acquire a free app (price 0), enroll, download, decrypt
./fplogin login --sms --app 999000001 --acquire   # same as the line above
./fplogin decrypt --ipa App.ipa --out DIR [--install]   # offline decrypt + verify (+ install)
./fplogin sapd --listen 127.0.0.1:8099 --state FILE     # local SAP signer + anisette/Store AMD provider
./fplogin put FILE VALUE        # write VALUE + newline to FILE (0600), for --password-file/--code-file
./fplogin putb64 FILE BASE64    # write base64-decoded BASE64 + newline to FILE (0600)
```

Options: `-sms`, `-email`, `-code` (2FA), `-password-file FILE`, `-code-file FILE`,
`-state FILE` (persisted device identity, default
`~/.local/share/fplogin/apple-device.json`; `/private/var/mobile/Library/fplogin/`
inside the iOS guest), `-out DIR` (default `~/.local/share/fplogin/out`),
`-skip-apps`, `-apps-limit N`, `-timeout 20m`, `-machine-name NAME`, `-app ADAM_ID`,
`-acquire` (or `-get`), `-install`, `-appinst PATH`.

## Free-app acquisition (`get` / `--acquire`)

`fplogin get <adamID>` is shorthand for
`fplogin login --acquire --app <adamID>`. It adds an acquisition stage between
the Store session test and FairPlay enrollment:

1. **Lookup guard** — queries `itunes.apple.com/lookup` for the account's
   storefront country. The app must exist there and have price `0`; missing
   apps fail with `not available in the account's storefront` and paid apps
   fail with `this app is paid` **before any purchase request is sent**.
2. **buyProduct** — POSTs an XML plist with `price=0`, `pricingParameters=STDQ`,
   `productType=C`, `salableAdamId=<id>`, `origPage=Software-<id>`,
   `guid=<account guid>` to
   `https://p<pod>-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/buyProduct`
   (falls back to `buy.itunes.apple.com` when the pod is empty) with
   `Content-Type: application/x-apple-plist`, `iCloud-DSID`, `X-Dsid`,
   `X-Apple-Store-Front`, `X-Token` and the Configurator AMD headers.
   `X-Apple-AMD-Action` challenges are handled through the AMD controller and
   the request is retried.
3. **Result handling** — `jingleDocType=purchaseSuccess` + `status=0` is
   success; `failureType=5002` (license already exists) and an empty HTTP 500
   are treated as already owned; `2034/2042/1008` mean the Store session must
   be renewed (rerun); country mismatch (`-128` + `MZCommerce.CountryMismatch`)
   adopts the `dsf` storefront from Apple's `resetAndRedirect` action and
   retries once; `2059` retries once with `pricingParameters=GAME` for Apple
   Arcade free titles; a `buyProductFailure` terms redirect triggers the
   automatic terms flow (fetch `init.itunes.apple.com/bag.xml`, GET
   `amp-account.itunes.apple.com/account/terms/info?cc=<CC>&termsType=MZStore.NewTermsAndConditionsStatement`,
   POST `{"id":"<DSID>","accepted":<latestTermsVersionId>}` to
   `p<pod>-buy.itunes.apple.com/account/terms` or the bag's `terms-check`
   endpoint, require `isCurrent=true`, print `PASS accepted current App Store
   terms`, and retry `buyProduct` once); and `Subscription Required` reports a
   subscription-only app.

Acquisition runs **before** `FetchFairPlayKeys`, so a brand-new Apple ID with
no download history can acquire its first free app. Live-tested on a 0-app
account with a free app: the immediate machine authorization returned no
keybag, but one real download request with the same session caused Apple to
issue the keybag on the first retry, after which enrollment and decryption
succeeded.
The existing step 6 then downloads that app as `<out>/<id>.encrypted.ipa` and
decrypts it to `<out>/<id>.decrypted.ipa`.

Input can be piped for scripting: email, password, then (if asked) the 6-digit
code, one per line. On a terminal the password prompt turns echo off.

## Login stages (live)

1. **Apple ID sign-in** — password to Apple; if Apple asks for a 2FA code, prompt
   and submit it to the same pending challenge. With `--sms` the code is requested
   by SMS (`PUT gsa.apple.com/auth/verify/phone`, mode `sms`; on HTTP 412 the
   tool retries with the account's SMS-capable trusted phone number) and validated
   at `/auth/verify/phone/securitycode` instead of the trusted-device push
   endpoint. Accounts with no trusted phone number cannot use `--sms`.
   Device identity is generated and saved (virtual Mac, software Anisette/ADI;
   no hardware needed).
2. **Store session test** — lists owned apps through the Store session.
3. **Acquire free app** — only with `--acquire`/`--get` (or `fplogin get`):
   `buyProduct` with `price=0` for the `--app` ID. See the section above.
4. **FairPlay machine authorization** — `POST commerce/machine/authorize` with
   the Store `X-Token`, DSID, `kbsync(dsid, hardware6)` and Anisette/Store AMD
   headers; decrypts the returned keybag, parses SIDB, extracts the type-110
   `(key_id, model_key)` pairs. If Apple answers with no keybag and an app was
   requested, fplogin downloads that app's encrypted IPA once with the same
   session and retries machine authorization up to 3 times (3s/6s/9s apart),
   in case a fresh App Store account provisions its DRM keybag lazily after a
   real download.
5. **Save enrollment** — `out/keyring.json` (Appleseum portable format, model
   keys), `out/credentials/credential_<user8>_<keyid8>.bin` (16 bytes each,
   `credential = model_key XOR 0x30`, mode 0600), `out/enrollment.json`.
   Secrets are never printed.
6. **Download / decrypt test IPA** — with `--app <adam id>` downloads that owned
   (or just-acquired) app as `<out>/<id>.encrypted.ipa`, then (like `--ipa`)
   decrypts it **in-process in Go** (SINF work key, SUPF v3/v5, thin/FAT arm64,
   AES-128-CBC per 4 KB page) and verifies every page against the CodeDirectory
   pre-encryption hashes. With `--install` it also runs
   `hakios-appinst install <decrypted.ipa>`. The offline subcommand
   `fplogin decrypt --ipa App.ipa --out DIR [--install]` does the same without
   signing in. `fairplay-lab/fairplay.py` remains as the Python reference.

## Common errors

| Message | Meaning |
| --- | --- |
| `Apple rejected the Apple ID or password` | wrong credentials |
| `verification code rejected` / `expired` | wrong code; run login again |
| `maximum authorized computers reached` | Apple ID has 5 machines; deauthorize one |
| `returned no FairPlay keybag` | Apple accepted machine authorization but has not issued DRM keys for this account yet. If an app was requested, fplogin downloads it once and retries 3 times; if it still fails, rerun later with the same `--state` or install a free app once from the App Store on a real Apple device with the same Apple ID |
| `this app is paid; only free apps` | the lookup price is nonzero; purchase it or use the owning Apple ID. fplogin never sends a buy request for paid apps |
| `not in this account's storefront` | delisted app, wrong region, or invalid App Store ID |
| `Apple still requires App Store terms acceptance after automatic acceptance` | Apple did not persist the terms acceptance; open the App Store on an Apple device, accept the current terms, then retry |
| `Apple says a subscription is required` | Apple Arcade / subscription-only title; a normal free license cannot be acquired |
| `buyProduct failed status=... failureType=...` | Apple rejected the request; the failureType/customerMessage fields are printed |
| `Store session expired` | rerun login |

## Not tested here

**Not verified:** actual installation and launch of the decrypted IPA on the
XCover 5 iOS 16.5 port have not been tested. Installation/launch in
`fairplay-lab` is a synthetic mock against a generated fixture, not a real
device.

The `selftest` path (conversion/writing) is verified on Termux. All six live
stages (sign-in, owned-app listing, free acquisition with automatic terms
acceptance, download-triggered FairPlay enrollment, keyring save, download and
decrypt) were verified on Termux against live Apple servers on 2026-12-30 with
both an established account and a fresh 0-app account.

The device identity/state file, `keyring.json` and credential files are account
secrets. Keep `~/.local/share/fplogin` and `out/` private.
