# XCover 5 iOS 16.5 port notes (fplogin 1.3)

The same Go binary runs on Termux and inside the Galaxy XCover 5 iOS 16.5 guest
(`/redwood/bin/fplogin`). In the guest it uses Appleseum's `applekit`
Apple Configurator-style protocol with Apple's software ADI instead of the
stock `akd`/`adid` provisioning path (`ADIProvisioningEnd -42410` without SEP).

## What fplogin does

1. **Apple ID sign-in** — password + 2FA; `--sms` requests the code by SMS to a
   trusted phone number instead of trusted-device push. Device identity is kept
   in `--state` (virtual Mac, macOS 26.5).
2. **Store session test** — lists owned apps.
3. **Acquire free app** — only with `--acquire`/`--get` (or `fplogin get <id>`):
   `buyProduct` with `price=0` for the `--app` ID (lookup guard, terms flow,
   Apple Arcade retry handled in `applekit/internal/storekit/purchase.go`).
4. **FairPlay machine authorization** — `commerce/machine/authorize`, parses the
   keybag/SIDB, extracts `(key_id, model_key)` pairs. If Apple answers with no
   keybag and an app was requested, downloads that app's encrypted IPA once and
   retries authorization up to 3 times.
5. **Save enrollment** — `out/keyring.json`, `out/credentials/credential_<user>_<key_id>.bin`
   (16 bytes, `model_key XOR 0x30`, 0600), `out/enrollment.json`.
6. **Download owned IPA** — `--app <adam ID>` downloads an owned universal IPA
   with SINF/SUPF from the App Store CDN.
7. **FairPlay decrypt + verify** — in-process Go implementation: SINF work key,
   SUPF v3/v5, thin/FAT arm64, AES-128-CBC per 4 KB page, `cryptid=0`, then
   verification of every page against the CodeDirectory pre-encryption hashes.
8. **Install** — with `--install`, runs `/redwood/bin/hakios-appinst install <ipa>`
   (or the path given by `--appinst`).

The offline subcommand `fplogin decrypt --ipa App.ipa --out DIR [--decrypted PATH] [--install]`
runs steps 7–8 without signing in.

## Usage on the phone

```sh
mkdir -p /private/var/mobile/Library/fplogin
/redwood/bin/fplogin login --sms --email you@example.com \
  --state /private/var/mobile/Library/fplogin/apple-device.json \
  --out   /private/var/mobile/Library/fplogin/out \
  --app 1543537943 --install --timeout 30m
```

- With no interactive stdin (the USB devsh console: `sh LINE`, stdin is `/dev/null`),
  pass the password through a file and let the 2FA code be picked up from a second file:

  ```sh
  /redwood/bin/fplogin putb64 /private/var/tmp/fp.pass <base64(password)>
  /redwood/bin/fplogin put /private/var/tmp/fp.code <6-digit-code>   # once the SMS arrives
  /redwood/bin/fplogin login --sms --email you@example.com \
    --password-file /private/var/tmp/fp.pass --code-file /private/var/tmp/fp.code ...
  ```

  The program removes a stale `--code-file` at start, then polls it every second.
- First run on an account with no App Store purchases returns "no FairPlay
  keybag"; acquire a free app (`fplogin get <id>`) or install any free app once
  with that Apple ID, then rerun with the same `--state`.
- Decrypted output: `<out>/<id>.decrypted.ipa` (or `<out>/decrypted.ipa` for
  `--ipa`). After `--install`, launch with
  `/redwood/bin/hakios-appinst launch <bundle-id>`.

## App Store shim: `fplogin sapd`

`fplogin sapd` runs a loopback signer/provider on `127.0.0.1:8099`:

| route | use |
| --- | --- |
| `POST /sign` | 501-byte Configurator-class SAP signature (`X-Apple-ActionSignature`) |
| `GET /anisette`, `/v1/headers`, `/` | Type-1 GrandSlam anisette headers (X-Apple-I-MD*, X-Mme-Device-Id, X-Apple-I-SRL-NO, X-Redwood-Store-Guid) |
| `GET /store` | Store AMD (Type-2) headers `X-Apple-AMD` / `X-Apple-AMD-M` (404 until provisioned) |
| `POST /store/start` | Type-2 AMD provisioning start: SPIM challenge body → `{cpim, session_id}` |
| `POST /store/finish?session_id=N` | finish with Apple's `settingInfo` + `transportKey` (base64 JSON); persists the AMD record |
| `POST /store/erase` | forget the AMD record (RP action / SM retry) |
| `GET /healthz`, `GET /readyz` | liveness / SAP session state |

It provisions a software-ADI device state (`--state`, default `sapd-device.json`),
fetches the AMS bag, performs the SAP setup exchange with Apple and refreshes the
session every `--refresh` (default 20m). No Apple ID login is required at setup time.

The stock App Store shim (`xcover5/appstore/libmescal.m` + `libanisette.m` in the
XCover 5 repository) POSTs every store action to `/sign`, relays AuthKit anisette
requests to `/anisette`, aligns GSA sign-in requests to the provider machine, and
bridges `AMSAnisetteProvisionTask` to `/store/start` · `/store/finish`.

## Offline self-test

```sh
go build -o fplogin ./cmd/fplogin
./fplogin selftest     # 10 checks: keyring/credential writer + synthetic FairPlay IPA
```

`applekit/` is the vendored Appleseum v1.3.3 copy (Apache-2.0, see
`LICENSE-appleseum`) with the `--sms` (PreferSMS) patch, Store AMD provisioning
(`appstore_sap.go`), and free-app acquisition additions
(`acquire.go`, `internal/storekit/purchase.go`, `internal/storekit/terms.go`).

## Build for iOS

`build_ios.sh` cross-compiles with cgo (`GOOS=ios GOARCH=arm64`) using the
iPhoneOS 16.5 SDK. Go's arm64 runtime `procyield()` reads
`CNTFRQ_EL0`/`CNTVCT_EL0`, which the XCover 5 guest may trap with SIGILL;
`build_ios.sh` runs `patch_go_runtime.py` on the toolchain's
`src/runtime/asm_arm64.s` to replace that body with `ISB`+`RET`, then checks the
built binary. `go test ./cmd/fplogin` pins the FairPlay port to the Termux
reference vectors (mixer, work key, page key, page decrypt, CodeDirectory).
