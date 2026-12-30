# fairplay-lab — Termux FairPlay / App Store test bench

**English** | [한국어](README.ko.md)

Everything here runs on Termux (Python 3.9+, `cryptography`). It tests the
FairPlay / App Store chain used by the XCover 5 port, without a Mac, a jailbroken
iPhone, or SEP:

```
mock App Store  →  sign-in  →  machine-authorize keyring  →  16-byte credentials
                →  encrypted IPA download  →  offline FairPlay decrypt  →  cryptid=0
                →  mock installd verification  →  mock launch
```

No Apple material is included. The fixture IPA, SINF/SUPF and keyring are generated
synthetically by `fixture.py`. Real App Store IPAs work too when you supply a real
16-byte credential. For the live Apple flow (login, free-app acquisition,
FairPlay keybag enrollment), see the repository root
[`README.md`](../README.md) and [`README-FPLOGIN.md`](../README-FPLOGIN.md).

## Files

| File | Purpose |
| --- | --- |
| `fairplay.py` | Offline FairPlay IPA decryptor (SINF 440/448, SUPF v3/v5, thin/FAT arm64, multi-credential) + `inspect`/`decrypt` CLI |
| `verify_plaintext.py` | Verifies decrypted Mach-O pages against CodeDirectory pre-encryption hashes |
| `fixture.py` | Builds the synthetic encrypted IPA (`DemoApp` 3 pages + FAT `Widget` framework 1 page, v5 SUPF), credential, decoy credential, Appleseum-format DRM keyring |
| `lab.py` | Mock App Store + FairPlay daemon (`serve`), end-to-end `selftest`, keyring conversion, wrappers for inspect/decrypt |
| `lab-state/` | Created by `serve` (fixture, credentials, installed apps, mock session) |

## Quick test

```sh
python3 fairplay-lab/lab.py selftest
```

Expected: 19 `PASS` lines ending with `ALL PASS (19 checks)`.

## Interactive daemon

```sh
python3 fairplay-lab/lab.py serve --port 8765 --state ./lab-state
```

In another Termux session:

```sh
B=http://127.0.0.1:8765
curl -s -X POST -H 'Content-Type: application/json' -d '{"email":"lab@example.invalid"}' $B/v1/store/signin
curl -s -X POST $B/v1/fairplay/enroll
curl -s -X POST -H 'Content-Type: application/json' -d '{"bundle_id":"com.example.demoapp"}' $B/v1/store/install
curl -s -X POST -H 'Content-Type: application/json' -d '{}' $B/v1/store/launch
curl -s $B/v1/fairplay/status
```

`install` decrypts `fixture.ipa` into `lab-state/apps/com.example.demoapp/decrypted.ipa`
and verifies both binaries against the original plaintext page hashes; `launch`
returns the plaintext marker `FAIRPLAY-LAB-PLAINTEXT:DemoApp:page0`.

### Endpoints

| Method | Path | Body | Result |
| --- | --- | --- | --- |
| GET | `/health` | — | service state |
| GET | `/v1/fairplay/status` | — | `available`, credential count, key_ids, installed |
| POST | `/v1/store/signin` | `{"email":"..."}` | mock Store session (persisted in state) |
| POST | `/v1/store/signout` | — | clears session |
| GET | `/v1/store/apps` | — | DemoApp catalog |
| GET | `/v1/store/ipa/com.example.demoapp` | — | encrypted fixture IPA |
| GET | `/v1/store/drm-keyring` | — | mock Appleseum-format keyring (needs sign-in) |
| POST | `/v1/fairplay/import` | 16 raw bytes, or `{"credential":"hex|base64","key_id":N}`, or `{"keyring":{...}}` | saves credentials |
| POST | `/v1/fairplay/enroll` | — | mock machine authorize: imports keyring (model_key XOR 0x30 → credential) |
| POST | `/v1/fairplay/erase` | — | deletes credentials |
| POST | `/v1/fairplay/decrypt` | raw IPA bytes | decrypted IPA bytes (409 no creds, 422 no match) |
| POST | `/v1/store/install` | `{"bundle_id":"com.example.demoapp"}` | download + decrypt + verify + install |
| POST | `/v1/store/launch` | `{}` | checks plaintext + cryptid=0 and "runs" the app |

Lockout demo:

```sh
# wrong credential only -> install must fail with credential_no_match
curl -s $B/v1/fairplay/erase -X POST
curl -s -X POST --data-binary @lab-state/fixture/fixture_decoy_credential.bin \
  -H 'Content-Type: application/octet-stream' $B/v1/fairplay/import
curl -s -X POST -H 'Content-Type: application/json' -d '{"bundle_id":"com.example.demoapp"}' $B/v1/store/install
# {"ok":false,"error":"credential_no_match",...}
curl -s -X POST $B/v1/fairplay/enroll   # now both credentials are imported; install succeeds
```

## Real IPA decryption

```sh
python3 fairplay-lab/fairplay.py inspect App.ipa
python3 fairplay-lab/fairplay.py decrypt App.ipa App.decrypted.ipa \
  --credential credential.bin [--credential credential2.bin ...]
python3 fairplay-lab/verify_plaintext.py App.decrypted.ipa
```

- Credentials are 16 bytes, one per Apple Account / key_id; multiple `--credential`
  entries are tried against each SINF.
- `fairplay.py` writes the decrypted IPA without overwriting an existing output
  (use `--force`), then clears `LC_ENCRYPTION_INFO_64.cryptid` to 0.
- `verify_plaintext.py` reports `PASS` only when at least one CodeDirectory
  pre-encrypt table exists and every checked page matches.
- Real IPAs from the App Store are arm64 and may contain extensions/frameworks;
  `fairplay.py` walks every `SC_Info/*.supf` / `*.v5.supf` pair.

### Appleseum keyring → credentials (no Mac / no jailbreak path)

```sh
# From Appleseum v1.3.3: Settings -> DRM keyring -> Export -> keyring.json
python3 fairplay-lab/lab.py keyring-to-credentials keyring.json -o credentials/
wc -c credentials/*          # each must be 16
python3 fairplay-lab/fairplay.py decrypt App.ipa App.decrypted.ipa \
  --credential credentials/credential_<user>_<keyid>.bin
```

Appleseum's keyring stores the model key; `credential = model_key XOR 0x30`.
The synthetic selftest checks the same conversion (`keyring model_key -> credential`).

## What this does and does not prove

Proven with this lab plus the live fplogin flow:

- `fairplay.py` decrypts real-format SINF/SUPF data: its output matches plaintext
  page hashes and cryptid=0; it decrypts the upstream `fairplay-decrypt` synthetic
  fixture, and `fairplay-decrypt/decrypt.py` decrypts this lab's fixture
  (v3+v5 SUPF, FAT framework).
- Mock flow: sign-in gate, decoy-credential rejection, enrollment, install,
  launch, 19 checks.
- Appleseum-format keyring → credential conversion and `model_key XOR 0x30`.
- Live Apple flow (separate from the mock here): sign-in, free-app acquisition
  with automatic terms acceptance, download-triggered `commerce/machine/authorize`
  keybag issuance, SIDB extraction, and real IPA decryption verified by
  `verify_plaintext.py`.

**Not verified** (needs the real ported phone):

- Actual installation and launch of decrypted apps on the XCover 5 iOS 16.5
  port, including the `libmis` hash allowlist / kernel pager path. The
  `install`/`launch` checks in this lab are a mock over the synthetic fixture,
  not real-device installation or launch.

## Mapping to the XCover 5 port

| Lab piece | Port target |
| --- | --- |
| `/v1/store/signin`, `/v1/store/install` gates | `prefs_anisette.m` / `appstored` hooks from crownlte |
| `/v1/fairplay/enroll` | `redwood_fp_enroll` / appleseum machine-authorize flow inside `hakios-anisetted` |
| `/v1/fairplay/import`, `status`, `erase` | `hakios-fairplayd` daemon state (JSON/HTTP on loopback) |
| `fairplay.py` decrypt | C/C++ port (`iOSStore` engine or `hk_fpdecrypt.c`) for `hakios-fairplayd` |
| install verify + launch | `installd`/libmis allowlist (or kernel `text_crypter` HAL later) |

Algorithm header note: the page-key mixer constants come from public FairPlay
app-encryption research (`fairplay-decrypt`, GPL-3.0, and iOSStore). For a
redistributed port, reimplement independently or follow that license.
