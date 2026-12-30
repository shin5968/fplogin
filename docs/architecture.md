# Architecture and principles

**English** | [한국어](ko/architecture.md)

## 1. Why offline FairPlay decryption

A stock iOS device handles FairPlay keys in `fairplayd` together with
`FairPlayIOKit` and the Secure Enclave. The XCover 5 iOS 16.5 port has neither an
SEP nor the hardware key storage needed to run `FairPlayIOKit`; crownlte
experiments confirmed that `FairPlayIOKit::start()` fails at the SEP
`ProvInfoIOKit` step.

Instead of trying to revive an on-device FairPlay daemon, this project obtains
the account's FairPlay keys from Apple's servers and **decrypts the IPA offline
in user space**. The decrypted IPA has plaintext Mach-O binaries with FairPlay
page encryption removed, and each page can be checked against the
CodeDirectory's pre-encryption hashes.

## 2. End-to-end data flow

```
Termux (Android) — fplogin / fairplay-lab
│
├─ [1] GrandSlam sign-in + Anisette/ADI (synthetic Mac device identity)
│       └─ Apple ID + password + 2FA (SMS or trusted device)
│       └─ result: Store session (DSID, X-Token, StoreFront, Pod, GUID)
│
├─ [2] Store session check
│       └─ list owned apps (owned apps 0 → N)
│
├─ [3] Free-app license acquisition (--acquire / `fplogin get`)
│       ├─ iTunes lookup: verify price == 0 (block paid apps before any request)
│       ├─ POST buyProduct (price=0, STDQ, productType=C)
│       └─ on terms redirect: terms/info → terms-check → retry buyProduct
│
├─ [4] FairPlay enrollment
│       ├─ (fresh account) if no keybag, send one real IPA download request
│       ├─ POST commerce/machine/authorize (with kbsync)
│       ├─ response keybag → decrypt/verify SIDB
│       └─ extract account user + type-110 (key_id, model_key[16])
│
├─ [5] Save keyring / credential
│       ├─ keyring.json (model keys, 0600)
│       └─ credential_<user8>_<keyid8>.bin = model_key XOR 0x30 (16 bytes, 0600)
│
└─ [6] IPA download + offline decryption
        ├─ volumeStoreDownloadProduct → <adamID>.encrypted.ipa
        ├─ fairplay.py decrypt (uses credential) → <adamID>.decrypted.ipa
        └─ verify_plaintext.py → every page matches the pre-encrypt hash
```

## 3. Key stages

### 3.1 Sign-in and Store session

`applekit` signs in through GrandSlam authentication and provisions an
Anisette/ADI device identity. 2FA uses a trusted-device push by default; with
`--sms` it asks Apple to send an SMS code and verifies it through
`verify/phone/securitycode`.

The Store API session consists of:

- `DSID` (DirectoryServicesId): account identifier
- `X-Token` (PasswordToken): Store request auth token
- `StoreFront`: country/store code, e.g. `143442-2,34` (France example)
- `Pod`: buy/download server shard
- `GUID`: synthetic device hardware identifier (6 bytes hex)

The device state (`apple-device.json`) stores the synthetic device identity and
ADI/AMD state, and is reused across runs. Treat it like an account secret.

### 3.2 Free-app acquisition and automatic terms acceptance

The `buyProduct` request/response details are in
[`appstore-acquisition.md`](appstore-acquisition.md). The key rules:

1. First confirm the public iTunes lookup reports price 0. If the price is
   greater than 0, `buyProduct` is **not called** (`ErrPaidApp`).
2. Send only `price=0`, `pricingParameters=STDQ`, `productType=C`.
3. Treat `purchaseSuccess` + `status=0` as success.
4. If `buyProductFailure` returns a terms-page URL, fetch the terms endpoints
   from the `init.itunes.apple.com` bag, read the current terms version, submit
   the DSID and version to `terms-check`, require `isCurrent=true`, then retry
   `buyProduct` once.
5. `5002` or an empty HTTP 500 means already owned; `-128` with
   `MZCommerce.CountryMismatch` corrects the storefront from the response and
   retries once; `2059` retries once with the Arcade `GAME` pricing parameter.

### 3.3 FairPlay keybag and lazy provisioning

`commerce/machine/authorize` with a `kbsync` packet makes Apple return the
account's FairPlay keybag. The keybag is decrypted and authenticated using the
kbsync payload and device hardware ID; its SIDB contains type-110 records
`(key_id, model_key)`.

**Live finding**: immediately after a freshly created account acquired its
first free-app license, `machine/authorize` returned `status=0` but no keybag.
After one real `volumeStoreDownloadProduct` download request with the same
session, Apple issued the keybag and the first authorization retry succeeded.

`fplogin` automates this:

```
FetchFairPlayKeys fails with ErrAccountDrmKeysAbsent && --app is set
  → download the encrypted IPA once
  → retry machine authorize up to 3 times (3s / 6s / 9s apart)
  → on success: save keyring and decrypt the already-downloaded IPA
```

See [`fairplay-enrollment.md`](fairplay-enrollment.md) for details.

### 3.4 16-byte credential and keyring

The 16-byte `model_key` from SIDB is not passed directly to the decryptor; it is
transformed as:

```
credential[i] = model_key[i] XOR 0x30   (i = 0..15)
```

`keyring.json` stores model keys, and
`credentials/credential_<user8>_<keyid8>.bin` stores the 16-byte credential with
mode 0600. The decryptor XORs the credential with `0x30` to recover the model
key used to unwrap the SINF private record.

### 3.5 Offline decryption

FairPlay app encryption on iOS encrypts the Mach-O encryption range in 4096-byte
pages using AES-CBC. An IPA's `SC_Info` contains:

- `*.sinf`: per-binary SINF record (`name`, `iviv`, `priv`, ...)
- `*.supf` / `*.v5.supf`: per-page wrapped key and IV tables

`fairplay.py` unwraps the SINF `priv` record with the credential to obtain a
16-byte work key, derives each page's AES key from the SUPF record and page
index, decrypts every page, and clears `cryptid` to 0. See
[`offline-decryption.md`](offline-decryption.md) for the algorithm.

### 3.6 Plaintext verification

Setting `cryptid=0` alone does not prove correct decryption. Modern Mach-O
CodeDirectories carry a `preEncryptOffset` table with hashes of the pages
**before** FairPlay encryption. `verify_plaintext.py` re-hashes each page and
compares it with that table. Across every real app tested, all checked pages
matched (0 mismatches).

## 4. Relationship to the XCover 5 port

**Not verified:** actual installation, launch, or execution of decrypted apps
on the XCover 5 iOS 16.5 port. The integration paths below are the intended
design, not tested behavior of this repository.

This repository provides an **account-level FairPlay credential and a verified
offline decryptor**. On the ported iOS 16.5 device, this connects to:

1. installing the decrypted plaintext IPA through an `installd`/`libmis`
   allowlist path, or
2. decrypting pages with the credential at the kernel/page-loader stage.

For App Store apps to run on the device, the Store session also needs
Anisette/AMD and `appstored`/`appstoreagent` hooks. The Termux tools here serve
as a user-space reference implementation of the server protocol.

## 5. Security and limitations

- Apple ID passwords, 2FA codes, `apple-device.json`, `keyring.json`,
  `credentials/*.bin`, and IPAs are all sensitive. Never commit them.
- Paid app acquisition, subscription bypass, and redistribution of DRM removal
  tools are outside this project's scope.
- Apple server responses and policies can change. On failure, inspect the
  `fplogin` error message and the actual response fields before updating the
  mapping.
- `verify_plaintext.py` only verifies Mach-O binaries that have a pre-encrypt
  hash table; older binaries without it need another verification method.
