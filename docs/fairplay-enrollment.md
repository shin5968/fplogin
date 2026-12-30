# FairPlay enrollment — kbsync → machine authorize → keybag/SIDB → credential

**English** | [한국어](ko/fairplay-enrollment.md)

This is how the account's FairPlay **model key** is retrieved from Apple's
servers without an SEP or hardware keystore. Implemented in
`applekit/fairplay.go`, `applekit/machine_authorize.go`,
`applekit/internal/ams/machine_authorize.go`, `applekit/internal/kbsync/`, and
`applekit/internal/fairplay/{keybag,sidb}`.

## 1. Virtual device state

`Authenticator` persists a synthetic Mac device state in `apple-device.json`
(default `~/.local/share/fplogin/apple-device.json`, mode 0600):

- UUID-based hardware identifier (machine authorize uses its first 6 bytes as
  `hardware`)
- IDMS/ADI/AMD state and derived keys
- default machine name derived from the UUID (`deviceMachineName`)

Treat this file as an account secret; it is not included in this repository.

## 2. machine authorize request

`FetchFairPlayKeys(ctx, client, machineName)`:

1. Reads `X-Token`, DSID, GUID/Pod/Storefront from the Store session.
2. Calls `kbsync.DeriveMachineAuthorizeWithPayload(hardware[6], dsid)` to build
   a **type-2 (Store) kbsync packet** (base64 in the body) and a **52-byte
   random payload** used to decrypt the returned keybag. This is separate from
   the cached download `kbsync` and is freshly generated.
3. Builds the XML plist body:

   | Field | Value |
   | --- | --- |
   | `kbsync` | base64(type-2 kbsync, includes DSID) |
   | `guid` | uppercase hex of the 6-byte `hardware` |
   | `machineName` | provided name or virtual device name |
   | `ownerDsid` | account DSID |
   | `needDiv` | `"1"` |
   | `xToken` | Store `X-Token` |
   | `reason` | `"refetchApps"` |

4. Endpoint: use the service bag's `AuthorizeMachineURL` if present; otherwise
   (currently absent in Accounts/Configurator bags) use the account buy pod at
   `https://p<pod>-buy.itunes.apple.com/commerce/machine/authorize`.
5. Headers: `X-Apple-I-MD*` (IDMS/ADI), `X-Apple-AMD`/`X-Apple-AMD-M` (AMD
   OTP/machine ID), `X-MMe-Client-Info`, `X-FM-Dsid`/`X-Dsid`/`ICloud-DSID`,
   `X-Token`, `Content-Type: application/x-apple-plist`, and the
   NativeAuthentication profile.

## 3. Error classification

| Condition | Result |
| --- | --- |
| HTTP 401/403, `failureType` 2002/2034/2042/5000 | `ErrSessionExpired` (sign in again) |
| `failureType` 2015/3005/5002 or "5 computers"/"deauthorize" wording | `ErrMachineAuthorizationLimit` (max 5 machines) |
| success (`status=0`) but no `keybag` | `ErrAccountDrmKeysAbsent` |
| other failures | diagnostic error with failureType/status |

## 4. keybag → SIDB → model key

The returned `keybag` bytes are decrypted and verified as follows:

1. **`keybag.Import(keybag, payload[52], hardware[6], dsid)`**
   - Derives keys from the 52-byte kbsync payload, hardware and DSID
     (`DeriveHardwareSeed`, `DeriveSeed`, `DeriveSessionKey`) and decrypts the
     keybag body.
   - Verifies the inner SIDB authentication tag and returns the SIDB bytes.
2. **`sidb.DeriveOuter(sidb, hardware)`**
   - Strips and verifies the SIDB outer layer using codec/layout derived from
     the virtual hardware.
3. **`sidb.DecodeWithSource(...)`** — decodes the SIDB container.
4. **`sidb.ExtractAccountKeys(decoded, hardware)`** — extracts the account
   `user` (uint32) and type-110 `(key_id, model_key[16])` records.
5. Intermediate keybag/SIDB/payload/token buffers are cleared from memory via
   `Clear`/`clear`.

The return value is `FairPlayAccountKeys{Dsid, User, Keys []FairPlayKey}`.

## 5. 16-byte credential

The 16-byte value used to unwrap SINF private records is derived from the model
key:

```
credential[i] = model_key[i] XOR 0x30   (i = 0..15)
```

`fplogin` writes these files with mode 0600:

- `out/keyring.json` — portability keyring (DSID, user, key id, model key)
- `out/credentials/credential_<user8hex>_<keyid8dec>.bin` — 16-byte credential
- `out/enrollment.json` — summary (DSID, user, key ids)

Secret values are never printed to stdout.

## 6. Lazy keybag issuance for fresh accounts (live finding)

Observed on a freshly created account with zero owned apps:

1. `buyProduct` acquired the first free-app license (`owned apps: 0 → 1`).
2. `commerce/machine/authorize` in the same session returned `status=0` but
   **no keybag** (`ErrAccountDrmKeysAbsent`).
3. One real download ticket request for that app
   (`volumeStoreDownloadProduct`; `client.Download` sends a ticket request with
   `kbsync(dsid, hardware6)`) was made with the same session.
4. Retrying `machine/authorize` after 3 seconds **returned the keybag on the
   first retry** (`PASS enrollment: ... keys=1`).
5. The already-downloaded encrypted IPA was decrypted offline with the
   credential.

`fplogin` automates this order:

```
FetchFairPlayKeys → ErrAccountDrmKeysAbsent && --app provided
  → download encrypted IPA once
  → retry machine authorize up to 3 times (3s / 6s / 9s apart)
  → on success: save keyring and decrypt in step 6
```

In short, a fresh account needs **license acquisition → real download request →
machine authorize** before Apple issues a FairPlay keybag.
