# Offline FairPlay decryption principles

**English** | [한국어](ko/offline-decryption.md)

This page describes `fairplay-lab/fairplay.py` (decryption) and
`fairplay-lab/verify_plaintext.py` (plaintext verification). The algorithm
comes from public FairPlay app-encryption research (`fairplay-decrypt`,
`iOSStore`, `ipadecrypt`, etc.). It only needs the account's **16-byte
credential**; no SEP or device is required.

## 1. IPA layout

An app IPA is a ZIP archive:

- `Payload/<App>.app/<Binary>` — Mach-O executable/framework/dylib
- `Payload/<App>.app/SC_Info/<Binary>.sinf` — per-binary SINF
- `Payload/<App>.app/SC_Info/<Binary>.supf` or `<Binary>.v5.supf` — page-key table

`fairplay.py` finds every `SC_Info/*.supf` / `*.v5.supf` and pairs it with its
binary and SINF.

## 2. Mach-O encryption range

From `LC_ENCRYPTION_INFO_64` (0x2C) we read:

- `cryptoff`: ciphertext start offset
- `cryptsize`: ciphertext length (multiple of 4096)
- `cryptid`: 0 = plaintext, 1 = FairPlay-encrypted

Both thin arm64 (`MH_MAGIC_64`) and arm64 slices inside FAT32/FAT64 binaries
are handled per `(cpu, subtype)`. Only slices with `cryptid=1` are decrypted;
`cryptid` is then cleared to 0.

## 3. SINF parsing and work-key derivation

SINF is a big-endian atom tree. Under `sinf` → `schi` are fields such as
`name`, `iviv`, `priv`, `user`, and `key `.

- `priv` is 440 or 448 bytes. For 440 bytes, verify the trailing 8 bytes are
  zero and strip them to get 440 bytes.
- `iv = MD5(name + iviv)` (16 bytes)
- `model_key = credential XOR 0x30...0x30` (16 bytes)
- `clear = AES-128-CBC-decrypt(key=model_key, iv=iv, priv)`
- Verify `clear[0:4] == "itun"`, `clear[20:24] == "key "`, and
  `clear[44:48] == "iviv"`. Otherwise this credential is not for this SINF.
- `work_key = clear[24:40]` (16 bytes)

With a wrong credential, the padding/magic check fails at this step with
`credential does not decode this SINF priv record`. When multiple credentials
are supplied, each SINF is tried in order until one unwraps it.

## 4. SUPF and page records

SUPF header:

- byte 0: version `3` or `5`
- bytes 1..3: `507` / `510` / `612`
- big-endian `count`: number of architectures (1..64)
- per architecture: `length`, `cpu`, `subtype`, `pages`
- per page record, 32 bytes = `wrapped[16] || iv[16]`

Look up page records by `(cpu, subtype)` and map them to pages using the
absolute page index where the slice's `cryptoff` begins:

```
first_abs = (slice_base + cryptoff) / 4096
page_index = first_abs + local_page
```

## 5. Page-key derivation

Using the 16-byte `work_key`, the 16-byte `wrapped` record, and absolute
`page_index`:

```
offset8 = big_endian_uint64(page_index << 12)
first  = wrapped[8:16] || offset8
second = wrapped[0:16]
third  = offset8 || wrapped[0:8]

a = AES-128-ECB-encrypt(work_key, first)  → 8 × uint16 (big-endian)
b = AES-128-ECB-encrypt(work_key, second) → 8 × uint16
c = AES-128-ECB-encrypt(work_key, third)  → 8 × uint16

mixed_ab = mix_finish( mix_finish(a) XOR b )
final    = mix_finish( mixed_ab XOR c )
page_key = 8 × uint16 of final → 16 bytes (big-endian)
```

`mix_finish(state[8] of uint16)` performs 4 rounds of selector/constant-based
32-bit integer-square mixing, then 4 final combining steps, and returns the
result XOR the original `state` (`ROUND_SELECTORS`, `ROUND_CONSTANTS`,
`FINAL_SELECTORS`, `FINAL_CONSTANTS`).

## 6. Page decryption

Decrypt each 4096-byte page with AES-128-CBC using the derived page key and the
16-byte IV from the SUPF record:

```
page = AES-128-CBC-decrypt(key=page_key, iv=iv, ciphertext)
```

After all pages are processed, write 0 to the slice's `cryptid`. `fairplay.py`
preserves the original ZIP entry order, permissions, and timestamps, writes a
temporary file, and atomically moves it into place (refusing to overwrite an
existing output unless `--force` is given).

## 7. Plaintext verification (`verify_plaintext.py`)

`cryptid=0` only marks the range as decrypted; it does not prove the plaintext
is correct. Recent Mach-O code-signature superblobs contain a **pre-encrypt
hash table**:

1. Find the code signature via `LC_CODE_SIGNATURE` (0x1D).
2. Verify superblob magic `0xFADE0CC0` (`CSMAGIC_EMBEDDED_SIGNATURE`) and walk
   its CodeDirectory blobs (`magic 0xFADE0C02`).
3. Use only CodeDirectories with version `>= 0x20500` and
   `preEncryptOffset != 0`.
4. Hash each page with SHA-1 / SHA-256 / SHA-256 (truncated) / SHA-384 /
   SHA-512 according to `hashType`, in `pageSize = 1 << pageShift` (default
   4096) units for `nCodeSlots` pages.
5. Compare each digest with the stored hash in the `preEncryptOffset` table.

Because these hashes cover the plaintext pages before FairPlay encryption, any
mistake in page key, IV, page order, or slice mapping produces a mismatch.
Every real app tested had 0 mismatched pages.

## 8. Synthetic fixture

`fixture.py` builds a synthetic IPA with the same layout:

- `DemoApp` thin arm64 with 3 pages + a `Widget` framework with 1 page inside a
  FAT binary
- v5 SUPF, SINF (440/448), arbitrary credential and model key
- Appleseum-format keyring export

`lab.py selftest` runs a mock App Store/FairPlay daemon and performs 19 checks:
sign-in gate, wrong-credential rejection, enrollment, install, and launch. No
Apple binaries or real keys are included.
