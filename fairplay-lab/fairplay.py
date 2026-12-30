#!/usr/bin/env python3
"""Offline FairPlay IPA decryption for App Store apps (arm64 slices).

Algorithm reference: public FairPlay app-encryption research (fairplay-decrypt,
iOSStore, ipadecrypt). Needs the account's 16-byte credential; no SEP, no device.

Library use:
    from fairplay import inspect_ipa, decrypt_ipa
CLI:
    python3 fairplay.py inspect App.ipa
    python3 fairplay.py decrypt App.ipa Decrypted.ipa --credential cred.bin
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import tempfile
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PAGE_SIZE = 4096
CREDENTIAL_LEN = 16
MODEL_MASK = 0x30
MASK32 = 0xFFFFFFFF
ARM64 = 0x0100000C
LC_ENCRYPTION_INFO_64 = 0x2C

# Page-key mixer constants (public FairPlay app-encryption research).
ROUND_SELECTORS = (
    ((0, 1), (2, 3), (4, 5), (6, 7)),
    ((2, 1), (0, 3), (4, 7), (6, 5)),
    ((2, 0), (4, 1), (6, 3), (7, 5)),
    ((1, 2), (4, 0), (7, 3), (5, 6)),
)
ROUND_CONSTANTS = (0x68547C2E, 0x7E05E1DE, 0xD495038B, 0x0AB24ADD)
FINAL_SELECTORS = ((0, 1, 2, 3), (0, 2, 4, 6), (0, 3, 5, 7), (4, 5, 6, 7))
FINAL_CONSTANTS = (0x5B7198C7, 0xEB5DE22C, 0x0F8AA8FA, 0xF6E1BB3F)


class FairPlayError(Exception):
    """Base error for malformed input or an undecryptable IPA."""


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise FairPlayError("XOR operands differ in length")
    return bytes(a ^ b for a, b in zip(left, right))


def credential_to_model_key(credential: bytes) -> bytes:
    if len(credential) != CREDENTIAL_LEN:
        raise FairPlayError(f"credential must be {CREDENTIAL_LEN} bytes")
    return xor_bytes(credential, bytes([MODEL_MASK]) * CREDENTIAL_LEN)


def model_key_to_credential(model_key: bytes) -> bytes:
    if len(model_key) != CREDENTIAL_LEN:
        raise FairPlayError(f"model key must be {CREDENTIAL_LEN} bytes")
    return xor_bytes(model_key, bytes([MODEL_MASK]) * CREDENTIAL_LEN)


def _aes_cbc(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    if len(key) != 16 or len(iv) != 16 or len(data) == 0 or len(data) % 16:
        raise FairPlayError("invalid AES-CBC parameters")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    ctx = cipher.encryptor() if encrypt else cipher.decryptor()
    return ctx.update(data) + ctx.finalize()


def _aes_ecb_encrypt_block(key: bytes, block: bytes) -> bytes:
    if len(key) != 16 or len(block) != 16:
        raise FairPlayError("invalid AES-ECB parameters")
    ctx = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return ctx.update(block) + ctx.finalize()


# --------------------------------------------------------------------------- SINF


def _iter_atoms(data: bytes, start: int, end: int):
    pos = start
    while pos < end:
        if pos + 8 > end:
            raise FairPlayError("truncated SINF atom")
        size = int.from_bytes(data[pos : pos + 4], "big")
        if size < 8 or pos + size > end:
            raise FairPlayError("invalid SINF atom size")
        yield data[pos + 4 : pos + 8], pos + 8, pos + size
        pos += size


def parse_sinf_fields(sinf: bytes) -> dict[str, bytes]:
    roots = list(_iter_atoms(sinf, 0, len(sinf)))
    if len(roots) != 1 or roots[0][0] != b"sinf":
        raise FairPlayError("expected outer sinf atom")
    schi = [(s, e) for tag, s, e in _iter_atoms(sinf, roots[0][1], roots[0][2]) if tag == b"schi"]
    if len(schi) != 1:
        raise FairPlayError("expected one schi container")
    fields: dict[str, bytes] = {}
    for tag, start, end in _iter_atoms(sinf, schi[0][0], schi[0][1]):
        fields[tag.decode("latin1")] = sinf[start:end]
    return fields


@dataclass(frozen=True)
class SinfSelector:
    user: int | None
    key: int | None


def sinf_selector(sinf: bytes) -> SinfSelector:
    fields = parse_sinf_fields(sinf)
    user = int.from_bytes(fields["user"], "big") if len(fields.get("user", b"")) == 4 else None
    key = int.from_bytes(fields["key "], "big") if len(fields.get("key ", b"")) == 4 else None
    return SinfSelector(user, key)


def derive_work_key(credential: bytes, sinf: bytes) -> bytes:
    """Unwrap the SINF priv record; raises FairPlayError on a wrong credential."""
    try:
        fields = parse_sinf_fields(sinf)
        name = fields["name"].split(b"\0", 1)[0]
        iviv = fields["iviv"]
        priv = fields["priv"]
    except KeyError as error:
        raise FairPlayError(f"SINF missing field {error}") from error
    if len(priv) not in (440, 448):
        raise FairPlayError(f"unsupported SINF priv length {len(priv)}")
    if len(priv) == 440:
        if priv[-8:] != bytes(8):
            raise FairPlayError("440-byte priv record lacks its zero trailer")
        priv = priv[:-8]
    if len(iviv) != 16 or len(credential) != CREDENTIAL_LEN:
        raise FairPlayError("invalid SINF priv dimensions")
    iv = hashlib.md5(name + iviv).digest()
    key = xor_bytes(credential, bytes([MODEL_MASK]) * CREDENTIAL_LEN)
    clear = _aes_cbc(key, iv, priv, encrypt=False)
    if clear[:4] != b"itun" or clear[20:24] != b"key " or clear[44:48] != b"iviv":
        raise FairPlayError("credential does not decode this SINF priv record")
    return clear[24:40]


# --------------------------------------------------------------------------- SUPF


def parse_supf(supf: bytes) -> dict[tuple[int, int], list[tuple[bytes, bytes]]]:
    """Return {(cpu, subtype): [(wrapped[16], iv[16]), ...]} for v3/v5 SUPF."""
    if len(supf) < 12 or supf[0] not in (3, 5) or supf[1:4] not in (b"507", b"510", b"612"):
        raise FairPlayError("unsupported SUPF format")
    header_size = 32 if supf[0] == 3 else 12
    count = struct.unpack_from(">I", supf, 8)[0]
    if not 0 < count <= 64:
        raise FairPlayError("invalid SUPF architecture count")
    records_by_arch: dict[tuple[int, int], list[tuple[bytes, bytes]]] = {}
    pos = 12
    for _ in range(count):
        if pos + 4 + header_size > len(supf):
            raise FairPlayError("truncated SUPF architecture header")
        length, cpu, subtype = struct.unpack_from(">III", supf, pos)
        if length < header_size or pos + 4 + length > len(supf):
            raise FairPlayError("invalid SUPF architecture length")
        pages = struct.unpack_from(">I", supf, pos + header_size)[0]
        start = pos + 4 + header_size
        if start + pages * 32 > pos + 4 + length:
            raise FairPlayError("SUPF page records are incomplete")
        records = []
        for index in range(pages):
            raw = supf[start + index * 32 : start + (index + 1) * 32]
            records.append((raw[:16], raw[16:32]))
        records_by_arch[(cpu, subtype)] = records
        pos += 4 + length
    return records_by_arch


# --------------------------------------------------------------------------- Mach-O


@dataclass
class MachoSlice:
    base: int
    size: int
    cpu: int
    subtype: int
    cryptoff: int
    cryptsize: int
    cryptid: int
    cryptid_offset: int

    def to_dict(self) -> dict:
        return asdict(self)


def _parse_slice(data: bytes, base: int, size: int) -> MachoSlice | None:
    if base + 32 > len(data) or data[base : base + 4] != b"\xcf\xfa\xed\xfe":
        return None
    magic, cpu, subtype, _filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IiiIIIII", data, base
    )
    if magic != 0xFEEDFACF or ncmds > 1000:
        raise FairPlayError("invalid 64-bit Mach-O header")
    pos, end = base + 32, base + 32 + sizeofcmds
    if end > base + size:
        raise FairPlayError("load commands exceed slice")
    found = None
    for _ in range(ncmds):
        if pos + 8 > end:
            raise FairPlayError("truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            raise FairPlayError("invalid load command size")
        if cmd == LC_ENCRYPTION_INFO_64:
            if cmdsize < 24:
                raise FairPlayError("short LC_ENCRYPTION_INFO_64")
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", data, pos + 8)
            if found is not None:
                raise FairPlayError("multiple encryption commands in one slice")
            found = (cryptoff, cryptsize, cryptid, pos + 16)
        pos += cmdsize
    if found is None:
        return None
    cryptoff, cryptsize, cryptid, cryptid_offset = found
    if cryptid == 0:
        return None
    if cryptid != 1 or cryptsize == 0 or cryptsize % PAGE_SIZE:
        raise FairPlayError(f"unsupported cryptid/cryptsize: {cryptid}/{cryptsize}")
    if cryptid_offset >= base + cryptoff:
        raise FairPlayError("encryption command overlaps encrypted range")
    if cryptoff + cryptsize > size:
        raise FairPlayError("encrypted range exceeds slice")
    return MachoSlice(base, size, cpu, subtype, cryptoff, cryptsize, cryptid, cryptid_offset)


def macho_slices(data: bytes) -> list[MachoSlice]:
    kind = data[:4]
    entries: list[tuple[int, int]]
    if kind == b"\xcf\xfa\xed\xfe":
        entries = [(0, len(data))]
    elif kind == b"\xca\xfe\xba\xbe":
        count = struct.unpack_from(">I", data, 4)[0]
        if not 0 < count <= 32 or 8 + count * 20 > len(data):
            raise FairPlayError("invalid FAT32 table")
        entries = [
            (struct.unpack_from(">IIIII", data, 8 + i * 20)[2],
             struct.unpack_from(">IIIII", data, 8 + i * 20)[3])
            for i in range(count)
        ]
    elif kind == b"\xca\xfe\xba\xbf":
        count = struct.unpack_from(">I", data, 4)[0]
        if not 0 < count <= 32 or 8 + count * 32 > len(data):
            raise FairPlayError("invalid FAT64 table")
        entries = []
        for i in range(count):
            _cpu, _sub, offset, size, _align, _res = struct.unpack_from(">IIQQII", data, 8 + i * 32)
            entries.append((offset, size))
    else:
        return []
    slices = []
    for base, size in entries:
        if base + size > len(data):
            raise FairPlayError("slice exceeds file")
        info = _parse_slice(data, base, size)
        if info is not None:
            slices.append(info)
    return slices


# --------------------------------------------------------------------------- page key


def _mix_finish(state: Sequence[int]) -> list[int]:
    src = list(state)
    for selectors in ROUND_SELECTORS:
        dst: list[int] = []
        for pair, constant in zip(selectors, ROUND_CONSTANTS):
            mixed = src[pair[0]] + src[pair[1]]
            square = mixed * mixed
            value = (square & MASK32) ^ (mixed >> 16) ^ constant
            dst.extend((value & 0xFFFF, value >> 16))
        src = dst
    dst = []
    for quartet, constant in zip(FINAL_SELECTORS, FINAL_CONSTANTS):
        left = (src[quartet[1]] << 16) | src[quartet[0]]
        right = (src[quartet[3]] << 16) | src[quartet[2]]
        mixed = (left + right) & MASK32
        square = mixed * mixed
        value = (square & MASK32) ^ (square >> 32) ^ constant
        dst.extend((value & 0xFFFF, value >> 16))
    return [a ^ b for a, b in zip(state, dst)]


def derive_page_key(work: bytes, wrapped: bytes, absolute_page_index: int) -> bytes:
    if len(wrapped) != 16 or len(work) != 16 or not 0 <= absolute_page_index < 1 << 32:
        raise FairPlayError("invalid page-key inputs")
    page_offset = (absolute_page_index << 12).to_bytes(8, "big")
    first = wrapped[8:16] + page_offset
    second = wrapped
    third = page_offset + wrapped[:8]
    blocks = [
        struct.unpack(">8H", _aes_ecb_encrypt_block(work, source))
        for source in (first, second, third)
    ]
    a, b, c = blocks
    mixed_ab = _mix_finish([x ^ y for x, y in zip(_mix_finish(a), b)])
    final = _mix_finish([x ^ y for x, y in zip(mixed_ab, c)])
    return struct.pack(">8H", *final)


# --------------------------------------------------------------------------- decryption


def decrypt_macho(
    data: bytes, work: bytes, supf: bytes
) -> tuple[bytes, int]:
    """Decrypt every encrypted slice; returns (new_data, pages)."""
    slices = macho_slices(data)
    if not slices:
        raise FairPlayError("no encrypted slices found")
    records_by_arch = parse_supf(supf)
    result = bytearray(data)
    total_pages = 0
    for info in slices:
        page_count = info.cryptsize // PAGE_SIZE
        records = records_by_arch.get((info.cpu, info.subtype))
        if records is None or len(records) < page_count:
            raise FairPlayError(
                f"SUPF has no records for cpu={info.cpu:#x} subtype={info.subtype:#x}"
            )
        first_abs = (info.base + info.cryptoff) // PAGE_SIZE
        for local in range(page_count):
            wrapped, iv = records[local]
            key = derive_page_key(work, wrapped, first_abs + local)
            start = info.base + info.cryptoff + local * PAGE_SIZE
            page = bytes(result[start : start + PAGE_SIZE])
            result[start : start + PAGE_SIZE] = _aes_cbc(key, iv, page, encrypt=False)
            total_pages += 1
        struct.pack_into("<I", result, info.cryptid_offset, 0)
    return bytes(result), total_pages


# --------------------------------------------------------------------------- IPA


def _supf_entries(names: set[str]) -> list[str]:
    paired: dict[str, str] = {}
    for name in sorted(names):
        if name.endswith(".v5.supf"):
            paired[name.removesuffix(".v5.supf")] = name
        elif name.endswith(".supf"):
            paired.setdefault(name.removesuffix(".supf"), name)
    return sorted(paired.values())


def _enclosing_app_sinf(names: set[str], bundle: str) -> str | None:
    parts = bundle.split("/")
    for depth in range(len(parts), 0, -1):
        prefix = "/".join(parts[:depth])
        if not prefix.endswith(".app"):
            continue
        sc_info = prefix + "/SC_Info/"
        candidates = sorted(
            name
            for name in names
            if name.startswith(sc_info)
            and name.endswith(".sinf")
            and name.count("/") == sc_info.count("/")
        )
        if not candidates:
            continue
        app_name = Path(prefix).stem
        for suffix in (".sinf", ".v4.sinf"):
            if sc_info + app_name + suffix in candidates:
                return sc_info + app_name + suffix
        plain = [name for name in candidates if not name.endswith(".v4.sinf")]
        return (plain or candidates)[0]
    return None


@dataclass
class DecryptBinaryResult:
    binary: str
    sinf: str
    supf: str
    pages: int


@dataclass
class DecryptReport:
    input: str
    output: str
    binaries: list[DecryptBinaryResult]
    pages: int
    total_binaries: int

    def to_dict(self) -> dict:
        return {
            "input": self.input,
            "output": self.output,
            "pages": self.pages,
            "binaries": [asdict(item) for item in self.binaries],
        }


def inspect_ipa(ipa_path: str | os.PathLike[str]) -> dict:
    with zipfile.ZipFile(ipa_path) as archive:
        names = set(archive.namelist())
        plan = []
        for supf_path in _supf_entries(names):
            parts = supf_path.rsplit("/SC_Info/", 1)
            if len(parts) != 2:
                raise FairPlayError(f"SUPF outside SC_Info: {supf_path}")
            bundle, filename = parts
            is_v5 = filename.endswith(".v5.supf")
            stem = filename.removesuffix(".v5.supf" if is_v5 else ".supf")
            binary_path = bundle + "/" + stem
            if binary_path not in names:
                continue
            sinf_candidates = [bundle + "/SC_Info/" + stem + (".v4.sinf" if is_v5 else ".sinf")]
            if is_v5:
                sinf_candidates.append(bundle + "/SC_Info/" + stem + ".sinf")
            sinf_path = next((name for name in sinf_candidates if name in names), None)
            if sinf_path is None:
                sinf_path = _enclosing_app_sinf(names, bundle)
            binary_data = archive.read(binary_path)
            slices = macho_slices(binary_data)
            if not slices:
                continue
            sinf_data = archive.read(sinf_path) if sinf_path else b""
            selector = sinf_selector(sinf_data) if sinf_data else SinfSelector(None, None)
            supf_data = archive.read(supf_path)
            try:
                sups = parse_supf(supf_data)
                arch_keys = [f"{cpu:#x}:{subtype:#x}" for cpu, subtype in sorted(sups)]
            except FairPlayError:
                arch_keys = []
            plan.append(
                {
                    "binary": binary_path,
                    "sinf": sinf_path,
                    "supf": supf_path,
                    "user": None if selector.user is None else f"{selector.user:08x}",
                    "key_id": None if selector.key is None else selector.key,
                    "slices": [slice_.to_dict() for slice_ in slices],
                    "supf_arches": arch_keys,
                }
            )
        return {"ipa": str(ipa_path), "encrypted_binaries": plan, "count": len(plan)}


def decrypt_ipa(
    ipa_path: str | os.PathLike[str],
    output_path: str | os.PathLike[str],
    credentials: Sequence[bytes],
    *,
    overwrite: bool = False,
) -> DecryptReport:
    if not credentials:
        raise FairPlayError("no credential supplied")
    for credential in credentials:
        if len(credential) != CREDENTIAL_LEN:
            raise FairPlayError(f"credential must be {CREDENTIAL_LEN} bytes")
    output = Path(output_path)
    if output.exists() and not overwrite:
        raise FairPlayError(f"output already exists: {output}")
    with zipfile.ZipFile(ipa_path) as archive:
        members = archive.namelist()
        if len(set(members)) != len(members):
            raise FairPlayError("input ZIP has duplicate member names")
        names = set(members)
        work_items = []
        for supf_path in _supf_entries(names):
            parts = supf_path.rsplit("/SC_Info/", 1)
            if len(parts) != 2:
                raise FairPlayError(f"SUPF outside SC_Info: {supf_path}")
            bundle, filename = parts
            is_v5 = filename.endswith(".v5.supf")
            stem = filename.removesuffix(".v5.supf" if is_v5 else ".supf")
            binary_path = bundle + "/" + stem
            if binary_path not in names:
                raise FairPlayError(f"SUPF lacks binary: {supf_path}")
            source = archive.read(binary_path)
            if not macho_slices(source):
                continue
            sinf_candidates = [bundle + "/SC_Info/" + stem + (".v4.sinf" if is_v5 else ".sinf")]
            if is_v5:
                sinf_candidates.append(bundle + "/SC_Info/" + stem + ".sinf")
            sinf_path = next((name for name in sinf_candidates if name in names), None)
            if sinf_path is None:
                sinf_path = _enclosing_app_sinf(names, bundle)
            if sinf_path is None:
                raise FairPlayError(f"SUPF lacks SINF: {supf_path}")
            work_items.append(
                (binary_path, source, archive.read(sinf_path), archive.read(supf_path), sinf_path, supf_path)
            )
        if not work_items:
            raise FairPlayError("no encrypted arm64 binaries with supported SINF/SUPF")
        replacements: dict[str, bytes] = {}
        results: list[DecryptBinaryResult] = []
        for binary_path, source, sinf, supf, sinf_path, supf_path in work_items:
            work = None
            last_error: Exception | None = None
            for credential in credentials:
                try:
                    work = derive_work_key(credential, sinf)
                    break
                except FairPlayError as error:
                    last_error = error
            if work is None:
                raise FairPlayError(
                    f"no credential unwraps {sinf_path}: {last_error}"
                )
            clear, pages = decrypt_macho(source, work, supf)
            replacements[binary_path] = clear
            results.append(DecryptBinaryResult(binary_path, sinf_path, supf_path, pages))
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="fairplay-out-", dir=output.parent) as temp:
            provisional = Path(temp) / "provisional.ipa"
            with zipfile.ZipFile(provisional, "w", zipfile.ZIP_DEFLATED) as target:
                for info in archive.infolist():
                    data = replacements.get(info.filename)
                    if data is None:
                        target.writestr(info, archive.read(info.filename))
                    else:
                        new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                        new_info.external_attr = info.external_attr
                        new_info.compress_type = zipfile.ZIP_DEFLATED
                        target.writestr(new_info, data)
            os.replace(provisional, output)
    return DecryptReport(
        input=str(ipa_path),
        output=str(output),
        binaries=results,
        pages=sum(item.pages for item in results),
        total_binaries=len(results),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    inspect_cmd = sub.add_parser("inspect", help="list encrypted binaries in an IPA")
    inspect_cmd.add_argument("ipa", type=Path)

    decrypt_cmd = sub.add_parser("decrypt", help="decrypt an IPA with credential bytes")
    decrypt_cmd.add_argument("ipa", type=Path)
    decrypt_cmd.add_argument("output", type=Path)
    decrypt_cmd.add_argument(
        "--credential", type=Path, action="append", required=True, help="16-byte credential (repeatable)"
    )
    decrypt_cmd.add_argument("--force", action="store_true", help="overwrite output")

    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            print(json.dumps(inspect_ipa(args.ipa), indent=2))
            return 0
        credentials = [path.read_bytes() for path in args.credential]
        report = decrypt_ipa(args.ipa, args.output, credentials, overwrite=args.force)
        print(json.dumps(report.to_dict(), indent=2))
        return 0
    except (FairPlayError, OSError, zipfile.BadZipFile) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
