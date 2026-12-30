#!/usr/bin/env python3
"""Verify decrypted FairPlay Mach-O pages against CodeDirectory pre-encrypt hashes.

For every Mach-O slice in an IPA (thin or FAT), parse LC_CODE_SIGNATURE, find
CodeDirectories (version >= 0x20500) with a preEncryptOffset table, and compare
each page hash to the decrypted bytes. This proves the FairPlay page keys and
AES-CBC decryption were correct, not merely that cryptid was cleared.

Usage: python3 verify_plaintext.py App.decrypted.ipa
Exit status 0 when every checked page matches and at least one table exists.
"""
from __future__ import annotations

import hashlib
import struct
import sys
import zipfile

PAGE_DEFAULT = 4096
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_CODE_DIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
THIN_64 = b"\xcf\xfa\xed\xfe"
FAT32 = b"\xca\xfe\xba\xbe"
FAT64 = b"\xca\xfe\xba\xbf"
HASHES = {
    1: (hashlib.sha1, 20),
    2: (hashlib.sha256, 32),
    3: (hashlib.sha256, 20),
    4: (hashlib.sha384, 48),
    5: (hashlib.sha512, 64),
}


def slices(data: bytes):
    kind = data[:4]
    if kind == THIN_64:
        yield 0, len(data)
    elif kind == FAT32:
        n = struct.unpack_from(">I", data, 4)[0]
        for i in range(n):
            _cpu, _sub, off, size, _al = struct.unpack_from(">IIIII", data, 8 + i * 20)
            if off + size <= len(data):
                yield off, size
    elif kind == FAT64:
        n = struct.unpack_from(">I", data, 4)[0]
        for i in range(n):
            _cpu, _sub, off, size, _al, _r = struct.unpack_from(">IIQQII", data, 8 + i * 32)
            if off + size <= len(data):
                yield off, size


def check_slice(data: bytes, base: int, size: int):
    """Return (checked, mismatched, first_mismatch) for one Mach-O slice."""
    if data[base : base + 4] != THIN_64:
        return 0, 0, None
    ncmds, sizeofcmds = struct.unpack_from("<II", data, base + 16)
    pos, end = base + 32, base + 32 + sizeofcmds
    code_sig = None
    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            break
        if cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from("<II", data, pos + 8)
            code_sig = (dataoff, datasize)
            break
        pos += cmdsize
    if code_sig is None:
        return 0, 0, None
    off, sig_size = code_sig
    sig_start, sig_end = base + off, base + off + sig_size
    if sig_end > len(data) or sig_size < 12:
        return 0, 0, None
    blob = data[sig_start:sig_end]
    if struct.unpack_from(">I", blob, 0)[0] != CSMAGIC_EMBEDDED_SIGNATURE:
        return 0, 0, None
    count = struct.unpack_from(">I", blob, 8)[0]
    checked = mismatched = 0
    first = None
    for i in range(count):
        if 12 + (i + 1) * 8 > len(blob):
            break
        _type, cd_off = struct.unpack_from(">II", blob, 12 + i * 8)
        if cd_off + 96 > len(blob):
            continue
        if struct.unpack_from(">I", blob, cd_off)[0] != CSMAGIC_CODE_DIRECTORY:
            continue
        version = struct.unpack_from(">I", blob, cd_off + 8)[0]
        if version < 0x20500:
            continue
        hash_offset, ident_off, n_special, n_code, code_limit = struct.unpack_from(">IIIII", blob, cd_off + 16)
        hash_size, hash_type, _platform, page_shift = struct.unpack_from(">BBBB", blob, cd_off + 36)
        pre_encrypt_offset = struct.unpack_from(">I", blob, cd_off + 92)[0]
        if pre_encrypt_offset == 0 or hash_size == 0 or hash_type not in HASHES:
            continue
        hash_fn = HASHES[hash_type][0]
        page_size = 1 << page_shift if page_shift else PAGE_DEFAULT
        pre_start = cd_off + pre_encrypt_offset
        if pre_start + n_code * hash_size > len(blob) or code_limit > size:
            continue
        for index in range(n_code):
            page_start = base + index * page_size
            page_end = base + min((index + 1) * page_size, code_limit)
            if page_end > len(data):
                continue
            digest = hash_fn(data[page_start:page_end]).digest()[:hash_size]
            stored = blob[pre_start + index * hash_size : pre_start + (index + 1) * hash_size]
            checked += 1
            if digest != stored:
                mismatched += 1
                if first is None:
                    first = index
    return checked, mismatched, first


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.splitlines()[-3], file=sys.stderr)
        return 2
    binaries = verified_binaries = pages = bad_pages = 0
    no_table = []
    details = []
    with zipfile.ZipFile(argv[1]) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            with archive.open(info) as handle:
                head = handle.read(4)
                if head != THIN_64 and head not in (FAT32, FAT64):
                    continue
                data = head + handle.read()
            binaries += 1
            checked_total = bad_total = 0
            firsts = []
            for base, size in slices(data):
                checked, bad, first = check_slice(data, base, size)
                checked_total += checked
                bad_total += bad
                if first is not None:
                    firsts.append(first)
                if checked:
                    pages += checked
                    bad_pages += bad
            if checked_total == 0:
                no_table.append(info.filename)
            else:
                verified_binaries += 1
                if bad_total:
                    details.append((info.filename, bad_total, checked_total, firsts[:3]))
                    print(f"MISMATCH {info.filename}: {bad_total}/{checked_total} pages (first slots {firsts[:3]})")
    print(
        f"binaries={binaries} verified_binaries={verified_binaries} no_preencrypt_table={len(no_table)} "
        f"pages={pages} mismatched_pages={bad_pages}"
    )
    if details:
        print(f"FAILED: {len(details)} binaries have pages that do not match Apple's pre-encryption hashes")
        return 1
    if verified_binaries == 0:
        print("NO PRE-ENCRYPT TABLES FOUND; cannot verify plaintext")
        return 2
    print("PASS: every checked page matches the CodeDirectory pre-encryption hash")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
