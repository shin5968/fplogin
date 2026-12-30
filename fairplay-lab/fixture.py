#!/usr/bin/env python3
"""Build a synthetic FairPlay-encrypted "App Store" IPA for offline testing.

The fixture mirrors the real layout: an App Store app bundle with SC_Info SINF
(work key wrapped by the account credential) and SUPF page records, a second
FAT framework using the v5 SUPF format, plus a matching 16-byte credential and
an Appleseum-style DRM keyring export (model_key = credential XOR 0x30).
No Apple material is involved; every byte is generated here.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import zipfile
from pathlib import Path

from fairplay import (
    ARM64,
    PAGE_SIZE,
    _aes_cbc,
    credential_to_model_key,
    derive_page_key,
    xor_bytes,
)

X86_64 = 0x01000007
FAT_MAGIC = b"\xca\xfe\xba\xbe"
THIN_MAGIC = b"\xcf\xfa\xed\xfe"
CRYPTOFF = 0x4000
MAIN_BINARY = "Payload/DemoApp.app/DemoApp"
FRAMEWORK_BINARY = "Payload/DemoApp.app/Frameworks/Widget.framework/Widget"
MAIN_PAGES = 3
FRAMEWORK_PAGES = 1
FAT_SLICE_BASE = 0x1000


def marker(binary: str, page: int) -> bytes:
    stem = Path(binary).name
    return f"FAIRPLAY-LAB-PLAINTEXT:{stem}:page{page}".encode() + b"\n"


def _page_plain(binary: str, page: int) -> bytes:
    prefix = marker(binary, page)
    body = bytes(((page * 37 + index * 11 + 5) & 0xFF) for index in range(PAGE_SIZE - len(prefix)))
    return prefix + body


def _atom(tag: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + tag + body


def make_sinf(name: str, work: bytes, credential: bytes, user: int, key_id: int, iviv: bytes) -> bytes:
    clear = bytearray(448)
    clear[0:4] = b"itun"
    clear[20:24] = b"key "
    clear[24:40] = work
    clear[44:48] = b"iviv"
    iv = hashlib.md5(name.encode() + iviv).digest()
    cipher_key = xor_bytes(credential, bytes([0x30]) * 16)
    priv = _aes_cbc(cipher_key, iv, bytes(clear), encrypt=True)
    schi = _atom(b"name", name.encode() + b"\0")
    schi += _atom(b"iviv", iviv)
    schi += _atom(b"user", struct.pack(">I", user))
    schi += _atom(b"key ", struct.pack(">I", key_id))
    schi += _atom(b"priv", priv)
    return _atom(b"sinf", _atom(b"schi", schi))


def make_supf(version: int, arches: list[tuple[int, int, list[tuple[bytes, bytes]]]], magic: bytes = b"507") -> bytes:
    header_size = 32 if version == 3 else 12
    out = bytearray(bytes([version]) + magic + bytes(4) + struct.pack(">I", len(arches)))
    for cpu, subtype, records in arches:
        length = header_size + len(records) * 32
        out += struct.pack(">III", length, cpu, subtype)
        out += bytes(header_size - 12)
        out += struct.pack(">I", len(records))
        for wrapped, iv in records:
            out += wrapped + iv
    return bytes(out)


def _thin_macho(binary: str, page_count: int, work: bytes, records: list[tuple[bytes, bytes]], abs_base: int) -> bytes:
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, ARM64, 0, 2, 1, 24, 0, 0)
    cmd = struct.pack("<IIIIII", 0x2C, 24, CRYPTOFF, page_count * PAGE_SIZE, 1, 0)
    image = bytearray(CRYPTOFF + page_count * PAGE_SIZE)
    image[0:32] = header
    image[32:56] = cmd
    for index in range(page_count):
        plain = _page_plain(binary, index)
        wrapped, iv = records[index]
        page_key = derive_page_key(work, wrapped, abs_base + index)
        image[CRYPTOFF + index * PAGE_SIZE : CRYPTOFF + (index + 1) * PAGE_SIZE] = _aes_cbc(
            page_key, iv, plain, encrypt=True
        )
    return bytes(image)


def _fat_macho(arm_slice: bytes) -> bytes:
    x86_off = (FAT_SLICE_BASE + len(arm_slice) + PAGE_SIZE - 1) // PAGE_SIZE * PAGE_SIZE
    x86_slice = struct.pack("<IiiIIIII", 0xFEEDFACF, X86_64, 3, 2, 0, 0, 0, 0) + bytes(PAGE_SIZE - 32)
    out = bytearray()
    out += FAT_MAGIC + struct.pack(">I", 2)
    out += struct.pack(">IIIII", ARM64, 0, FAT_SLICE_BASE, len(arm_slice), 12)
    out += struct.pack(">IIIII", X86_64, 3, x86_off, len(x86_slice), 12)
    out += bytes(FAT_SLICE_BASE - len(out))
    out += arm_slice
    out += bytes(x86_off - len(out))
    out += x86_slice
    return bytes(out)


def _plist() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>'
        "<key>CFBundleIdentifier</key><string>com.example.demoapp</string>"
        "<key>CFBundleName</key><string>DemoApp</string>"
        "<key>CFBundleExecutable</key><string>DemoApp</string>"
        "<key>CFBundleShortVersionString</key><string>1.0</string>"
        "</dict></plist>\n"
    )


def build_fixture(out_dir: str | os.PathLike[str], *, seed: int | None = 20261229) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = os.urandom if seed is None else _seeded(seed)

    credential = rng(16)
    decoy_credential = rng(16)
    user, key_id, decoy_key_id = 0xAABBCCDD, 5, 6
    main_work = rng(16)
    framework_work = rng(16)

    # Main binary: 3 pages, thin arm64, offsets 0x4000..0x7000 -> absolute pages 4,5,6.
    main_records = [(rng(16), rng(16)) for _ in range(MAIN_PAGES)]
    main_slices = _thin_macho(MAIN_BINARY, MAIN_PAGES, main_work, main_records, CRYPTOFF // PAGE_SIZE)
    main_sinf = make_sinf("DemoApp", main_work, credential, user, key_id, rng(16))
    main_supf = make_supf(3, [(ARM64, 0, main_records)])

    # Framework: 1 page in a FAT slice at base 0x1000 -> absolute page 5; v5 SUPF.
    framework_records = [(rng(16), rng(16))]
    framework_arm = _thin_macho(
        FRAMEWORK_BINARY, FRAMEWORK_PAGES, framework_work, framework_records,
        (FAT_SLICE_BASE + CRYPTOFF) // PAGE_SIZE,
    )
    framework_binary = _fat_macho(framework_arm)
    framework_sinf = make_sinf("Widget", framework_work, credential, user, key_id, rng(16))
    framework_supf = make_supf(5, [(ARM64, 0, framework_records)], magic=b"507")

    ipa_path = out / "fixture.ipa"
    with zipfile.ZipFile(ipa_path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Payload/DemoApp.app/Info.plist", _plist())
        archive.writestr(MAIN_BINARY, main_slices)
        archive.writestr("Payload/DemoApp.app/SC_Info/DemoApp.sinf", main_sinf)
        archive.writestr("Payload/DemoApp.app/SC_Info/DemoApp.supf", main_supf)
        archive.writestr(FRAMEWORK_BINARY, framework_binary)
        archive.writestr("Payload/DemoApp.app/Frameworks/Widget.framework/Info.plist", _plist())
        archive.writestr("Payload/DemoApp.app/Frameworks/Widget.framework/SC_Info/Widget.v4.sinf", framework_sinf)
        archive.writestr("Payload/DemoApp.app/Frameworks/Widget.framework/SC_Info/Widget.v5.supf", framework_supf)

    (out / "fixture_credential.bin").write_bytes(credential)
    (out / "fixture_decoy_credential.bin").write_bytes(decoy_credential)
    os.chmod(out / "fixture_credential.bin", 0o600)
    os.chmod(out / "fixture_decoy_credential.bin", 0o600)
    keyring = {
        "v": 1,
        "dsid": "1234567890",
        "user": f"{user:08x}",
        "keys": [
            {"id": decoy_key_id, "key": credential_to_model_key(decoy_credential).hex()},
            {"id": key_id, "key": credential_to_model_key(credential).hex()},
        ],
        "label": "fairplay-lab-synthetic",
    }
    (out / "fixture_keyring.json").write_text(json.dumps(keyring, indent=2) + "\n")

    main_plain_hash = hashlib.sha256(
        b"".join(_page_plain(MAIN_BINARY, index) for index in range(MAIN_PAGES))
    ).hexdigest()
    framework_plain_hash = hashlib.sha256(
        _page_plain(FRAMEWORK_BINARY, 0)
    ).hexdigest()
    manifest = {
        "bundle_id": "com.example.demoapp",
        "app_name": "DemoApp",
        "main_binary": MAIN_BINARY,
        "framework_binary": FRAMEWORK_BINARY,
        "user": f"{user:08x}",
        "key_id": key_id,
        "decoy_key_id": decoy_key_id,
        "expected_pages": MAIN_PAGES + FRAMEWORK_PAGES,
        "main_marker": marker(MAIN_BINARY, 0).decode(),
        "main_page_sha256": main_plain_hash,
        "framework_page_sha256": framework_plain_hash,
        "ipa_file": "fixture.ipa",
        "credential_file": "fixture_credential.bin",
        "decoy_credential_file": "fixture_decoy_credential.bin",
        "keyring_file": "fixture_keyring.json",
    }
    (out / "fixture_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


class _seeded:
    """Small deterministic byte stream for reproducible fixtures (not security)."""

    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.counter = 0

    def __call__(self, count: int) -> bytes:
        out = bytearray()
        while len(out) < count:
            block = hashlib.sha256(f"{self.seed}:{self.counter}".encode()).digest()
            self.counter += 1
            out += block
        return bytes(out[:count])


def load_fixture(fixture_dir: str | os.PathLike[str]) -> dict:
    return json.loads((Path(fixture_dir) / "fixture_manifest.json").read_text())


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out_dir", type=Path)
    parser.add_argument("--random", action="store_true", help="non-deterministic fixture")
    args = parser.parse_args()
    info = build_fixture(args.out_dir, seed=None if args.random else 20261229)
    print(json.dumps(info, indent=2))
