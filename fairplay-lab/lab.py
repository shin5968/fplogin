#!/usr/bin/env python3
"""Termux-runnable FairPlay lab: mock App Store + on-device FairPlay daemon.

Commands:
  python3 lab.py selftest                 end-to-end HTTP test in a temp dir
  python3 lab.py serve [--port 8765]      run the mock store + FairPlay daemon
  python3 lab.py decrypt IN.ipa OUT.ipa --credential CRED   (real or fixture IPA)
  python3 lab.py inspect FILE.ipa
  python3 lab.py keyring-to-credentials KEYRING.json -o DIR

The server mirrors the pieces the XCover 5 port needs: sign-in gate, Apple-style
FairPlay enrollment keyring (model keys = credential XOR 0x30), credential store,
IPA decryption, "installd" verification of cryptid=0 pages, and launch.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from fairplay import (
    FairPlayError,
    decrypt_ipa,
    inspect_ipa,
    macho_slices,
    model_key_to_credential,
)
from fixture import build_fixture, load_fixture

MAX_BODY = 512 * 1024 * 1024
BUNDLE_ID = "com.example.demoapp"


class LabState:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.fixture_dir = root / "fixture"
        self.credentials_dir = root / "credentials"
        self.apps_dir = root / "apps"
        self.session_path = root / "session.json"
        self.root.mkdir(parents=True, exist_ok=True)
        self.credentials_dir.mkdir(parents=True, exist_ok=True)
        self.apps_dir.mkdir(parents=True, exist_ok=True)
        self.manifest = self._ensure_fixture()
        self.lock = threading.Lock()
        self.session = self._load_session()

    def _ensure_fixture(self) -> dict:
        manifest_path = self.fixture_dir / "fixture_manifest.json"
        if not manifest_path.exists():
            return build_fixture(self.fixture_dir)
        manifest = load_fixture(self.fixture_dir)
        if not (self.fixture_dir / manifest["ipa_file"]).exists():
            return build_fixture(self.fixture_dir)
        return manifest

    def _load_session(self) -> dict:
        if self.session_path.exists():
            try:
                data = json.loads(self.session_path.read_text())
                if isinstance(data, dict):
                    return {"signed_in": bool(data.get("signed_in")), "email": data.get("email")}
            except (OSError, json.JSONDecodeError):
                pass
        return {"signed_in": False, "email": None}

    def _save_session(self) -> None:
        self.session_path.write_text(json.dumps(self.session) + "\n")

    def sign_in(self, email: str) -> dict:
        with self.lock:
            self.session = {"signed_in": True, "email": email}
            self._save_session()
        return {"ok": True, "signed_in": True, "email": email, "dsid": self.manifest.get("dsid", "1234567890")}

    def sign_out(self) -> None:
        with self.lock:
            self.session = {"signed_in": False, "email": None}
            self._save_session()

    def credential_files(self) -> list[Path]:
        return sorted(self.credentials_dir.glob("*.bin"))

    def key_ids(self) -> list[int]:
        ids = []
        for path in self.credential_files():
            stem = path.stem
            if stem.startswith("key"):
                head = stem[3:].split("_", 1)[0]
                if head.isdigit():
                    ids.append(int(head))
        return sorted(set(ids))

    def store_credential(self, credential: bytes, label: str, key_id: int | None = None) -> str:
        if len(credential) != 16:
            raise FairPlayError("credential must be 16 bytes")
        digest = hashlib.sha256(credential).hexdigest()[:12]
        prefix = f"key{key_id}" if key_id is not None else "cred"
        safe_label = "".join(ch for ch in label if ch.isalnum() or ch in "-_")[:24] or "cred"
        target = self.credentials_dir / f"{prefix}_{safe_label}_{digest}.bin"
        target.write_bytes(credential)
        os.chmod(target, 0o600)
        return target.name

    def import_keyring(self, keyring: dict) -> int:
        keys = keyring.get("keys")
        if not isinstance(keys, list) or not keys:
            raise FairPlayError("keyring has no keys")
        count = 0
        for entry in keys:
            model = bytes.fromhex(str(entry["key"]).strip())
            self.store_credential(model_key_to_credential(model), "appleseum", int(entry["id"]))
            count += 1
        return count

    def installed_bundles(self) -> list[str]:
        return sorted(path.name for path in self.apps_dir.iterdir() if path.is_dir())

    def installed_info(self, bundle_id: str) -> dict | None:
        path = self.apps_dir / bundle_id / "installed.json"
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return None


def _verify_decrypted(ipa_path: Path, manifest: dict) -> dict:
    with zipfile.ZipFile(ipa_path) as archive:
        main = archive.read(manifest["main_binary"])
        framework = archive.read(manifest["framework_binary"])
    if macho_slices(main) or macho_slices(framework):
        raise FairPlayError("decrypted IPA still contains encrypted slices")
    if manifest["main_marker"].encode() not in main:
        raise FairPlayError("decrypted main binary lacks its plaintext marker")
    main_hash = hashlib.sha256(main[0x4000 : 0x4000 + 3 * 4096]).hexdigest()
    framework_hash = hashlib.sha256(framework[0x5000 : 0x6000]).hexdigest()
    if main_hash != manifest["main_page_sha256"] or framework_hash != manifest["framework_page_sha256"]:
        raise FairPlayError("decrypted page hashes do not match pre-encryption plaintext")
    return {"main_cryptid": 0, "framework_cryptid": 0, "pages_verified": True}


def make_handler(state: LabState, quiet: bool = False):
    class Handler(BaseHTTPRequestHandler):
        server_version = "FairPlayLab/1.0"

        def log_message(self, fmt: str, *args) -> None:  # noqa: A003
            if not quiet:
                sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

        def _json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _bytes(self, code: int, body: bytes, content_type: str = "application/octet-stream") -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> bytes:
            raw_length = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_length)
            except ValueError as error:
                raise FairPlayError("invalid Content-Length") from error
            if length < 0 or length > MAX_BODY:
                raise FairPlayError("request body too large")
            return self.rfile.read(length) if length else b""

        def _json_body(self) -> dict:
            raw = self._body()
            if not raw:
                return {}
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as error:
                raise FairPlayError("body must be JSON") from error
            if not isinstance(data, dict):
                raise FairPlayError("JSON body must be an object")
            return data

        def _parse_secret(self, data: dict) -> bytes:
            value = str(data.get("credential", ""))
            if len(value) == 32:
                try:
                    return bytes.fromhex(value)
                except ValueError:
                    pass
            try:
                return base64.b64decode(value, validate=True)
            except Exception as error:
                raise FairPlayError("credential must be 16 bytes as hex or base64") from error

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if path == "/health":
                    self._json(200, {
                        "ok": True,
                        "service": "fairplay-labd",
                        "signed_in": bool(state.session["signed_in"]),
                        "credentials": len(state.credential_files()),
                        "installed": state.installed_bundles(),
                    })
                elif path == "/v1/fairplay/status":
                    files = state.credential_files()
                    self._json(200, {
                        "ok": True,
                        "available": bool(files),
                        "credentials": len(files),
                        "key_ids": state.key_ids(),
                        "signed_in": bool(state.session["signed_in"]),
                        "installed": state.installed_bundles(),
                    })
                elif path == "/v1/store/apps":
                    self._json(200, {"ok": True, "apps": [{
                        "bundle_id": state.manifest["bundle_id"],
                        "name": state.manifest["app_name"],
                        "version": "1.0",
                        "price": "free",
                        "encrypted": True,
                    }]})
                elif path == "/v1/store/drm-keyring":
                    if not state.session["signed_in"]:
                        self._json(401, {"ok": False, "error": "not_signed_in"})
                    else:
                        keyring = json.loads((state.fixture_dir / state.manifest["keyring_file"]).read_text())
                        self._json(200, {"ok": True, "keyring": keyring})
                elif path.startswith("/v1/store/ipa/"):
                    bundle_id = path.removeprefix("/v1/store/ipa/")
                    if bundle_id != state.manifest["bundle_id"]:
                        self._json(404, {"ok": False, "error": "unknown_app"})
                    else:
                        data = (state.fixture_dir / state.manifest["ipa_file"]).read_bytes()
                        self._bytes(200, data)
                else:
                    self._json(404, {"ok": False, "error": "not_found", "path": path})
            except Exception as error:  # keep the test server alive, return a value
                self._json(500, {"ok": False, "error": "internal", "detail": str(error)})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if path == "/v1/store/signin":
                    data = self._json_body()
                    email = str(data.get("email") or "lab@example.invalid")
                    if "@" not in email:
                        raise FairPlayError("email is required")
                    self._json(200, state.sign_in(email))
                elif path == "/v1/store/signout":
                    state.sign_out()
                    self._json(200, {"ok": True, "signed_in": False})
                elif path == "/v1/fairplay/import":
                    content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                    raw = self._body()
                    if content_type == "application/octet-stream" or (len(raw) == 16 and not raw[:1] in (b"{", b"[")):
                        state.store_credential(raw, "raw")
                        imported = 1
                    else:
                        try:
                            data = json.loads(raw)
                        except json.JSONDecodeError as error:
                            raise FairPlayError("body must be 16 raw bytes or JSON") from error
                        if "keyring" in data:
                            imported = state.import_keyring(data["keyring"])
                        elif "credential" in data:
                            credential = self._parse_secret(data)
                            key_id = data.get("key_id")
                            state.store_credential(
                                credential,
                                str(data.get("label") or "json"),
                                int(key_id) if key_id is not None else None,
                            )
                            imported = 1
                        else:
                            raise FairPlayError("JSON needs credential or keyring")
                    self._json(200, {
                        "ok": True,
                        "imported": imported,
                        "credentials": len(state.credential_files()),
                        "key_ids": state.key_ids(),
                    })
                elif path == "/v1/fairplay/enroll":
                    if not state.session["signed_in"]:
                        self._json(401, {"ok": False, "error": "not_signed_in"})
                        return
                    keyring = json.loads((state.fixture_dir / state.manifest["keyring_file"]).read_text())
                    imported = state.import_keyring(keyring)
                    self._json(200, {
                        "ok": True,
                        "enrolled": True,
                        "imported": imported,
                        "credentials": len(state.credential_files()),
                        "key_ids": state.key_ids(),
                        "user": keyring.get("user"),
                        "dsid": keyring.get("dsid"),
                    })
                elif path == "/v1/fairplay/erase":
                    erased = 0
                    for file in state.credential_files():
                        file.unlink(missing_ok=True)
                        erased += 1
                    self._json(200, {"ok": True, "erased": erased, "credentials": 0})
                elif path == "/v1/fairplay/decrypt":
                    credentials = [path.read_bytes() for path in state.credential_files()]
                    if not credentials:
                        self._json(409, {"ok": False, "error": "fairplay_unavailable", "detail": "no credential imported"})
                        return
                    data = self._body()
                    with tempfile.TemporaryDirectory(prefix="lab-decrypt-") as temp:
                        source = Path(temp) / "encrypted.ipa"
                        target = Path(temp) / "decrypted.ipa"
                        source.write_bytes(data)
                        try:
                            decrypt_ipa(source, target, credentials)
                        except FairPlayError as error:
                            message = str(error)
                            code = 422 if "no credential unwraps" in message else 400
                            self._json(code, {"ok": False, "error": "decrypt_failed", "detail": message})
                            return
                        self._bytes(200, target.read_bytes())
                elif path == "/v1/store/install":
                    if not state.session["signed_in"]:
                        self._json(401, {"ok": False, "error": "not_signed_in"})
                        return
                    data = self._json_body()
                    bundle_id = str(data.get("bundle_id") or state.manifest["bundle_id"])
                    if bundle_id != state.manifest["bundle_id"]:
                        self._json(404, {"ok": False, "error": "unknown_app"})
                        return
                    credentials = [path.read_bytes() for path in state.credential_files()]
                    if not credentials:
                        self._json(409, {"ok": False, "error": "fairplay_unavailable",
                                         "detail": "import a FairPlay authorization first"})
                        return
                    app_dir = state.apps_dir / bundle_id
                    app_dir.mkdir(parents=True, exist_ok=True)
                    target = app_dir / "decrypted.ipa"
                    try:
                        report = decrypt_ipa(
                            state.fixture_dir / state.manifest["ipa_file"], target, credentials, overwrite=True
                        )
                        checks = _verify_decrypted(target, state.manifest)
                    except FairPlayError as error:
                        message = str(error)
                        code = 422 if "no credential unwraps" in message else 500
                        error_name = "credential_no_match" if "no credential unwraps" in message else "install_failed"
                        self._json(code, {"ok": False, "error": error_name, "detail": message})
                        return
                    info = {
                        "bundle_id": bundle_id,
                        "installed": True,
                        "decrypted": True,
                        "pages": report.pages,
                        "binaries": report.total_binaries,
                        "verified": checks,
                        "ipa": str(target),
                    }
                    (app_dir / "installed.json").write_text(json.dumps(info, indent=2) + "\n")
                    self._json(200, {"ok": True, **info})
                elif path == "/v1/store/launch":
                    data = self._json_body()
                    bundle_id = str(data.get("bundle_id") or state.manifest["bundle_id"])
                    info = state.installed_info(bundle_id)
                    if info is None:
                        self._json(409, {"ok": False, "error": "not_installed"})
                        return
                    try:
                        with zipfile.ZipFile(info["ipa"]) as archive:
                            main = archive.read(state.manifest["main_binary"])
                        if macho_slices(main):
                            self._json(409, {"ok": False, "error": "not_decrypted"})
                            return
                        marker = state.manifest["main_marker"].encode()
                        if marker not in main:
                            self._json(500, {"ok": False, "error": "launch_failed"})
                            return
                    except (OSError, KeyError, zipfile.BadZipFile, FairPlayError) as error:
                        self._json(500, {"ok": False, "error": "launch_failed", "detail": str(error)})
                        return
                    self._json(200, {
                        "ok": True,
                        "launched": True,
                        "bundle_id": bundle_id,
                        "pid": 4242,
                        "cryptid_clean": True,
                        "output": state.manifest["main_marker"],
                    })
                else:
                    self._json(404, {"ok": False, "error": "not_found", "path": path})
            except FairPlayError as error:
                self._json(400, {"ok": False, "error": "bad_request", "detail": str(error)})
            except Exception as error:  # keep the test server alive, return a value
                self._json(500, {"ok": False, "error": "internal", "detail": str(error)})

    return Handler


def start_server(state: LabState, host: str = "127.0.0.1", port: int = 0, quiet: bool = True):
    server = ThreadingHTTPServer((host, port), make_handler(state, quiet=quiet))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


# --------------------------------------------------------------------------- client


def _request(base: str, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
    request = urllib.request.Request(base + path, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read(), response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as error:
        return error.code, error.read(), error.headers.get("Content-Type", "")


def _json_request(base: str, method: str, path: str, payload: dict | None = None):
    body = json.dumps(payload or {}).encode() if method == "POST" else None
    status, data, _ = _request(base, method, path, body, {"Content-Type": "application/json"} if body else None)
    try:
        parsed = json.loads(data)
    except json.JSONDecodeError:
        parsed = {"raw": data.decode("utf-8", "replace")}
    return status, parsed


def selftest() -> int:
    passed = 0

    def check(name: str, condition: bool, detail: object = "") -> None:
        nonlocal passed
        if not condition:
            raise AssertionError(f"{name}: {detail}")
        passed += 1
        print(f"PASS {name}")

    with tempfile.TemporaryDirectory(prefix="fairplay-lab-") as temp:
        state = LabState(Path(temp))
        server, _thread = start_server(state, "127.0.0.1", 0, quiet=True)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        manifest = state.manifest
        try:
            status, body = _json_request(base, "GET", "/health")
            check("health", status == 200 and body.get("ok") is True, body)

            status, body = _json_request(base, "GET", "/v1/store/apps")
            check("store lists DemoApp", status == 200 and body["apps"][0]["bundle_id"] == BUNDLE_ID, body)

            status, body = _json_request(base, "POST", "/v1/store/install", {"bundle_id": BUNDLE_ID})
            check("install blocked before sign-in", status == 401 and body.get("error") == "not_signed_in", body)

            status, body = _json_request(base, "POST", "/v1/store/signin", {"email": "lab@example.invalid"})
            check("mock sign-in", status == 200 and body.get("signed_in") is True, body)

            status, body = _json_request(base, "POST", "/v1/store/install", {"bundle_id": BUNDLE_ID})
            check("install needs FairPlay credential", status == 409 and body.get("error") == "fairplay_unavailable", body)

            decoy = (state.fixture_dir / manifest["decoy_credential_file"]).read_bytes()
            status, data, _ = _request(base, "POST", "/v1/fairplay/import", decoy,
                                       {"Content-Type": "application/octet-stream"})
            check("import decoy credential", status == 200 and json.loads(data).get("credentials") == 1, data)

            status, body = _json_request(base, "POST", "/v1/store/install", {"bundle_id": BUNDLE_ID})
            check("decoy credential rejected", status == 422 and body.get("error") == "credential_no_match", body)

            status, body = _json_request(base, "POST", "/v1/fairplay/erase")
            check("erase credentials", status == 200 and body.get("erased") == 1, body)

            status, body = _json_request(base, "POST", "/v1/fairplay/enroll")
            check("mock machine-authorize enrollment", status == 200 and body.get("credentials") == 2, body)
            check(
                "enrollment key ids",
                body.get("key_ids") == sorted([manifest["decoy_key_id"], manifest["key_id"]]),
                body,
            )

            status, body = _json_request(base, "POST", "/v1/store/install", {"bundle_id": BUNDLE_ID})
            check("App Store install decrypts IPA", status == 200 and body.get("decrypted") is True, body)
            check("page count", body.get("pages") == manifest["expected_pages"], body)
            check("pre-encryption page hashes verified", body.get("verified", {}).get("pages_verified") is True, body)

            status, body = _json_request(base, "POST", "/v1/store/launch", {"bundle_id": BUNDLE_ID})
            check("launch reads plaintext marker", status == 200 and manifest["main_marker"] in body.get("output", ""), body)

            encrypted_ipa = (state.fixture_dir / manifest["ipa_file"]).read_bytes()
            status, data, _ = _request(base, "POST", "/v1/fairplay/decrypt", encrypted_ipa,
                                       {"Content-Type": "application/octet-stream"})
            check("raw /v1/fairplay/decrypt", status == 200 and data[:2] == b"PK", (status, data[:80]))
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                main = archive.read(manifest["main_binary"])
                framework = archive.read(manifest["framework_binary"])
            check("decrypted bytes cryptid=0 and plaintext",
                  not macho_slices(main) and not macho_slices(framework)
                  and manifest["main_marker"].encode() in main, main[0x4000:0x4040])

            keyring = json.loads((state.fixture_dir / manifest["keyring_file"]).read_text())
            real_key = next(entry for entry in keyring["keys"] if entry["id"] == manifest["key_id"])
            derived = model_key_to_credential(bytes.fromhex(real_key["key"]))
            check("keyring model_key -> credential", derived == (state.fixture_dir / manifest["credential_file"]).read_bytes())

            with tempfile.TemporaryDirectory(prefix="fairplay-real-") as real_temp:
                target = Path(real_temp) / "decrypted.ipa"
                report = decrypt_ipa(state.fixture_dir / manifest["ipa_file"], target, [derived])
                check("library decrypt_ipa", report.pages == manifest["expected_pages"], report.to_dict())

            status, body = _json_request(base, "GET", "/no/such/path")
            check("unknown path is 404", status == 404 and body.get("error") == "not_found", body)
        finally:
            server.shutdown()
            server.server_close()
    print(f"ALL PASS ({passed} checks)")
    return 0


def keyring_to_credentials(keyring_path: Path, out_dir: Path) -> int:
    doc = json.loads(keyring_path.read_text())
    keys = doc.get("keys")
    if not isinstance(keys, list) or not keys:
        raise FairPlayError("export has no keys[] entries")
    user = str(doc.get("user", "unknown"))
    out_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    for entry in keys:
        key_id = int(entry["id"])
        credential = model_key_to_credential(bytes.fromhex(str(entry["key"]).strip()))
        target = out_dir / f"credential_{user}_{key_id:08x}.bin"
        target.write_bytes(credential)
        os.chmod(target, 0o600)
        print(target)
        written += 1
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("selftest", help="run the full mock-store -> decrypt -> launch test")

    serve = sub.add_parser("serve", help="run the mock App Store + FairPlay daemon")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--state", type=Path, default=Path("lab-state"))
    serve.add_argument("--quiet", action="store_true")

    decrypt = sub.add_parser("decrypt", help="decrypt a real or fixture IPA with 16-byte credential(s)")
    decrypt.add_argument("ipa", type=Path)
    decrypt.add_argument("output", type=Path)
    decrypt.add_argument("--credential", type=Path, action="append", required=True)
    decrypt.add_argument("--force", action="store_true")

    inspect = sub.add_parser("inspect", help="list encrypted binaries in an IPA")
    inspect.add_argument("ipa", type=Path)

    convert = sub.add_parser("keyring-to-credentials", help="convert Appleseum DRM keyring JSON to credentials")
    convert.add_argument("keyring", type=Path)
    convert.add_argument("-o", "--out-dir", type=Path, default=Path("credentials"))

    args = parser.parse_args(argv)
    try:
        if args.command == "selftest":
            return selftest()
        if args.command == "serve":
            state = LabState(args.state)
            server = ThreadingHTTPServer((args.host, args.port), make_handler(state, quiet=args.quiet))
            base = f"http://{args.host}:{server.server_address[1]}"
            print(f"fairplay-labd listening on {base}")
            print("  fixture:", state.fixture_dir)
            print("  flow: POST /v1/store/signin -> POST /v1/fairplay/enroll -> POST /v1/store/install -> POST /v1/store/launch")
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                print("\nstopping")
            finally:
                server.server_close()
            return 0
        if args.command == "decrypt":
            credentials = [path.read_bytes() for path in args.credential]
            report = decrypt_ipa(args.ipa, args.output, credentials, overwrite=args.force)
            print(json.dumps(report.to_dict(), indent=2))
            return 0
        if args.command == "inspect":
            print(json.dumps(inspect_ipa(args.ipa), indent=2))
            return 0
        if args.command == "keyring-to-credentials":
            keyring_to_credentials(args.keyring, args.out_dir)
            return 0
    except (FairPlayError, OSError, zipfile.BadZipFile, AssertionError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
