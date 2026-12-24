"""Shared checks for the ARM64 release files, with Android as the only signing authority."""
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

NAME = "SFA-version-metadata.json"
SIZE = 256 * 1024 * 1024
API = 2


def sha(path):
    with path.open("rb") as inp:
        return hashlib.file_digest(inp, "sha256").hexdigest()


def inspect_guard(archive):
    """Check compiled client and library features in addition to the signed manifest."""
    entries = archive.namelist()
    if len(entries) != len(set(entries)):
        raise ValueError("Duplicated APK element")
    libs = [n for n in entries if n.endswith("/libbox.so")]
    if libs != ["lib/arm64-v8a/libbox.so"]:
        raise ValueError("Incorrect guarded library layout")
    lib = archive.read(libs[0])
    if b"app protection: unexpected outbound" not in lib or b"SaveAppEgressSelection" not in lib:
        raise ValueError("Missing native route validation")
    expected = {b"sfa-hold-v2", b"sfa-check-v2", b"SFA-GUARD-2", b"guard_api", b"snell_pins"}
    for name in entries:
        if re.fullmatch(r"classes(?:[0-9]+)?\.dex", name):
            data = archive.read(name)
            expected = {marker for marker in expected if marker not in data}
    if expected:
        raise ValueError("Missing app protection editor or service checks")


def checksums(folder, apk):
    return "".join(f"{sha(folder/n)}  {n}\n" for n in sorted([apk.name, NAME]))


def check(folder, *, signed=True):
    if any(p.is_symlink() or not p.is_file() for p in folder.iterdir()):
        raise ValueError("Unexpected release input")
    meta = json.loads((folder / NAME).read_bytes())
    version, code, digest = meta["version_name"], meta["version_code"], meta["apk_sha256"]
    if type(code) is not int or not 0 < code < 2**31:
        raise ValueError("Invalid release code")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9][0-9A-Za-z_.+-]{0,126}", version):
        raise ValueError("Invalid release name")
    if type(meta.get("guard_api")) is not int or meta["guard_api"] != API or meta.get("min_sdk") != 36:
        raise ValueError("Incompatible protection API or SDK")
    if signed:
        before = meta.get("unsigned_sha256")
        if not isinstance(before, str) or not re.fullmatch("[0-9a-f]{64}", before) or before == digest:
            raise ValueError("Missing pre-signing record")
    elif "unsigned_sha256" in meta:
        raise ValueError("Expected an unsigned APK")
    apk = folder / f"SFA-{version}-arm64-v8a.apk"
    if {p.name for p in folder.iterdir()} != {NAME, apk.name, "SHA256SUMS"}:
        raise ValueError("Unexpected artifacts in the release directory")
    if not 0 < apk.stat().st_size <= SIZE or sha(apk) != digest:
        raise ValueError("APK content mismatch")
    if (folder/"SHA256SUMS").read_text() != checksums(folder, apk):
        raise ValueError("Wrong checksums")
    with ZipFile(apk) as archive:
        inspect_guard(archive)
    return meta, apk


if __name__ == "__main__":
    check(Path("dist/android"))
    print("Release assets verified.")
