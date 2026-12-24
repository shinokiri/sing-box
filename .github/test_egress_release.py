import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

import egress_release as gate

LIB = b"app protection: unexpected outbound SaveAppEgressSelection"
DEX = b"sfa-hold-v2 sfa-check-v2 guard_api SFA-GUARD-2 snell_pins"


class ReleaseAssets(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.apk = self.root / "SFA-1.2-beta-arm64-v8a.apk"
        self.meta = dict(guard_api=2, version_name="1.2-beta", version_code=1000431,
                         min_sdk=36, unsigned_sha256="0"*64)
        self.fixture()

    def fixture(self, lib=LIB, dex=DEX):
        with ZipFile(self.apk, "w") as z:
            z.writestr("lib/arm64-v8a/libbox.so", lib)
            z.writestr("classes.dex", dex)
        self.meta["apk_sha256"] = gate.sha(self.apk)
        self.refresh()

    def refresh(self):
        (self.root/gate.NAME).write_text(json.dumps(self.meta))
        (self.root/"SHA256SUMS").write_text(gate.checksums(self.root, self.apk))

    def test_signed_artifacts(self):
        self.assertEqual(gate.check(self.root), (self.meta, self.apk))
        with self.assertRaises(ValueError):
            gate.check(self.root, signed=False)

    def test_missing_client_markers(self):
        for token in DEX.split():
            self.fixture(dex=DEX.replace(token, b""))
            with self.subTest(token=token), self.assertRaises(ValueError):
                gate.check(self.root)

    def test_missing_native_guard(self):
        self.fixture(lib=b"ordinary")
        with self.assertRaises(ValueError):
            gate.check(self.root)

    def test_changed_or_ambiguous_fields(self):
        original = self.meta.copy()
        for key, value in [("version_code", 0), ("version_code", True), ("version_code", 2**31),
                           ("version_name", "../bad"), ("guard_api", 1), ("guard_api", 2.0),
                           ("min_sdk", 35), ("apk_sha256", "0"*64), ("unsigned_sha256", "e"),
                           ("unsigned_sha256", self.meta["apk_sha256"])]:
            self.meta = dict(original, **{key: value})
            self.refresh()
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                gate.check(self.root)

    def test_no_other_assets(self):
        (self.root/"private.txt").write_text("fixture")
        with self.assertRaises(ValueError):
            gate.check(self.root)

    def test_changes_after_signing(self):
        self.apk.write_bytes(self.apk.read_bytes()+b"extra")
        with self.assertRaises(ValueError):
            gate.check(self.root)

    def test_symlink(self):
        self.apk.rename(self.root/"previous")
        self.apk.symlink_to(self.root/"previous")
        with self.assertRaises(ValueError):
            gate.check(self.root)

    def test_wrong_checksums(self):
        (self.root/"SHA256SUMS").write_text("")
        with self.assertRaises(ValueError):
            gate.check(self.root)
