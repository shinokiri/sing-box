import hashlib
import re
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import egress_release as release
import sign_android as signing
import verify_android_apk as android


BADGE = "package: name='io.nekohasekai.sfa' versionCode='1000001' versionName='v1'\nminSdkVersion:'36'\n"
MANIFEST = "android:extractNativeLibs(0x1234)=false\nio.nekohasekai.sfa.bg.VPNService\n"
MANIFEST += 'E: application (line=38)\n  E: meta-data (line=43)\n    A: android:name(0x1)="io.nekohasekai.sfa.APP_EGRESS_API"\n    A: android:value(0x2)="SFA-GUARD-2"\n'
CERT = ("Verified using v2 scheme (APK Signature Scheme v2): true\nNumber of signers: 1\n"
        "V2 Signer: certificate SHA-256 digest: " + signing.CERTIFICATE + "\n")


class SignAndroid(unittest.TestCase):
    def test_build_jobs_have_no_signing_material(self):
        text = Path(__file__).with_name("workflows").joinpath("build.yml").read_text()
        earlier, trusted = text.split("\n  release:")
        self.assertNotIn("secrets.", earlier)
        self.assertNotIn("release.keystore", earlier)
        self.assertNotIn("environment: egress-release", trusted)
        self.assertEqual(sorted(set(re.findall(r"secrets\.([A-Z0-9_]+)", trusted))), ["KEYSTORE_BASE64", "LOCAL_PROPERTIES"])
        self.assertLess(trusted.index("egress_handoff.py import"), trusted.index("sign_android.py"))
        self.assertLess(trusted.index("sign_android.py"), trusted.index("udpflow_testing_release.py publish"))
        self.assertNotIn("./gradlew", trusted)
        self.assertIn("signingConfig = null", Path(__file__).with_name("android-arm64.init.gradle").read_text())

    def test_pr_checks_sources_and_only_the_build_job_assembles(self):
        text = Path(__file__).with_name("workflows").joinpath("build.yml").read_text()
        review, rest = text.split("\n  review:", 1)[1].split("\n  build:", 1)
        build, release_job = rest.split("\n  release:", 1)
        self.assertIn("if: github.event_name == 'pull_request'", review)
        self.assertIn("github.event_name == 'push' && needs.plan.outputs.build == 'false'", review)
        self.assertIn("udpflow_testing_release.py prepare", review)
        self.assertIn("./common/appegress", review)
        self.assertIn("if: github.event_name != 'pull_request' && needs.plan.outputs.build == 'true'", build)
        for command in ("go tool sing-ffi build", ":app:assembleOtherRelease"):
            self.assertEqual(text.count(command), 1)
            self.assertIn(command, build)
        self.assertIn("needs: [plan, build]", release_job)
        self.assertIn("github.ref == 'refs/heads/udpflow-testing'", release_job)
        self.assertIn("needs.plan.outputs.publish == 'true'", release_job)
        self.assertIn("name: unsigned-android-arm64", build)
        self.assertIn("name: unsigned-android-arm64", release_job)

    def test_identity_is_exact(self):
        signing.checked_certificate(CERT)
        signing.checked_certificate(CERT.replace("V2 Signer:", "Signer #1"))
        for text in (CERT.replace("true", "false"), CERT.replace("signers: 1", "signers: 10"),
                     CERT+CERT, CERT.replace(signing.CERTIFICATE, "0"*64)):
            with self.subTest(case=text), self.assertRaises(ValueError):
                signing.checked_certificate(text)

    def test_manifest_is_checked_after_build(self):
        android.check_manifest(BADGE, MANIFEST, 1000001, "v1")
        android.check_manifest(BADGE.replace("minSdk", "sdk"), MANIFEST, 1000001, "v1")
        for token in (".sfa", "v1", "1000001", "'36'"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                android.check_manifest(BADGE.replace(token, "other"), MANIFEST, 1000001, "v1")
        for token in ("testOnly='-1'", "application-debuggable"):
            with self.assertRaises(ValueError):
                android.check_manifest(BADGE+token, MANIFEST, 1000001, "v1")
        with self.assertRaises(ValueError):
            android.check_manifest(BADGE.replace("package:", "package: split='other'"), MANIFEST, 1000001, "v1")
        for manifest in (MANIFEST.replace("SFA-GUARD-2", "SFA-GUARD-3"), MANIFEST.replace('"SFA-GUARD-2"', "2"), MANIFEST.replace("APP_EGRESS_API", "BAD"),
                         MANIFEST.replace("E: application", "E: activity"), MANIFEST + MANIFEST,
                         MANIFEST.replace("false", "true"), MANIFEST.replace("VPNService", "other"),
                         MANIFEST+"android:sharedUserId", MANIFEST+"android:debuggable(0xabc)=true"):
            with self.assertRaises(ValueError):
                android.check_manifest(BADGE, manifest, 1000001, "v1")

    def setUp(self):
        context = tempfile.TemporaryDirectory()
        self.addCleanup(context.cleanup)
        self.root = Path(context.name)
        self.apk = self.root / "SFA-1.0-arm64-v8a.apk"
        with ZipFile(self.apk, "w") as archive:
            archive.writestr("lib/arm64-v8a/libbox.so", b"app protection: unexpected outbound SaveAppEgressSelection")
            archive.writestr("classes.dex", b"sfa-hold-v2 guard_api sfa-check-v2 snell_pins SFA-GUARD-2")
        self.header = {"version_code": 1000001, "version_name": "1.0", "guard_api": 2, "min_sdk": 36,
                       "native_libraries": {}, "apk_sha256": release.sha(self.apk)}
        self.meta = self.root / release.NAME
        self.meta.write_text(json.dumps(self.header))
        self.sums = self.root / "SHA256SUMS"
        self.sums.write_text("".join(f"{release.sha(p)}  {p.name}\n" for p in sorted((self.apk, self.meta))))

    def test_only_the_expected_unsigned_files(self):
        self.assertEqual(signing.check_unsigned(self.root)[1], self.apk)
        stray = self.root / "unknown"
        stray.write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            signing.check_unsigned(self.root)
        stray.unlink()
        self.sums.write_text(self.sums.read_text().replace("SFA", "other"))
        with self.assertRaises(ValueError):
            signing.check_unsigned(self.root)

    def test_changed_binary_rejected_before_signing(self):
        self.apk.write_bytes(self.apk.read_bytes()+b"new bytes")
        with patch.object(signing, "sign") as signer, self.assertRaises(ValueError):
            signing.sign_delivery(self.root, Path("."), "", "")
        signer.assert_not_called()

    def test_signed_digest_is_distinct_and_has_no_approval(self):
        def simulate_sign(source, out, *args):
            out.write_bytes(source.read_bytes()+b"signing fixture")
        with patch.object(android, "check_layout", return_value={}) as layout, patch.object(signing, "sign", simulate_sign):
            signing.sign_delivery(self.root, Path("."), "", "")
        self.assertEqual(layout.call_count, 2)
        result = json.loads(self.meta.read_bytes())
        self.assertEqual(result["unsigned_sha256"], self.header["apk_sha256"])
        self.assertEqual(result["apk_sha256"], hashlib.sha256(self.apk.read_bytes()).hexdigest())
        self.assertNotEqual(result["unsigned_sha256"], result["apk_sha256"])
        self.assertNotIn("egress_receipt", result)
        with self.assertRaises(ValueError):
            signing.check_unsigned(self.root)

    def test_invalid_credentials_are_not_forwarded(self):
        for settings in [("", ""), ("AA==", ""), ("!", "AA==")]:
            with patch.object(signing.subprocess, "run") as runner, self.assertRaises(ValueError):
                signing.sign(self.apk, self.root/"output.apk", Path("unused"), *settings)
            runner.assert_not_called()
