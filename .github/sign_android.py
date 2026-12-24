"""Sign a verified, unsigned artifact on a clean runner using the existing Android identity."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import egress_release as release
import verify_android_apk as android

CERTIFICATE = "3baaae44722a70be3df426095e97ac4baa42e84e1aeb9f4567c9392234ad5ae0"
JAVA = ["java", "-XX:TieredStopAtLevel=1", "-XX:ActiveProcessorCount=2", "-Xmx192m"]


def checked_certificate(log):
    signers = re.findall(r"^(?:V2 Signer:|Signer #\d+) certificate SHA-256 digest: ([0-9a-f]{64})$", log, re.M)
    if (signers != [CERTIFICATE] or "Number of signers: 1" not in log.splitlines()
            or "Verified using v2 scheme (APK Signature Scheme v2): true" not in log.splitlines()):
        raise ValueError("The APK must use the existing Android signing identity")


def sign(input_apk, output_apk, signer, store, properties):
    if output_apk.exists() or output_apk.is_symlink() or input_apk.is_symlink():
        raise ValueError("Unexpected signing paths")
    try:
        credentials = [base64.b64encode(base64.b64decode("".join(value.split()), validate=True))
                       for value in (store, properties)]
        if not all(credentials):
            raise ValueError()
    except ValueError as error:
        raise ValueError("Missing or invalid signing settings") from error
    with tempfile.TemporaryDirectory(dir=output_apk.parent) as d:
        source = Path(__file__).with_name("SignRelease.java").resolve()
        result = subprocess.run(
            [*JAVA, "-Djava.io.tmpdir="+str(Path(d).resolve()), source, signer.resolve(), input_apk.resolve(),
             output_apk.resolve(), Path(d).resolve()],
            input=b"\n".join(credentials)+b"\n", capture_output=True, timeout=180,
        )
        if result.returncode != 0:
            raise ValueError("Android signing did not complete")
    log = subprocess.check_output([*JAVA, "-jar", signer, "verify", "--verbose", "--print-certs", output_apk],
                                  text=True, timeout=120)
    checked_certificate(log)


def check_unsigned(folder):
    return release.check(folder, signed=False)


def sign_delivery(folder, tools, store, properties):
    meta, apk = check_unsigned(folder)
    version = meta["version_name"]
    code = meta["version_code"]
    # This verification runs from the trusted revision. Do not rely on the
    # build job to identify an APK or to select its signing certificate.
    native = android.check_layout(apk, tools, code, version)
    if native != meta["native_libraries"]:
        raise ValueError("Native library records do not match")
    with tempfile.TemporaryDirectory(dir=folder.parent) as temp:
        target = Path(temp)/apk.name
        sign(apk, target, tools/"lib/apksigner.jar", store, properties)
        if android.check_layout(target, tools, code, version) != native:
            raise ValueError("Native libraries changed during signing")
        meta["unsigned_sha256"] = meta["apk_sha256"]
        meta["apk_sha256"] = release.sha(target)
        target.replace(apk)
    (folder/release.NAME).write_text(json.dumps(meta, indent=2)+"\n")
    (folder/"SHA256SUMS").write_text(release.checksums(folder, apk))
    release.check(folder)


if __name__ == "__main__":
    os.umask(0o077)
    store = os.environ.pop("KEYSTORE_BASE64", "")
    properties = os.environ.pop("LOCAL_PROPERTIES", "")
    sign_delivery(Path("dist/android"), android.build_tools(), store, properties)
    print("Signed Android package and release checksums verified.")
