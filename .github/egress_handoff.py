"""Transfer the tested merge to a clean release runner without checking out its tree."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from egress_release import sha
from udpflow_release import CLIENT, git
from udpflow_testing_sync import validate_source

TAG = re.compile(r"v[A-Za-z0-9_.+-]{1,104}")
SHA = re.compile("[0-9a-f]{40}")


def validate(state, base, source):
    if any(not SHA.fullmatch(state.get(k, "")) for k in ("base", "commit")):
        raise ValueError("Invalid build reference")
    if state["base"] != base or any(state.get(key) != v for key, v in source.items()):
        raise ValueError("Tested source does not match release plan")
    if not TAG.fullmatch(state["tag"]) or state["tag"] != "v" + state["version"] or state["version"] != validate_source(source):
        raise ValueError("Release tag changed")
    if set(state) != set(source) | {"commit", "base", "tag", "version"}:
        raise ValueError("Unrecognized release state")


def handoff(export, folder, path, source, base):
    folder.mkdir(exist_ok=True)
    saved = folder / "udpflow-source.json"
    bundle = folder / "snapshot.bundle"
    state = json.loads((path if export else saved).read_bytes())
    validate(state, base, source)
    target = state["commit"]
    if export:
        if git("rev-parse", "HEAD") != target:
            raise ValueError("Not exporting the reviewed tree")
        shutil.copyfile(path, saved)
        if target != base:
            git("bundle", "create", str(bundle), "HEAD", "^" + base)
        return

    if git("rev-parse", "HEAD") != base:
        raise ValueError("Checkout must remain on the trusted workflow revision")
    if target != base:
        if not bundle.is_file() or bundle.is_symlink():
            raise ValueError("Missing merge bundle")
        git("bundle", "verify", str(bundle))
        git("fetch", "--no-tags", str(bundle.resolve()), "HEAD")
        if git("rev-parse", "FETCH_HEAD") != target or git("show", "-s", "--format=%P", target).split() != [base, source["upstream_commit"]]:
            raise ValueError("Unexpected merge parents")
        if git("diff", "--name-only", base, target, "--", ".github"):
            raise ValueError("An upstream update must not modify the release procedure")
    if json.loads(git("show", target + ":release/udpflow.json")) != source:
        raise ValueError("The reviewed revision contains a different pin")
    metadata = json.loads(Path("dist/android/SFA-version-metadata.json").read_bytes())
    if git("rev-parse", f"{target}:{CLIENT}") != source["android_client_commit"]:
        raise ValueError("Android client differs from the release plan")
    expected = {
        **source,
        "core_commit": target,
        "version_name": state["version"],
        "version_code": 1000000 + int(os.environ["GITHUB_RUN_NUMBER"]),
        "android_patch_sha256": sha(Path(".github/android-udpflow.patch")),
    }
    if any(metadata.get(key) != value for key, value in expected.items()):
        raise ValueError("APK does not match the tested sources or workflow run")
    shutil.copyfile(saved, path)


if __name__ == "__main__":
    if sys.argv[1:] not in (["export"], ["import"]):
        raise SystemExit("Choose export or import")
    handoff(sys.argv[1] == "export", Path("dist/handoff"), Path(os.environ["RUNNER_TEMP"]) / "udpflow-source.json",
            json.loads(os.environ["TESTING_SOURCE"]), os.environ["GITHUB_SHA"])
