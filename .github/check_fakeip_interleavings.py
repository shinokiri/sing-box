"""Repeat the FakeIP commit-order regressions against real database transactions."""
import argparse
from pathlib import Path
import subprocess

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--race", action="store_true")
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--run", default="^TestFakeIPInterleaving")
    args = parser.parse_args()
    if args.count < 1:
        parser.error("--count must be positive")
    command = ["go", "test", "-v", f"-count={args.count}", "-timeout=120s", "-run", args.run]
    if args.race:
        command.append("-race")
    return subprocess.run([*command, "./experimental/cachefile"], cwd=Path(__file__).resolve().parents[1]).returncode

if __name__ == "__main__":
    raise SystemExit(main())
