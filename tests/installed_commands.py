"""Check the actual installed entry points in wheel and installer CI jobs."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib


def check(directory):
    metadata = Path(__file__).resolve().parents[1] / "pyproject.toml"
    commands = tomllib.loads(metadata.read_text(encoding="utf8"))["project"]["scripts"]
    suffix = ".exe" if os.name == "nt" else ""
    for name in commands:
        subprocess.run([directory / (name + suffix), "--help"], check=True, timeout=20,
                       stdout=subprocess.DEVNULL)
    process = subprocess.run([directory / ("gatedagent-test-proposer" + suffix), "--json"],
                             input='{"scenario":"permission_review"}\n', capture_output=True,
                             text=True, timeout=20, check=True)
    receipt = json.loads(process.stdout)
    assert receipt["ok"] and receipt["test_only"] and receipt["executable"] is False
    assert receipt["state"] == "SIMULATED" and receipt["role"] == "test_proposer"


if __name__ == "__main__":
    check(Path(sys.argv[1]))
