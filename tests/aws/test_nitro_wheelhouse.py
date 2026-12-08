import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

WHEELHOUSE = (
    Path(__file__).resolve().parents[2] / "packages/syft-enclave/aws/wheelhouse.py"
)


@pytest.mark.parametrize("change", ["modified", "missing", "extra", "overrides"])
def test_guest_rejects_changed_wheel_set(tmp_path, change):
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    wheel = wheels / "example-1-py3-none-any.whl"
    wheel.write_bytes(b"original content")
    overrides = tmp_path / "workspace-versions.txt"
    overrides.write_bytes(b"example==1\n")
    (tmp_path / "wheel-hashes.json").write_text(
        json.dumps(
            {
                "wheels": {wheel.name: hashlib.sha256(wheel.read_bytes()).hexdigest()},
                "workspace_versions_sha256": hashlib.sha256(
                    overrides.read_bytes()
                ).hexdigest(),
            }
        )
    )
    verify = [sys.executable, "-I", WHEELHOUSE, "verify", tmp_path]
    subprocess.run(verify, check=True)
    if change == "modified":
        wheel.write_bytes(b"replacement content")
    elif change == "missing":
        wheel.unlink()
    elif change == "extra":
        (wheels / "additional-1-py3-none-any.whl").write_bytes(b"extra content")
    else:
        overrides.write_text("example @ file:///tmp/unverified.whl\n")
    assert subprocess.run(verify, capture_output=True).returncode != 0
