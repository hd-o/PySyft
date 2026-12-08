"""Build the Nitro image's wheel set and check it before the guest starts."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def wheel_hashes(wheel_dir: Path) -> dict[str, str]:
    """Hash every wheel that the offline installer can select."""
    hashes = {}
    for wheel in sorted(wheel_dir.iterdir()):
        if wheel.is_symlink() or not wheel.is_file() or wheel.suffix != ".whl":
            raise ValueError(f"Unexpected file in wheel directory: {wheel.name}")
        with wheel.open("rb") as stream:
            hashes[wheel.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if not hashes:
        raise ValueError("Empty deployment wheel set")
    return hashes


def verify_wheels(deployment: Path) -> None:
    """Require the measured wheel set and the exact uv dependency overrides."""
    expected = json.loads((deployment / "wheel-hashes.json").read_bytes())
    if installer_manifest(deployment) != expected:
        raise ValueError(
            "Deployment wheels or dependency overrides differ from the image manifest"
        )


def installer_manifest(deployment: Path) -> dict:
    """Hash each input that selects the packages installed by a Nitro job."""
    overrides = deployment / "workspace-versions.txt"
    if overrides.is_symlink() or not overrides.is_file():
        raise ValueError("Missing or invalid workspace dependency overrides")
    return {
        "wheels": wheel_hashes(deployment / "wheels"),
        "workspace_versions_sha256": hashlib.sha256(overrides.read_bytes()).hexdigest(),
    }


def download_locked_wheels(requirements: Path, wheel_dir: Path) -> None:
    """Allow only wheels whose package version and hash match the exported lock."""
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "download",
            "--require-hashes",
            "--no-deps",
            "--only-binary=:all:",
            "-r",
            requirements,
            "-d",
            wheel_dir,
        ],
        check=True,
    )


def build_workspace_wheel(source: str, wheel_dir: Path) -> str:
    """Build one local package offline and return its exact version specifier."""
    with tempfile.TemporaryDirectory() as build_dir:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--no-deps",
                "--no-index",
                "--no-build-isolation",
                "--wheel-dir",
                build_dir,
                source,
            ],
            check=True,
        )
        (wheel,) = Path(build_dir).glob("*.whl")
        name, version, *_ = wheel.name.split("-")
        shutil.move(wheel, wheel_dir / wheel.name)
        return f"{name}=={version}"


def build_wheels(deployment: Path, requirements: Path) -> None:
    """Publish a complete, measured set of wheels into a new image directory."""
    export = requirements.read_text().splitlines()
    sources = [line[3:] for line in export if line.startswith("-e ")]
    deployment.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=deployment.parent) as build_dir:
        staging = Path(build_dir)
        wheel_dir = staging / "wheels"
        wheel_dir.mkdir()
        registry_requirements = staging / "requirements.txt"
        registry_requirements.write_text(
            "\n".join(line for line in export if not line.startswith("-e "))
        )
        download_locked_wheels(registry_requirements, wheel_dir)
        # Match uv's workspace selection when reading the release pins from
        # locally built wheel metadata in the isolated job environment.
        versions = [build_workspace_wheel(source, wheel_dir) for source in sources]
        (staging / "workspace-versions.txt").write_text("\n".join(versions) + "\n")
        (staging / "wheel-hashes.json").write_text(
            json.dumps(installer_manifest(staging), indent=2) + "\n"
        )
        staging.rename(deployment)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "verify"])
    parser.add_argument("deployment", type=Path)
    parser.add_argument("--requirements", type=Path)
    args = parser.parse_args()
    if args.action == "build":
        if args.requirements is None:
            parser.error("build requires the exported lockfile in --requirements")
        build_wheels(args.deployment, args.requirements)
    else:
        verify_wheels(args.deployment)
