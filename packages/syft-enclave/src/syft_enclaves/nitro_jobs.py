"""Validate Python installer inputs in the guest's exact approved run copy."""

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version
from syft_job.client import JobClient
from syft_job.submission import InvalidSubmissionError

DEPLOYMENT = Path("/opt/syft")
# These files select installer sources or build executable project metadata.
INSTALLER_CONFIG = ("uv.toml", "uv.lock", "setup.py", "setup.cfg")


def _require_wheel(spec: str, versions: dict[str, Version]) -> None:
    requirement = Requirement(spec)
    version = versions.get(canonicalize_name(requirement.name))
    if requirement.url or version is None or version not in requirement.specifier:
        raise InvalidSubmissionError(
            "Nitro dependencies must resolve to wheels in the measured image"
        )


def _validate_project(code: Path, versions: dict[str, Version]) -> None:
    if any((code / name).exists() for name in INSTALLER_CONFIG):
        raise InvalidSubmissionError("Nitro uses the deployment lock and wheel sources")
    pyproject = code / "pyproject.toml"
    if not pyproject.exists():
        return
    project_file = tomllib.loads(pyproject.read_text())
    project = project_file["project"]
    if (
        "uv" in project_file.get("tool", {})
        or "build-system" in project_file
        or project.get("dynamic")
    ):
        raise InvalidSubmissionError(
            "Nitro requires static project dependencies without installer overrides"
        )
    for spec in project.get("dependencies", []):
        _require_wheel(spec, versions)
    groups = [
        *project.get("optional-dependencies", {}).values(),
        *project_file.get("dependency-groups", {}).values(),
    ]
    for dependencies in groups:
        for spec in dependencies:
            if isinstance(spec, dict) and set(spec) == {"include-group"}:
                continue
            _require_wheel(spec, versions)


def _validate_launcher(run_dir: Path, versions: dict[str, Version]) -> None:
    metadata = yaml.safe_load((run_dir / "config.yaml").read_bytes())
    deps = metadata["dependencies"]
    if metadata["type"] != "python" or not isinstance(deps, list) or not deps:
        raise InvalidSubmissionError(
            "Nitro supports ordinary PySyft Python submissions"
        )
    code = run_dir / "code"
    for spec in deps:
        # The generated launcher places each spec in shell double quotes.
        if not isinstance(spec, str) or any(char in spec for char in '"$`\\\n\r'):
            raise InvalidSubmissionError("Unsupported characters in a Nitro dependency")
        _require_wheel(spec, versions)
        if (code / spec).exists():
            raise InvalidSubmissionError("A Nitro dependency names a local job file")
    if canonicalize_name(Requirement(deps[0]).name) != "syft":
        raise InvalidSubmissionError("Nitro jobs must use the deployment's Syft wheel")
    entrypoint = metadata["entrypoint"]
    if (
        not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*\.py", entrypoint)
        or ".." in Path(entrypoint).parts
    ):
        raise InvalidSubmissionError(
            "Nitro requires a Python entrypoint inside the job"
        )
    if not (code / entrypoint).is_file():
        raise InvalidSubmissionError("The approved Python entrypoint is missing")
    launcher = JobClient.generate_python_run_script(
        entrypoint, deps[1:], (code / "pyproject.toml").exists(), deps[0]
    )
    if (run_dir / "run.sh").read_bytes() != launcher.encode():
        raise InvalidSubmissionError(
            "Nitro requires the standard PySyft Python launcher"
        )
    _validate_project(code, versions)


def validate_nitro_job(run_dir: Path) -> None:
    """Fail before executing the approved job if it could install an unmeasured wheel."""
    verified = subprocess.run(
        [
            sys.executable,
            "-I",
            str(DEPLOYMENT / "wheelhouse.py"),
            "verify",
            str(DEPLOYMENT),
        ],
        cwd=DEPLOYMENT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if verified.returncode:
        raise InvalidSubmissionError("Nitro deployment wheel verification failed")
    versions = {}
    manifest = json.loads((DEPLOYMENT / "wheel-hashes.json").read_bytes())
    for wheel in manifest["wheels"]:
        name, version, _, _ = parse_wheel_filename(wheel)
        versions[name] = version
    try:
        _validate_launcher(run_dir, versions)
    except InvalidSubmissionError:
        raise
    except (
        KeyError,
        TypeError,
        AttributeError,
        ValueError,
        OSError,
        yaml.YAMLError,
    ) as error:
        raise InvalidSubmissionError(
            "Invalid Python dependency configuration for Nitro"
        ) from error
