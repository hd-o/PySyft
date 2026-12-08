"""A Nitro job may install dependencies only from its verified image."""

import json
import hashlib
import shutil
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml
from syft_job.client import JobClient
from syft_job.job_runner import SyftJobRunner
from syft_job.submission import InvalidSubmissionError

from syft_enclaves import nitro_jobs
from syft_enclaves.runner import EnclaveRunner


@pytest.fixture
def job(tmp_path, monkeypatch):
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    digests = {}
    for name in ("syft-0.10.3-py3-none-any.whl", "pyyaml-6.0.3-py3-none-any.whl"):
        data = name.encode()
        (wheels / name).write_bytes(data)
        digests[name] = hashlib.sha256(data).hexdigest()
    overrides = b"syft==0.10.3\n"
    (tmp_path / "workspace-versions.txt").write_bytes(overrides)
    (tmp_path / "wheel-hashes.json").write_text(
        json.dumps(
            {
                "wheels": digests,
                "workspace_versions_sha256": hashlib.sha256(overrides).hexdigest(),
            }
        )
    )
    shutil.copyfile(
        Path(__file__).parents[1] / "aws/wheelhouse.py", tmp_path / "wheelhouse.py"
    )
    monkeypatch.setattr(nitro_jobs, "DEPLOYMENT", tmp_path)
    run = tmp_path / "scratch" / "job"
    (run / "code").mkdir(parents=True)
    (run / "code" / "main.py").write_text("import yaml")
    return run


def write_job(run, dependencies, pyproject=None):
    metadata = {
        "type": "python",
        "entrypoint": "main.py",
        "dependencies": ["syft", *dependencies],
    }
    (run / "config.yaml").write_text(yaml.safe_dump(metadata))
    (run / "run.sh").write_text(
        JobClient.generate_python_run_script(
            "main.py", dependencies, pyproject is not None, "syft"
        )
    )
    if pyproject is not None:
        (run / "code" / "pyproject.toml").write_text(pyproject)


@pytest.mark.parametrize(
    "project",
    [
        None,
        '[project]\nname="analysis"\nversion="0.1"\ndependencies=["PyYAML>=6"]\n[dependency-groups]\ntest=[{include-group="yaml"}]\nyaml=["PyYAML"]',
    ],
)
def test_standard_job_uses_deployment_wheels(job, project):
    write_job(job, ["PyYAML>=6,<7"], project)
    nitro_jobs.validate_nitro_job(job)


@pytest.mark.parametrize(
    "dependency",
    ["PyYAML @ file:///tmp/local.whl", "PyYAML==1", "undeployed", "./vendor/foo.whl"],
)
def test_rejects_dependencies_outside_measured_wheels(job, dependency):
    write_job(job, [dependency])
    with pytest.raises(InvalidSubmissionError):
        nitro_jobs.validate_nitro_job(job)


@pytest.mark.parametrize(
    "filename,contents,pyproject",
    [
        ("uv.lock", '[[package]]\nsource={path="vendor/file.whl"}', True),
        ("uv.toml", 'find-links=["vendor"]', False),
        (
            "pyproject.toml",
            '[project]\ndependencies=["PyYAML @ file:///tmp/local.whl"]',
            True,
        ),
        (
            "pyproject.toml",
            '[project]\n[tool.uv.sources]\nPyYAML={path="vendor/file.whl"}',
            True,
        ),
        ("pyproject.toml", '[project]\n[build-system]\nbackend-path=["local"]', True),
    ],
)
def test_rejects_job_controlled_install_sources(job, filename, contents, pyproject):
    write_job(job, [], '[project]\nname="analysis"\nversion="1"' if pyproject else None)
    (job / "code" / filename).write_text(contents)
    with pytest.raises(InvalidSubmissionError):
        nitro_jobs.validate_nitro_job(job)


@pytest.mark.parametrize("tampered", ["launcher", "wheel", "overrides"])
def test_verified_copy_refuses_modified_installer_before_execution(
    job, monkeypatch, tampered
):
    write_job(job, ["PyYAML"])
    if tampered == "launcher":
        with (job / "run.sh").open("a") as script:
            script.write("echo unexpected launcher")
    elif tampered == "wheel":
        next((nitro_jobs.DEPLOYMENT / "wheels").iterdir()).write_bytes(
            b"changed after boot"
        )
    else:
        (nitro_jobs.DEPLOYMENT / "workspace-versions.txt").write_text(
            "PyYAML @ file:///tmp/unverified.whl\n"
        )
    client = Mock()
    service = EnclaveRunner(client, attestation_provider="nitro")
    for phase in ("_on_initializing", "_on_attesting", "_on_peering"):
        monkeypatch.setattr(service, phase, Mock())
    service.init()
    worker = client._rds.job_runner
    worker._approved_run_dir.return_value = job
    assert SyftJobRunner._execute_job_and_policies(worker, "test", timeout=1) is False
    worker._fail_job.assert_called_once()
    worker._run_approved_job.assert_not_called()
