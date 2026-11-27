"""Pytest test fixtures for Guardian."""

import shutil
import tempfile
from pathlib import Path
import pytest


@pytest.fixture
def temp_repo():
    """Creates a temporary clean git repository with dummy vulnerable dependencies and files."""
    temp_dir = tempfile.mkdtemp(prefix="guardian_test_repo_")
    repo_path = Path(temp_dir)

    # Write requirements.txt with known vulnerable packages
    req_file = repo_path / "requirements.txt"
    req_file.write_text("requests==2.19.0\npyyaml==5.1\npytest>=7.0.0\n", encoding="utf-8")

    # Write a python file importing the package
    src_file = repo_path / "app.py"
    src_file.write_text("import requests\nimport yaml\n\ndef run():\n    return 'ok'\n", encoding="utf-8")

    # Write a test file
    test_file = repo_path / "test_app.py"
    test_file.write_text("from app import run\n\ndef test_run():\n    assert run() == 'ok'\n", encoding="utf-8")

    # Write a GitHub Actions workflow with an unpinned action
    wf_dir = repo_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    wf_file = wf_dir / "ci.yml"
    wf_file.write_text(
        "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@main\n      - run: echo 'CI'\n",
        encoding="utf-8",
    )

    yield repo_path

    shutil.rmtree(temp_dir, ignore_errors=True)
