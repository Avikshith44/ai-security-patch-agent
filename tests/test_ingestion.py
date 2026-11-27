"""Tests for repository ingestion, commit resolution, and path traversal defenses."""

import os
import zipfile
import pytest
from pathlib import Path
from guardian.core.errors import IngestionError
from guardian.core.models import RepositoryType
from guardian.ingestion.repository import RepositoryIngestion


def test_ingest_local_repository(temp_repo):
    ingestor = RepositoryIngestion()
    repo_info = ingestor.ingest_local(str(temp_repo))

    assert repo_info.source_type == RepositoryType.LOCAL
    assert Path(repo_info.local_path).resolve() == temp_repo.resolve()
    assert len(repo_info.head_commit_sha) == 40
    assert repo_info.name.startswith("guardian_test_repo_")


def test_ingest_zip_repository(temp_repo, tmp_path):
    zip_path = tmp_path / "test_repo.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        for f in temp_repo.rglob("*"):
            if f.is_file():
                z.write(f, arcname=f.relative_to(temp_repo))

    ingestor = RepositoryIngestion(base_workdir=str(tmp_path / "work"))
    repo_info = ingestor.ingest_zip(str(zip_path))

    assert repo_info.source_type == RepositoryType.ZIP
    assert Path(repo_info.local_path).exists()
    assert (Path(repo_info.local_path) / "requirements.txt").exists()


def test_zip_slip_prevention(tmp_path):
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as z:
        z.writestr("../../../evil.txt", "malicious payload")

    ingestor = RepositoryIngestion(base_workdir=str(tmp_path / "work"))
    with pytest.raises(IngestionError, match="Path traversal detected"):
        ingestor.ingest_zip(str(evil_zip))


def test_invalid_github_url():
    ingestor = RepositoryIngestion()
    with pytest.raises(IngestionError, match="Invalid or untrusted GitHub URL"):
        ingestor.ingest_github("https://malicious.site/repo.git;rm -rf /")
