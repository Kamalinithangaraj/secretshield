
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from secretshield import api, storage


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    database = tmp_path / "test_verification.db"
    monkeypatch.setattr(storage, "DATABASE_PATH", database)
    storage.initialize_database()
    return database


def make_finding(fingerprint="dummy-fingerprint"):
    return SimpleNamespace(
        file="config.py",
        line=5,
        secret_type="generic_password_assignment",
        risk="HIGH",
        confidence="high",
        masked_value="Du************45",
        message="Potential password detected",
        fingerprint=fingerprint,
    )


def make_request(username="owner", user_id=101):
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/findings/1/verify",
        "headers": [],
        "session": {
            "github_user_id": user_id,
            "github_username": username,
        },
    }
    return Request(scope)


def create_original_finding(fingerprint="dummy-fingerprint"):
    storage.save_findings(
        "owner/repo", 101, [make_finding(fingerprint)]
    )
    return storage.get_findings(101)[0]["id"]


def test_verification_marks_finding_fixed_when_secret_is_absent(
    test_db, monkeypatch
):
    finding_id = create_original_finding()

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: ([], []),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "fixed"
    assert result["verification_status"] == "verified"
    assert storage.get_findings(101)[0]["status"] == "fixed"


def test_verification_keeps_finding_open_when_secret_remains(
    test_db, monkeypatch
):
    finding_id = create_original_finding()

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: (
            [make_finding()],
            [],
        ),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "open"
    assert result["verification_status"] == "still_detected"
    assert storage.get_findings(101)[0]["status"] == "open"


def test_incomplete_scan_never_marks_finding_fixed(
    test_db, monkeypatch
):
    finding_id = create_original_finding()

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: (
            [],
            ["Some files could not be scanned."],
        ),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "open"
    assert result["verification_status"] == "inconclusive"
    assert storage.get_findings(101)[0]["status"] == "open"


def test_scan_error_never_marks_finding_fixed(
    test_db, monkeypatch
):
    finding_id = create_original_finding()

    scan_error = SimpleNamespace(
        secret_type="scan_error",
        fingerprint=None,
        file="config.py",
        line=0,
        risk="LOW",
        masked_value="[content hidden]",
        message="Could not scan file",
    )

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: ([scan_error], []),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "open"
    assert result["verification_status"] == "inconclusive"


def test_missing_fingerprint_requires_manual_review_when_secret_is_absent(
    test_db, monkeypatch
):
    finding_id = create_original_finding(fingerprint=None)

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: ([], []),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "open"
    assert result["verification_status"] == "manual_review_required"
    assert storage.get_findings(101)[0]["status"] == "open"


def test_missing_fingerprint_stays_open_when_same_type_remains(
    test_db, monkeypatch
):
    finding_id = create_original_finding(fingerprint=None)

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: ([make_finding()], []),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "open"
    assert result["verification_status"] == "still_detected"
    assert storage.get_findings(101)[0]["status"] == "open"


def test_repository_owner_must_match_github_session(
    test_db, monkeypatch
):
    storage.save_findings(
        "another-owner/repo", 101, [make_finding()]
    )
    finding_id = storage.get_findings(101)[0]["id"]

    with pytest.raises(HTTPException) as error:
        api.verify_finding(finding_id, make_request())

    assert error.value.status_code == 403


def test_manual_fixed_status_is_allowed(test_db):
    finding_id = create_original_finding()

    result = api.change_finding_status(
        finding_id,
        api.StatusUpdate(status="fixed"),
        make_request(),
    )

    finding = storage.get_findings(101)[0]

    assert result["status"] == "fixed"
    assert finding["status"] == "fixed"
    assert finding["verification_status"] == "manual"
    assert finding["verified_at"] is None
    assert "not independently verified" in finding["verification_message"]

def test_other_github_user_cannot_verify_finding(
    test_db, monkeypatch
):
    finding_id = create_original_finding()

    def unexpected_scan(username, repository):
        pytest.fail("Another user must not be allowed to scan this finding")

    monkeypatch.setattr(
        api, "scan_github_repository", unexpected_scan
    )

    with pytest.raises(HTTPException) as error:
        api.verify_finding(
            finding_id,
            make_request(username="other-user", user_id=202),
        )

    assert error.value.status_code == 404
    assert storage.get_findings(101)[0]["status"] == "open"
    assert storage.get_findings(202) == []

@pytest.mark.parametrize(
    ("secret_type", "file_name"),
    [
        ("sensitive_file", ".env"),
        ("private_key", "deploy/id_rsa"),
    ],
)
def test_fingerprintless_sensitive_findings_can_be_verified_fixed(
    test_db, monkeypatch, secret_type, file_name
):
    finding = SimpleNamespace(
        file=file_name,
        line=1,
        secret_type=secret_type,
        risk="HIGH",
        masked_value="[content hidden]",
        message="Sensitive material detected",
        fingerprint=None,
    )
    storage.save_findings("owner/repo", 101, [finding])
    finding_id = storage.get_findings(101)[0]["id"]

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: ([], []),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "fixed"
    assert result["verification_status"] == "verified"
    assert storage.get_findings(101)[0]["status"] == "fixed"


@pytest.mark.parametrize(
    ("secret_type", "file_name", "scan_file"),
    [
        ("sensitive_file", ".env", ".env"),
        ("private_key", "deploy/id_rsa", "moved/id_rsa"),
    ],
)
def test_fingerprintless_sensitive_findings_stay_open_when_detected(
    test_db, monkeypatch, secret_type, file_name, scan_file
):
    original = SimpleNamespace(
        file=file_name,
        line=1,
        secret_type=secret_type,
        risk="HIGH",
        masked_value="[content hidden]",
        message="Sensitive material detected",
        fingerprint=None,
    )
    detected = SimpleNamespace(
        file=scan_file,
        line=1,
        secret_type=secret_type,
        risk="HIGH",
        masked_value="[content hidden]",
        message="Sensitive material detected",
        fingerprint=None,
    )
    storage.save_findings("owner/repo", 101, [original])
    finding_id = storage.get_findings(101)[0]["id"]

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: ([detected], []),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "open"
    assert result["verification_status"] == "still_detected"
    assert storage.get_findings(101)[0]["status"] == "open"

def test_repository_scan_does_not_save_scan_errors(
    test_db, monkeypatch
):
    scan_error = SimpleNamespace(
        file="broken.py",
        line=0,
        secret_type="scan_error",
        risk="LOW",
        confidence="low",
        masked_value="[content hidden]",
        message="Could not scan file",
        fingerprint=None,
    )

    genuine_finding = make_finding()

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: (
            [scan_error, genuine_finding],
            ["One file could not be scanned."],
        ),
    )

    result = api.scan_github_repository_endpoint(
        "repo",
        make_request(),
    )

    saved_findings = storage.get_findings(101)

    assert result["findings_count"] == 1
    assert len(result["findings"]) == 1
    assert result["findings"][0]["secret_type"] == (
        "generic_password_assignment"
    )

    assert len(saved_findings) == 1
    assert saved_findings[0]["secret_type"] == (
        "generic_password_assignment"
    )

    assert result["warnings"] == [
        "One file could not be scanned."
    ]

def test_unrelated_oversized_file_does_not_block_verification(
    test_db, monkeypatch
):
    finding_id = create_original_finding()

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: (
            [],
            ["Skipped oversized file: large_data.bin"],
        ),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "fixed"
    assert result["verification_status"] == "verified"


def test_oversized_original_file_keeps_finding_open(
    test_db, monkeypatch
):
    finding_id = create_original_finding()

    monkeypatch.setattr(
        api,
        "scan_github_repository",
        lambda username, repository: (
            [],
            ["Skipped oversized file: config.py"],
        ),
    )

    result = api.verify_finding(finding_id, make_request())

    assert result["status"] == "open"
    assert result["verification_status"] == "inconclusive"

def test_reopen_manually_fixed_finding(test_db):
    finding_id = create_original_finding()

    # First mark the finding as fixed.
    fixed_result = api.change_finding_status(
        finding_id,
        api.StatusUpdate(status="fixed"),
        make_request(),
    )

    assert fixed_result["status"] == "fixed"

    # Then reopen the finding.
    reopened_result = api.change_finding_status(
        finding_id,
        api.StatusUpdate(status="open"),
        make_request(),
    )

    assert reopened_result["status"] == "open"

    finding = storage.get_findings(101)[0]
    assert finding["status"] == "open"
    assert finding["verification_status"] == "not_requested"
    assert finding["verified_at"] is None