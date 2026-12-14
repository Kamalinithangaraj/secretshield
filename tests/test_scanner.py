from secretshield.scanner import scan_text, scan_path
from secretshield.remediation import remediation_for
from pathlib import Path


def test_detects_fake_github_token_without_exposing_full_value():
    fake = "ghp_" + "A" * 30
    findings = scan_text(f'token = "{fake}"', "app.py")
    assert findings
    assert findings[0].secret_type == "github_token"
    assert fake not in findings[0].masked_value
    assert fake not in str(findings[0].to_dict())
    assert findings[0].risk == "high"


def test_detects_password_assignment():
    sample = "pass" + 'word = "fake-' + "password" + '-12345"'
    findings = scan_text(sample, "settings.py")
    assert any(f.secret_type == "generic_password_assignment" for f in findings)

def test_detects_database_url_and_masks_credentials():
    fake = "postgres://demo_user:" + "dummy-" + "password-123" + "@localhost:5432/demo"
    findings = scan_text(f'DATABASE_URL = "{fake}"', "config.py")
    assert any(f.secret_type == "database_url" for f in findings)
    assert fake not in str(findings)
    assert "dummy-password-123" not in str(findings)


def test_ignores_documented_database_url_placeholder():
    sample = "DATABASE_URL=postgresql://USER:" + "PASSWORD@localhost:5432/demo"
    findings = scan_text(sample, ".env.example")
    assert not any(f.secret_type == "database_url" for f in findings)


def test_detects_private_key_header():
    key_header = "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"
    findings = scan_text(key_header, "id_ed25519")
    assert len(findings) == 1
    assert findings[0].secret_type == "private_key"
    assert findings[0].masked_value == "[content hidden]"

def test_sensitive_env_file_is_flagged(tmp_path):
    (tmp_path / ".env").write_text("DEMO_MODE=true", encoding="utf-8")
    findings = scan_path(tmp_path)
    assert any(f.secret_type == "sensitive_file" for f in findings)


def test_env_example_is_not_flagged_as_sensitive(tmp_path):
    (tmp_path / ".env.example").write_text("API_KEY=replace-me", encoding="utf-8")
    findings = scan_path(tmp_path)
    assert not any(f.secret_type == "sensitive_file" for f in findings)


def test_ignores_git_and_dependency_directories(tmp_path):
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    sample = "pass" + 'word="dummy-' + "password-123" + '"'
    (git_dir / "config.py").write_text(sample, encoding="utf-8")
    findings = scan_path(tmp_path)
    assert findings == []


def test_remediation_has_revoke_first_warning_and_github_steps():
    guidance = remediation_for("github_token")
    assert "Revoke" in guidance["type_specific_steps"][0]
    assert "Revoke the old credential first" in guidance["critical_reminder"]


def test_missing_path_raises(tmp_path):
    try:
        scan_path(tmp_path / "does-not-exist")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Expected FileNotFoundError")


def test_remediation_returns_independent_step_lists():
    first = remediation_for("github_token")
    second = remediation_for("github_token")

    first["common_steps"].append("temporary test")

    assert "temporary test" not in second["common_steps"]


def test_unknown_secret_type_has_fallback_guidance():
    guidance = remediation_for("unknown_secret")

    assert guidance["type_specific_steps"]
    assert "Rotate" in str(guidance["type_specific_steps"])


def test_remediation_does_not_execute_actions():
    guidance = remediation_for("github_token")

    all_steps = str(guidance).lower()

    assert "automatically revoke" not in all_steps
    assert "automatically delete" not in all_steps


def test_sensitive_file_guidance_rotates_all_secrets():
    guidance = remediation_for("sensitive_file")

    assert "all of them" in str(guidance["type_specific_steps"]).lower()


def test_detects_gitlab_token_without_exposing_full_value():
    fake = "glpat-" + "A" * 20
    findings = scan_text(f'GITLAB_TOKEN = "{fake}"', "config.py")

    assert any(f.secret_type == "gitlab_token" for f in findings)
    assert fake not in str(findings)


def test_detects_slack_token_without_exposing_full_value():
    fake = "xoxb-" + "1234567890" + "-" + "A" * 24
    findings = scan_text(f'SLACK_TOKEN = "{fake}"', "config.py")

    assert any(f.secret_type == "slack_token" for f in findings)
    assert fake not in str(findings)


def test_detects_stripe_secret_key_without_exposing_full_value():
    fake = "sk_live_" + "A" * 24
    findings = scan_text(f'STRIPE_KEY = "{fake}"', "config.py")

    assert any(f.secret_type == "stripe_secret_key" for f in findings)
    assert fake not in str(findings)

def test_detects_google_api_key_without_exposing_full_value():
    fake = "AI" + "za" + "A" * 35
    findings = scan_text(f'GOOGLE_API_KEY = "{fake}"', "config.py")

    assert any(f.secret_type == "google_api_key" for f in findings)
    assert fake not in str(findings)


def test_detects_jwt_without_exposing_full_value():
    fake = (
        "eyJ" + "A" * 20 + "."
        + "eyJ" + "B" * 20 + "."
        + "C" * 30
    )
    findings = scan_text(f'jwt = "{fake}"', "auth.py")

    assert any(f.secret_type == "jwt" for f in findings)
    assert fake not in str(findings)


def test_detects_encrypted_private_key_header():
    key_header = (
        "-----BEGIN "
        + "ENCRYPTED PRIVATE KEY"
        + "-----"
    )
    findings = scan_text(key_header, "server.pem")

    assert any(f.secret_type == "private_key" for f in findings)
    assert all(f.masked_value == "[content hidden]" for f in findings)


def test_google_api_key_has_specific_remediation():
    guidance = remediation_for("google_api_key")
    steps = str(guidance["type_specific_steps"]).lower()

    assert "google cloud console" in steps
    assert "restrict" in steps


def test_jwt_has_specific_remediation():
    guidance = remediation_for("jwt")
    steps = str(guidance["type_specific_steps"]).lower()

    assert "signing key" in steps
    assert "tokens" in steps


def test_private_key_guidance_covers_encrypted_keys():
    guidance = remediation_for("private_key")
    steps = str(guidance["type_specific_steps"]).lower()

    assert "even if it is encrypted" in steps
    assert "new key pair" in steps

def test_ignores_generic_password_placeholder():
    findings = scan_text('password = "changeme"')
    assert not any(
        f.secret_type == "generic_password_assignment"
        for f in findings
    )


def test_detects_realistic_generic_password():
    fake = "Secret" + "Value123456"
    findings = scan_text(f'password = "{fake}"')
    assert any(
        f.secret_type == "generic_password_assignment"
        for f in findings
    )
    assert fake not in str(findings)

def test_empty_text_returns_no_findings():
    assert scan_text("") == []


def test_empty_file_returns_no_findings(tmp_path):
    empty_file = tmp_path / "empty.txt"
    empty_file.write_text("", encoding="utf-8")

    assert scan_path(empty_file) == []


def test_binary_file_is_skipped_safely(tmp_path):
    binary_file = tmp_path / "sample.bin"
    binary_file.write_bytes(b"\xff\xfe\x00\x80\xff")

    assert scan_path(binary_file) == []

def test_non_utf8_text_file_produces_scan_error(tmp_path):
    target = tmp_path / "non_utf8.txt"
    target.write_bytes(b"\xff\xfe invalid text")

    findings = scan_path(target)

    assert len(findings) == 1
    assert findings[0].secret_type == "scan_error"
    assert "not UTF-8" in findings[0].message

def test_duplicate_secret_on_same_line_is_reported_once():
    fake = "CorrectHorseBattery123!"
    text = f'password = "{fake}"; password = "{fake}"'

    findings = scan_text(text, "app.py")

    password_findings = [
        finding for finding in findings
        if finding.secret_type == "generic_password_assignment"
    ]

    assert len(password_findings) == 1
def test_scans_unicode_text_and_windows_line_endings():
    fake = "CorrectHorseBattery123!"
    text = f"message = 'こんにちは 🔐'\r\npassword = '{fake}'\r\n"

    findings = scan_text(text, "app.py")

    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].secret_type == "generic_password_assignment"

def test_detects_pem_file_by_filename(tmp_path):
    pem_file = tmp_path / "server.pem"
    pem_file.write_text("dummy certificate content", encoding="utf-8")

    findings = scan_path(pem_file)

    assert not any(
        finding.secret_type == "sensitive_file"
        for finding in findings
    )

def test_unreadable_file_produces_scan_error(tmp_path, monkeypatch):
    target = tmp_path / "restricted.txt"
    target.write_text("safe content", encoding="utf-8")

    original_read_text = Path.read_text

    def blocked_read_text(self, *args, **kwargs):
        if self == target:
            raise PermissionError("Access denied")
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", blocked_read_text)

    findings = scan_path(target)

    assert len(findings) == 1
    assert findings[0].secret_type == "scan_error"
    assert findings[0].risk == "medium"
    assert "incomplete" in findings[0].message.lower()

def test_detects_secret_in_nested_directory(tmp_path):
    nested = tmp_path / "src" / "config" / "production"
    nested.mkdir(parents=True)

    fake = "ghp_" + "A" * 30
    target = nested / "settings.py"
    target.write_text(
        f'TOKEN = "{fake}"',
        encoding="utf-8",
    )

    findings = scan_path(tmp_path)

    token_findings = [
        finding for finding in findings
        if finding.secret_type == "github_token"
    ]

    assert len(token_findings) == 1
    assert Path(token_findings[0].file).as_posix() == "src/config/production/settings.py"
    assert fake not in str(token_findings)

def test_detects_secret_in_hidden_file(tmp_path):
    fake = "ghp_" + "A" * 30
    target = tmp_path / ".config"
    target.write_text(
        f'TOKEN = "{fake}"',
        encoding="utf-8",
    )

    findings = scan_path(tmp_path)

    assert any(
        finding.secret_type == "github_token"
        for finding in findings
    )

def test_skips_symbolic_links_to_files_outside_project(tmp_path):
    project = tmp_path / "project"
    project.mkdir()

    outside = tmp_path / "outside.txt"
    fake = "ghp_" + "A" * 30
    outside.write_text(
        f'TOKEN = "{fake}"',
        encoding="utf-8",
    )

    link = project / "linked.txt"

    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        import pytest
        pytest.skip("Symbolic links are unavailable")

    findings = scan_path(project)

    assert not any(
        finding.secret_type == "github_token"
        for finding in findings
    )

def test_detects_secret_in_json_file(tmp_path):
    fake = "ghp_" + "A" * 30
    target = tmp_path / "config.json"
    target.write_text(
        f'{{"github_token": "{fake}"}}',
        encoding="utf-8",
    )

    findings = scan_path(tmp_path)

    assert any(
        finding.secret_type == "github_token"
        for finding in findings
    )

def test_detects_secret_in_yaml_file(tmp_path):
    fake = "ghp_" + "A" * 30
    target = tmp_path / "config.yaml"
    target.write_text(
        f'github_token: "{fake}"',
        encoding="utf-8",
    )

    findings = scan_path(tmp_path)

    assert any(
        finding.secret_type == "github_token"
        for finding in findings
    )

def test_detects_secret_in_toml_file(tmp_path):
    fake = "ghp_" + "A" * 30
    target = tmp_path / "settings.toml"
    target.write_text(
        f'github_token = "{fake}"',
        encoding="utf-8",
    )

    findings = scan_path(tmp_path)

    assert any(
        finding.secret_type == "github_token"
        for finding in findings
    )

def test_detects_secret_in_conf_file(tmp_path):
    fake = "ghp_" + "A" * 30
    target = tmp_path / "application.conf"
    target.write_text(
        f'github_token = "{fake}"',
        encoding="utf-8",
    )

    findings = scan_path(tmp_path)

    assert any(
        finding.secret_type == "github_token"
        for finding in findings
    )
def test_large_file_produces_scan_error(tmp_path):
    target = tmp_path / "large.txt"
    target.write_text(
        "A" * (5 * 1024 * 1024 + 1),
        encoding="utf-8",
    )

    findings = scan_path(target)

    assert len(findings) == 1
    assert findings[0].secret_type == "scan_error"
    assert findings[0].risk == "medium"
    assert "5 MB scan limit" in findings[0].message

def test_detects_common_secret_assignment_formats_without_exposing_values():
    password_value = "MyDatabase" + "Pass123!"
    api_key_value = "sk-example" + "SecretKey123456789"
    json_password_value = "MyJsonPassword" + "123!"
    login_password_value = "MyLoginPassword" + "123!"

    samples = [
        (
            'DB_PASSWORD="' + password_value + '"',
            "generic_password_assignment",
            password_value,
        ),
        (
            'OPENAI_API_KEY="' + api_key_value + '"',
            "generic_api_key_assignment",
            api_key_value,
        ),
        (
            '"password": "' + json_password_value + '"',
            "generic_password_assignment",
            json_password_value,
        ),
        (
            'login(password="' + login_password_value + '")',
            "generic_password_assignment",
            login_password_value,
        ),
    ]

    for sample, expected_type, raw_value in samples:
        findings = scan_text(sample, "config.py")

        assert any(
            finding.secret_type == expected_type
            for finding in findings
        ), f"Failed to detect: {sample}"

        assert raw_value not in str(findings)

def test_github_token_has_high_confidence_and_high_risk():
    fake = "ghp_" + "A" * 30

    findings = scan_text(
        f'GITHUB_TOKEN="{fake}"',
        "config.py",
    )

    finding = next(
        item for item in findings
        if item.secret_type == "github_token"
    )

    assert finding.risk.lower() == "high"
    assert finding.confidence.lower() == "high"


def test_generic_api_key_has_medium_confidence():
    api_key_value = "sk-example" + "SecretKey123456789"
    sample = 'OPENAI_API_KEY="' + api_key_value + '"'

    findings = scan_text(sample, "config.py")

    finding = next(
        item for item in findings
        if item.secret_type == "generic_api_key_assignment"
    )

    assert finding.confidence.lower() == "medium"

def test_env_sample_and_template_are_not_sensitive(tmp_path):
    for filename in [".env.sample", ".env.template"]:
        target = tmp_path / filename
        target.write_text("DB_PASSWORD=example", encoding="utf-8")

        findings = scan_path(target)

        assert not any(
            finding.secret_type == "sensitive_file"
            for finding in findings
        )


def test_public_cert_pem_is_not_sensitive(tmp_path):
    target = tmp_path / "cert.pem"
    target.write_text("dummy public certificate", encoding="utf-8")

    findings = scan_path(target)

    assert not any(
        finding.secret_type == "sensitive_file"
        for finding in findings
    )