import pytest
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from secretshield.scanner import scan_path

def create_test_pkcs12(password=None):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "SecretShield Test"),
    ])

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(
            datetime.now(timezone.utc).replace(year=datetime.now(timezone.utc).year + 1)
        )
        .sign(private_key, hashes.SHA256())
    )

    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )

    return pkcs12.serialize_key_and_certificates(
        name=b"secretshield-test",
        key=private_key,
        cert=certificate,
        cas=None,
        encryption_algorithm=encryption,
    )


@pytest.mark.parametrize(
    "filename",
    [
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "server.key",
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
    ],
)
def test_sensitive_filenames_are_detected_and_masked(tmp_path, filename):
    test_file = tmp_path / filename
    test_file.write_text("harmless dummy test content", encoding="utf-8")

    findings = scan_path(tmp_path)
    matching = [
        finding for finding in findings
        if finding.secret_type == "sensitive_file"
    ]

    assert matching
    assert matching[0].masked_value == "[content hidden]"


def test_env_example_is_not_flagged_as_sensitive(tmp_path):
    test_file = tmp_path / ".env.example"
    test_file.write_text("API_KEY=your_api_key", encoding="utf-8")

    findings = scan_path(tmp_path)

    assert not any(
        finding.secret_type == "sensitive_file"
        for finding in findings
    )

def test_pkcs12_private_key_is_detected(tmp_path):
    keystore = tmp_path / "keystore.p12"
    keystore.write_bytes(create_test_pkcs12())

    findings = scan_path(keystore)

    assert any(
        finding.secret_type == "sensitive_file"
        and finding.risk == "high"
        and finding.masked_value == "[content hidden]"
        for finding in findings
    )


def test_password_protected_pkcs12_is_reported_as_inconclusive(tmp_path):
    keystore = tmp_path / "keystore.p12"
    keystore.write_bytes(create_test_pkcs12(password=b"dummy-test-password"))

    findings = scan_path(keystore)

    assert any(
        finding.secret_type == "scan_error"
        and "could not be inspected" in finding.message
        for finding in findings
    )