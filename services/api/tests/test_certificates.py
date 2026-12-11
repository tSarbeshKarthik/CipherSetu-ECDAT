import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.certificates import scan_certificates


def _self_signed_rsa_cert(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa.example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "rsa_cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "rsa_key.pem").write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))


def _self_signed_ec_cert(tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ec.example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))  # already expired
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "ec_cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def test_structured_rsa_certificate_and_key(tmp_path: Path):
    _self_signed_rsa_cert(tmp_path)
    findings = scan_certificates(tmp_path)
    cert_finding = next(f for f in findings if f.path == "rsa_cert.pem")
    key_finding = next(f for f in findings if f.path == "rsa_key.pem")

    assert cert_finding.primitive == "RSA"
    assert cert_finding.key_size == 2048
    assert cert_finding.metadata["subject"] == "rsa.example.com"
    assert cert_finding.metadata["structured_parse"] is True
    assert cert_finding.metadata["expired"] is False
    assert cert_finding.confidence >= 0.99

    assert key_finding.primitive == "RSA"
    assert key_finding.key_size == 2048
    assert key_finding.function == "private key material"
    # Never persist raw key material.
    assert "BEGIN" not in str(key_finding.metadata)
    assert "PRIVATE KEY" not in key_finding.evidence


def test_structured_ec_certificate_marks_expiry(tmp_path: Path):
    _self_signed_ec_cert(tmp_path)
    findings = scan_certificates(tmp_path)
    cert_finding = next(f for f in findings if f.path == "ec_cert.pem")
    assert cert_finding.primitive == "ECDSA"
    assert cert_finding.metadata["curve"] == "secp256r1"
    assert cert_finding.metadata["expired"] is True
    assert "Certificate is expired" in " ".join(cert_finding.notes)


def test_synthetic_unparsable_material_falls_back_to_heuristic(tmp_path: Path):
    # Placeholder/demo key material that is not valid PEM content but still carries
    # the correct header; the parser must not crash and must abstain to a lower-confidence
    # heuristic finding rather than fabricating algorithm metadata.
    (tmp_path / "fake.pem").write_bytes(
        b"-----BEGIN RSA PRIVATE KEY-----\nNotActuallyBase64KeyMaterial\n-----END RSA PRIVATE KEY-----\n"
    )
    findings = scan_certificates(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert f.primitive == "RSA"
    assert f.metadata["structured_parse"] is False
    assert f.confidence < 0.99
