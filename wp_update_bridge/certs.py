import datetime as _dt
import shutil
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import config


PROJECT_DIR = Path(__file__).resolve().parent

CA_KEY_PATH = PROJECT_DIR / "fe2_root_ca.key"
CA_PEM_PATH = PROJECT_DIR / "fe2_root_ca.pem"
CA_DER_PATH = PROJECT_DIR / "fe2_root_ca.cer"
LEAF_KEY_PATH = PROJECT_DIR / f"{config.TARGET_HOST}.key"
LEAF_PEM_PATH = PROJECT_DIR / f"{config.TARGET_HOST}.pem"

WP8_CA_KEY_PATH = PROJECT_DIR / "fe2_root_ca_wp8.key"
WP8_CA_PEM_PATH = PROJECT_DIR / "fe2_root_ca_wp8.pem"
WP8_CA_DER_PATH = PROJECT_DIR / "fe2_root_ca_wp8.cer"
WP8_CA_P7B_PATH = PROJECT_DIR / "fe2_root_ca_wp8.p7b"
WP8_LEAF_KEY_PATH = PROJECT_DIR / f"{config.TARGET_HOST}_wp8.key"
WP8_LEAF_PEM_PATH = PROJECT_DIR / f"{config.TARGET_HOST}_wp8.pem"

WP81_CA_KEY_PATH = PROJECT_DIR / "fe2_root_ca_wp81_sha256.key"
WP81_CA_PEM_PATH = PROJECT_DIR / "fe2_root_ca_wp81_sha256.pem"
WP81_CA_DER_PATH = PROJECT_DIR / "fe2_root_ca_wp81_sha256.cer"
WP81_CA_P7B_PATH = PROJECT_DIR / "fe2_root_ca_wp81_sha256.p7b"
WP81_LEAF_KEY_PATH = PROJECT_DIR / f"{config.TARGET_HOST}_wp81_sha256.key"
WP81_LEAF_PEM_PATH = PROJECT_DIR / f"{config.TARGET_HOST}_wp81_sha256.pem"
DUAL_ROOTS_P7B_PATH = PROJECT_DIR / "fe2_update_bridge_dual_roots.p7b"


def ensure_certificates(regen_ca=False, legacy_sha1=False):
    if legacy_sha1:
        regen_ca = True

    if regen_ca or _wp8_missing():
        print("[CERT] Generating WP8.0 known-good SHA-256 certificate set")
        _generate_wp8_known_good_set()
    else:
        print("[CERT] Existing WP8.0 known-good SHA-256 certificate set found")

    if regen_ca or _wp81_missing():
        print("[CERT] Generating WP8.1 modern SHA-256 certificate set")
        _generate_modern_sha256_set()
    else:
        print("[CERT] Existing WP8.1 modern SHA-256 certificate set found")

    _sync_active_wp8_aliases()
    _generate_pkcs7_bundles()
    print("[CERT] Active TLS leaf/root aliases point to the WP8.0 known-good set")

    return _paths()


def _paths():
    return {
        "ca_key": CA_KEY_PATH,
        "ca_pem": CA_PEM_PATH,
        "ca_der": CA_DER_PATH,
        "leaf_key": LEAF_KEY_PATH,
        "leaf_pem": LEAF_PEM_PATH,
        "wp8_ca_key": WP8_CA_KEY_PATH,
        "wp8_ca_pem": WP8_CA_PEM_PATH,
        "wp8_ca_der": WP8_CA_DER_PATH,
        "wp8_ca_p7b": WP8_CA_P7B_PATH,
        "wp8_leaf_key": WP8_LEAF_KEY_PATH,
        "wp8_leaf_pem": WP8_LEAF_PEM_PATH,
        "wp81_ca_key": WP81_CA_KEY_PATH,
        "wp81_ca_pem": WP81_CA_PEM_PATH,
        "wp81_ca_der": WP81_CA_DER_PATH,
        "wp81_ca_p7b": WP81_CA_P7B_PATH,
        "wp81_leaf_key": WP81_LEAF_KEY_PATH,
        "wp81_leaf_pem": WP81_LEAF_PEM_PATH,
        "dual_roots_p7b": DUAL_ROOTS_P7B_PATH,
    }


def _wp8_missing():
    return not all(path.exists() for path in (WP8_CA_KEY_PATH, WP8_CA_PEM_PATH, WP8_CA_DER_PATH, WP8_LEAF_KEY_PATH, WP8_LEAF_PEM_PATH))


def _wp81_missing():
    return not all(path.exists() for path in (WP81_CA_KEY_PATH, WP81_CA_PEM_PATH, WP81_CA_DER_PATH, WP81_LEAF_KEY_PATH, WP81_LEAF_PEM_PATH))


def _generate_pkcs7_bundles():
    openssl = _find_openssl()
    _run_openssl(
        openssl,
        [
            "crl2pkcs7",
            "-nocrl",
            "-certfile",
            str(WP8_CA_PEM_PATH),
            "-outform",
            "DER",
            "-out",
            str(WP8_CA_P7B_PATH),
        ],
    )
    _run_openssl(
        openssl,
        [
            "crl2pkcs7",
            "-nocrl",
            "-certfile",
            str(WP81_CA_PEM_PATH),
            "-outform",
            "DER",
            "-out",
            str(WP81_CA_P7B_PATH),
        ],
    )
    _run_openssl(
        openssl,
        [
            "crl2pkcs7",
            "-nocrl",
            "-certfile",
            str(WP8_CA_PEM_PATH),
            "-certfile",
            str(WP81_CA_PEM_PATH),
            "-outform",
            "DER",
            "-out",
            str(DUAL_ROOTS_P7B_PATH),
        ],
    )


def _sync_active_wp8_aliases():
    for src, dst in (
        (WP8_CA_KEY_PATH, CA_KEY_PATH),
        (WP8_CA_PEM_PATH, CA_PEM_PATH),
        (WP8_CA_DER_PATH, CA_DER_PATH),
        (WP8_LEAF_KEY_PATH, LEAF_KEY_PATH),
        (WP8_LEAF_PEM_PATH, LEAF_PEM_PATH),
    ):
        shutil.copyfile(str(src), str(dst))


def _generate_wp8_known_good_set() -> None:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Windows Phone Restoration"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Update Bridge Root CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "WP Update Bridge Local Root CA"),
        ]
    )
    now = _dt.datetime.now(_dt.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Windows Phone Restoration"),
            x509.NameAttribute(NameOID.COMMON_NAME, config.TARGET_HOST),
        ]
    )
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(config.TARGET_HOST)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    _write_private_key(WP8_CA_KEY_PATH, ca_key)
    WP8_CA_PEM_PATH.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    WP8_CA_DER_PATH.write_bytes(ca_cert.public_bytes(serialization.Encoding.DER))
    _write_private_key(WP8_LEAF_KEY_PATH, server_key)
    WP8_LEAF_PEM_PATH.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))


def _find_openssl() -> str:
    candidates = [r"D:\Strawberry\c\bin\openssl.exe", "openssl"]
    for candidate in candidates:
        try:
            subprocess.check_output([candidate, "version"], stderr=subprocess.STDOUT)
            return candidate
        except (OSError, subprocess.CalledProcessError):
            continue
    raise RuntimeError("OpenSSL executable not found; cannot generate PKCS#7 certificate bundles")


def _run_openssl(openssl: str, args) -> None:
    subprocess.check_call([openssl] + args, cwd=str(PROJECT_DIR))


def _generate_modern_sha256_set() -> None:
    _generate_ca(WP81_CA_KEY_PATH, WP81_CA_PEM_PATH, WP81_CA_DER_PATH, "WP81 Update Bridge Root")
    _generate_leaf(WP81_CA_KEY_PATH, WP81_CA_PEM_PATH, WP81_LEAF_KEY_PATH, WP81_LEAF_PEM_PATH)


def _generate_ca(key_path, pem_path, der_path, common_name) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Windows Phone Legacy Update Bridge"),
        ]
    )
    now = _dt.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write_private_key(key_path, key)
    pem_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    der_path.write_bytes(cert.public_bytes(serialization.Encoding.DER))


def _write_der_ca_from_pem() -> None:
    cert = x509.load_pem_x509_certificate(CA_PEM_PATH.read_bytes())
    CA_DER_PATH.write_bytes(cert.public_bytes(serialization.Encoding.DER))


def _generate_leaf(ca_key_path, ca_pem_path, leaf_key_path, leaf_pem_path) -> None:
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(ca_pem_path.read_bytes())

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, config.TARGET_HOST)])
    now = _dt.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(config.TARGET_HOST)]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write_private_key(leaf_key_path, leaf_key)
    leaf_pem_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _write_private_key(path: Path, key: rsa.RSAPrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
