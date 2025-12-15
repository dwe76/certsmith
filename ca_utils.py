import os
import re
import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from config import CA_STORAGE_DIR, CERT_STORAGE_DIR, CSR_STORAGE_DIR, CRL_URL
from models import Certificate, CAProfile, CSRRequest

# Demo-Passwort für CA-Keys – in Produktion anders lösen!
CA_KEY_PASSWORD = b"changeit"


def _hash_alg_from_profile(profile: CAProfile):
    # aktuell immer SHA256, könnte später pro Profil konfigurierbar werden
    return hashes.SHA256()


def _build_name_from_profile(profile: CAProfile):
    attrs = []
    if profile.country:
        attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, profile.country))
    if profile.state:
        attrs.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, profile.state))
    if profile.locality:
        attrs.append(x509.NameAttribute(NameOID.LOCALITY_NAME, profile.locality))
    if profile.organization:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, profile.organization))
    if profile.organizational_unit:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, profile.organizational_unit))
    if profile.common_name:
        attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, profile.common_name))
    return x509.Name(attrs)


def _ensure_paths_for_profile(profile: CAProfile):
    if not profile.key_path:
        profile.key_path = os.path.join(CA_STORAGE_DIR, f"ca_{profile.id}_key.pem")
    if not profile.cert_path:
        profile.cert_path = os.path.join(CA_STORAGE_DIR, f"ca_{profile.id}_cert.pem")


def _generate_root_ca(profile: CAProfile):
    alg = _hash_alg_from_profile(profile)
    key_size = profile.key_size or 4096

    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )

    subject = issuer = _build_name_from_profile(profile)
    now = datetime.now(timezone.utc)
    days = profile.validity_days or 3650

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=profile.path_length or 1),
            critical=True,
        )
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
    )

    cert = builder.sign(private_key=key, algorithm=alg)

    _ensure_paths_for_profile(profile)

    with open(profile.key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.BestAvailableEncryption(CA_KEY_PASSWORD),
            )
        )

    with open(profile.cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    profile.not_before = cert.not_valid_before
    profile.not_after = cert.not_valid_after


def _load_private_key(path, password: bytes | None = None):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    with open(path, "rb") as f:
        return load_pem_private_key(f.read(), password=password)


def _load_cert(path):
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def _generate_intermediate_ca(profile: CAProfile, parent_profile: CAProfile):
    alg = _hash_alg_from_profile(profile)
    key_size = profile.key_size or 4096

    parent_key = _load_private_key(parent_profile.key_path, CA_KEY_PASSWORD)
    parent_cert = _load_cert(parent_profile.cert_path)

    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )

    subject = _build_name_from_profile(profile)
    now = datetime.now(timezone.utc)
    days = profile.validity_days or 3650

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(parent_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=profile.path_length or 0),
            critical=True,
        )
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
    )

    cert = builder.sign(private_key=parent_key, algorithm=alg)

    _ensure_paths_for_profile(profile)

    with open(profile.key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.BestAvailableEncryption(CA_KEY_PASSWORD),
            )
        )

    with open(profile.cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    profile.not_before = cert.not_valid_before
    profile.not_after = cert.not_valid_after


def ensure_default_ca_profiles(db_session) -> Tuple[CAProfile, CAProfile]:
    """Sicherstellen, dass es eine Root-CA und eine Issuing-CA gibt und Material erzeugen, falls nötig."""
    root = (
        db_session.query(CAProfile)
        .filter(CAProfile.role == "root")
        .order_by(CAProfile.id.asc())
        .first()
    )
    if not root:
        root = CAProfile(
            name="Default Root CA",
            description="Automatisch erzeugte Root-CA",
            role="root",
            country="DE",
            organization="Demo Org",
            common_name="Demo Root CA",
            key_type="rsa",
            key_size=4096,
            hash_alg="sha256",
            path_length=1,
            validity_days=3650,
        )
        db_session.add(root)
        db_session.flush()
        _ensure_paths_for_profile(root)

    issuing = (
        db_session.query(CAProfile)
        .filter(CAProfile.role == "intermediate")
        .order_by(CAProfile.id.asc())
        .first()
    )
    if not issuing:
        issuing = CAProfile(
            name="Default Issuing CA",
            description="Automatisch erzeugte Issuing-CA",
            role="intermediate",
            parent_id=root.id,
            country="DE",
            organization="Demo Org",
            common_name="Demo Issuing CA",
            key_type="rsa",
            key_size=4096,
            hash_alg="sha256",
            path_length=0,
            validity_days=3650,
        )
        db_session.add(issuing)
        db_session.flush()
        _ensure_paths_for_profile(issuing)

    if not (root.key_path and root.cert_path and os.path.exists(root.key_path) and os.path.exists(root.cert_path)):
        _generate_root_ca(root)

    if not (issuing.key_path and issuing.cert_path and os.path.exists(issuing.key_path) and os.path.exists(issuing.cert_path)):
        _generate_intermediate_ca(issuing, root)

    db_session.commit()
    return root, issuing


def get_active_issuing_profile(db_session) -> CAProfile:
    issuing = (
        db_session.query(CAProfile)
        .filter(CAProfile.role == "intermediate", CAProfile.is_active == True)
        .order_by(CAProfile.id.asc())
        .first()
    )
    if not issuing:
        _, issuing = ensure_default_ca_profiles(db_session)
    return issuing


def sign_device_cert(
    db_session,
    common_name: str,
    validity_days: int,
    cert_id: int,
    issuer_profile_id: int | None = None,
    san_entries: str | None = None,
):
    """
    Erzeugt ein Endentity-Zertifikat samt Key.
    SAN-Einträge werden aus `san_entries` übernommen, falls vorhanden (kommagetrennt etc.).
    Ist `san_entries` leer, wird ein SAN mit DNS=CN erzeugt.
    EKU: ServerAuth + ClientAuth
    """
    if issuer_profile_id:
        issuing = db_session.query(CAProfile).get(issuer_profile_id)
    else:
        issuing = get_active_issuing_profile(db_session)
    if not issuing:
        raise RuntimeError("Keine aktive Issuing-CA gefunden.")

    alg = _hash_alg_from_profile(issuing)

    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    # SAN-Liste aufbauen
    san_list = []
    if san_entries:
        parts = re.split(r"[,\s;]+", san_entries)
        for p in parts:
            p = p.strip()
            if not p:
                continue
            try:
                ip = ipaddress.ip_address(p)
                san_list.append(x509.IPAddress(ip))
            except ValueError:
                san_list.append(x509.DNSName(p))
    else:
        san_list.append(x509.DNSName(common_name))

    now = datetime.now(timezone.utc)
    issuing_cert = _load_cert(issuing.cert_path)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuing_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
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
        .add_extension(
            x509.ExtendedKeyUsage(
                [
                    ExtendedKeyUsageOID.SERVER_AUTH,
                    ExtendedKeyUsageOID.CLIENT_AUTH,
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False,
        )
    )

    # NEU: CRL Distribution Points
    if CRL_URL:
        crl_dp = x509.CRLDistributionPoints(
            [
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(CRL_URL)],
                    relative_name=None,
                    reasons=None,
                    crl_issuer=None,
                )
            ]
        )
        builder = builder.add_extension(crl_dp, critical=False)

    cert = builder.sign(private_key=_load_private_key(issuing.key_path, CA_KEY_PASSWORD), algorithm=alg)

    key_path = os.path.join(CERT_STORAGE_DIR, f"{cert_id}_key.pem")
    cert_path = os.path.join(CERT_STORAGE_DIR, f"{cert_id}_cert.pem")

    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    fingerprint = cert.fingerprint(hashes.SHA256()).hex()

    return (
        hex(cert.serial_number),
        cert.not_valid_before,
        cert.not_valid_after,
        key_path,
        cert_path,
        fingerprint,
        issuing.id,
    )


def sign_csr_cert(
    db_session,
    csr_req: CSRRequest,
    cert: Certificate,
    validity_days: int,
    issuer_profile_id: int | None = None,
):
    """
    Signiert einen CSR zu einem Zertifikat.
    SAN wird aus dem CSR übernommen oder, falls nicht vorhanden, auf DNS=CN gesetzt.
    SAN-Werte werden zusätzlich als Text in `cert.san` gespeichert.
    EKU: ServerAuth + ClientAuth
    """
    if issuer_profile_id:
        issuing = db_session.query(CAProfile).get(issuer_profile_id)
    else:
        issuing = get_active_issuing_profile(db_session)
    if not issuing:
        raise RuntimeError("Keine aktive Issuing-CA gefunden.")

    alg = _hash_alg_from_profile(issuing)

    csr = x509.load_pem_x509_csr(csr_req.csr_pem.encode())
    subject = csr.subject

    # SAN aus CSR (falls vorhanden)
    san_ext_val = None
    try:
        san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_ext_val = san_ext.value
    except x509.ExtensionNotFound:
        san_ext_val = None

    # Fallback: SAN = DNS(CN)
    if san_ext_val is None:
        try:
            cn_attr = subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0]
            san_ext_val = x509.SubjectAlternativeName([x509.DNSName(cn_attr.value)])
        except Exception:
            san_ext_val = None

    # SAN-Text für Anzeige
    if san_ext_val is not None:
        san_values = []
        for gn in san_ext_val:
            if isinstance(gn, x509.DNSName):
                san_values.append(gn.value)
            elif isinstance(gn, x509.IPAddress):
                san_values.append(str(gn.value))
            else:
                san_values.append(str(gn.value))
        cert.san = ", ".join(san_values)

    now = datetime.now(timezone.utc)
    issuing_cert = _load_cert(issuing.cert_path)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuing_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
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
        .add_extension(
            x509.ExtendedKeyUsage(
                [
                    ExtendedKeyUsageOID.SERVER_AUTH,
                    ExtendedKeyUsageOID.CLIENT_AUTH,
                ]
            ),
            critical=False,
        )
    )
    if san_ext_val is not None:
        builder = builder.add_extension(san_ext_val, critical=False)

    # NEU: CRL Distribution Points
    if CRL_URL:
        crl_dp = x509.CRLDistributionPoints(
            [
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(CRL_URL)],
                    relative_name=None,
                    reasons=None,
                    crl_issuer=None,
                )
            ]
        )
        builder = builder.add_extension(crl_dp, critical=False)

    cert_obj = builder.sign(
        private_key=_load_private_key(issuing.key_path, CA_KEY_PASSWORD),
        algorithm=alg,
    )

    cert_path = os.path.join(CERT_STORAGE_DIR, f"{cert.id}_cert.pem")
    with open(cert_path, "wb") as f:
        f.write(cert_obj.public_bytes(serialization.Encoding.PEM))

    fingerprint = cert_obj.fingerprint(hashes.SHA256()).hex()

    return (
        hex(cert_obj.serial_number),
        cert_obj.not_valid_before,
        cert_obj.not_valid_after,
        cert_path,
        fingerprint,
        issuing.id,
    )


def rebuild_crl(db_session):
    from cryptography.x509 import CertificateRevocationListBuilder, RevokedCertificateBuilder

    issuing = get_active_issuing_profile(db_session)
    if not issuing or not issuing.key_path or not issuing.cert_path:
        raise RuntimeError("Keine gültige Issuing-CA für CRL-Erzeugung gefunden.")

    issuing_key = _load_private_key(issuing.key_path, CA_KEY_PASSWORD)
    issuing_cert = _load_cert(issuing.cert_path)

    now = datetime.now(timezone.utc)
    builder = (
        CertificateRevocationListBuilder()
        .issuer_name(issuing_cert.subject)
        .last_update(now)
        .next_update(now + timedelta(days=7))
    )

    revoked_certs = (
        db_session.query(Certificate)
        .filter(Certificate.status == "revoked")
        .all()
    )

    for cert in revoked_certs:
        if not cert.serial_number:
            continue
        try:
            serial_int = int(cert.serial_number, 16)
        except ValueError:
            continue
        rev_date = cert.revoked_at or now
        revoked = (
            RevokedCertificateBuilder()
            .serial_number(serial_int)
            .revocation_date(rev_date.replace(tzinfo=timezone.utc))
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)

    crl = builder.sign(private_key=issuing_key, algorithm=_hash_alg_from_profile(issuing))

    crl_path = os.path.join(CA_STORAGE_DIR, "crl.pem")
    with open(crl_path, "wb") as f:
        f.write(crl.public_bytes(serialization.Encoding.PEM))
    return crl_path


def create_pkcs12_bundle(certificate_obj: Certificate, password: str) -> bytes:
    """Erzeugt ein PKCS#12/PFX für Zertifikat + Key (nur für lokale Zertifikate mit Key im System)."""
    from cryptography.hazmat.primitives.serialization import pkcs12, load_pem_private_key

    if not certificate_obj.cert_path:
        raise RuntimeError("Zertifikat nicht vorhanden.")
    if not certificate_obj.key_path:
        raise RuntimeError("Kein privater Schlüssel im System gespeichert (CSR-basiertes Zertifikat?).")

    with open(certificate_obj.cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())

    with open(certificate_obj.key_path, "rb") as f:
        key = load_pem_private_key(f.read(), password=None)

    cas = []  # optional: CA-Kette ergänzen

    p12_bytes = pkcs12.serialize_key_and_certificates(
        name=certificate_obj.common_name.encode(),
        key=key,
        cert=cert,
        cas=cas,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode()),
    )
    return p12_bytes

