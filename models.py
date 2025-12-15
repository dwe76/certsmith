from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, DateTime, Text, ForeignKey, Boolean
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()

class CAProfile(Base):
    __tablename__ = "ca_profiles"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    description = Column(Text, nullable=True)
    role = Column(String(20), nullable=False)  # root / intermediate
    parent_id = Column(Integer, ForeignKey("ca_profiles.id"), nullable=True)

    # DN-Felder
    country = Column(String(2), nullable=True)
    state = Column(String(128), nullable=True)
    locality = Column(String(128), nullable=True)
    organization = Column(String(128), nullable=True)
    organizational_unit = Column(String(128), nullable=True)
    common_name = Column(String(255), nullable=False)

    # Kryptoeinstellungen
    key_type = Column(String(20), default="rsa")  # aktuell nur rsa implementiert
    key_size = Column(Integer, default=4096)
    hash_alg = Column(String(20), default="sha256")
    path_length = Column(Integer, nullable=True)  # für CAs (BasicConstraints path_length)
    validity_days = Column(Integer, default=3650)

    # FS-Pfade
    key_path = Column(String(512), nullable=True)
    cert_path = Column(String(512), nullable=True)

    not_before = Column(DateTime, nullable=True)
    not_after = Column(DateTime, nullable=True)

    is_active = Column(Boolean, default=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    parent = relationship("CAProfile", remote_side=[id])

class Certificate(Base):
    __tablename__ = "certificates"

    id = Column(Integer, primary_key=True)
    common_name = Column(String(255), nullable=False)
    device_type = Column(String(50), nullable=False)  # router / server / switch / other

    status = Column(String(20), default="pending")  # pending/active/revoked/deleted
    source = Column(String(20), default="local")    # 'local' oder 'csr'

    # SAN als Anzeige-/Konfigurationsfeld
    san = Column(Text, nullable=True)

    serial_number = Column(String(128), nullable=True)
    not_before = Column(DateTime, nullable=True)
    not_after = Column(DateTime, nullable=True)

    # Meta-Informationen
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    revoked_at = Column(DateTime, nullable=True)
    revocation_reason = Column(Text, nullable=True)

    author = Column(String(100), nullable=True)
    comment = Column(Text, nullable=True)

    fingerprint_sha256 = Column(String(64), nullable=True)
    issuer_profile_id = Column(Integer, ForeignKey("ca_profiles.id"), nullable=True)

    # FS-Pfade zu Zertifikat/Key/P12
    cert_path = Column(String(512), nullable=True)
    key_path = Column(String(512), nullable=True)
    p12_path = Column(String(512), nullable=True)

    tasks = relationship("Task", back_populates="certificate")
    issuer_profile = relationship("CAProfile", lazy="joined")
    tickets = relationship("Ticket", back_populates="certificate")
    csr_requests = relationship("CSRRequest", back_populates="certificate")

class Ticket(Base):
    __tablename__ = "tickets"

    id = Column(Integer, primary_key=True)
    type = Column(String(30), nullable=False)   # create / revoke / delete / renew / csr_sign / other
    status = Column(String(20), default="open") # open / done / ...
    reason = Column(Text, nullable=True)
    comment = Column(Text, nullable=True)

    requested_by = Column(String(100), nullable=True)
    approved_by = Column(String(100), nullable=True)

    related_device = Column(String(255), nullable=True)  # z.B. Hostname oder Inventar-ID
    external_ref = Column(String(255), nullable=True)    # z.B. externe Ticketnummer

    certificate_id = Column(Integer, ForeignKey("certificates.id"), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    closed_at = Column(DateTime, nullable=True)

    certificate = relationship("Certificate", back_populates="tickets")
    tasks = relationship("Task", back_populates="ticket")
    csr_requests = relationship("CSRRequest", back_populates="ticket")

class CSRRequest(Base):
    __tablename__ = "csr_requests"

    id = Column(Integer, primary_key=True)
    common_name = Column(String(255), nullable=True)
    device_type = Column(String(50), nullable=True)
    status = Column(String(20), default="pending")  # pending/signed/rejected
    csr_pem = Column(Text, nullable=False)
    csr_path = Column(String(512), nullable=True)

    issuer_profile_id = Column(Integer, ForeignKey("ca_profiles.id"), nullable=True)
    certificate_id = Column(Integer, ForeignKey("certificates.id"), nullable=True)
    ticket_id = Column(Integer, ForeignKey("tickets.id"), nullable=True)

    requested_by = Column(String(100), nullable=True)
    comment = Column(Text, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    processed_at = Column(DateTime, nullable=True)

    certificate = relationship("Certificate", back_populates="csr_requests")
    ticket = relationship("Ticket", back_populates="csr_requests")
    issuer_profile = relationship("CAProfile")
    tasks = relationship("Task", back_populates="csr_request")

class Task(Base):
    __tablename__ = "tasks"

    id = Column(Integer, primary_key=True)
    type = Column(String(50), nullable=False)  # create_cert / revoke_cert / delete_cert / sign_csr
    status = Column(String(20), default="queued")  # queued/running/done/failed
    created_at = Column(DateTime, default=datetime.utcnow)
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)

    certificate_id = Column(Integer, ForeignKey("certificates.id"), nullable=True)
    ticket_id = Column(Integer, ForeignKey("tickets.id"), nullable=True)
    csr_request_id = Column(Integer, ForeignKey("csr_requests.id"), nullable=True)

    payload = Column(Text, nullable=True)   # JSON payload
    error_message = Column(Text, nullable=True)

    certificate = relationship("Certificate", back_populates="tasks")
    ticket = relationship("Ticket", back_populates="tasks")
    csr_request = relationship("CSRRequest", back_populates="tasks")

class User(Base):
    """Einfaches User-Modell für Authentifizierung und Rollenverwaltung.

    Rollen:
        - admin
        - operator
        - viewer
    """

    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String(100), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="viewer")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def set_password(self, password: str) -> None:
        """Passwort mit sicherem Hash setzen."""
        from werkzeug.security import generate_password_hash
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        """Passwort gegen gespeicherten Hash prüfen."""
        from werkzeug.security import check_password_hash
        return check_password_hash(self.password_hash, password)

