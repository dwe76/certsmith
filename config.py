import os
import json

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# ---------------------------------------------------------------------------
# Pfade zu Konfigurationsdateien
# ---------------------------------------------------------------------------

CONFIG_DIR = os.path.join(BASE_DIR, "config")
os.makedirs(CONFIG_DIR, exist_ok=True)

CA_CONFIG_JSON_PATH = os.path.join(CONFIG_DIR, "ca_config.json")
CA_INFO_JSON_PATH = os.path.join(CONFIG_DIR, "ca_info.json")
os.makedirs(os.path.dirname(CA_INFO_JSON_PATH), exist_ok=True)

# ---------------------------------------------------------------------------
# Zentrale CA-Konfiguration laden (mit Defaults & Fallback)
# ---------------------------------------------------------------------------

def _load_ca_config():
    """Lädt config/ca_config.json mit robustem Fallback auf Defaults.

    - Wenn Datei fehlt, leer oder invalid ist → Default-Konfiguration.
    - Damit crasht der Import von config.py nicht mehr.
    """
    default = {
        "database": {
            # hier kann auch "db/certmanager.db" stehen
            "filename": "certmanager.db",
            "sqlalchemy_echo": False,
        },
        "taskrunner": {
            "poll_interval": 5,
        },
        "storage": {
            # hier können auch "data/ca", "data/certs", ... stehen
            "ca_dir": "ca",
            "cert_dir": "certs",
            "csr_dir": "csrs",
            "profile_data_dir": "data",
        },
        "auth": {
            "enabled_default": True,
            "default_admin_user": "admin",
            "default_admin_password": "change-me-admin-password",
        },
        "pki": {
            "crl_url": "http://localhost:5000/ca/crl.pem",
        },
    }

    if not os.path.exists(CA_CONFIG_JSON_PATH) or os.path.getsize(CA_CONFIG_JSON_PATH) == 0:
        # Datei existiert nicht oder ist leer → Default zurückgeben
        print("[certmanager] INFO: ca_config.json fehlt oder ist leer – verwende Default-Konfiguration.")
        return default

    try:
        with open(CA_CONFIG_JSON_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)

        # Sections mit Defaults mergen (so sind Felder optional)
        cfg = {
            "database": {**default["database"], **data.get("database", {})},
            "taskrunner": {**default["taskrunner"], **data.get("taskrunner", {})},
            "storage": {**default["storage"], **data.get("storage", {})},
            "auth": {**default["auth"], **data.get("auth", {})},
            "pki": {**default["pki"], **data.get("pki", {})},
        }
        return cfg
    except Exception as e:
        print(f"[certmanager] WARN: ca_config.json konnte nicht gelesen/geparst werden ({e}) – verwende Default-Konfiguration.")
        return default


_CA_CONFIG = _load_ca_config()

# ---------------------------------------------------------------------------
# Datenbank-Konfiguration
# ---------------------------------------------------------------------------

DB_FILENAME = _CA_CONFIG["database"]["filename"]
DB_PATH = os.path.join(BASE_DIR, DB_FILENAME)
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

SQLALCHEMY_DATABASE_URI = f"sqlite:///{DB_PATH}"
SQLALCHEMY_ECHO = bool(_CA_CONFIG["database"]["sqlalchemy_echo"])

# ---------------------------------------------------------------------------
# Secret Key (nicht aus JSON, sondern primär aus Umgebung)
# ---------------------------------------------------------------------------

SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "change-this-in-production")

# ---------------------------------------------------------------------------
# Storage-Verzeichnisse (relative Pfade aus JSON, Basis: BASE_DIR)
# ---------------------------------------------------------------------------

CA_STORAGE_DIR = os.path.join(BASE_DIR, _CA_CONFIG["storage"]["ca_dir"])
CERT_STORAGE_DIR = os.path.join(BASE_DIR, _CA_CONFIG["storage"]["cert_dir"])
CSR_STORAGE_DIR = os.path.join(BASE_DIR, _CA_CONFIG["storage"]["csr_dir"])
PROFILE_DATA_DIR = os.path.join(BASE_DIR, _CA_CONFIG["storage"]["profile_data_dir"])

os.makedirs(CA_STORAGE_DIR, exist_ok=True)
os.makedirs(CERT_STORAGE_DIR, exist_ok=True)
os.makedirs(CSR_STORAGE_DIR, exist_ok=True)
os.makedirs(PROFILE_DATA_DIR, exist_ok=True)

# ---------------------------------------------------------------------------
# Taskrunner
# ---------------------------------------------------------------------------

TASKRUNNER_POLL_INTERVAL = int(_CA_CONFIG["taskrunner"]["poll_interval"])

# ---------------------------------------------------------------------------
# Authentication / Authorization
#   - ENV hat Vorrang vor JSON
# ---------------------------------------------------------------------------

_auth_env = os.environ.get("CERTMGR_AUTH_ENABLED")
if _auth_env is None:
    AUTH_ENABLED = bool(_CA_CONFIG["auth"]["enabled_default"])
else:
    AUTH_ENABLED = _auth_env not in ("0", "false", "False")

AUTH_DEFAULT_ADMIN_USER = os.environ.get(
    "CERTMGR_ADMIN_USER",
    _CA_CONFIG["auth"]["default_admin_user"],
)

AUTH_DEFAULT_ADMIN_PASSWORD = os.environ.get(
    "CERTMGR_ADMIN_PASSWORD",
    _CA_CONFIG["auth"]["default_admin_password"],
)

# ---------------------------------------------------------------------------
# PKI / CRL-URL
# ---------------------------------------------------------------------------

CRL_URL = os.environ.get(
    "CERTMGR_CRL_URL",
    _CA_CONFIG["pki"]["crl_url"],
)

# ---------------------------------------------------------------------------
# CA-Info (Metadaten) aus separater JSON: config/ca_info.json
# ---------------------------------------------------------------------------

def load_ca_info():
    """Lädt die CA-Metadaten aus config/ca_info.json.

    Fällt auf Default-Werte zurück, wenn Datei fehlt oder ungültig ist.
    """
    try:
        with open(CA_INFO_JSON_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)

        return {
            "name": data.get("name", "Unbekannte CA"),
            "organization": data.get("organization", "n/a"),
            "scope": data.get("scope", "n/a"),
            "contact_email": data.get("contact_email", "n/a"),
            "contact_phone": data.get("contact_phone", "n/a"),
            "contact_url": data.get("contact_url", ""),
            "policy_note": data.get("policy_note", ""),
        }
    except Exception as e:
        print(f"[certmanager] WARN: ca_info.json konnte nicht geladen werden: {e}")
        return {
            "name": "Unbekannte CA",
            "organization": "n/a",
            "scope": "n/a",
            "contact_email": "n/a",
            "contact_phone": "n/a",
            "contact_url": "",
            "policy_note": "",
        }

