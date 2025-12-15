import json

from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
)

from auth import login_required, role_required
from config import CA_CONFIG_JSON_PATH

# Blueprint für die CA-Konfig-Administration
ca_config_admin_bp = Blueprint(
    "ca_config_admin",
    __name__,
    url_prefix="/admin/ca-config",
)


def _load_ca_config_for_ui():
    """Lädt die CA-Konfiguration für das Formular mit sinnvollen Default-Werten."""
    default = {
        "database": {
            "filename": "certmanager.db",
            "sqlalchemy_echo": False,
        },
        "taskrunner": {
            "poll_interval": 5,
        },
        "storage": {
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

    try:
        with open(CA_CONFIG_JSON_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)

        cfg = {
            "database": {**default["database"], **data.get("database", {})},
            "taskrunner": {**default["taskrunner"], **data.get("taskrunner", {})},
            "storage": {**default["storage"], **data.get("storage", {})},
            "auth": {**default["auth"], **data.get("auth", {})},
            "pki": {**default["pki"], **data.get("pki", {})},
        }
        return cfg
    except Exception as e:
        print(f"[certmanager] WARN: ca_config.json konnte nicht geladen werden (UI): {e}")
        return default


@ca_config_admin_bp.route("/", methods=["GET", "POST"])
@login_required
@role_required("manager")  # nur Manager dürfen die Betriebs-Config ändern
def edit_ca_config():
    """Admin-UI für die Bearbeitung von config/ca_config.json."""

    cfg = _load_ca_config_for_ui()

    if request.method == "POST":
        # --- Database ---
        db_filename = request.form.get("database_filename", "").strip()
        sqlalchemy_echo = request.form.get("database_sqlalchemy_echo") == "on"

        # --- Taskrunner ---
        poll_interval_raw = request.form.get("taskrunner_poll_interval", "5").strip()
        try:
            poll_interval = int(poll_interval_raw)
        except ValueError:
            poll_interval = 5

        # --- Storage ---
        ca_dir = request.form.get("storage_ca_dir", "").strip() or "ca"
        cert_dir = request.form.get("storage_cert_dir", "").strip() or "certs"
        csr_dir = request.form.get("storage_csr_dir", "").strip() or "csrs"
        profile_data_dir = request.form.get("storage_profile_data_dir", "").strip() or "data"

        # --- Auth ---
        auth_enabled_default = request.form.get("auth_enabled_default") == "on"
        auth_default_admin_user = request.form.get("auth_default_admin_user", "").strip() or "admin"
        auth_default_admin_password = request.form.get("auth_default_admin_password", "").strip() or "change-me-admin-password"

        # --- PKI ---
        crl_url = request.form.get("pki_crl_url", "").strip() or "http://localhost:5000/ca/crl.pem"

        if not db_filename:
            flash("Der Datenbank-Dateiname darf nicht leer sein.", "danger")
            return render_template(
                "ca_config_edit.html",
                cfg=cfg,
            )

        new_cfg = {
            "database": {
                "filename": db_filename,
                "sqlalchemy_echo": sqlalchemy_echo,
            },
            "taskrunner": {
                "poll_interval": poll_interval,
            },
            "storage": {
                "ca_dir": ca_dir,
                "cert_dir": cert_dir,
                "csr_dir": csr_dir,
                "profile_data_dir": profile_data_dir,
            },
            "auth": {
                "enabled_default": auth_enabled_default,
                "default_admin_user": auth_default_admin_user,
                "default_admin_password": auth_default_admin_password,
            },
            "pki": {
                "crl_url": crl_url,
            },
        }

        try:
            with open(CA_CONFIG_JSON_PATH, "w", encoding="utf-8") as f:
                json.dump(new_cfg, f, ensure_ascii=False, indent=2)

            flash("CA-Konfiguration wurde erfolgreich aktualisiert. Ein Neustart des Dienstes ist erforderlich, damit alle Änderungen wirksam werden.", "success")
            return redirect(url_for("ca_config_admin.edit_ca_config"))
        except Exception as e:
            flash(f"Fehler beim Speichern der CA-Konfiguration: {e}", "danger")

    # GET oder Fehler → Formular anzeigen
    return render_template("ca_config_edit.html", cfg=cfg)

