import os
import json
import glob
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, send_file, abort
)
from datetime import datetime, timedelta
from sqlalchemy import func

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID


from ca_config_admin import ca_config_admin_bp

from config import SECRET_KEY, CERT_STORAGE_DIR, CA_STORAGE_DIR, CSR_STORAGE_DIR, PROFILE_DATA_DIR
from config import load_ca_info
from ca_info_admin import ca_info_admin_bp




from database import SessionLocal, engine
from models import Base, Certificate, Task, CAProfile, Ticket, CSRRequest
from ca_utils import (
    create_pkcs12_bundle,
    ensure_default_ca_profiles,
    rebuild_crl,
)


# NEU: Auth-Modul
from auth import login_required, role_required, init_auth, get_current_user


# NEU: Docu-Modul
from app_docu import docs_bp
from app_docu_admin import docs_admin_bp


APP_VERSION = "0.8.0"
app = Flask(__name__)
app.secret_key = SECRET_KEY

Base.metadata.create_all(bind=engine)


#NEU: CRL Url
from config import CRL_URL



# NEU: Auth initialisieren (beachtet AUTH_ENABLED in config.py/auth.py)
init_auth(app)
app.register_blueprint(ca_info_admin_bp)
app.register_blueprint(ca_config_admin_bp)

# app_docu: Docu--Blueprint registrieren
app.register_blueprint(docs_bp)
app.register_blueprint(docs_admin_bp)


DEVICE_TYPES = ["router", "server", "switch", "other"]

def get_db():
    return SessionLocal()


def load_certificate_profiles():
    """Lädt alle Zertifikatsprofile aus PROFILE_DATA_DIR (*.json)."""
    profiles = []
    pattern = os.path.join(PROFILE_DATA_DIR, "*.json")
    for path in glob.glob(pattern):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            continue  # kaputte Datei ignorieren

        # Dateiname als Fallback-ID/Label
        profile_id = os.path.splitext(os.path.basename(path))[0]
        data.setdefault("id", profile_id)
        data.setdefault("label", profile_id)
        profiles.append(data)
    return profiles

@app.teardown_appcontext
def remove_session(exc=None):
    pass

@app.route("/")
@login_required
def index():
    db = get_db()
    certs = db.query(Certificate).order_by(Certificate.created_at.desc()).all()
    tasks = db.query(Task).order_by(Task.created_at.desc()).limit(10).all()
    db.close()
    return render_template("index.html", certificates=certs, tasks=tasks, device_types=DEVICE_TYPES, app_version=APP_VERSION)

@app.route("/certificates")
@login_required
def certificates():
    db = get_db()
    certs = db.query(Certificate).order_by(Certificate.created_at.desc()).all()
    db.close()
    return render_template("certificates.html", certificates=certs, device_types=DEVICE_TYPES)


@app.route("/certificates/new")
@login_required
def certificate_new():
    profiles = load_certificate_profiles()
    return render_template(
        "certificate_new.html",
        device_types=DEVICE_TYPES,
        profiles=profiles,
    )

@app.route("/certificates/create", methods=["POST"])
@login_required
def create_certificate():
    db = get_db()
    common_name = request.form.get("common_name")
    device_type = request.form.get("device_type")
    validity_days = int(request.form.get("validity_days", "365"))
    author = request.form.get("author") or None
    comment = request.form.get("comment") or None
    ticket_reason = request.form.get("ticket_reason") or f"Erstellung Zertifikat für {common_name}"
    san = request.form.get("san") or None

    if not common_name or device_type not in DEVICE_TYPES:
        flash("Bitte Common Name und gültigen Gerätetyp angeben.", "danger")
        db.close()
        return redirect(url_for("index"))

    cert = Certificate(
        common_name=common_name,
        device_type=device_type,
        status="pending",
        author=author,
        comment=comment,
        source="local",
        san=san,
    )
    db.add(cert)
    db.flush()

    ticket = Ticket(
        type="create",
        status="open",
        reason=ticket_reason,
        requested_by=author,
        related_device=common_name,
        certificate=cert,
    )
    db.add(ticket)
    db.flush()

    payload = {
        "validity_days": validity_days,
    }

    task = Task(
        type="create_cert",
        status="queued",
        certificate_id=cert.id,
        ticket_id=ticket.id,
        payload=json.dumps(payload),
    )
    db.add(task)
    db.commit()
    db.close()
    flash("Zertifikatsauftrag wurde in die Queue gelegt (Ticket wurde angelegt).", "success")
    return redirect(url_for("index"))

@app.route("/certificates/<int:cert_id>/revoke", methods=["POST"])
@role_required("operator", "admin", "manager")
def revoke_certificate(cert_id):
    db = get_db()
    cert = db.query(Certificate).get(cert_id)
    if not cert:
        flash("Zertifikat nicht gefunden.", "danger")
        db.close()
        return redirect(url_for("index"))

    reason = request.form.get("reason", "")
    ticket_reason = reason or f"Revocation Zertifikat {cert.common_name}"

    ticket = Ticket(
        type="revoke",
        status="open",
        reason=ticket_reason,
        requested_by=None,
        related_device=cert.common_name,
        certificate=cert,
    )
    db.add(ticket)
    db.flush()

    task = Task(
        type="revoke_cert",
        status="queued",
        certificate_id=cert.id,
        ticket_id=ticket.id,
        payload=json.dumps({"reason": reason}),
    )
    db.add(task)
    db.commit()
    db.close()

    flash("Revocation-Auftrag in Queue gelegt (Ticket wurde angelegt).", "success")
    return redirect(url_for("index"))

@app.route("/certificates/<int:cert_id>/delete", methods=["POST"])
@login_required
def delete_certificate(cert_id):
    db = get_db()
    cert = db.query(Certificate).get(cert_id)
    if not cert:
        flash("Zertifikat nicht gefunden.", "danger")
        db.close()
        return redirect(url_for("index"))

    ticket = Ticket(
        type="delete",
        status="open",
        reason=f"Löschen Zertifikat {cert.common_name}",
        requested_by=None,
        related_device=cert.common_name,
        certificate=cert,
    )
    db.add(ticket)
    db.flush()

    task = Task(
        type="delete_cert",
        status="queued",
        certificate_id=cert.id,
        ticket_id=ticket.id,
        payload=json.dumps({}),
    )
    db.add(task)
    db.commit()
    db.close()

    flash("Löschauftrag in Queue gelegt (Ticket wurde angelegt).", "warning")
    return redirect(url_for("index"))

@app.route("/tasks")
@login_required
def tasks_view():
    db = get_db()
    tasks = db.query(Task).order_by(Task.created_at.desc()).all()
    db.close()
    return render_template("tasks.html", tasks=tasks)

@app.route("/tickets")
@login_required
def tickets_view():
    db = get_db()
    tickets = db.query(Ticket).order_by(Ticket.created_at.desc()).all()
    db.close()
    return render_template("tickets.html", tickets=tickets)

# --- CSR-Modul ---

@app.route("/csr")
@login_required
def csr_list():
    db = get_db()
    csrs = db.query(CSRRequest).order_by(CSRRequest.created_at.desc()).all()
    db.close()
    return render_template("csr_list.html", csrs=csrs)

@app.route("/csr/new", methods=["GET", "POST"])
@login_required
def csr_new():
    if request.method == "GET":
        return render_template("csr_new.html", device_types=DEVICE_TYPES)

    db = get_db()
    csr_pem = request.form.get("csr_pem", "")
    device_type = request.form.get("device_type") or "other"
    validity_days = int(request.form.get("validity_days", "365"))
    requested_by = request.form.get("requested_by") or None
    comment = request.form.get("comment") or None

    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    except Exception as e:
        db.close()
        flash(f"CSR konnte nicht gelesen werden: {e}", "danger")
        return redirect(url_for("csr_new"))

    try:
        cn_attr = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0]
        cn = cn_attr.value
    except Exception:
        cn = "unknown"

    cert = Certificate(
        common_name=cn,
        device_type=device_type,
        status="pending",
        author=requested_by,
        comment=comment,
        source="csr",
    )
    db.add(cert)
    db.flush()

    ticket = Ticket(
        type="csr_sign",
        status="open",
        reason=f"Signierung CSR für {cn}",
        requested_by=requested_by,
        related_device=cn,
        certificate=cert,
    )
    db.add(ticket)
    db.flush()

    csr_req = CSRRequest(
        common_name=cn,
        device_type=device_type,
        status="pending",
        csr_pem=csr_pem,
        certificate_id=cert.id,
        ticket_id=ticket.id,
        requested_by=requested_by,
        comment=comment,
    )
    db.add(csr_req)
    db.flush()

    csr_path = os.path.join(CSR_STORAGE_DIR, f"{csr_req.id}.csr")
    with open(csr_path, "w", encoding="utf-8") as f:
        f.write(csr_pem)
    csr_req.csr_path = csr_path

    payload = {
        "validity_days": validity_days,
    }

    task = Task(
        type="sign_csr",
        status="queued",
        certificate_id=cert.id,
        ticket_id=ticket.id,
        csr_request_id=csr_req.id,
        payload=json.dumps(payload),
    )
    db.add(task)
    db.commit()
    db.close()

    flash("CSR wurde gespeichert und ein Signier-Task (mit Ticket) angelegt.", "success")
    return redirect(url_for("csr_list"))

@app.route("/csr/<int:csr_id>/download")
@login_required
def csr_download(csr_id):
    db = get_db()
    csr_req = db.query(CSRRequest).get(csr_id)
    db.close()
    if not csr_req or not csr_req.csr_path or not os.path.exists(csr_req.csr_path):
        abort(404)
    return send_file(
        csr_req.csr_path,
        as_attachment=True,
        download_name=f"csr_{csr_id}.pem",
        mimetype="application/x-pem-file",
    )

# --- CA-Verwaltung ---

def _cert_info_from_path(path: str):
    if not path or not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before,
        "not_after": cert.not_valid_after,
        "serial": hex(cert.serial_number),
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "path": path,
    }

@app.route("/ca")
@login_required
def ca_overview():
    db = get_db()
    root, issuing = ensure_default_ca_profiles(db)
    root_info = _cert_info_from_path(root.cert_path)
    issuing_info = _cert_info_from_path(issuing.cert_path)
    db.close()
    return render_template("ca.html", root=root_info, issuing=issuing_info)

@app.route("/ca/setup", methods=["GET", "POST"])
@login_required
def ca_setup():
    db = get_db()
    root, issuing = ensure_default_ca_profiles(db)

    if request.method == "POST":
        root.country = request.form.get("root_country") or None
        root.state = request.form.get("root_state") or None
        root.locality = request.form.get("root_locality") or None
        root.organization = request.form.get("root_organization") or None
        root.organizational_unit = request.form.get("root_ou") or None
        root.common_name = request.form.get("root_cn") or root.common_name
        root.key_size = int(request.form.get("root_key_size") or root.key_size or 4096)
        root.validity_days = int(request.form.get("root_validity_days") or root.validity_days or 3650)
        root.path_length = int(request.form.get("root_path_length") or root.path_length or 1)

        issuing.country = request.form.get("iss_country") or None
        issuing.state = request.form.get("iss_state") or None
        issuing.locality = request.form.get("iss_locality") or None
        issuing.organization = request.form.get("iss_organization") or None
        issuing.organizational_unit = request.form.get("iss_ou") or None
        issuing.common_name = request.form.get("iss_cn") or issuing.common_name
        issuing.key_size = int(request.form.get("iss_key_size") or issuing.key_size or 4096)
        issuing.validity_days = int(request.form.get("iss_validity_days") or issuing.validity_days or 3650)
        issuing.path_length = int(request.form.get("iss_path_length") or issuing.path_length or 0)

        db.commit()
        db.close()
        flash("CA-Profile wurden aktualisiert. Änderungen an Krypto-Parametern greifen nach Neugenerierung (CA-Reset).", "success")
        return redirect(url_for("ca_setup"))

    db.refresh(root)
    db.refresh(issuing)
    db.close()
    return render_template("ca_setup.html", root=root, issuing=issuing)

@app.route("/ca/root_cert.pem")
#@login_required
def download_root_cert():
    db = get_db()
    root, _ = ensure_default_ca_profiles(db)
    path = root.cert_path
    db.close()
    if not path or not os.path.exists(path):
        abort(404)
    return send_file(
        path,
        as_attachment=True,
        download_name="root_cert.pem",
        mimetype="application/x-pem-file",
    )

@app.route("/ca/issuing_cert.pem")
#@login_required
def download_issuing_cert():
    db = get_db()
    _, issuing = ensure_default_ca_profiles(db)
    path = issuing.cert_path
    db.close()
    if not path or not os.path.exists(path):
        abort(404)
    return send_file(
        path,
        as_attachment=True,
        download_name="issuing_cert.pem",
        mimetype="application/x-pem-file",
    )

@app.route("/ca/reset", methods=["POST"])
@role_required("manager")
def ca_reset():
    db = get_db()
    profiles = db.query(CAProfile).all()
    for ca in profiles:
        for path in [ca.key_path, ca.cert_path]:
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
        ca.key_path = None
        ca.cert_path = None
        ca.not_before = None
        ca.not_after = None
    db.commit()

    ensure_default_ca_profiles(db)
    db.close()
    flash("CA-Hierarchie wurde mit bestehenden Profil-Einstellungen neu erzeugt. Achtung: Clients müssen neue CA-Kette erhalten.", "warning")
    return redirect(url_for("ca_overview"))

@app.route("/ca/crl.pem")
@login_required
def download_crl():
    crl_path = os.path.join(CA_STORAGE_DIR, "crl.pem")
    if not os.path.exists(crl_path):
        db = get_db()
        try:
            crl_path = rebuild_crl(db)
        except Exception:
            db.close()
            abort(404)
        db.close()
    return send_file(
        crl_path,
        as_attachment=True,
        download_name="crl.pem",
        mimetype="application/x-pem-file",
    )

# --- Export-Endpunkte ---

@app.route("/certificates/<int:cert_id>/export/cert.pem")
@login_required
def export_cert_pem(cert_id):
    db = get_db()
    cert = db.query(Certificate).get(cert_id)
    db.close()
    if not cert or not cert.cert_path:
        abort(404)
    if not os.path.exists(cert.cert_path):
        abort(404)
    return send_file(
        cert.cert_path,
        as_attachment=True,
        download_name=f"{cert.common_name}_cert.pem",
        mimetype="application/x-pem-file",
    )

@app.route("/certificates/<int:cert_id>/export/key.pem")
@role_required("operator")
def export_key_pem(cert_id):
    db = get_db()
    cert = db.query(Certificate).get(cert_id)
    db.close()
    if not cert or not cert.key_path:
        abort(404)
    if cert.status == "deleted":
        abort(404)
    if not os.path.exists(cert.key_path):
        abort(404)
    return send_file(
        cert.key_path,
        as_attachment=True,
        download_name=f"{cert.common_name}_key.pem",
        mimetype="application/x-pem-file",
    )

@app.route("/certificates/<int:cert_id>/export/p12", methods=["GET", "POST"])
@role_required("operator")
def export_p12(cert_id):
    db = get_db()
    cert = db.query(Certificate).get(cert_id)
    db.close()
    if not cert:
        abort(404)

    if request.method == "GET":
        return render_template("export_p12.html", cert=cert)

    password = request.form.get("password")
    if not password:
        flash("Bitte ein Passwort für die PKCS#12-Datei angeben.", "danger")
        return redirect(url_for("export_p12", cert_id=cert_id))

    try:
        p12_bytes = create_pkcs12_bundle(cert, password)
    except Exception as e:
        flash(f"Fehler beim Erzeugen der PKCS#12-Datei: {e}", "danger")
        return redirect(url_for("export_p12", cert_id=cert_id))

    filename = f"{cert.common_name}.p12".replace(" ", "_")
    tmp_path = os.path.join(CERT_STORAGE_DIR, f"{cert.id}.p12")
    with open(tmp_path, "wb") as f:
        f.write(p12_bytes)

    db = get_db()
    cert_db = db.query(Certificate).get(cert_id)
    cert_db.p12_path = tmp_path
    db.commit()
    db.close()

    return send_file(
        tmp_path,
        as_attachment=True,
        download_name=filename,
        mimetype="application/x-pkcs12",
    )


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()

    # Gesamtanzahl Zertifikate
    total_certs = db.query(func.count(Certificate.id)).scalar() or 0

    # Pro Gerätetyp
    certs_by_device = (
        db.query(Certificate.device_type, func.count(Certificate.id))
        .group_by(Certificate.device_type)
        .all()
    )

    # Status-Zahlen
    revoked_count = (
        db.query(func.count(Certificate.id))
        .filter(Certificate.status == "revoked")
        .scalar() or 0
    )
    deleted_count = (
        db.query(func.count(Certificate.id))
        .filter(Certificate.status == "deleted")
        .scalar() or 0
    )

    # Neu in den letzten 30 Tagen
    now = datetime.utcnow()
    last_30 = now - timedelta(days=30)
    new_last_30 = (
        db.query(func.count(Certificate.id))
        .filter(Certificate.created_at >= last_30)
        .scalar() or 0
    )

    # Laufzeitende demnächst (nur aktive Zertifikate)
    one_week = now + timedelta(days=7)
    one_month = now + timedelta(days=30)
    three_months = now + timedelta(days=90)

    exp_1w = (
        db.query(func.count(Certificate.id))
        .filter(
            Certificate.status == "active",
            Certificate.not_after != None,
            Certificate.not_after <= one_week,
        )
        .scalar() or 0
    )
    exp_1m = (
        db.query(func.count(Certificate.id))
        .filter(
            Certificate.status == "active",
            Certificate.not_after != None,
            Certificate.not_after <= one_month,
        )
        .scalar() or 0
    )
    exp_3m = (
        db.query(func.count(Certificate.id))
        .filter(
            Certificate.status == "active",
            Certificate.not_after != None,
            Certificate.not_after <= three_months,
        )
        .scalar() or 0
    )

    # CA-Infos
    root, issuing = ensure_default_ca_profiles(db)
    root_info = _cert_info_from_path(root.cert_path)
    issuing_info = _cert_info_from_path(issuing.cert_path)

    # letzte Tasks
    tasks = (
        db.query(Task)
        .order_by(Task.created_at.desc())
        .limit(10)
        .all()
    )

    db.close()

    return render_template(
        "dashboard.html",
        total_certs=total_certs,
        certs_by_device=certs_by_device,
        revoked_count=revoked_count,
        deleted_count=deleted_count,
        new_last_30=new_last_30,
        exp_1w=exp_1w,
        exp_1m=exp_1m,
        exp_3m=exp_3m,
        root_info=root_info,
        issuing_info=issuing_info,
        tasks=tasks,
    )


@app.route("/profile")
@login_required
def profile():
    user = get_current_user()
    return render_template("profile.html", user=user)



@app.route("/info")
def info():
    """Öffentliche Informationsseite zur CA (ohne Login).

    - Basisinformationen aus ca_info.CA_INFO
    - Aktuelle Root- und Issuing-CA inkl. Fingerprint
    - Download-Links für CA-Zertifikate
    """
    db = get_db()
    root, issuing = ensure_default_ca_profiles(db)
    root_info = _cert_info_from_path(root.cert_path)
    issuing_info = _cert_info_from_path(issuing.cert_path)
    db.close()
    
    ca_info = load_ca_info()
    return render_template(
        "info.html",
        ca_info=ca_info,
        root_info=root_info,
        issuing_info=issuing_info,
        crl_url=CRL_URL,
    )


@app.route("/impressum")
def impressum():
    return render_template("impressum.html")


@app.route("/datenschutz")
def datenschutz():
    return render_template("datenschutz.html")


from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
# (falls du die Imports oben noch nicht so drin hast)

@app.route("/certificates/<int:cert_id>")
@login_required
def certificate_detail(cert_id):
    db = get_db()
    cert = db.query(Certificate).get(cert_id)
    db.close()
    if not cert:
        abort(404)

    x509_info = None

    # Versuche, das tatsächliche Zertifikat einzulesen und zu analysieren
    if cert.cert_path and os.path.exists(cert.cert_path):
        try:
            # Text lesen, damit wir ggf. mehrere PEM-Blöcke erkennen können
            with open(cert.cert_path, "r", encoding="utf-8") as f:
                pem_text = f.read()

            # Ersten PEM-Block extrahieren
            begin_marker = "-----BEGIN CERTIFICATE-----"
            end_marker = "-----END CERTIFICATE-----"

            start = pem_text.find(begin_marker)
            end = pem_text.find(end_marker, start)

            if start == -1 or end == -1:
                raise ValueError("Kein gültiger PEM-Zertifikatsblock gefunden.")

            end += len(end_marker)
            first_pem_block = pem_text[start:end]
            pem_data = first_pem_block.encode("utf-8")

            cert_obj = x509.load_pem_x509_certificate(pem_data)

            # Public-Key-Infos
            pubkey = cert_obj.public_key()
            key_type = "unbekannt"
            key_size = None
            key_detail = ""

            if isinstance(pubkey, rsa.RSAPublicKey):
                key_type = "RSA"
                key_size = pubkey.key_size
                key_detail = f"RSA {key_size} Bit"
            elif isinstance(pubkey, ec.EllipticCurvePublicKey):
                key_type = "EC"
                key_size = pubkey.key_size
                curve_name = getattr(pubkey.curve, "name", "unbekannte Kurve")
                key_detail = f"Elliptic Curve ({curve_name}, {key_size} Bit)"
            elif isinstance(pubkey, dsa.DSAPublicKey):
                key_type = "DSA"
                key_size = pubkey.key_size
                key_detail = f"DSA {key_size} Bit"

            # Signatur-Hash-Algorithmus
            try:
                sig_algo = cert_obj.signature_hash_algorithm.name
            except Exception:
                sig_algo = "unbekannt"

            # EKU (Extended Key Usage)
            eku_list = []
            try:
                eku_ext = cert_obj.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
                eku = eku_ext.value
                for oid in eku:
                    name = getattr(oid, "_name", None) or oid.dotted_string
                    eku_list.append(name)
            except x509.ExtensionNotFound:
                eku_list = None
            except Exception:
                eku_list = None

            x509_info = {
                "subject": cert_obj.subject.rfc4514_string(),
                "issuer": cert_obj.issuer.rfc4514_string(),
                "serial": hex(cert_obj.serial_number),
                "not_before": cert_obj.not_valid_before,
                "not_after": cert_obj.not_valid_after,
                "signature_algorithm": sig_algo,
                "key_type": key_type,
                "key_size": key_size,
                "key_detail": key_detail,
                "eku": eku_list,
            }

        except Exception as e:
            # Fürs Debugging könntest du hier temporär loggen:
            # print(f"[certmanager] Fehler beim Lesen von {cert.cert_path}: {e}")
            x509_info = None

    return render_template(
        "certificate_detail.html",
        cert=cert,
        x509_info=x509_info,
    )




@app.route("/ca/crl/info")
def crl_info():
    """
    Zeigt eine Übersicht der gesperrten Zertifikate (status = 'revoked') an.
    Öffentlich abrufbar, damit sie von Info-Seite aus verlinkt werden kann.
    """
    db = get_db()
    revoked = (
        db.query(Certificate)
        .filter(Certificate.status == "revoked")
        .order_by(Certificate.revoked_at.desc().nullslast(), Certificate.id.desc())
        .all()
    )
    db.close()

    return render_template("crl_info.html", revoked_certs=revoked)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

