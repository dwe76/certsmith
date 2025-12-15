import os
from datetime import datetime
from functools import wraps

from flask import (
    Blueprint,
    request,
    redirect,
    url_for,
    flash,
    session,
    abort,
    render_template,
)

from sqlalchemy import Column, Integer, String, Boolean, DateTime
from sqlalchemy.orm import Session
from werkzeug.security import generate_password_hash, check_password_hash

from config import AUTH_ENABLED, AUTH_DEFAULT_ADMIN_USER, AUTH_DEFAULT_ADMIN_PASSWORD
from database import SessionLocal
from models import Base

# ----------------------------------------------------------
# User-Modell (SQLAlchemy)
# ----------------------------------------------------------

class User(Base):
    """Einfaches User-Modell für Authentifizierung und Rollenverwaltung.

    Rollen / Gruppen:
        - viewer   (nur lesen)
        - operator (Zertifikate/CSRs anlegen, Key/P12 exportieren)
        - auditor  (Revocation)
        - manager  (volle Rechte inkl. CA & Userverwaltung)
    """

    __tablename__ = "users"
    __table_args__ = {"extend_existing": True}

    id = Column(Integer, primary_key=True)
    username = Column(String(100), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="viewer")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


# ----------------------------------------------------------
# Helper-Funktionen
# ----------------------------------------------------------

def _get_db() -> Session:
    return SessionLocal()


def get_current_user():
    """Gibt ein einfaches Dict für den aktuellen User zurück oder None."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    return {
        "id": user_id,
        "username": session.get("username"),
        "role": session.get("role"),
    }


def ensure_default_admin_user() -> None:
    """Stellt sicher, dass es einen Default-Manager-User gibt.

    Nur aktiv, wenn AUTH_ENABLED = True.
    Zugangsdaten:
        Benutzername: AUTH_DEFAULT_ADMIN_USER
        Passwort: AUTH_DEFAULT_ADMIN_PASSWORD (nur beim ersten Anlegen)
    Rolle:
        manager
    """
    if not AUTH_ENABLED:
        return

    db = _get_db()
    try:
        # 1) Gibt es bereits einen User mit diesem Benutzernamen?
        user = db.query(User).filter(User.username == AUTH_DEFAULT_ADMIN_USER).first()
        if user:
            changed = False

            # Wenn der User keine manager-Rolle hat, heben wir ihn hoch
            if user.role != "manager":
                user.role = "manager"
                changed = True

            # Falls deaktiviert, wieder aktivieren
            if not user.is_active:
                user.is_active = True
                changed = True

            if changed:
                db.commit()
                print(f"[certmanager] Default manager user '{AUTH_DEFAULT_ADMIN_USER}' aktualisiert (Rolle/Status).")
            else:
                print(f"[certmanager] Default manager user '{AUTH_DEFAULT_ADMIN_USER}' existiert bereits.")
            return

        # 2) Kein User mit diesem Namen -> neuen Manager anlegen
        manager = User(
            username=AUTH_DEFAULT_ADMIN_USER,
            role="manager",
            is_active=True,
        )
        manager.set_password(AUTH_DEFAULT_ADMIN_PASSWORD)
        db.add(manager)
        db.commit()
        print(f"[certmanager] Default manager user created: {AUTH_DEFAULT_ADMIN_USER}")

    finally:
        db.close()


# ----------------------------------------------------------
# Decorators
# ----------------------------------------------------------

def login_required(view):
    """Decorator: Route nur für angemeldete Nutzer.

    Wenn AUTH_ENABLED = False, ist dieser Decorator ein No-Op.
    """
    if not AUTH_ENABLED:
        # Auth ist deaktiviert – keine Einschränkung
        return view

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Bitte melden Sie sich an.", "warning")
            return redirect(url_for("auth.login", next=request.url))
        return view(*args, **kwargs)

    return wrapped


def role_required(*required_roles):
    """Decorator: Route nur für bestimmte Rolle(n).

    Beispiel:
      @role_required("manager")
      @role_required("auditor", "manager")
    """

    # Wenn Auth deaktiviert ist: keine Einschränkung
    if not AUTH_ENABLED:
        def no_auth_decorator(view):
            return view
        return no_auth_decorator

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                flash("Bitte melden Sie sich an.", "warning")
                return redirect(url_for("auth.login", next=request.url))

            role = session.get("role")
            if role not in required_roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator

def off_single_role_required(*required_roles):
    """Decorator: Route nur für bestimmte Rollen (z.B. 'operator', 'manager').

    Wenn AUTH_ENABLED = False, ist dieser Decorator ein No-Op.
    """

    def decorator(view):
        if not AUTH_ENABLED:
            # Auth deaktiviert – keine Einschränkung
            return view

        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                flash("Bitte melden Sie sich an.", "warning")
                return redirect(url_for("auth.login", next=request.url))

            role = session.get("role")
            if role not in required_roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


# ----------------------------------------------------------
# Flask Blueprint für Login / Logout & User-Admin
# ----------------------------------------------------------

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Einfache Login-Route mit Username/Passwort."""
    if not AUTH_ENABLED:
        flash("Authentifizierung ist deaktiviert.", "info")
        # Wenn Auth aus ist, leite einfach zur Startseite
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = _get_db()
        try:
            user = (
                db.query(User)
                .filter(User.username == username, User.is_active == True)
                .first()
            )
            if user and user.check_password(password):
                session.clear()
                session["user_id"] = user.id
                session["username"] = user.username
                session["role"] = user.role
                flash("Erfolgreich angemeldet.", "success")

                next_url = request.args.get("next")
                if next_url:
                    return redirect(next_url)
                # Fallback auf Dashboard oder Startseite
                try:
                    return redirect(url_for("dashboard"))
                except Exception:
                    return redirect(url_for("index"))
            else:
                flash("Ungültiger Benutzername oder Passwort.", "danger")
        finally:
            db.close()

    return render_template("login.html")


@auth_bp.route("/logout")
def logout():
    if AUTH_ENABLED:
        session.clear()
        flash("Sie wurden abgemeldet.", "success")
    return redirect(url_for("auth.login") if AUTH_ENABLED else url_for("index"))


# ----------------------------------------------------------
# User-Administration (nur für manager)
# ----------------------------------------------------------

@auth_bp.route("/users")
@role_required("manager")
def user_list():
    db = _get_db()
    users = db.query(User).order_by(User.username.asc()).all()
    db.close()
    return render_template("user_list.html", users=users)


@auth_bp.route("/users/new", methods=["GET", "POST"])
@role_required("manager")
def user_new():
    if request.method == "GET":
        return render_template("user_new.html")

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    role = request.form.get("role") or "viewer"
    is_active = bool(request.form.get("is_active"))

    if not username or not password:
        flash("Bitte Benutzername und Passwort angeben.", "danger")
        return redirect(url_for("auth.user_new"))

    if role not in ("viewer", "operator", "auditor", "manager"):
        flash("Ungültige Rolle.", "danger")
        return redirect(url_for("auth.user_new"))

    db = _get_db()
    try:
        # Prüfen, ob Benutzer bereits existiert
        existing = db.query(User).filter(User.username == username).first()
        if existing:
            flash("Benutzername ist bereits vergeben.", "danger")
            return redirect(url_for("auth.user_new"))

        user = User(
            username=username,
            role=role,
            is_active=is_active,
        )
        user.set_password(password)
        db.add(user)
        db.commit()
        flash("Benutzer wurde angelegt.", "success")
    finally:
        db.close()

    return redirect(url_for("auth.user_list"))


@auth_bp.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@role_required("manager")
def user_edit(user_id):
    db = _get_db()
    user = db.query(User).get(user_id)
    if not user:
        db.close()
        flash("Benutzer nicht gefunden.", "danger")
        return redirect(url_for("auth.user_list"))

    if request.method == "GET":
        db.close()
        return render_template("user_edit.html", edit_user=user)

    # POST: Änderungen übernehmen
    role = request.form.get("role") or user.role
    is_active = bool(request.form.get("is_active"))
    new_password = request.form.get("password") or ""

    if role not in ("viewer", "operator", "auditor", "manager"):
        db.close()
        flash("Ungültige Rolle.", "danger")
        return redirect(url_for("auth.user_edit", user_id=user_id))

    # Optional: sich selbst nicht deaktivieren
    current_id = session.get("user_id")
    if current_id == user.id and not is_active:
        db.close()
        flash("Sie können sich nicht selbst deaktivieren.", "danger")
        return redirect(url_for("auth.user_edit", user_id=user_id))

    try:
        user.role = role
        user.is_active = is_active
        if new_password:
            user.set_password(new_password)
        db.commit()
        flash("Benutzer wurde aktualisiert.", "success")
    finally:
        db.close()

    return redirect(url_for("auth.user_list"))


# ----------------------------------------------------------
# Initialisierung aus app.py heraus
# ----------------------------------------------------------

def init_auth(app):
    """Initialisiert Auth, wird aus app.py aufgerufen.

    - Registriert Blueprint (wenn AUTH_ENABLED).
    - Fügt context_processor hinzu (damit current_user/is_admin in Templates verfügbar sind).
    - Legt ggf. Default-Manager an.
    """

    @app.context_processor
    def inject_user():
        user = get_current_user()
        return {
            "current_user": user,
            # is_admin = manager (volle Rechte)
            "is_admin": bool(user and user.get("role") == "manager"),
            "auth_enabled": AUTH_ENABLED,
        }

    # Blueprint nur registrieren, wenn Auth aktiviert ist
    if AUTH_ENABLED:
        app.register_blueprint(auth_bp)
        # Default-Manager sicherstellen
        ensure_default_admin_user()
    else:
        print("[certmanager] AUTH_ENABLED = False – Authentifizierung ist deaktiviert.")

