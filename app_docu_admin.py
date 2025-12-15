# app_docu_admin.py
#
# Admin-UI zur Bearbeitung der Dokumentationskonfiguration (config/docs_config.json)
# mit Blöcken zum Aktualisieren/Löschen bestehender Einträge und
# einem separaten Block zum Hinzufügen eines neuen Doku-Eintrags.

import os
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
from config import BASE_DIR

# Pfad zur Doku-Konfiguration
DOCS_CONFIG_PATH = os.path.join(BASE_DIR, "config", "docs_config.json")
os.makedirs(os.path.dirname(DOCS_CONFIG_PATH), exist_ok=True)

docs_admin_bp = Blueprint("docs_admin", __name__, url_prefix="/admin/docs")


def _load_docs_config_for_edit():
    """Lädt die Doku-Konfiguration für das Admin-UI.

    Gibt immer ein Dict mit mindestens {'docs': []} zurück.
    """
    if not os.path.exists(DOCS_CONFIG_PATH) or os.path.getsize(DOCS_CONFIG_PATH) == 0:
        # Leere Standardstruktur
        return {"docs": []}

    try:
        with open(DOCS_CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {"docs": []}
        if "docs" not in data or not isinstance(data["docs"], list):
            data["docs"] = []
        return data
    except Exception as e:
        print(f"[certmanager] WARN: docs_config.json konnte im Admin-UI nicht geladen werden: {e}")
        return {"docs": []}


@docs_admin_bp.route("/", methods=["GET", "POST"])
@login_required
@role_required("manager")
def edit_docs_config():
    """Admin-UI für die Dokumentationskonfiguration (config/docs_config.json).

    - Nur Rolle 'manager'
    - Pro bestehendem Eintrag ein Block mit Aktualisieren/Löschen
    - Zusätzlich ein separater Block zum Hinzufügen eines neuen Dokument-Eintrags
    """

    if request.method == "POST":
        # Anzahl der vorhandenen Dokument-Blöcke (nur bestehende, keine "Slots")
        try:
            count = int(request.form.get("doc_count", "0"))
        except ValueError:
            count = 0

        new_docs = []

        # 1) Bestehende Einträge aktualisieren / löschen
        for i in range(count):
            prefix = f"doc-{i}-"
            delete_flag = request.form.get(prefix + "delete")

            doc_id = (request.form.get(prefix + "id") or "").strip()
            filename = (request.form.get(prefix + "filename") or "").strip()
            title = (request.form.get(prefix + "title") or "").strip()
            roles_raw = (request.form.get(prefix + "roles") or "").strip()

            # NEU: order-Feld lesen
            order_str = (request.form.get(prefix + "order") or "").strip()
            order_val = None
            if order_str:
                try:
                    order_val = int(order_str)
                except ValueError:
                    flash(
                        f"Bestehender Eintrag #{i + 1}: 'Reihenfolge' muss eine ganze Zahl sein.",
                        "danger",
                    )
                    return redirect(url_for("docs_admin.edit_docs_config"))

            # Wenn als "löschen" markiert -> überspringen
            if delete_flag:
                continue

            # Für bestehende Einträge sind ID & Filename Pflicht
            if not doc_id or not filename:
                flash(
                    f"Bestehender Eintrag #{i + 1}: 'ID' und 'Dateiname' sind Pflichtfelder.",
                    "danger",
                )
                return redirect(url_for("docs_admin.edit_docs_config"))

            roles = []
            if roles_raw:
                roles = [r.strip() for r in roles_raw.split(",") if r.strip()]

            doc_obj = {
                "id": doc_id,
                "filename": filename,
                "title": title or doc_id,
            }
            if roles:
                doc_obj["roles"] = roles
            if order_val is not None:
                doc_obj["order"] = order_val

            new_docs.append(doc_obj)

        # 2) Optional: neuen Eintrag hinzufügen
        new_id = (request.form.get("new_id") or "").strip()
        new_filename = (request.form.get("new_filename") or "").strip()
        new_title = (request.form.get("new_title") or "").strip()
        new_roles_raw = (request.form.get("new_roles") or "").strip()
        new_order_str = (request.form.get("new_order") or "").strip()
        new_order_val = None
        if new_order_str:
            try:
                new_order_val = int(new_order_str)
            except ValueError:
                flash(
                    "Neuer Dokument-Eintrag: 'Reihenfolge' muss eine ganze Zahl sein.",
                    "danger",
                )
                return redirect(url_for("docs_admin.edit_docs_config"))

        # Nur wenn irgendetwas ausgefüllt ist, versuchen wir, neuen Eintrag anzulegen
        if new_id or new_filename or new_title or new_roles_raw or new_order_str:
            # Pflichtfelder prüfen
            if not new_id or not new_filename:
                flash(
                    "Neuer Dokument-Eintrag: 'ID' und 'Dateiname' sind Pflichtfelder, "
                    "wenn ein neuer Eintrag angelegt werden soll.",
                    "danger",
                )
                return redirect(url_for("docs_admin.edit_docs_config"))

            new_roles = []
            if new_roles_raw:
                new_roles = [r.strip() for r in new_roles_raw.split(",") if r.strip()]

            new_doc_obj = {
                "id": new_id,
                "filename": new_filename,
                "title": new_title or new_id,
            }
            if new_roles:
                new_doc_obj["roles"] = new_roles
            if new_order_val is not None:
                new_doc_obj["order"] = new_order_val

            new_docs.append(new_doc_obj)

        # Neue Struktur speichern
        data = {"docs": new_docs}

        try:
            with open(DOCS_CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            flash("Dokumentationskonfiguration wurde gespeichert.", "success")
        except OSError as e:
            flash(f"Konfiguration konnte nicht gespeichert werden: {e}", "danger")

        return redirect(url_for("docs_admin.edit_docs_config"))

    # GET: aktuelle Konfiguration laden
    data = _load_docs_config_for_edit()
    docs = data.get("docs", [])
    doc_count = len(docs)

    return render_template(
        "docs_admin.html",
        docs=docs,
        doc_count=doc_count,
        config_path=DOCS_CONFIG_PATH,
    )

