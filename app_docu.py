# app_docu.py
#
# Blueprint für die Anzeige der internen Dokumentation auf Basis
# von MediaWiki-ähnlichen .wiki-Dateien und einer JSON-Konfiguration.

import os
import json

from flask import Blueprint, render_template, abort, redirect, url_for
from auth import login_required, get_current_user
from config import BASE_DIR
from app_doc_parser_wiki import wiki_to_html

docs_bp = Blueprint("docs", __name__, url_prefix="/docs")

DOCS_CONFIG_PATH = os.path.join(BASE_DIR, "config", "docs_config.json")
DOCS_DIR = os.path.join(BASE_DIR, "docs")


def _load_docs_config():
    """Lädt die Dokumentationskonfiguration aus config/docs_config.json.

    Erwartet eine Struktur:
    {
      "docs": [
        {
          "id": "user",
          "filename": "benutzerhandbuch.wiki",
          "title": "Benutzerhandbuch",
          "roles": ["viewer", "operator", "auditor", "manager"],
          "order": 10
        },
        ...
      ]
    }
    """
    if not os.path.exists(DOCS_CONFIG_PATH) or os.path.getsize(DOCS_CONFIG_PATH) == 0:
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
        print(f"[certmanager] WARN: docs_config.json konnte nicht geladen werden: {e}")
        return {"docs": []}


def _user_has_access_to_doc(user, doc_def: dict) -> bool:
    """Prüft, ob der aktuelle User auf ein Dokument zugreifen darf.

    - Wenn 'roles' nicht gesetzt ist, ist das Dokument für alle Rollen sichtbar.
    - Andernfalls nur, wenn user['role'] in roles.
    """
    if not user:
        return False

    roles = doc_def.get("roles")
    if not roles:
        # Kein Rollen-Attribut -> für alle Rollen sichtbar
        return True

    user_role = user.get("role")
    return user_role in roles


@docs_bp.route("/")
@login_required
def docs_index():
    """Übersichtsseite / Index aller verfügbaren Dokumentationen.

    Nur Dokumente anzeigen, für die die aktuelle Rolle freigeschaltet ist.
    Sortierung nach 'order' (aufsteigend), dann Fallback auf ursprüngliche Reihenfolge.
    """
    user = get_current_user()
    if not user:
        return redirect(url_for("auth.login"))

    cfg = _load_docs_config()
    all_docs = cfg.get("docs", [])

    visible_docs = []
    for idx, d in enumerate(all_docs):
        if _user_has_access_to_doc(user, d):
            doc = dict(d)
            doc["_idx"] = idx  # ursprüngliche Reihenfolge merken
            visible_docs.append(doc)

    def sort_key(doc):
        # Zuerst nach order (wenn gesetzt), sonst nach Default (1, 1000 + _idx)
        if "order" in doc and doc["order"] is not None:
            try:
                return (0, int(doc["order"]))
            except (TypeError, ValueError):
                # Falls order im JSON mal kein int ist
                return (0, 0)
        return (1, 1000 + doc["_idx"])

    visible_docs.sort(key=sort_key)

    return render_template("docs_index.html", docs=visible_docs)


@docs_bp.route("/<doc_id>")
@login_required
def docs_view(doc_id):
    """Einzelnes Dokument anzeigen.

    Findet das passende Doc in der Konfiguration anhand der ID, prüft Rechte
    und rendert die zugehörige .wiki-Datei als HTML.
    """
    user = get_current_user()
    if not user:
        return redirect(url_for("auth.login"))

    cfg = _load_docs_config()
    all_docs = cfg.get("docs", [])

    doc_def = None
    for d in all_docs:
        if d.get("id") == doc_id:
            doc_def = d
            break

    if not doc_def:
        abort(404)

    if not _user_has_access_to_doc(user, doc_def):
        abort(403)

    filename = doc_def.get("filename")
    if not filename:
        abort(404)

    file_path = os.path.join(DOCS_DIR, filename)
    if not os.path.exists(file_path):
        abort(404)

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            wiki_text = f.read()
    except OSError:
        abort(500)

    html_content = wiki_to_html(wiki_text)

    title = doc_def.get("title") or doc_def.get("id") or "Dokumentation"

    return render_template(
        "doc_view.html",
        title=title,
        doc_id=doc_id,
        html_content=html_content,
    )


def init_docs(app):
    """Initialisiert das Docs-Blueprint.

    In app.py aufzurufen, z.B.:

        from app_docu import init_docs
        ...
        init_docs(app)
    """
    app.register_blueprint(docs_bp)

