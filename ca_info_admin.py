import json
from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
)

from config import load_ca_info, CA_INFO_JSON_PATH
from auth import login_required, role_required

# Blueprint für Admin-CA-Info
ca_info_admin_bp = Blueprint(
    "ca_info_admin",
    __name__,
    url_prefix="/admin/ca-info",
)


@ca_info_admin_bp.route("/", methods=["GET", "POST"])
@login_required
@role_required("manager")
def edit_ca_info():
    """Admin-UI zum Bearbeiten der CA-Metadaten (config/ca_info.json)."""
    ca_info = load_ca_info()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        organization = request.form.get("organization", "").strip()
        scope = request.form.get("scope", "").strip()
        contact_email = request.form.get("contact_email", "").strip()
        contact_phone = request.form.get("contact_phone", "").strip()
        contact_url = request.form.get("contact_url", "").strip()
        policy_note = request.form.get("policy_note", "").strip()

        # einfache Pflichtfeld-Checks
        if not name or not organization:
            flash("Name und Organisation dürfen nicht leer sein.", "danger")
            return render_template(
                "ca_info_edit.html",
                ca_info={
                    "name": name or ca_info.get("name", ""),
                    "organization": organization or ca_info.get("organization", ""),
                    "scope": scope or ca_info.get("scope", ""),
                    "contact_email": contact_email or ca_info.get("contact_email", ""),
                    "contact_phone": contact_phone or ca_info.get("contact_phone", ""),
                    "contact_url": contact_url or ca_info.get("contact_url", ""),
                    "policy_note": policy_note or ca_info.get("policy_note", ""),
                },
            )

        new_data = {
            "name": name,
            "organization": organization,
            "scope": scope,
            "contact_email": contact_email,
            "contact_phone": contact_phone,
            "contact_url": contact_url,
            "policy_note": policy_note,
        }

        try:
            with open(CA_INFO_JSON_PATH, "w", encoding="utf-8") as f:
                json.dump(new_data, f, ensure_ascii=False, indent=2)

            flash("CA-Metadaten wurden erfolgreich aktualisiert.", "success")
            return redirect(url_for("ca_info_admin.edit_ca_info"))
        except Exception as e:
            flash(f"Fehler beim Speichern der CA-Information: {e}", "danger")

    # GET oder Fehlerfall → Formular anzeigen
    return render_template("ca_info_edit.html", ca_info=ca_info)

