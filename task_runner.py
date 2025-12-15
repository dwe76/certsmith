import json
import os
import time
from datetime import datetime

from database import SessionLocal, engine
from models import Base, Task, Certificate, CSRRequest

from ca_utils import sign_device_cert, sign_csr_cert, rebuild_crl

Base.metadata.create_all(bind=engine)


def process_create_cert(db, task, cert):
    payload = json.loads(task.payload or "{}")
    validity_days = int(payload.get("validity_days", 365))
    issuer_profile_id = payload.get("issuer_profile_id")

    (
        serial,
        not_before,
        not_after,
        key_path,
        cert_path,
        fingerprint,
        issuer_id,
    ) = sign_device_cert(
        db,
        cert.common_name,
        validity_days,
        cert.id,
        issuer_profile_id,
        san_entries=cert.san,
    )

    cert.serial_number = serial
    cert.not_before = not_before
    cert.not_after = not_after
    cert.key_path = key_path
    cert.cert_path = cert_path
    cert.fingerprint_sha256 = fingerprint
    cert.issuer_profile_id = issuer_id
    cert.status = "active"


def process_sign_csr(db, task, cert):
    payload = json.loads(task.payload or "{}")
    validity_days = int(payload.get("validity_days", 365))
    issuer_profile_id = payload.get("issuer_profile_id")

    csr_req = None
    if task.csr_request_id:
        csr_req = db.query(CSRRequest).get(task.csr_request_id)
    if not csr_req:
        csr_req = (
            db.query(CSRRequest)
            .filter(CSRRequest.certificate_id == cert.id, CSRRequest.status == "pending")
            .first()
        )
    if not csr_req:
        raise RuntimeError("Kein CSR für dieses Zertifikat gefunden.")

    (
        serial,
        not_before,
        not_after,
        cert_path,
        fingerprint,
        issuer_id,
    ) = sign_csr_cert(db, csr_req, cert, validity_days, issuer_profile_id)

    cert.serial_number = serial
    cert.not_before = not_before
    cert.not_after = not_after
    cert.cert_path = cert_path
    cert.fingerprint_sha256 = fingerprint
    cert.issuer_profile_id = issuer_id
    cert.status = "active"

    csr_req.status = "signed"
    csr_req.processed_at = datetime.utcnow()


def process_revoke_cert(db, task, cert):
    payload = json.loads(task.payload or "{}")
    reason = payload.get("reason", "unspecified")
    cert.status = "revoked"
    cert.revoked_at = datetime.utcnow()
    cert.revocation_reason = reason
    rebuild_crl(db)


def process_delete_cert(db, task, cert):
    cert.status = "deleted"
    if cert.key_path and os.path.exists(cert.key_path):
        try:
            os.remove(cert.key_path)
        except OSError:
            pass
    cert.key_path = None


def run_once():
    db = SessionLocal()
    task = None
    try:
        task = (
            db.query(Task)
            .filter(Task.status == "queued")
            .order_by(Task.created_at.asc())
            .first()
        )

        if not task:
            db.close()
            return False

        task.status = "running"
        task.started_at = datetime.utcnow()
        db.commit()

        cert = None
        if task.certificate_id:
            cert = db.query(Certificate).get(task.certificate_id)

        if task.type == "create_cert" and cert:
            process_create_cert(db, task, cert)
        elif task.type == "sign_csr" and cert:
            process_sign_csr(db, task, cert)
        elif task.type == "revoke_cert" and cert:
            process_revoke_cert(db, task, cert)
        elif task.type == "delete_cert" and cert:
            process_delete_cert(db, task, cert)
        else:
            task.status = "failed"
            task.error_message = f"Unbekannter Task-Typ oder fehlendes Zertifikat: {task.type}"
            task.finished_at = datetime.utcnow()
            db.commit()
            db.close()
            return True

        if task.ticket:
            task.ticket.status = "done"
            task.ticket.closed_at = datetime.utcnow()

        task.status = "done"
        task.finished_at = datetime.utcnow()
        db.commit()
        db.close()
        return True

    except Exception as e:
        db.rollback()
        if task is not None:
            task.status = "failed"
            task.error_message = str(e)
            task.finished_at = datetime.utcnow()
            db.commit()
        db.close()
        return True


def main_loop(poll_interval: int = 5):
    print("Taskrunner gestartet. Warte auf Aufgaben...")
    while True:
        had_task = run_once()
        if not had_task:
            time.sleep(poll_interval)


if __name__ == "__main__":
    from config import TASKRUNNER_POLL_INTERVAL
    main_loop(TASKRUNNER_POLL_INTERVAL)
