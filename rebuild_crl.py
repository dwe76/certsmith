#!/usr/bin/env python3
"""
Einfaches Skript zur (Neu-)Erzeugung der CRL.

Kann z.B. per Cron aufgerufen werden:

    */30 * * * * /pfad/zu/venv/bin/python /pfad/zu/certmanager/rebuild_crl.py
"""

from database import SessionLocal
from ca_utils import rebuild_crl


def main():
    db = SessionLocal()
    try:
        crl_path = rebuild_crl(db)
        print(f"[certmanager] CRL erfolgreich neu erzeugt: {crl_path}")
    except Exception as e:
        print(f"[certmanager] Fehler bei der CRL-Erzeugung: {e}")
        raise
    finally:
        db.close()


if __name__ == "__main__":
    main()

