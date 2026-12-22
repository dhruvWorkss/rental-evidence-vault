"""The vault API.  python -m uvicorn vault.app:app   (settings: VAULT_DB, VAULT_UPLOADS, VAULT_KEY_FILE)"""
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import chain
from .verify import verify_report
from .store import Store

MAX_PHOTO_BYTES = 8 * 1024 * 1024
ROOT = Path(__file__).resolve().parent.parent


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_token(token: str) -> str:
    return chain.sha256_hex(token.encode())


def create_app(db_path=None, upload_dir=None, key_path=None) -> FastAPI:
    store = Store(db_path or os.getenv("VAULT_DB", str(ROOT / "vault.db")))
    uploads = Path(upload_dir or os.getenv("VAULT_UPLOADS", str(ROOT / "uploads")))
    uploads.mkdir(parents=True, exist_ok=True)
    signer = chain.Signer.load_or_create(key_path or os.getenv("VAULT_KEY_FILE", str(ROOT / "server.key")))
    app = FastAPI(title="Rental evidence vault")

    def who(inspection_id: str, token: str) -> tuple[dict, str]:
        """Return (inspection, 'tenant' | 'landlord') for a valid secret link token."""
        insp = store.inspection(inspection_id)
        if not insp:
            raise HTTPException(404, "No such inspection")
        h = hash_token(token or "")
        if secrets.compare_digest(h, insp["tenant_hash"]):
            return insp, "tenant"
        if secrets.compare_digest(h, insp["landlord_hash"]):
            return insp, "landlord"
        raise HTTPException(401, "Wrong or missing token")

    def locked(inspection_id: str) -> bool:
        return len(store.signoffs(inspection_id)) > 0           # the first signature locks the record

    @app.get("/api/public-key")
    def public_key():
        return {"algorithm": "Ed25519", "public_key": signer.public_key_b64}

    @app.post("/api/inspections")
    def create_inspection(label: str = Form(...), phase: str = Form("move_in")):
        if phase not in ("move_in", "move_out"):
            raise HTTPException(422, "phase must be move_in or move_out")
        inspection_id, tenant, landlord = secrets.token_urlsafe(9), secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        store.create_inspection(inspection_id, label[:120], phase, now(), hash_token(tenant), hash_token(landlord))
        # The tokens are shown ONCE and stored only as hashes.
        return {"id": inspection_id, "tenant_token": tenant, "landlord_token": landlord}

    @app.post("/api/inspections/{inspection_id}/entries")
    async def add_entry(inspection_id: str, room: str = Form(...), note: str = Form(""), client_time: str = Form(""),
                        photo: UploadFile = File(...), x_token: str = Header(default="")):
        _, party = who(inspection_id, x_token)
        if locked(inspection_id):
            raise HTTPException(409, "This record is signed and locked; start a new inspection")
        if not (photo.content_type or "").startswith("image/"):
            raise HTTPException(415, "Only image files are accepted")
        data = await photo.read(MAX_PHOTO_BYTES + 1)
        if not data or len(data) > MAX_PHOTO_BYTES:
            raise HTTPException(413, "Photo is empty or larger than 8 MB")
        prev = store.last_entry(inspection_id)
        entry = chain.make_entry(inspection_id, prev, party=party, room=room[:60], note=note[:500],
                                 photo_sha256=chain.sha256_hex(data), client_time=client_time[:40], server_time=now())
        path = uploads / inspection_id / f"{entry['seq']}.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        try:
            store.add_entry(inspection_id, entry, str(path))
        except Exception:
            raise HTTPException(409, "Another entry was added at the same moment; try again")
        return {"entry": entry, "receipt": chain.make_receipt(signer, inspection_id, entry)}

    @app.get("/api/inspections/{inspection_id}")
    def view(inspection_id: str, x_token: str = Header(default="")):
        insp, party = who(inspection_id, x_token)
        entries = store.entries(inspection_id)
        return {"id": inspection_id, "label": insp["label"], "phase": insp["phase"], "created": insp["created"], "you_are": party,
                "locked": locked(inspection_id), "entries": entries, "signoffs": store.signoffs(inspection_id)}

    @app.get("/api/inspections/{inspection_id}/photos/{seq}")
    def photo(inspection_id: str, seq: int, token: str = "", x_token: str = Header(default="")):
        who(inspection_id, x_token or token)         # ?token= exists only so <img> tags can load photos
        path = store.photo_path(inspection_id, seq)
        if not path or not Path(path).exists():
            raise HTTPException(404, "No such photo")
        return FileResponse(path, media_type="application/octet-stream")

    @app.post("/api/inspections/{inspection_id}/sign")
    def sign(inspection_id: str, x_token: str = Header(default="")):
        _, party = who(inspection_id, x_token)
        entries = store.entries(inspection_id)
        if not entries:
            raise HTTPException(409, "Nothing to sign yet")
        if any(s["party"] == party for s in store.signoffs(inspection_id)):
            raise HTTPException(409, "You have already signed")
        head, signed_at = entries[-1]["entry_hash"], now()
        payload = {"inspection_id": inspection_id, "party": party, "head_hash": head, "signed_at": signed_at}
        store.add_signoff(inspection_id, party, signed_at, head, signer.sign(payload))
        return {"signed": party, "sealed": len(store.signoffs(inspection_id)) == 2}

    @app.get("/api/inspections/{inspection_id}/report")
    def report(inspection_id: str, x_token: str = Header(default="")):
        insp, _ = who(inspection_id, x_token)
        entries = store.entries(inspection_id)
        return {"inspection": {"id": inspection_id, "label": insp["label"], "phase": insp["phase"], "created": insp["created"]},
                "entries": entries, "receipts": [chain.make_receipt(signer, inspection_id, e) for e in entries],
                "signoffs": store.signoffs(inspection_id), "public_key": signer.public_key_b64}

    class VerifyRequest(BaseModel):
        report: dict
        saved_receipts: list[dict] = []

    @app.post("/api/verify")
    def verify(body: VerifyRequest):
        """Public: check a report against THIS server's published key. No token needed."""
        return verify_report(body.report, signer.public_key_b64, body.saved_receipts)

    if (ROOT / "site").exists():
        app.mount("/", StaticFiles(directory=ROOT / "site", html=True), name="site")
    return app


app = create_app() if os.getenv("VAULT_AUTOSTART", "1") == "1" else None
