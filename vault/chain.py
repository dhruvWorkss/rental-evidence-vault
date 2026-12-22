"""Tamper-evident records: a hash chain plus signed receipts.

Every entry's hash covers its content AND the previous entry's hash. Change or delete anything in the
past and every later hash stops matching. The server also signs a receipt for each entry; the tenant and
the landlord each keep their receipts, so even the server operator cannot quietly rewrite the whole chain.
"""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    """One exact byte string for a record, so the same content always hashes the same."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def genesis_hash(inspection_id: str) -> str:
    return sha256_hex(("vault-genesis:" + inspection_id).encode())


ENTRY_FIELDS = ("seq", "party", "room", "note", "photo_sha256", "client_time", "server_time", "prev_hash")


def entry_hash(entry: dict) -> str:
    return sha256_hex(canonical({k: entry[k] for k in ENTRY_FIELDS}))


def make_entry(inspection_id: str, prev: dict | None, *, party: str = "tenant", room: str, note: str, photo_sha256: str,
               client_time: str, server_time: str) -> dict:
    """Build the next entry in a chain. `prev` is the previous entry, or None for the first."""
    entry = {"seq": 1 if prev is None else prev["seq"] + 1, "party": party, "room": room, "note": note,
             "photo_sha256": photo_sha256, "client_time": client_time, "server_time": server_time,
             "prev_hash": genesis_hash(inspection_id) if prev is None else prev["entry_hash"]}
    entry["entry_hash"] = entry_hash(entry)
    return entry


def verify_chain(inspection_id: str, entries: list[dict]) -> tuple[bool, str]:
    """Check every link. Returns (ok, explanation naming the first broken entry)."""
    expected_prev = genesis_hash(inspection_id)
    for i, e in enumerate(entries, start=1):
        if e["seq"] != i:
            return False, f"entry {i}: sequence number is {e['seq']}, so an entry was removed, added or reordered"
        if e["prev_hash"] != expected_prev:
            return False, f"entry {i}: it does not link to the entry before it"
        if entry_hash(e) != e["entry_hash"]:
            return False, f"entry {i}: its content no longer matches its hash, so it was edited"
        expected_prev = e["entry_hash"]
    return True, f"all {len(entries)} entries link correctly"


class Signer:
    """The server's Ed25519 key. The public half is published so anyone can check receipts."""

    def __init__(self, key: Ed25519PrivateKey):
        self._key = key

    @classmethod
    def load_or_create(cls, path: str | Path) -> "Signer":
        path = Path(path)
        if path.exists():
            return cls(serialization.load_pem_private_key(path.read_bytes(), password=None))
        key = Ed25519PrivateKey.generate()
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        return cls(key)

    @property
    def public_key_b64(self) -> str:
        raw = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    def sign(self, payload: dict) -> str:
        return base64.b64encode(self._key.sign(canonical(payload))).decode()


def receipt_payload(inspection_id: str, entry: dict) -> dict:
    return {"inspection_id": inspection_id, "seq": entry["seq"], "entry_hash": entry["entry_hash"],
            "server_time": entry["server_time"]}


def make_receipt(signer: Signer, inspection_id: str, entry: dict) -> dict:
    payload = receipt_payload(inspection_id, entry)
    return {**payload, "signature": signer.sign(payload)}


def verify_receipt(public_key_b64: str, receipt: dict) -> bool:
    payload = {k: receipt[k] for k in ("inspection_id", "seq", "entry_hash", "server_time")}
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(
            base64.b64decode(receipt["signature"]), canonical(payload))
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False


def verify_signoff(public_key_b64: str, inspection_id: str, signoff: dict) -> bool:
    payload = {"inspection_id": inspection_id, "party": signoff["party"], "head_hash": signoff["head_hash"],
               "signed_at": signoff["signed_at"]}
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(
            base64.b64decode(signoff["signature"]), canonical(payload))
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False
