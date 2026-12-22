# Rental evidence vault

**Problem.** In India, a big share of rental disputes are about the security deposit. The landlord says the tenant damaged something, and the tenant says it was already like that. Photos taken on a phone are easy to dispute: dates can be edited and nobody can prove the record was not changed later.

**Solution.** A tenant photographs the flat room by room at move-in. The landlord can add photos too and both sides sign. Every entry is **chained** to the one before it (like a tiny blockchain without the coins) and the server signs a **receipt** for each entry. Later, anyone can run a checker that says whether the record is intact, and points at the exact entry if it is not.

**Tech stack (simple words).** Python + FastAPI for the server, SQLite for storage, the `cryptography` library for signatures (Ed25519), plain HTML/JavaScript for the pages (no framework, so it loads fast on a phone), pytest for tests.

## How the tamper-evidence works

1. Each entry stores the SHA-256 fingerprint of its photo, plus the room, note and times, plus the **hash of the previous entry**. The entry's own hash covers all of that.
2. Change a note, swap a photo, or delete an entry and every later hash stops matching. The checker names the first broken entry.
3. A forger who fixes the hash of the entry they edited still breaks the **next** link. This is tested.
4. The server signs a receipt (entry hash + time) for every entry. A forger cannot rebuild a whole new consistent chain without the server key.
5. The server operator holds the key, so in theory the operator could rewrite and re-sign everything. The defence is the **receipts you save yourself** when each photo is added. The verifier compares them to the report. This is tested too.
6. The first signature locks the record; once both tenant and landlord sign, it is sealed.

## Run it

```bash
python -m venv .venv && .venv/Scripts/pip install fastapi "uvicorn[standard]" cryptography python-multipart httpx pytest
.venv/Scripts/python -m pytest -q                 # 28 tests
.venv/Scripts/python -m uvicorn vault.app:app     # open http://127.0.0.1:8000
```

Pages: `/` start a record and get two secret links (one for you, one for the landlord), `/inspection.html` add photos, sign, run checks, `/verify.html` check a report with no account. Offline: `python verify_report.py report.json --key <public key> --receipts receipts.json --photos ./photos`.

Settings: `VAULT_DB`, `VAULT_UPLOADS`, `VAULT_KEY_FILE`.

## What I tested

28 automated tests, including: edited note, removed entry, swapped photo, a chain rewritten consistently by a forger (caught by the signed receipts), an operator re-signing a rewritten chain (caught by receipts saved earlier), tokens stored only as hashes, uploads that are not images, and writes after locking. I also ran the whole flow against a real running server with curl (two parties, sign, lock, verify genuine, verify tampered).

## Honest limits

- **Not legal advice and not court-tested.** Indian law treats electronic records under the Bharatiya Sakshya Adhiniyam, and courts may want a formal certificate. Ask a lawyer before relying on this.
- A hash chain proves a record was **not changed after the fact**. It does not prove the photo was taken in that flat, or on that date. The server's timestamp proves the photo existed by then; the phone's own time is shown separately and is not trusted.
- The server operator holds the signing key. Save your receipts to protect against that (see above). Anchoring hashes to an outside timestamp service would be a stronger fix and is **not built**.
- Anyone with a secret link can use it; links are shown once and cannot be recovered.
- Photos are stored unencrypted on the server disk. Single SQLite file, one server. Not deployed. The web pages were syntax-checked and the pages are served in tests, but **I have not looked at them in a browser or on a phone**.
