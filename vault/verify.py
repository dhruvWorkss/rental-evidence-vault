"""Check a report with no trust in whoever handed it over. Anyone can run this; no token is needed."""
from . import chain


def verify_report(report: dict, public_key_b64: str, saved_receipts: list | None = None) -> dict:
    """Returns {"ok": bool, "checks": [{"name", "ok", "detail"}]}. `public_key_b64` is the server key you trust.

    saved_receipts: receipts you downloaded when each entry was made. They are the defence against the
    server operator rewriting the whole history, because the operator cannot reach the copies you hold.
    """
    checks = []

    def check(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    try:
        iid = report["inspection"]["id"]
        entries, receipts, signoffs = report["entries"], report["receipts"], report["signoffs"]
    except (KeyError, TypeError):
        return {"ok": False, "checks": [{"name": "format", "ok": False, "detail": "This is not a vault report"}]}

    try:
        ok, why = chain.verify_chain(iid, entries)
    except (KeyError, TypeError):
        ok, why = False, "an entry is missing required fields"
    check("hash chain", ok, why)

    same_key = report.get("public_key") == public_key_b64
    check("server key", same_key, "The report names the same server key you trust" if same_key
          else "The report names a DIFFERENT server key than the one you trust")

    by_seq = {r.get("seq"): r for r in receipts}
    bad = []
    for e in entries:
        r = by_seq.get(e.get("seq"))
        if not r or not chain.verify_receipt(public_key_b64, r) or r["entry_hash"] != e.get("entry_hash") \
                or r["server_time"] != e.get("server_time") or r["inspection_id"] != iid:
            bad.append(e.get("seq"))
    check("signed receipts", not bad and len(receipts) >= len(entries),
          f"every entry has a valid server-signed receipt ({len(entries)} checked)" if not bad
          else f"receipt missing or invalid for entries {bad}")

    head = entries[-1]["entry_hash"] if entries else None
    bad_sign = [s.get("party") for s in signoffs if not chain.verify_signoff(public_key_b64, iid, s) or s.get("head_hash") != head]
    parties = sorted(s.get("party") for s in signoffs)
    check("sign-offs", not bad_sign and bool(signoffs),
          f"signed by {' and '.join(parties)}, both covering the final entry" if signoffs and not bad_sign
          else (f"invalid or out-of-date sign-off by {bad_sign}" if bad_sign else "nobody has signed yet"))
    if saved_receipts:
        by_seq_entry = {e.get("seq"): e for e in entries}
        broken = [r.get("seq") for r in saved_receipts
                  if not chain.verify_receipt(public_key_b64, r) or by_seq_entry.get(r.get("seq"), {}).get("entry_hash") != r.get("entry_hash")]
        check("your saved receipts", not broken,
              f"all {len(saved_receipts)} receipts you saved still match this report" if not broken
              else f"entries {broken} do not match the receipts you saved: history was changed after you saved them")
    check("sealed", len(signoffs) == 2 and not bad_sign, "Both tenant and landlord signed" if len(signoffs) == 2 and not bad_sign
          else "Not sealed: both parties must sign")
    sealed = next(c["ok"] for c in checks if c["name"] == "sealed")
    return {"ok": all(c["ok"] for c in checks if c["name"] != "sealed") and bool(entries), "sealed": sealed, "checks": checks}
