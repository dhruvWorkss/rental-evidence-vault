"""Check a vault report on your own machine, with no server involved.

    python verify_report.py report.json --key <server public key> [--receipts receipts.json] [--photos folder]

Needs: pip install cryptography
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

from vault.verify import verify_report

p = argparse.ArgumentParser()
p.add_argument("report")
p.add_argument("--key", required=True, help="the server public key you trust (from /api/public-key)")
p.add_argument("--receipts", help="receipts you saved when each photo was added")
p.add_argument("--photos", help="folder holding the original photos")
a = p.parse_args()

report = json.loads(Path(a.report).read_text(encoding="utf-8"))
saved = json.loads(Path(a.receipts).read_text(encoding="utf-8")) if a.receipts else None
result = verify_report(report, a.key, saved)
for c in result["checks"]:
    print(("PASS " if c["ok"] else "FAIL ") + c["name"] + ": " + c["detail"])
ok = result["ok"]
if a.photos:
    have = {hashlib.sha256(f.read_bytes()).hexdigest() for f in Path(a.photos).iterdir() if f.is_file()}
    missing = [e["seq"] for e in report["entries"] if e["photo_sha256"] not in have]
    print(("FAIL " if missing else "PASS ") + "photos: " + (f"no matching file for entries {missing}" if missing else "every entry has a matching photo"))
    ok = ok and not missing
print("RESULT:", "intact" if ok else "DO NOT TRUST", "(sealed by both sides)" if ok and result["sealed"] else "")
sys.exit(0 if ok else 1)
