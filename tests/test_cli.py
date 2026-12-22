import json
import subprocess
import sys

from tests.test_signoff_verify import sealed_report


def run(tmp_path, report, key, extra=()):
    f = tmp_path / "r.json"
    f.write_text(json.dumps(report))
    return subprocess.run([sys.executable, "verify_report.py", str(f), "--key", key, *extra], capture_output=True, text=True)


def test_cli_accepts_a_genuine_report_and_rejects_a_tampered_one(api, inspection, tmp_path):
    report = sealed_report(api, inspection)
    key = api.get("/api/public-key").json()["public_key"]
    good = run(tmp_path, report, key)
    assert good.returncode == 0 and "RESULT: intact" in good.stdout
    report["entries"][1]["note"] = "edited"
    bad = run(tmp_path, report, key)
    assert bad.returncode == 1 and "DO NOT TRUST" in bad.stdout
