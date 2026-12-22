import copy

from tests.conftest import add


def sign(api, iid, token):
    return api.post(f"/api/inspections/{iid}/sign", headers={"X-Token": token})


def sealed_report(api, inspection):
    iid, tenant, landlord = inspection
    for room in ("Kitchen", "Bedroom"):
        add(api, iid, tenant, room=room, photo=f"photo-{room}".encode())
    sign(api, iid, tenant), sign(api, iid, landlord)
    return api.get(f"/api/inspections/{iid}/report", headers={"X-Token": landlord}).json()


def test_first_signature_locks_the_record_and_second_seals_it(api, inspection):
    iid, tenant, landlord = inspection
    add(api, iid, tenant)
    assert sign(api, iid, tenant).json() == {"signed": "tenant", "sealed": False}
    assert add(api, iid, tenant).status_code == 409                 # locked: no more entries
    assert sign(api, iid, tenant).status_code == 409                # cannot sign twice
    assert sign(api, iid, landlord).json() == {"signed": "landlord", "sealed": True}


def test_cannot_sign_an_empty_record(api, inspection):
    iid, tenant, _ = inspection
    assert sign(api, iid, tenant).status_code == 409


def test_untouched_sealed_report_verifies_publicly(api, inspection):
    result = api.post("/api/verify", json=sealed_report(api, inspection)).json()
    assert result["ok"] and result["sealed"] and all(c["ok"] for c in result["checks"])


def test_edited_note_is_caught(api, inspection):
    report = sealed_report(api, inspection)
    report["entries"][0]["note"] = "no damage at all"
    result = api.post("/api/verify", json=report).json()
    assert not result["ok"] and "edited" in result["checks"][0]["detail"]


def test_removing_an_entry_is_caught(api, inspection):
    report = sealed_report(api, inspection)
    del report["entries"][0]
    assert not api.post("/api/verify", json=report).json()["ok"]


def test_whole_chain_rewritten_by_a_forger_fails_the_signed_receipts(api, inspection):
    """Even a perfectly consistent rewritten chain is exposed, because the receipts were signed earlier."""
    from vault.chain import make_entry, sha256_hex
    report = sealed_report(api, inspection)
    iid = report["inspection"]["id"]
    forged, prev = [], None
    for e in report["entries"]:
        prev = make_entry(iid, prev, party=e["party"], room=e["room"], note="rewritten", photo_sha256=sha256_hex(b"other"),
                          client_time=e["client_time"], server_time=e["server_time"])
        forged.append(prev)
    report["entries"] = forged
    result = api.post("/api/verify", json=report).json()
    by_name = {c["name"]: c for c in result["checks"]}
    assert by_name["hash chain"]["ok"] and not by_name["signed receipts"]["ok"] and not result["ok"]


def test_signoff_over_an_old_head_is_rejected(api, inspection):
    report = sealed_report(api, inspection)
    report["signoffs"][0]["head_hash"] = "0" * 64
    assert not api.post("/api/verify", json=report).json()["ok"]


def test_report_from_another_server_key_is_flagged(api, inspection):
    report = sealed_report(api, inspection)
    report = copy.deepcopy(report)
    report["public_key"] = "A" * 43 + "="
    result = api.post("/api/verify", json=report).json()
    assert {c["name"]: c["ok"] for c in result["checks"]}["server key"] is False


def test_garbage_is_not_a_report(api):
    assert not api.post("/api/verify", json={"hello": "world"}).json()["ok"]
