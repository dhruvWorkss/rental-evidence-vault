from tests.conftest import PNG, add

from vault.chain import sha256_hex, verify_chain, verify_receipt


def test_first_entry_gets_a_chained_entry_and_a_valid_receipt(api, inspection):
    iid, tenant, _ = inspection
    r = add(api, iid, tenant, note="scratch on counter").json()
    assert r["entry"]["seq"] == 1 and r["entry"]["party"] == "tenant" and r["entry"]["photo_sha256"] == sha256_hex(PNG)
    key = api.get("/api/public-key").json()["public_key"]
    assert verify_receipt(key, r["receipt"])


def test_entries_chain_together_and_view_verifies(api, inspection):
    iid, tenant, landlord = inspection
    for room in ("Kitchen", "Bedroom", "Bathroom"):
        add(api, iid, tenant, room=room)
    view = api.get(f"/api/inspections/{iid}", headers={"X-Token": landlord}).json()
    assert view["you_are"] == "landlord" and [e["room"] for e in view["entries"]] == ["Kitchen", "Bedroom", "Bathroom"]
    assert verify_chain(iid, view["entries"])[0]


def test_both_parties_can_add_and_it_is_recorded_who(api, inspection):
    iid, tenant, landlord = inspection
    add(api, iid, tenant)
    assert add(api, iid, landlord).json()["entry"]["party"] == "landlord"


def test_wrong_or_missing_token_is_refused(api, inspection):
    iid, _, _ = inspection
    assert add(api, iid, "nope").status_code == 401
    assert api.get(f"/api/inspections/{iid}").status_code == 401
    assert api.get("/api/inspections/does-not-exist", headers={"X-Token": "x"}).status_code == 404


def test_only_images_and_non_empty_files_are_accepted(api, inspection):
    iid, tenant, _ = inspection
    assert add(api, iid, tenant, photo=b"x", ctype="text/html").status_code == 415
    assert add(api, iid, tenant, photo=b"").status_code == 413


def test_photo_can_be_downloaded_with_the_token_and_matches_its_hash(api, inspection):
    iid, tenant, landlord = inspection
    entry = add(api, iid, tenant).json()["entry"]
    r = api.get(f"/api/inspections/{iid}/photos/1", params={"token": landlord})
    assert r.status_code == 200 and sha256_hex(r.content) == entry["photo_sha256"]
    assert api.get(f"/api/inspections/{iid}/photos/1").status_code == 401


def test_tokens_are_stored_only_as_hashes(api, inspection, tmp_path):
    import sqlite3
    iid, tenant, landlord = inspection
    raw = sqlite3.connect(str(tmp_path / "v.db")).execute("select tenant_hash, landlord_hash from inspections").fetchone()
    assert tenant not in raw and landlord not in raw
