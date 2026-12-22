import pytest
from fastapi.testclient import TestClient

from vault.app import create_app

PNG = b"\x89PNG\r\n\x1a\n" + b"fake-photo-bytes"


@pytest.fixture()
def api(tmp_path):
    return TestClient(create_app(str(tmp_path / "v.db"), str(tmp_path / "up"), str(tmp_path / "k.pem")))


@pytest.fixture()
def inspection(api):
    r = api.post("/api/inspections", data={"label": "Flat 4B, Indiranagar", "phase": "move_in"}).json()
    return r["id"], r["tenant_token"], r["landlord_token"]


def add(api, iid, token, room="Kitchen", note="", photo=PNG, ctype="image/png"):
    return api.post(f"/api/inspections/{iid}/entries", data={"room": room, "note": note, "client_time": "2026-12-22T10:00:00Z"},
                    files={"photo": ("p.png", photo, ctype)}, headers={"X-Token": token})
