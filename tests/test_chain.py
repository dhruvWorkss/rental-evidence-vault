import copy

import pytest

from vault.chain import Signer, make_entry, make_receipt, sha256_hex, verify_chain, verify_receipt

INSPECTION = "insp-1"


def build(n=4):
    chain, prev = [], None
    for i in range(1, n + 1):
        prev = make_entry(INSPECTION, prev, party="tenant", room="Kitchen", note=f"note {i}", photo_sha256=sha256_hex(f"photo{i}".encode()),
                          client_time="2026-12-22T10:00:00Z", server_time=f"2026-12-22T10:0{i}:00Z")
        chain.append(prev)
    return chain


def test_untouched_chain_verifies():
    ok, why = verify_chain(INSPECTION, build())
    assert ok and "4 entries" in why


def test_editing_an_old_entry_is_detected_and_located():
    chain = build()
    chain[1]["note"] = "scratch on the counter was already there"
    ok, why = verify_chain(INSPECTION, chain)
    assert not ok and why.startswith("entry 2") and "edited" in why


def test_editing_an_entry_and_fixing_its_own_hash_still_breaks_the_next_link():
    from vault.chain import entry_hash
    chain = build()
    chain[1]["note"] = "changed"
    chain[1]["entry_hash"] = entry_hash(chain[1])           # a careful forger repairs this entry's hash...
    ok, why = verify_chain(INSPECTION, chain)
    assert not ok and why.startswith("entry 3")             # ...but entry 3 still points at the old hash


def test_deleting_an_entry_is_detected():
    chain = build()
    del chain[1]
    ok, why = verify_chain(INSPECTION, chain)
    assert not ok and "removed" in why


def test_swapping_a_photo_changes_the_hash():
    chain = build()
    chain[2]["photo_sha256"] = sha256_hex(b"a different, cleaner photo")
    assert not verify_chain(INSPECTION, chain)[0]


def test_chain_from_a_different_inspection_does_not_verify():
    assert not verify_chain("someone-elses-inspection", build())[0]


def test_receipts_verify_and_cannot_be_forged(tmp_path):
    signer = Signer.load_or_create(tmp_path / "k.pem")
    receipt = make_receipt(signer, INSPECTION, build()[0])
    assert verify_receipt(signer.public_key_b64, receipt)
    forged = copy.deepcopy(receipt)
    forged["entry_hash"] = "0" * 64
    assert not verify_receipt(signer.public_key_b64, forged)
    other = Signer.load_or_create(tmp_path / "other.pem")
    assert not verify_receipt(other.public_key_b64, receipt)            # signed by a different server


def test_key_is_reused_after_restart(tmp_path):
    a = Signer.load_or_create(tmp_path / "k.pem")
    b = Signer.load_or_create(tmp_path / "k.pem")
    assert a.public_key_b64 == b.public_key_b64
