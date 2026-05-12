from dataclasses import replace

import pytest

from crypto import G1Point, G2Point, g1_dec, g1_eq
from mrauth_bb import (
    agent_register_request,
    agent_store_shared_key,
    estimate_registration_comm_bytes,
    estimate_registration_storage_bytes,
    estimate_issue_comm_bytes,
    estimate_issue_storage_bytes,
    ikeygen,
    issue,
    kgc_issue_credential,
    kgc_register_agent,
    present,
    present_group,
    register,
    setup,
    user_issue_request,
    verify_auth_group_member,
    verify_issue_response,
    verify_auth,
    verify_issue,
)


def _flip_tail(s: str) -> str:
    if not s:
        return "00"
    tail = "1" if s[-1] != "1" else "2"
    return s[:-1] + tail


@pytest.fixture
def fixture_ctx():
    para = setup(3)
    pp, msk = ikeygen(para)

    pms = {
        0: "no access",
        1: "one month",
        2: "one quarter",
        3: "one year",
        4: "unlimited",
    }
    table = {}
    for i in range(3):
        register(table, f"AG{i}", pms)

    req = user_issue_request(
        user_id=1001,
        req_prime={"AG0": 1, "AG1": 2, "AG2": 4},
        personal_info={"id_doc": "demo-id"},
    )
    cred = issue(pp, msk, table, req)
    token = present(pp, req.user_id, cred, "AG1")
    return pp, table, req.user_id, cred, token


def test_happy_path(fixture_ctx):
    pp, table, user_id, cred, token = fixture_ctx
    assert verify_issue(pp, user_id, cred)
    assert verify_auth(pp, table["AG1"], token)


def test_expired_timestamp_fail(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_token = replace(token, T=token.T - 120)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_replay_token_fail_with_cache(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    replay_cache = set()
    assert verify_auth(pp, table["AG1"], token, replay_cache=replay_cache)
    assert not verify_auth(pp, table["AG1"], token, replay_cache=replay_cache)


def test_agent_id_mismatch_fail(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_token = replace(token, agent_id="AG0")
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_permission_out_of_range_fail(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_token = replace(token, pj=9)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_hj_mismatch_fail(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_token = replace(token, hj=token.hj + 1)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_tamper_pi1_fail(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_pi1 = replace(token.pi1, z_id=token.pi1.z_id + 1)
    bad_token = replace(token, pi1=bad_pi1)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_tamper_pi1_a2_fail(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_a2 = G1Point(_flip_tail(token.pi1.A2.data), token.pi1.A2.inf)
    bad_pi1 = replace(token.pi1, A2=bad_a2)
    bad_token = replace(token, pi1=bad_pi1)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_tamper_wj_fail_with_pairing_check(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_wj = G2Point(_flip_tail(token.Wj.data), token.Wj.inf)
    bad_token = replace(token, Wj=bad_wj)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_tamper_sigma_prime_fail_with_pairing_check(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_sigma_prime = G1Point(_flip_tail(token.sigma_prime.data), token.sigma_prime.inf)
    bad_token = replace(token, sigma_prime=bad_sigma_prime)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_tamper_r_fail_with_pairing_check(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_r = G1Point(_flip_tail(token.R.data), token.R.inf)
    bad_token = replace(token, R=bad_r)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_tamper_ct3_fail_with_pairing_check(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_ct3 = G1Point(_flip_tail(token.CT3.data), token.CT3.inf)
    bad_token = replace(token, CT3=bad_ct3)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_tamper_ct_fail_with_pairing_check(fixture_ctx):
    pp, table, _, _, token = fixture_ctx
    bad_ct = G2Point(_flip_tail(token.CT.data), token.CT.inf)
    bad_token = replace(token, CT=bad_ct)
    assert not verify_auth(pp, table["AG1"], bad_token)


def test_keygen_srs_matches_setup_n():
    para = setup(4)
    pp, _ = ikeygen(para)
    assert len(pp.srs_g1) == 4
    assert g1_eq(g1_dec(pp.srs_g1[0]), g1_dec(pp.g1_alpha))


def test_register_rejects_invalid_pms_keys():
    table = {}
    with pytest.raises(ValueError, match="invalid permission mapping keys"):
        register(table, "AGX", {0: "a", 1: "b", 2: "c", 3: "d"})


def test_register_rejects_empty_pms_description():
    table = {}
    bad_pms = {0: "free", 1: "month", 2: "quarter", 3: "year", 4: "   "}
    with pytest.raises(ValueError, match="invalid permission description"):
        register(table, "AGX", bad_pms)


def test_register_stores_pms_copy_and_secure_key_shape():
    table = {}
    pms = {0: "free", 1: "month", 2: "quarter", 3: "year", 4: "unlimited"}
    rec = register(table, "AGX", pms)
    pms[1] = "tampered"
    assert rec.pms[1] == "month"
    assert len(rec.ks) == 64
    assert all(c in "0123456789abcdef" for c in rec.ks)


def test_registration_protocol_flow_and_metrics():
    pms = {0: "free", 1: "month", 2: "quarter", 3: "year", 4: "unlimited"}
    req = agent_register_request("AGP", pms)
    table = {}
    rec, resp = kgc_register_agent(table, req)
    agent_secret_table = {}
    agent_store_shared_key(agent_secret_table, resp)

    comm = estimate_registration_comm_bytes(req, resp)
    storage = estimate_registration_storage_bytes(rec)

    assert rec.agent_id == "AGP"
    assert resp.agent_id == "AGP"
    assert agent_secret_table["AGP"] == rec.ks == resp.ks
    assert comm["agent_to_kgc_bytes"] > 0
    assert comm["kgc_to_agent_bytes"] > 0
    assert comm["total_bytes"] == comm["agent_to_kgc_bytes"] + comm["kgc_to_agent_bytes"]
    assert storage["kgc_identity_table_entry_bytes"] >= storage["agent_secret_storage_bytes"]


def test_issue_protocol_flow_and_metrics_with_duplicate_reject():
    para = setup(2)
    pp, msk = ikeygen(para)
    table = {}
    pms = {0: "free", 1: "month", 2: "quarter", 3: "year", 4: "unlimited"}
    register(table, "AG0", pms)
    register(table, "AG1", pms)

    req = user_issue_request(
        user_id=2001,
        req_prime={"AG0": 4, "AG1": 3},
        personal_info={"plan": "silver", "id_doc": "demo-id"},
    )
    user_table = {}
    resp = kgc_issue_credential(user_table, pp, msk, table, req)

    assert verify_issue_response(pp, req.user_id, resp)
    assert resp.req_authorized["AG0"] == 2
    assert resp.req_authorized["AG1"] == 2
    assert user_table[2001].req_authorized == resp.req_authorized

    comm = estimate_issue_comm_bytes(req, resp)
    storage = estimate_issue_storage_bytes(user_table[2001], resp.credential)
    assert comm["user_to_kgc_bytes"] > 0
    assert comm["kgc_to_user_bytes"] > 0
    assert comm["total_bytes"] == comm["user_to_kgc_bytes"] + comm["kgc_to_user_bytes"]
    assert storage["kgc_user_table_entry_bytes"] > 0
    assert storage["user_credential_storage_bytes"] > 0

    with pytest.raises(ValueError, match="duplicate user id"):
        kgc_issue_credential(user_table, pp, msk, table, req)


def test_issue_pi0_tamper_fail():
    para = setup(2)
    pp, msk = ikeygen(para)
    table = {}
    pms = {0: "free", 1: "month", 2: "quarter", 3: "year", 4: "unlimited"}
    register(table, "AG0", pms)
    register(table, "AG1", pms)
    req = user_issue_request(
        user_id=3001,
        req_prime={"AG0": 2, "AG1": 2},
        personal_info={"plan": "gold"},
    )
    user_table = {}
    resp = kgc_issue_credential(user_table, pp, msk, table, req)
    assert verify_issue_response(pp, req.user_id, resp)

    bad_pi0 = replace(resp.pi0, z0=resp.pi0.z0 + 1)
    bad_resp = replace(resp, pi0=bad_pi0)
    assert not verify_issue_response(pp, req.user_id, bad_resp)


def test_group_present_temporarily_disabled():
    para = setup(3)
    pp, msk = ikeygen(para)
    pms = {0: "free", 1: "month", 2: "quarter", 3: "year", 4: "unlimited"}
    table = {}
    register(table, "AG0", pms)
    register(table, "AG1", pms)
    register(table, "AG2", pms)

    req = user_issue_request(
        user_id=7001,
        req_prime={"AG0": 1, "AG1": 2, "AG2": 3},
        personal_info={"plan": "gold"},
    )
    cred = issue(pp, msk, table, req)
    with pytest.raises(NotImplementedError, match="temporarily disabled"):
        present_group(pp, req.user_id, cred, ["AG0", "AG1", "AG2"])


def test_group_verify_temporarily_disabled():
    para = setup(2)
    pp, msk = ikeygen(para)
    pms = {0: "free", 1: "month", 2: "quarter", 3: "year", 4: "unlimited"}
    table = {}
    register(table, "AG0", pms)
    register(table, "AG1", pms)
    req = user_issue_request(
        user_id=7002,
        req_prime={"AG0": 1, "AG1": 2},
        personal_info={"plan": "silver"},
    )
    cred = issue(pp, msk, table, req)
    with pytest.raises(NotImplementedError, match="temporarily disabled"):
        present_group(pp, req.user_id, cred, ["AG0"])

    dummy = type("DummyGroupToken", (), {})()
    with pytest.raises(NotImplementedError, match="temporarily disabled"):
        verify_auth_group_member(pp, table["AG0"], dummy)
