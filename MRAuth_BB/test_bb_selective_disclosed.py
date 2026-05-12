from dataclasses import replace

from bb_selective_disclosed import (
    AgentRegistration,
    auth,
    issue_from_request,
    issue_credential,
    ikeygen,
    make_challenge,
    prove_selective_disclosure,
    register_agent,
    setup,
    user_issue_request,
    verify_auth_token,
    verify_agent_entry,
    verify_credential,
    verify_selective_disclosure,
)


def _build_registry(para, msk):
    registry = {}
    pms = {0: "none", 1: "low", 2: "mid", 3: "high", 4: "full"}
    for idx in range(1, 4):
        register_agent(
            para,
            msk,
            registry,
            AgentRegistration(
                agent_id=f"AG{idx}",
                permission_mapping=pms,
                pk_agent=f"pk-AG{idx}",
                access_policy_threshold=2,
            ),
        )
    return registry


def test_end_to_end_success():
    n = 3
    para = setup()
    msk, mpk = ikeygen(para, n)
    registry = _build_registry(para, msk)

    cred = issue_credential(para, msk, n, user_id=2026001, p_vec=(1, 3, 4))
    assert verify_credential(para, mpk, n, cred)

    entry = registry["AG2"]
    assert verify_agent_entry(para, mpk, entry)

    chal = make_challenge(entry, nonce_v="nonce-fixed")
    p_j, proof = prove_selective_disclosure(para, mpk, n, cred, j=2, chal=chal)
    assert p_j == 3
    assert verify_selective_disclosure(para, mpk, n, j=2, chal=chal, p_j=p_j, proof=proof)


def test_document_style_issue_request_and_auth_token_success():
    n = 3
    para = setup()
    msk, mpk = ikeygen(para, n)
    registry = _build_registry(para, msk)

    req = user_issue_request(2026002, ("AG1", "AG2", "AG3"), (2, 3, 4))
    cred = issue_from_request(para, msk, registry, req)
    assert cred.set_id == req.set_id
    assert verify_credential(para, mpk, n, cred)

    chal = make_challenge(registry["AG2"], nonce_v="doc-nonce")
    token = auth(para, mpk, n, cred, j=2, chal=chal)
    assert token.p_j == 3
    assert verify_auth_token(para, mpk, n, j=2, chal=chal, token=token)


def test_auth_token_rejects_stale_timestamp():
    n = 3
    para = setup()
    msk, mpk = ikeygen(para, n)
    registry = _build_registry(para, msk)
    req = user_issue_request(2026003, ("AG1", "AG2", "AG3"), (2, 3, 4))
    cred = issue_from_request(para, msk, registry, req)

    chal = make_challenge(registry["AG2"], nonce_v="stale-nonce")
    token = auth(para, mpk, n, cred, j=2, chal=chal, timestamp=1)
    assert not verify_auth_token(para, mpk, n, j=2, chal=chal, token=token)


def test_fail_on_policy_threshold():
    n = 3
    para = setup()
    msk, mpk = ikeygen(para, n)
    registry = _build_registry(para, msk)
    cred = issue_credential(para, msk, n, user_id=7, p_vec=(1, 1, 1))

    chal = make_challenge(registry["AG1"], nonce_v="abc")
    p_j, proof = prove_selective_disclosure(para, mpk, n, cred, j=1, chal=chal)
    assert not verify_selective_disclosure(para, mpk, n, j=1, chal=chal, p_j=p_j, proof=proof)


def test_low_level_proof_is_nonce_independent_by_formula():
    n = 3
    para = setup()
    msk, mpk = ikeygen(para, n)
    registry = _build_registry(para, msk)
    cred = issue_credential(para, msk, n, user_id=9, p_vec=(2, 3, 2))

    chal1 = make_challenge(registry["AG3"], nonce_v="nonce-1")
    p_j, proof = prove_selective_disclosure(para, mpk, n, cred, j=3, chal=chal1)

    chal2 = replace(chal1, nonce_v="nonce-2")
    assert verify_selective_disclosure(para, mpk, n, j=3, chal=chal2, p_j=p_j, proof=proof)


def test_fail_on_tampered_proof_response():
    n = 3
    para = setup()
    msk, mpk = ikeygen(para, n)
    registry = _build_registry(para, msk)
    cred = issue_credential(para, msk, n, user_id=66, p_vec=(3, 3, 3))

    chal = make_challenge(registry["AG2"], nonce_v="nonce-z")
    p_j, proof = prove_selective_disclosure(para, mpk, n, cred, j=2, chal=chal)

    bad = replace(proof, a_bar=proof.a_bar + 1)
    assert not verify_selective_disclosure(para, mpk, n, j=2, chal=chal, p_j=p_j, proof=bad)
