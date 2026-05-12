from bb_selective_disclosed import (
    AgentRegistration,
    auth,
    issue_from_request,
    ikeygen,
    make_challenge,
    register_agent,
    setup,
    user_issue_request,
    verify_auth_token,
)


def main():
    n_agents = 3
    para = setup()
    msk, mpk = ikeygen(para, n_agents)

    registry = {}
    pms = {0: "none", 1: "low", 2: "mid", 3: "high", 4: "full"}
    register_agent(
        para,
        msk,
        registry,
        AgentRegistration("AG1", pms, "pk-ag1", 1),
    )
    register_agent(
        para,
        msk,
        registry,
        AgentRegistration("AG2", pms, "pk-ag2", 2),
    )
    register_agent(
        para,
        msk,
        registry,
        AgentRegistration("AG3", pms, "pk-ag3", 3),
    )

    req = user_issue_request(202601, ("AG1", "AG2", "AG3"), (1, 3, 4))
    cred = issue_from_request(para, msk, registry, req)

    chal = make_challenge(registry["AG2"])
    token = auth(para, mpk, n_agents, cred, j=2, chal=chal)

    ok = verify_auth_token(para, mpk, n_agents, j=2, chal=chal, token=token)

    print("Selective disclosure result:", ok)
    print("Disclosed privilege p_j:", token.p_j)


if __name__ == "__main__":
    main()
