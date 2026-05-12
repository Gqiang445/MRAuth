import argparse
import csv
import statistics

from mrauth_bb import (
    agent_register_request,
    agent_store_shared_key,
    estimate_agent_secret_table_bytes,
    estimate_auth_token_bytes,
    estimate_credential_bytes,
    estimate_issue_comm_bytes,
    estimate_issue_storage_bytes,
    estimate_kgc_snapshot_bytes,
    estimate_registration_comm_bytes,
    estimate_registration_storage_bytes,
    estimate_replay_entry_bytes,
    ikeygen,
    kgc_issue_credential,
    kgc_register_agent,
    present,
    setup,
    user_issue_request,
    verify_auth,
    verify_issue_response,
)

DEFAULT_N_LIST = [1, 3, 5, 10, 20, 50]


def run_once(n_agents: int):
    para = setup(n_agents)
    pp, msk = ikeygen(para)

    pms = {
        0: "only limited free resources are permitted",
        1: "resources can be accessed for a month",
        2: "resources can be accessed for a quarter",
        3: "resources can be accessed for a year",
        4: "resources can be accessed without limitation",
    }

    # Registration phase accounting
    agent_table = {}
    agent_secret_table = {}
    reg_uplink = 0
    reg_downlink = 0
    reg_kgc_store = 0
    reg_agent_store = 0
    for i in range(n_agents):
        aid = f"AG{i}"
        req = agent_register_request(aid, pms)
        rec, resp = kgc_register_agent(agent_table, req)
        agent_store_shared_key(agent_secret_table, resp)

        c = estimate_registration_comm_bytes(req, resp)
        s = estimate_registration_storage_bytes(rec)
        reg_uplink += c["agent_to_kgc_bytes"]
        reg_downlink += c["kgc_to_agent_bytes"]
        reg_kgc_store += s["kgc_identity_table_entry_bytes"]
        reg_agent_store += s["agent_secret_storage_bytes"]

    # Issue phase accounting
    req_issue = user_issue_request(
        user_id=1001,
        req_prime={f"AG{i}": (i % 4) + 1 for i in range(n_agents)},
        personal_info={"plan": "silver", "id_doc": "demo-id"},
    )
    user_table = {}
    resp_issue = kgc_issue_credential(user_table, pp, msk, agent_table, req_issue)
    ok_issue = verify_issue_response(pp, req_issue.user_id, resp_issue)
    issue_comm = estimate_issue_comm_bytes(req_issue, resp_issue)
    issue_store = estimate_issue_storage_bytes(user_table[req_issue.user_id], resp_issue.credential)

    # Authentication phase accounting (single target agent baseline)
    target = "AG0"
    token = present(pp, req_issue.user_id, resp_issue.credential, target)
    auth_single_uplink = estimate_auth_token_bytes(token)
    replay_cache_single = set()
    ok_auth_single = verify_auth(pp, agent_table[target], token, replay_cache=replay_cache_single)
    replay_entry_single = estimate_replay_entry_bytes(next(iter(replay_cache_single))) if replay_cache_single else 0

    # Whole-entity storage snapshots after one user is served
    kgc_total = estimate_kgc_snapshot_bytes(pp, msk, agent_table, user_table)
    user_total = estimate_credential_bytes(resp_issue.credential)
    agents_total = estimate_agent_secret_table_bytes(agent_secret_table)

    return {
        "n_agents": n_agents,
        "ok_issue": ok_issue,
        "ok_auth_single": ok_auth_single,
        "reg_agent_to_kgc_bytes_total": reg_uplink,
        "reg_kgc_to_agent_bytes_total": reg_downlink,
        "reg_total_bytes": reg_uplink + reg_downlink,
        "issue_user_to_kgc_bytes": issue_comm["user_to_kgc_bytes"],
        "issue_kgc_to_user_bytes": issue_comm["kgc_to_user_bytes"],
        "issue_total_bytes": issue_comm["total_bytes"],
        "auth_single_user_to_agent_bytes": auth_single_uplink,
        "kgc_store_reg_entries_bytes": reg_kgc_store,
        "agent_store_secret_entries_bytes": reg_agent_store,
        "kgc_store_user_entry_bytes": issue_store["kgc_user_table_entry_bytes"],
        "user_store_credential_bytes": issue_store["user_credential_storage_bytes"],
        "agent_store_replay_single_entry_bytes": replay_entry_single,
        "kgc_store_total_snapshot_bytes": kgc_total,
        "user_store_total_snapshot_bytes": user_total,
        "agents_store_total_snapshot_bytes": agents_total,
    }


def summarize(rows):
    grouped = {}
    for r in rows:
        grouped.setdefault(r["n_agents"], []).append(r)

    out = []
    for n, items in grouped.items():
        base = {
            "n_agents": n,
            "ok_issue_all": all(x["ok_issue"] for x in items),
            "ok_auth_single_all": all(x["ok_auth_single"] for x in items),
        }
        numeric_keys = [
            "reg_agent_to_kgc_bytes_total",
            "reg_kgc_to_agent_bytes_total",
            "reg_total_bytes",
            "issue_user_to_kgc_bytes",
            "issue_kgc_to_user_bytes",
            "issue_total_bytes",
            "auth_single_user_to_agent_bytes",
            "kgc_store_reg_entries_bytes",
            "agent_store_secret_entries_bytes",
            "kgc_store_user_entry_bytes",
            "user_store_credential_bytes",
            "agent_store_replay_single_entry_bytes",
            "kgc_store_total_snapshot_bytes",
            "user_store_total_snapshot_bytes",
            "agents_store_total_snapshot_bytes",
        ]
        for k in numeric_keys:
            vals = [x[k] for x in items]
            base[f"avg_{k}"] = round(statistics.mean(vals), 2)
            base[f"var_{k}"] = round(statistics.pvariance(vals), 2)
        out.append(base)
    out.sort(key=lambda x: x["n_agents"])
    return out


def save_csv(path: str, rows):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n-list", type=str, default=",".join(str(x) for x in DEFAULT_N_LIST))
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--raw-out", type=str, default="raw_comm_storage_bb.csv")
    parser.add_argument("--summary-out", type=str, default="summary_comm_storage_bb.csv")
    args = parser.parse_args()

    n_list = [int(x.strip()) for x in args.n_list.split(",") if x.strip()]
    raw = []
    for n in n_list:
        print(f"running comm/storage n={n}")
        for i in range(args.trials):
            row = run_once(n)
            raw.append(row)
            print(
                f"  trial={i+1} reg_total={row['reg_total_bytes']}B "
                f"issue_total={row['issue_total_bytes']}B "
                f"auth_single={row['auth_single_user_to_agent_bytes']}B"
            )

    summary = summarize(raw)
    save_csv(args.raw_out, raw)
    save_csv(args.summary_out, summary)

    print("\nsummary:")
    for r in summary:
        print(r)
    print(f"\nGenerated: {args.raw_out}, {args.summary_out}")


if __name__ == "__main__":
    main()
