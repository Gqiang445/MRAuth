import argparse
import csv
import statistics

from mrauth_bb import (
    setup,
    ikeygen,
    register,
    user_issue_request,
    issue,
    verify_issue,
    present,
    verify_auth,
)
from utils import time_call, estimate_size_bytes

DEFAULT_N_LIST = [5, 15, 30, 50, 100]


def run_once(n_agents: int):
    para, t_setup = time_call(setup, n_agents)
    (pp, msk), t_keygen = time_call(ikeygen, para)

    pms = {
        0: "no access",
        1: "one month",
        2: "one quarter",
        3: "one year",
        4: "unlimited",
    }

    table = {}
    t_register = 0.0
    for i in range(n_agents):
        _, t = time_call(register, table, f"AG{i}", pms)
        t_register += t

    req, t_req = time_call(
        user_issue_request,
        1001,
        {f"AG{i}": (i % 4) + 1 for i in range(n_agents)},
        {"id_doc": "demo-id"},
    )

    cred, t_issue = time_call(issue, pp, msk, table, req)
    ok_issue, t_issue_verify = time_call(verify_issue, pp, req.user_id, cred)

    token, t_present = time_call(present, pp, req.user_id, cred, "AG0")
    ok_auth, t_auth_verify = time_call(verify_auth, pp, table["AG0"], token)

    return {
        "n_agents": n_agents,
        "ok_issue": ok_issue,
        "ok_auth": ok_auth,
        "t_setup_ms": t_setup,
        "t_keygen_ms": t_keygen,
        "t_register_ms": t_register,
        "t_req_ms": t_req,
        "t_issue_ms": t_issue,
        "t_issue_verify_ms": t_issue_verify,
        "t_present_ms": t_present,
        "t_auth_verify_ms": t_auth_verify,
        "reg_bytes": estimate_size_bytes({"agent_id": "AG0", "pms": pms}),
        "issue_req_bytes": estimate_size_bytes(req),
        "issue_down_bytes": estimate_size_bytes(cred),
        "auth_up_bytes": estimate_size_bytes(token),
        "kgc_state_bytes": estimate_size_bytes({"pp": pp, "msk": msk, "table": table}),
        "user_state_bytes": estimate_size_bytes(cred),
        "agents_state_bytes": sum(estimate_size_bytes(v) for v in table.values()),
    }


def mean_var(items, key: str, digits: int = 3):
    vals = [x[key] for x in items]
    mu = statistics.mean(vals)
    var = statistics.pvariance(vals)
    return round(mu, digits), round(var, digits)


def summarize(rows):
    grouped = {}
    for r in rows:
        grouped.setdefault(r["n_agents"], []).append(r)

    out = []
    for n, items in grouped.items():
        avg_t_setup_ms, var_t_setup_ms = mean_var(items, "t_setup_ms")
        avg_t_keygen_ms, var_t_keygen_ms = mean_var(items, "t_keygen_ms")
        avg_t_register_ms, var_t_register_ms = mean_var(items, "t_register_ms")
        avg_t_req_ms, var_t_req_ms = mean_var(items, "t_req_ms")
        avg_t_issue_ms, var_t_issue_ms = mean_var(items, "t_issue_ms")
        avg_t_issue_verify_ms, var_t_issue_verify_ms = mean_var(items, "t_issue_verify_ms")
        avg_t_present_ms, var_t_present_ms = mean_var(items, "t_present_ms")
        avg_t_auth_verify_ms, var_t_auth_verify_ms = mean_var(items, "t_auth_verify_ms")

        out.append({
            "n_agents": n,
            "avg_t_setup_ms": avg_t_setup_ms,
            "var_t_setup_ms2": var_t_setup_ms,
            "avg_t_keygen_ms": avg_t_keygen_ms,
            "var_t_keygen_ms2": var_t_keygen_ms,
            "avg_t_register_ms": avg_t_register_ms,
            "var_t_register_ms2": var_t_register_ms,
            "avg_t_req_ms": avg_t_req_ms,
            "var_t_req_ms2": var_t_req_ms,
            "avg_t_issue_ms": avg_t_issue_ms,
            "var_t_issue_ms2": var_t_issue_ms,
            "avg_t_issue_verify_ms": avg_t_issue_verify_ms,
            "var_t_issue_verify_ms2": var_t_issue_verify_ms,
            "avg_t_present_ms": avg_t_present_ms,
            "var_t_present_ms2": var_t_present_ms,
            "avg_t_auth_verify_ms": avg_t_auth_verify_ms,
            "var_t_auth_verify_ms2": var_t_auth_verify_ms,
            "avg_issue_down_bytes": round(statistics.mean(x["issue_down_bytes"] for x in items), 2),
            "avg_auth_up_bytes": round(statistics.mean(x["auth_up_bytes"] for x in items), 2),
            "avg_kgc_state_bytes": round(statistics.mean(x["kgc_state_bytes"] for x in items), 2),
            "avg_user_state_bytes": round(statistics.mean(x["user_state_bytes"] for x in items), 2),
            "avg_agents_state_bytes": round(statistics.mean(x["agents_state_bytes"] for x in items), 2),
            "ok_issue_all": all(x["ok_issue"] for x in items),
            "ok_auth_all": all(x["ok_auth"] for x in items),
        })
    out.sort(key=lambda x: x["n_agents"])
    return out


def save_csv(path: str, rows):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n-list", type=str, default=",".join(str(x) for x in DEFAULT_N_LIST))
    parser.add_argument("--trials", type=int, default=3)
    args = parser.parse_args()

    n_list = [int(x.strip()) for x in args.n_list.split(",") if x.strip()]

    raw = []
    for n in n_list:
        print(f"running n={n}")
        for i in range(args.trials):
            r = run_once(n)
            raw.append(r)
            print(
                f"  trial={i+1} issue={r['t_issue_ms']:.2f}ms issue_verify={r['t_issue_verify_ms']:.2f}ms auth_verify={r['t_auth_verify_ms']:.2f}ms"
            )

    summ = summarize(raw)
    save_csv("raw_results_bb.csv", raw)
    save_csv("summary_results_bb.csv", summ)

    print("\nsummary:")
    for r in summ:
        print(r)
    print("\nGenerated: raw_results_bb.csv, summary_results_bb.csv")


if __name__ == "__main__":
    main()

