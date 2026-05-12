import argparse
import csv
import statistics
import time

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
from utils import time_call

DEFAULT_N_LIST = [5, 15, 30, 50, 100]


def build_fixture(n_agents: int):
    para = setup(n_agents)
    pp, msk = ikeygen(para)

    pms = {
        0: "no access",
        1: "one month",
        2: "one quarter",
        3: "one year",
        4: "unlimited",
    }

    table = {}
    t0 = time.perf_counter()
    for i in range(n_agents):
        register(table, f"AG{i}", pms)
    t_register = (time.perf_counter() - t0) * 1000.0

    req = user_issue_request(
        user_id=1001,
        req_prime={f"AG{i}": (i % 4) + 1 for i in range(n_agents)},
        personal_info={"id_doc": "demo-id"},
    )
    return pp, msk, table, req, t_register


def run_once(n_agents: int):
    pp, msk, table, req, t_register = build_fixture(n_agents)

    cred, t_issue = time_call(issue, pp, msk, table, req)
    t_kgc_total = t_register + t_issue
    ok_issue, t_verify_issue = time_call(verify_issue, pp, req.user_id, cred)
    token, t_present = time_call(present, pp, req.user_id, cred, "AG0")
    ok_auth, t_verify_auth = time_call(verify_auth, pp, table["AG0"], token)

    return {
        "n_agents": n_agents,
        "ok_issue": ok_issue,
        "ok_auth": ok_auth,
        "t_register_core_ms": t_register,
        "t_issue_core_ms": t_issue,
        "t_kgc_total_core_ms": t_kgc_total,
        "t_verify_issue_core_ms": t_verify_issue,
        "t_present_core_ms": t_present,
        "t_verify_auth_core_ms": t_verify_auth,
    }


def mean_var(items, key: str):
    vals = [x[key] for x in items]
    return round(statistics.mean(vals), 3), round(statistics.pvariance(vals), 3)


def summarize(rows):
    grouped = {}
    for r in rows:
        grouped.setdefault(r["n_agents"], []).append(r)

    out = []
    for n, items in grouped.items():
        avg_register, var_register = mean_var(items, "t_register_core_ms")
        avg_issue, var_issue = mean_var(items, "t_issue_core_ms")
        avg_kgc_total, var_kgc_total = mean_var(items, "t_kgc_total_core_ms")
        avg_verify_issue, var_verify_issue = mean_var(items, "t_verify_issue_core_ms")
        avg_present, var_present = mean_var(items, "t_present_core_ms")
        avg_verify_auth, var_verify_auth = mean_var(items, "t_verify_auth_core_ms")

        out.append(
            {
                "n_agents": n,
                "avg_t_register_core_ms": avg_register,
                "var_t_register_core_ms2": var_register,
                "avg_t_issue_core_ms": avg_issue,
                "var_t_issue_core_ms2": var_issue,
                "avg_t_kgc_total_core_ms": avg_kgc_total,
                "var_t_kgc_total_core_ms2": var_kgc_total,
                "avg_t_verify_issue_core_ms": avg_verify_issue,
                "var_t_verify_issue_core_ms2": var_verify_issue,
                "avg_t_present_core_ms": avg_present,
                "var_t_present_core_ms2": var_present,
                "avg_t_verify_auth_core_ms": avg_verify_auth,
                "var_t_verify_auth_core_ms2": var_verify_auth,
                "ok_issue_all": all(x["ok_issue"] for x in items),
                "ok_auth_all": all(x["ok_auth"] for x in items),
            }
        )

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
        print(f"running core n={n}")
        for i in range(args.trials):
            row = run_once(n)
            raw.append(row)
            print(
                f"  trial={i + 1} register={row['t_register_core_ms']:.2f}ms "
                f"issue={row['t_issue_core_ms']:.2f}ms "
                f"kgc_total={row['t_kgc_total_core_ms']:.2f}ms "
                f"verify_issue={row['t_verify_issue_core_ms']:.2f}ms "
                f"present(single)={row['t_present_core_ms']:.2f}ms "
                f"verify_auth(single)={row['t_verify_auth_core_ms']:.2f}ms"
            )

    summary = summarize(raw)
    save_csv("raw_results_core_bb.csv", raw)
    save_csv("summary_results_core_bb.csv", summary)

    print("\nsummary:")
    for r in summary:
        print(r)
    print("\nGenerated: raw_results_core_bb.csv, summary_results_core_bb.csv")


if __name__ == "__main__":
    main()
