import argparse
import csv
import statistics
import time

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
    verify_credential,
)
from crypto import backend_name

DEFAULT_N_LIST = [5, 15, 30, 50, 100]


def time_call(func, *args, **kwargs):
    s = time.perf_counter_ns()
    out = func(*args, **kwargs)
    e = time.perf_counter_ns()
    return out, (e - s) / 1_000_000.0


def _assert_bplib():
    cur = backend_name()
    if cur != "bplib":
        raise RuntimeError(
            f"backend is '{cur}', expected 'bplib'. "
            "Run with: MRAUTH_CRYPTO_BACKEND=bplib"
        )


def build_fixture(n_agents: int):
    para = setup()
    msk, mpk = ikeygen(para, n_agents)

    pms = {0: "none", 1: "low", 2: "mid", 3: "high", 4: "full"}
    registry = {}

    t0 = time.perf_counter()
    for i in range(1, n_agents + 1):
        register_agent(
            para,
            msk,
            registry,
            AgentRegistration(
                agent_id=f"AG{i}",
                permission_mapping=pms,
                pk_agent=f"pk-AG{i}",
                access_policy_threshold=1,
            ),
        )
    t_register = (time.perf_counter() - t0) * 1000.0
    return para, msk, mpk, registry, t_register


def run_once(n_agents: int):
    para, msk, mpk, registry, t_register = build_fixture(n_agents)
    user_id = 1001
    p_vec = tuple((i % 4) + 1 for i in range(n_agents))
    set_id = tuple(f"AG{i}" for i in range(1, n_agents + 1))
    req = user_issue_request(user_id, set_id, p_vec)

    cred, t_issue = time_call(issue_from_request, para, msk, registry, req)
    ok_issue, t_verify_issue = time_call(verify_credential, para, mpk, n_agents, cred)

    target_j = 1
    challenge = make_challenge(registry["AG1"], nonce_v="bench-fixed-nonce")
    token, t_present = time_call(
        auth,
        para,
        mpk,
        n_agents,
        cred,
        target_j,
        challenge,
    )
    ok_auth, t_verify_auth = time_call(
        verify_auth_token,
        para,
        mpk,
        n_agents,
        target_j,
        challenge,
        token,
    )

    return {
        "n_agents": n_agents,
        "ok_issue": bool(ok_issue),
        "ok_auth": bool(ok_auth),
        "t_register_core_ms": t_register,
        "t_issue_core_ms": t_issue,
        "t_kgc_total_core_ms": t_register + t_issue,
        "t_verify_issue_core_ms": t_verify_issue,
        "t_present_core_ms": t_present,
        "t_verify_auth_core_ms": t_verify_auth,
    }


def mean_var_std(items, key: str):
    vals = [x[key] for x in items]
    avg = statistics.mean(vals)
    var = statistics.pvariance(vals)
    std = statistics.pstdev(vals)
    return round(avg, 3), round(var, 3), round(std, 3)


def summarize(rows):
    grouped = {}
    for r in rows:
        grouped.setdefault(r["n_agents"], []).append(r)

    out = []
    for n, items in grouped.items():
        avg_register, var_register, std_register = mean_var_std(items, "t_register_core_ms")
        avg_issue, var_issue, std_issue = mean_var_std(items, "t_issue_core_ms")
        avg_kgc_total, var_kgc_total, std_kgc_total = mean_var_std(items, "t_kgc_total_core_ms")
        avg_verify_issue, var_verify_issue, std_verify_issue = mean_var_std(items, "t_verify_issue_core_ms")
        avg_present, var_present, std_present = mean_var_std(items, "t_present_core_ms")
        avg_verify_auth, var_verify_auth, std_verify_auth = mean_var_std(items, "t_verify_auth_core_ms")

        out.append(
            {
                "n_agents": n,
                "avg_t_register_core_ms": avg_register,
                "var_t_register_core_ms2": var_register,
                "std_t_register_core_ms": std_register,
                "avg_t_issue_core_ms": avg_issue,
                "var_t_issue_core_ms2": var_issue,
                "std_t_issue_core_ms": std_issue,
                "avg_t_kgc_total_core_ms": avg_kgc_total,
                "var_t_kgc_total_core_ms2": var_kgc_total,
                "std_t_kgc_total_core_ms": std_kgc_total,
                "avg_t_verify_issue_core_ms": avg_verify_issue,
                "var_t_verify_issue_core_ms2": var_verify_issue,
                "std_t_verify_issue_core_ms": std_verify_issue,
                "avg_t_present_core_ms": avg_present,
                "var_t_present_core_ms2": var_present,
                "std_t_present_core_ms": std_present,
                "avg_t_verify_auth_core_ms": avg_verify_auth,
                "var_t_verify_auth_core_ms2": var_verify_auth,
                "std_t_verify_auth_core_ms": std_verify_auth,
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
    _assert_bplib()
    parser = argparse.ArgumentParser()
    parser.add_argument("--n-list", type=str, default=",".join(str(x) for x in DEFAULT_N_LIST))
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--raw-out", type=str, default="raw_results_core_bb_selective.csv")
    parser.add_argument("--summary-out", type=str, default="summary_results_core_bb_selective.csv")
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
    save_csv(args.raw_out, raw)
    save_csv(args.summary_out, summary)
    print("\nsummary:")
    for r in summary:
        print(
            f"n={r['n_agents']} "
            f"register avg={r['avg_t_register_core_ms']:.3f}ms std={r['std_t_register_core_ms']:.3f}ms var={r['var_t_register_core_ms2']:.3f} "
            f"issue avg={r['avg_t_issue_core_ms']:.3f}ms std={r['std_t_issue_core_ms']:.3f}ms var={r['var_t_issue_core_ms2']:.3f} "
            f"kgc_total avg={r['avg_t_kgc_total_core_ms']:.3f}ms std={r['std_t_kgc_total_core_ms']:.3f}ms var={r['var_t_kgc_total_core_ms2']:.3f} "
            f"verify_issue avg={r['avg_t_verify_issue_core_ms']:.3f}ms std={r['std_t_verify_issue_core_ms']:.3f}ms var={r['var_t_verify_issue_core_ms2']:.3f} "
            f"present avg={r['avg_t_present_core_ms']:.3f}ms std={r['std_t_present_core_ms']:.3f}ms var={r['var_t_present_core_ms2']:.3f} "
            f"verify_auth avg={r['avg_t_verify_auth_core_ms']:.3f}ms std={r['std_t_verify_auth_core_ms']:.3f}ms var={r['var_t_verify_auth_core_ms2']:.3f} "
            f"ok_issue_all={r['ok_issue_all']} ok_auth_all={r['ok_auth_all']}"
        )
    print(f"\nGenerated: {args.raw_out}, {args.summary_out}")


if __name__ == "__main__":
    main()
