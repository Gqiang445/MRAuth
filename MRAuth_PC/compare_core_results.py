import argparse
import csv
from pathlib import Path


def read_rows(path: Path):
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def to_map(rows):
    out = {}
    for r in rows:
        out[int(r["n_agents"])] = r
    return out


def fms(v):
    return float(v)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--bb-summary",
        default="MRAuth_BB/summary_results_core_bb.csv",
    )
    parser.add_argument(
        "--sd-summary",
        default="bb-selective-disclosed_sim/summary_results_core_bb_selective.csv",
    )
    args = parser.parse_args()

    bb = to_map(read_rows(Path(args.bb_summary)))
    sd = to_map(read_rows(Path(args.sd_summary)))

    keys = sorted(set(bb.keys()) & set(sd.keys()))
    if not keys:
        raise RuntimeError("no overlapping n_agents between the two summary files")

    print("n_agents,metric,mrauth_bb_ms,bb_selective_ms,ratio(sd/bb)")
    metrics = [
        "avg_t_register_core_ms",
        "avg_t_issue_core_ms",
        "avg_t_verify_issue_core_ms",
        "avg_t_present_core_ms",
        "avg_t_verify_auth_core_ms",
    ]
    for n in keys:
        for m in metrics:
            bb_v = fms(bb[n][m])
            sd_v = fms(sd[n][m])
            ratio = (sd_v / bb_v) if bb_v != 0 else float("inf")
            print(f"{n},{m},{bb_v:.3f},{sd_v:.3f},{ratio:.3f}")


if __name__ == "__main__":
    main()
