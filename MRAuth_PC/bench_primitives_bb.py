import argparse
import csv
import importlib
import os
import random
import statistics
import time


def _resolve_backend(backend_arg: str) -> str:
    s = (backend_arg or "auto").strip().lower()
    if s in {"auto", "py_ecc", "bplib"}:
        return s
    raise ValueError("backend must be one of: auto, py_ecc, bplib")


def _prepare_crypto(backend: str):
    if backend != "auto":
        os.environ["MRAUTH_CRYPTO_BACKEND"] = backend
    crypto = importlib.import_module("crypto")
    return crypto


def _time_one(func, iterations: int) -> float:
    t0 = time.perf_counter_ns()
    for _ in range(iterations):
        func()
    dt = time.perf_counter_ns() - t0
    return dt / iterations


def _run_op(op_name: str, func, warmup: int, iterations: int, trials: int):
    for _ in range(max(0, warmup)):
        func()

    vals = []
    for _ in range(trials):
        vals.append(_time_one(func, iterations))

    vals_sorted = sorted(vals)
    p95_idx = min(len(vals_sorted) - 1, max(0, int(0.95 * len(vals_sorted)) - 1))
    return {
        "op": op_name,
        "mean_ns": round(statistics.mean(vals), 2),
        "median_ns": round(statistics.median(vals), 2),
        "std_ns": round(statistics.pstdev(vals), 2),
        "p95_ns": round(vals_sorted[p95_idx], 2),
        "min_ns": round(vals_sorted[0], 2),
        "max_ns": round(vals_sorted[-1], 2),
        "trials": trials,
        "iterations_per_trial": iterations,
        "warmup": warmup,
    }, vals


def _save_csv(path: str, rows: list[dict]):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", type=str, default="auto")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--warmup", type=int, default=200)
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--gt-exp-bits", type=int, default=256)
    parser.add_argument("--raw-out", type=str, default="")
    parser.add_argument("--summary-out", type=str, default="")
    args = parser.parse_args()

    backend = _resolve_backend(args.backend)
    crypto = _prepare_crypto(backend)
    selected = crypto.backend_name()

    raw_out = args.raw_out or f"raw_primitives_{selected}.csv"
    summary_out = args.summary_out or f"summary_primitives_{selected}.csv"

    if args.gt_exp_bits <= 0:
        raise ValueError("--gt-exp-bits must be a positive integer")

    random.seed(args.seed)
    k1 = crypto.fr(random.randrange(1, crypto.CURVE_ORDER))
    k2 = crypto.fr(random.randrange(1, crypto.CURVE_ORDER))
    k3 = crypto.fr(random.randrange(1, crypto.CURVE_ORDER))
    k4 = crypto.fr(random.randrange(1, crypto.CURVE_ORDER))

    g1 = crypto.g1_generator()
    g2 = crypto.g2_generator()
    g1_a = crypto.point_mul(g1, k1)
    g1_b = crypto.point_mul(g1, k2)
    g2_a = crypto.point_mul(g2, k3)
    g2_b = crypto.point_mul(g2, k4)
    gt_a = crypto.pairing(g2_a, g1_a)
    gt_b = crypto.pairing(g2_b, g1_b)

    # Use a configurable exponent size for GT exponentiation sensitivity experiments.
    exp_scalar = max(1, random.getrandbits(args.gt_exp_bits))
    k1_exp = crypto.scalar(exp_scalar)

    ops = [
        ("pairing", lambda: crypto.pairing(g2_a, g1_a)),
        ("g1_mul", lambda: crypto.point_mul(g1_a, k2)),
        ("g2_mul", lambda: crypto.point_mul(g2_a, k1)),
        ("gt_exp", lambda: gt_a ** k1_exp),
        ("g1_add", lambda: crypto.point_add(g1_a, g1_b)),
        ("g2_add", lambda: crypto.point_add(g2_a, g2_b)),
        ("gt_group_op", lambda: gt_a * gt_b),
    ]

    raw_rows = []
    summary_rows = []
    for op_name, fn in ops:
        print(f"benchmarking {op_name} ...")
        summary, vals = _run_op(op_name, fn, args.warmup, args.iterations, args.trials)
        summary["backend"] = selected
        summary["gt_exp_bits"] = args.gt_exp_bits
        summary_rows.append(summary)
        for i, v in enumerate(vals, start=1):
            raw_rows.append(
                {
                    "backend": selected,
                    "op": op_name,
                    "trial": i,
                    "avg_ns_per_call": round(v, 2),
                    "iterations_per_trial": args.iterations,
                    "warmup": args.warmup,
                    "gt_exp_bits": args.gt_exp_bits,
                }
            )

    _save_csv(raw_out, raw_rows)
    _save_csv(summary_out, summary_rows)

    print("\nsummary:")
    for r in summary_rows:
        print(r)
    print(f"\nGenerated: {raw_out}, {summary_out}")


if __name__ == "__main__":
    main()
