import argparse
import csv


DEFAULT_N_LIST = [2, 4, 6, 8, 10, 12, 14, 16, 18, 20]

# BN-256 compressed-size model used by the comparison baseline.
SIZE_ZP = 32
SIZE_G1 = 33
SIZE_G2 = 65
SIZE_GT = 384


def communication_row(n_attrs: int):
    # Issue: User -> KGC sends ID_i and SET_P; KGC -> User sends sigma.
    issue_zp = n_attrs + 1
    issue_g1 = 1
    issue_g2 = 0
    issue_gt = 0
    issue_bytes = issue_zp * SIZE_ZP + issue_g1 * SIZE_G1

    # Present/Auth: tau = (sigma', y1, ybar_1, C1, a_bar, b_bar, {c_bar_k}_{k!=j}, p_j, timestamp).
    # y1 is not counted twice even though it is also used as U in the presentation token.
    present_g1 = 1
    present_g2 = 0
    present_gt = 2
    present_zp = n_attrs + 3
    present_bytes = (
        present_g1 * SIZE_G1
        + present_g2 * SIZE_G2
        + present_gt * SIZE_GT
        + present_zp * SIZE_ZP
    )

    # Verify consumes the received presentation token and sends no extra cryptographic payload.
    verify_g1 = 0
    verify_g2 = 0
    verify_gt = 0
    verify_zp = 0
    verify_bytes = 0

    return {
        "n_attrs": n_attrs,
        "issue_g1": issue_g1,
        "issue_g2": issue_g2,
        "issue_gt": issue_gt,
        "issue_zp": issue_zp,
        "issue_bytes": issue_bytes,
        "present_g1": present_g1,
        "present_g2": present_g2,
        "present_gt": present_gt,
        "present_zp": present_zp,
        "present_bytes": present_bytes,
        "verify_g1": verify_g1,
        "verify_g2": verify_g2,
        "verify_gt": verify_gt,
        "verify_zp": verify_zp,
        "verify_bytes": verify_bytes,
        "total_bytes": issue_bytes + present_bytes + verify_bytes,
    }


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
    parser.add_argument("--out", type=str, default="summary_comm_bb_selective.csv")
    args = parser.parse_args()

    n_list = [int(x.strip()) for x in args.n_list.split(",") if x.strip()]
    rows = [communication_row(n) for n in n_list]

    print(f"size model: |G1|={SIZE_G1}B |G2|={SIZE_G2}B |GT|={SIZE_GT}B |Zp|={SIZE_ZP}B")
    print("n,issue_bytes,present_bytes,verify_bytes,total_bytes")
    for row in rows:
        print(
            f"{row['n_attrs']},"
            f"{row['issue_bytes']},"
            f"{row['present_bytes']},"
            f"{row['verify_bytes']},"
            f"{row['total_bytes']}"
        )

    save_csv(args.out, rows)
    print(f"\nGenerated: {args.out}")


if __name__ == "__main__":
    main()
