# MRAuth

This repository contains Python simulation code for two Boneh-Boyen credential
based authentication schemes:

- `MRAuth_PC`: the MRAuth baseline / comparison implementation.
- `MRAuth_BB`: a selective-disclosure BB credential variant.

The code is intended for protocol simulation, correctness testing, and
performance / communication-cost experiments. It is not packaged as a production
cryptographic library.

## Repository Layout

```text
MRAuth_BB/
  bb_selective_disclosed.py       Selective-disclosure credential protocol
  crypto.py                       Pairing backend adapter
  demo.py                         Minimal end-to-end demo
  test_bb_selective_disclosed.py  Correctness tests
  time_core_bb_selective.py       Core timing benchmark
  bench_comm_bb_selective.py      Communication-size benchmark

MRAuth_PC/
  mrauth_bb.py                    MRAuth baseline / comparison protocol
  crypto.py                       Pairing backend adapter
  test_mrauth_bb.py               Correctness tests
  time_mrauth_bb.py               Full timing benchmark
  time_core_mrauth_bb.py          Core timing benchmark
  bench_comm_storage_bb.py        Communication and storage benchmark
  bench_primitives_bb.py          Pairing primitive benchmark
  compare_core_results.py         Compare benchmark summaries

docs/assets/                      Figures used by the project
scripts/run_bplib_compare.ps1     Helper script for bplib benchmark comparison
```

## Protocol Flow

Both implementations model the same high-level authentication lifecycle:

1. `setup` creates public pairing parameters.
2. `ikeygen` creates issuer / KGC secret and public keys.
3. Agents register with permission mappings.
4. A user requests a credential over a set of agents and permission levels.
5. The KGC issues a credential.
6. The user presents an authentication token to a target agent.
7. The target agent verifies the token and permission level.

The selective-disclosure variant additionally reveals only the requested
permission component `p_j` to the verifier while hiding the remaining permission
vector.

## Requirements

- Python 3.10 or newer
- `py_ecc`
- `pytest`
- Optional: `bplib` and `petlib` for the native pairing backend

The code selects the crypto backend through `MRAUTH_CRYPTO_BACKEND`:

- `auto`: use `bplib` if installed; otherwise use `py_ecc`
- `py_ecc`: force the pure Python backend
- `bplib`: force the optional native backend

## Reproduce From a Fresh Clone

```powershell
git clone https://github.com/Gqiang445/MRAuth.git
cd MRAuth

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks virtualenv activation, run this once in the same terminal:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Run the Demo

```powershell
cd MRAuth_BB
python demo.py
```

Expected output:

```text
Selective disclosure result: True
Disclosed privilege p_j: 3
```

Return to the repository root after running the demo:

```powershell
cd ..
```

## Run Correctness Tests

Selective-disclosure implementation:

```powershell
cd MRAuth_BB
python -m pytest -q
cd ..
```

Baseline / comparison implementation:

```powershell
cd MRAuth_PC
python -m pytest -q
cd ..
```

On the current project state, the expected results are:

```text
MRAuth_BB: 6 passed
MRAuth_PC: 22 passed
```

## Run Benchmarks

### Selective-Disclosure Core Timing

```powershell
cd MRAuth_BB
python time_core_bb_selective.py --trials 3
cd ..
```

Generated files:

```text
MRAuth_BB/raw_results_core_bb_selective.csv
MRAuth_BB/summary_results_core_bb_selective.csv
```

### Selective-Disclosure Communication Size

```powershell
cd MRAuth_BB
python bench_comm_bb_selective.py
cd ..
```

Generated file:

```text
MRAuth_BB/summary_comm_bb_selective.csv
```

### MRAuth Baseline Timing

```powershell
cd MRAuth_PC
python time_mrauth_bb.py --trials 3
python time_core_mrauth_bb.py --trials 3
cd ..
```

Generated files include:

```text
MRAuth_PC/raw_results_bb.csv
MRAuth_PC/summary_results_bb.csv
MRAuth_PC/raw_results_core_bb.csv
MRAuth_PC/summary_results_core_bb.csv
```

### MRAuth Communication and Storage

```powershell
cd MRAuth_PC
python bench_comm_storage_bb.py --trials 3
cd ..
```

Generated files:

```text
MRAuth_PC/raw_comm_storage_bb.csv
MRAuth_PC/summary_comm_storage_bb.csv
```

### Pairing Primitive Benchmark

```powershell
cd MRAuth_PC
python bench_primitives_bb.py --backend py_ecc --trials 3 --iterations 100
cd ..
```

Generated files are named according to the selected backend, for example:

```text
MRAuth_PC/raw_primitives_py_ecc.csv
MRAuth_PC/summary_primitives_py_ecc.csv
```

## Compare Core Benchmark Summaries

After generating:

- `MRAuth_PC/summary_results_core_bb.csv`
- `MRAuth_BB/summary_results_core_bb_selective.csv`

run:

```powershell
python MRAuth_PC\compare_core_results.py `
  --bb-summary MRAuth_PC\summary_results_core_bb.csv `
  --sd-summary MRAuth_BB\summary_results_core_bb_selective.csv
```

The script prints per-metric ratios between the selective-disclosure variant and
the baseline.

## Optional bplib Backend

The repository works with `py_ecc` by default. For experiments that require
`bplib`, install `bplib` and `petlib`, then run:

```powershell
$env:MRAUTH_CRYPTO_BACKEND = "bplib"
```

The helper script runs both core benchmarks and compares their summaries:

```powershell
.\scripts\run_bplib_compare.ps1
```

If `bplib` is not installed, use the default `py_ecc` backend or force it:

```powershell
$env:MRAUTH_CRYPTO_BACKEND = "py_ecc"
```

## Notes

- Benchmark timings depend on CPU, Python version, backend, and trial count.
- CSV benchmark outputs are generated in the directory where each benchmark
  script is executed.
- The code uses randomized cryptographic scalars, so raw timing values can vary
  between runs.

## License

This project is released under the MIT License. See `LICENSE` for details.
