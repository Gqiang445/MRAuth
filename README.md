# MRAuth

Python simulation code for MRAuth variants based on Boneh-Boyen credentials.

## Project Layout

```text
MRAuth_BB/        Selective-disclosure BB credential simulation
MRAuth_PC/        MRAuth baseline / comparison implementation
docs/assets/      Figures and image assets
scripts/          Helper scripts for benchmark runs
```

## Main Workflows

### Selective-disclosure BB simulation

```powershell
cd MRAuth_BB
python demo.py
pytest -q
```

### MRAuth baseline / comparison implementation

```powershell
cd MRAuth_PC
pytest -q
```

### bplib benchmark comparison

```powershell
.\scripts\run_bplib_compare.ps1
```

The benchmark script expects the optional `bplib` backend to be available and sets:

```powershell
$env:MRAUTH_CRYPTO_BACKEND = "bplib"
```
