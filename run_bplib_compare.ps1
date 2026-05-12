$ErrorActionPreference = "Stop"

$env:MRAUTH_CRYPTO_BACKEND = "bplib"

Write-Host "Running MRAuth_BB core benchmark with bplib..."
Push-Location "MRAuth_BB"
python time_core_mrauth_bb.py --trials 5
Pop-Location

Write-Host "Running bb-selective-disclosed core benchmark with bplib..."
Push-Location "bb-selective-disclosed_sim"
python time_core_bb_selective.py --trials 5
Pop-Location

Write-Host "Comparing summaries..."
python compare_core_results.py

Write-Host "Done."
