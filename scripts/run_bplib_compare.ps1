$ErrorActionPreference = "Stop"

$env:MRAUTH_CRYPTO_BACKEND = "bplib"

Write-Host "Running MRAuth_BB core benchmark with bplib..."
Push-Location "$PSScriptRoot\..\MRAuth_PC"
python time_core_mrauth_bb.py --trials 5
Pop-Location

Write-Host "Running bb-selective-disclosed core benchmark with bplib..."
Push-Location "$PSScriptRoot\..\MRAuth_BB"
python time_core_bb_selective.py --trials 5
Pop-Location

Write-Host "Comparing summaries..."
Push-Location "$PSScriptRoot\.."
python MRAuth_PC\compare_core_results.py `
  --bb-summary MRAuth_PC\summary_results_core_bb.csv `
  --sd-summary MRAuth_BB\summary_results_core_bb_selective.csv
Pop-Location

Write-Host "Done."
