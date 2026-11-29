<#
.SYNOPSIS
  Re-run the security evaluation of the thesis (Chapter 4) and the unit tests.

.EXAMPLE
  .\evaluate.ps1          # simulation -> results/attempts.csv, reports and figures, then tests
  .\evaluate.ps1 -Check   # run into a temporary folder and confirm it reproduces results/ exactly
#>
param([switch]$Check)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Run { & python @args; if ($LASTEXITCODE -ne 0) { throw "failed: python $args" } }

if ($Check) {
    $out = Join-Path ([IO.Path]::GetTempPath()) ("adaptive-mfa-check-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    Step "Simulation (3 runs) into $out"
    Run -m simulation.run_experiment --seeds 1 2 3 --out $out
    $same = (Get-FileHash results\attempts.csv).Hash -eq (Get-FileHash (Join-Path $out "attempts.csv")).Hash
    if ($same) { Write-Host "Reproducible: the new attempts.csv is identical to results\attempts.csv" -ForegroundColor Green }
    else { Write-Host "DIFFERENT: the new attempts.csv does not match results\attempts.csv" -ForegroundColor Red }
    Remove-Item $out -Recurse -Force
} else {
    Step "Simulation (3 runs, about 1-2 minutes)"
    Run -m simulation.run_experiment --seeds 1 2 3
    Step "Security analysis -> results\security_report.md, results\figures\"
    Run -m analysis.security_analysis | Out-Null
    Step "Risk-factor analysis -> results\signal_report.md"
    Run -m analysis.signal_analysis | Out-Null
}

Step "Unit tests"
Run -m unittest discover -s tests -t .
Write-Host "`nDone." -ForegroundColor Green
