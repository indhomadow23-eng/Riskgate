<#
.SYNOPSIS
  One command for the Keycloak lab (portal, Keycloak, risk engine + dashboard).

.EXAMPLE
  .\lab.ps1 start     # start Docker if needed, build and start the lab, set up the realms
  .\lab.ps1 status    # is everything running?
  .\lab.ps1 open      # open the portal and the dashboard in the browser
  .\lab.ps1 study     # blind user-study mode: "System A / System B", no risk card
  .\lab.ps1 normal    # back to the real names
  .\lab.ps1 stop      # stop the lab (data is kept)
  .\lab.ps1 reset -Yes   # DELETE all lab data and start fresh (before the user study)
  .\lab.ps1 admin-reset  # choose a new dashboard password for secadmin (add -NewOtp for a new QR code)
  .\lab.ps1 demo-alert   # put a real "Was this you?" e-mail in the test inbox (for a demo)

  One-time Windows set-up for the named HTTPS addresses (https://portal.unilab.test ...):
  .\lab.ps1 hosts     # in PowerShell "Run as administrator": the names point to this PC
  .\lab.ps1 trust     # trust the lab's own certificate (Windows asks you to confirm)
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet("start", "stop", "status", "open", "study", "normal", "reset", "hosts", "trust", "admin-reset", "demo-alert", "help")]
    [string]$Command = "help",
    [switch]$Yes,
    [switch]$NewOtp
)

$ErrorActionPreference = "Stop"
$Lab = Join-Path $PSScriptRoot "keycloak"
$Urls = [ordered]@{
    "University Portal"    = "https://portal.unilab.test"
    "Security dashboard"   = "https://dashboard.unilab.test"
    "Keycloak admin"       = "https://sso.unilab.test/admin"
    "Mail inbox (test)"    = "https://mail.unilab.test"
}
$HostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
$HostsLine = "127.0.0.1 portal.unilab.test sso.unilab.test dashboard.unilab.test mail.unilab.test"
$RootCrt = Join-Path $Lab "unilab-root.crt"

function Has-Hosts { Select-String -Path $HostsFile -Pattern "mail\.unilab\.test" -Quiet }
function Has-Trust { [bool](Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like "*Caddy Local Authority*" }) }

function Check-WindowsSetup {
    $ok = $true
    if (-not (Has-Hosts)) {
        Say "One-time step missing: open PowerShell with 'Run as administrator', go to this folder and run:  .\lab.ps1 hosts" "Yellow"; $ok = $false
    }
    if (-not (Has-Trust)) {
        Say "One-time step missing: run  .\lab.ps1 trust  (the padlock / certificate)" "Yellow"; $ok = $false
    }
    return $ok
}

function Say($text, $color = "Cyan") { Write-Host $text -ForegroundColor $color }

function Test-Docker {
    # Windows PowerShell turns a native program's error text into a terminating error while
    # $ErrorActionPreference is "Stop", so check Docker with errors silenced.
    $old = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"
    try { docker version --format "{{.Server.Version}}" *> $null; return ($LASTEXITCODE -eq 0) }
    catch { return $false }
    finally { $ErrorActionPreference = $old }
}

function Ensure-Docker {
    if (Test-Docker) { return }
    Say "Starting Docker Desktop (this can take 1-3 minutes)..."
    $exe = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    if (-not (Test-Path $exe)) { throw "Docker Desktop is not installed (see docs/LAB_GUIDE.md)." }
    Start-Process $exe
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep 5
        if (Test-Docker) { Say "Docker is running."; return }
    }
    throw "Docker did not start within 5 minutes. Open Docker Desktop and check for errors."
}

function Ensure-Secrets {
    if (-not (Test-Path (Join-Path $Lab ".env"))) {
        Say "Creating lab secrets (keycloak/.env)..."
        python (Join-Path $Lab "make_env.py")
    }
}

function Wait-Keycloak {
    Say "Waiting for Keycloak..."
    for ($i = 0; $i -lt 60; $i++) {
        try {
            if ((Invoke-WebRequest "http://127.0.0.1:8080/realms/master" -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200) { return }
        } catch {}
        Start-Sleep 5
    }
    throw "Keycloak did not answer within 5 minutes. Run: .\lab.ps1 status"
}

function Compose {
    Push-Location $Lab
    try {
        docker compose @args
        if ($LASTEXITCODE -ne 0) { throw "docker compose $($args -join ' ') failed (see the message above). If it mentions 'no such host', check the internet connection and run the command again." }
    } finally { Pop-Location }
}

function Setup-Realms([switch]$Study) {
    $setupArgs = @((Join-Path $Lab "setup_realms.py"), "--url", "http://127.0.0.1:8080")
    if ($Study) { $setupArgs += "--study-mode" }
    python @setupArgs
    if ($LASTEXITCODE -ne 0) { throw "Realm setup failed." }
}

function Show-Urls {
    Say "`nThe lab is ready:" "Green"
    foreach ($k in $Urls.Keys) { Write-Host ("  {0,-20} {1}" -f $k, $Urls[$k]) }
    Write-Host "  Credentials:         keycloak\.env (dashboard: secadmin, Keycloak: admin)"
    [void](Check-WindowsSetup)
}

function Start-Lab([switch]$Study) {
    Ensure-Docker
    Ensure-Secrets
    $env:STUDY_MODE = if ($Study) { "1" } else { "0" }
    Say ("Building and starting the lab" + $(if ($Study) { " in STUDY MODE" } else { "" }) + "...")
    Compose up -d --build
    # Caddy does not notice a changed Caddyfile by itself; reload it (no downtime).
    Compose exec -T proxy caddy reload --config /etc/caddy/Caddyfile
    Wait-Keycloak
    Setup-Realms -Study:$Study
    Show-Urls
}

switch ($Command) {
    "start"  { Start-Lab }
    "normal" { Start-Lab }
    "study"  { Start-Lab -Study; Say "Study mode: participants see only System A (adaptive) and System B (static)." "Yellow" }
    "stop"   { Compose stop; Say "Lab stopped. Data is kept; start again with .\lab.ps1 start" "Green" }
    "status" {
        Ensure-Docker
        Compose ps --format "table {{.Service}}`t{{.State}}`t{{.Status}}"
        foreach ($k in $Urls.Keys) {
            try { $code = (Invoke-WebRequest $Urls[$k] -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop).StatusCode }
            catch { $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { "no answer" } }
            $ok = $code -is [int] -and $code -lt 500
            Write-Host ("  {0,-20} {1,-30} {2}" -f $k, $Urls[$k], $(if ($ok) { "OK" } else { "DOWN ($code)" })) -ForegroundColor $(if ($ok) { "Green" } else { "Red" })
        }
    }
    "open"   { [void](Check-WindowsSetup); foreach ($u in $Urls.Values) { Start-Process $u } }
    "hosts"  {
        if (Has-Hosts) { Say "The names are already set up in the hosts file." "Green"; return }
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $admin) { Say "Please run this in PowerShell opened with 'Run as administrator'." "Yellow"; return }
        Add-Content -Path $HostsFile -Value "`r`n# Adaptive MFA lab`r`n$HostsLine" -Encoding ASCII
        Say "Done: portal, sso, dashboard and mail .unilab.test now point to this PC." "Green"
    }
    "demo-alert" {
        Push-Location $PSScriptRoot
        try { python -m simulation.demo_alert } finally { Pop-Location }
    }
    "admin-reset" {
        $extra = if ($NewOtp) { @("--new-otp") } else { @() }
        python (Join-Path $Lab "reset_admin.py") @extra
    }
    "trust"  {
        Ensure-Docker
        Compose cp proxy:/data/caddy/pki/authorities/local/root.crt $RootCrt
        if (-not (Test-Path $RootCrt)) { throw "Could not get the lab certificate. Is the lab running? (.\lab.ps1 start)" }
        Say "Windows will ask whether to install a certificate called 'Caddy Local Authority'. Click Yes." "Yellow"
        Import-Certificate -FilePath $RootCrt -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
        if (Has-Trust) { Say "Done: the lab's certificate is trusted. Restart Chrome/Edge, then open https://portal.unilab.test" "Green" }
        else { Say "The certificate was not installed (the prompt was declined?). Run .\lab.ps1 trust again." "Yellow" }
    }
    "reset"  {
        if (-not $Yes) {
            Say "This DELETES all lab data: accounts, authenticator set-ups, risk history and dashboard logs." "Yellow"
            Say "Afterwards the lab has a new certificate: run .\lab.ps1 trust again." "Yellow"
            Say "Run again with -Yes to continue:   .\lab.ps1 reset -Yes" "Yellow"
            return
        }
        Ensure-Docker
        Compose down -v
        Start-Lab
    }
    default  { Get-Help $PSCommandPath -Detailed | Out-String | Write-Host }
}
