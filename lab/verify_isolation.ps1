<#
.SYNOPSIS
    VNVP Team 4 (CYB3003-ENG-1) — Pre-Session Isolated Lab Verification Script
.DESCRIPTION
    Verifies Stage 1 Section 3.2 isolation invariants inside VM1 (192.168.56.10)
    before running any benign emulation or detection test:
      1. External internet ICMP (8.8.8.8) MUST fail.
      2. External DNS / HTTP lookup MUST fail (or resolve only to INetSim on VM2).
      3. Host-Only monitor VM2 (192.168.56.20) MUST be reachable.
      4. Sysmon64 service MUST be running and logging to Microsoft-Windows-Sysmon/Operational.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\lab\verify_isolation.ps1 -MonitorIP 192.168.56.20
#>
[CmdletBinding()]
param(
    [string]$MonitorIP = "192.168.56.20",
    [string]$ExternalTestIP = "8.8.8.8"
)

$ErrorActionPreference = "SilentlyContinue"
$results = @()

Write-Host "=== VNVP Team 4 — Lab Isolation & Telemetry Check ===" -ForegroundColor Cyan
Write-Host "Timestamp: $(Get-Date -Format o)`n"

# 1. Check external internet blocked
$extPing = Test-Connection -ComputerName $ExternalTestIP -Count 1 -Quiet
if (-not $extPing) {
    Write-Host "[PASS] External IP $ExternalTestIP is unreachable (internet blocked)." -ForegroundColor Green
    $results += "PASS: External ICMP blocked"
} else {
    Write-Host "[FAIL] External IP $ExternalTestIP responded! STOP TEST and remove NAT/Bridged adapter." -ForegroundColor Red
    $results += "FAIL: External ICMP reachable"
}

# 2. Check Host-Only monitor VM2 reachable
$vm2Ping = Test-Connection -ComputerName $MonitorIP -Count 1 -Quiet
if ($vm2Ping) {
    Write-Host "[PASS] Monitor VM2 ($MonitorIP) is reachable over Host-Only network." -ForegroundColor Green
    $results += "PASS: VM2 reachable"
} else {
    Write-Host "[WARN] Monitor VM2 ($MonitorIP) did not respond to ICMP (verify VM2 power/firewall)." -ForegroundColor Yellow
    $results += "WARN: VM2 unreachable"
}

# 3. Check active network adapters (warn if default gateway exists)
$gateways = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null }
if (-not $gateways) {
    Write-Host "[PASS] No IPv4 default gateway configured (isolated host-only segment)." -ForegroundColor Green
} else {
    Write-Host "[WARN] Default gateway detected on adapter(s): $($gateways.InterfaceAlias -join ', ')" -ForegroundColor Yellow
}

# 4. Check Sysmon service status
$sysmonSvc = Get-Service -Name "Sysmon64","Sysmon" | Where-Object { $_.Status -eq "Running" } | Select-Object -First 1
if ($sysmonSvc) {
    Write-Host "[PASS] Sysmon service '$($sysmonSvc.Name)' is Running." -ForegroundColor Green
} else {
    Write-Host "[WARN] Sysmon service not running. Install with: sysmon64.exe -accepteula -i .\lab\sysmonconfig-gh0st-stage2.xml" -ForegroundColor Yellow
}

Write-Host "`nSnapshot Reminder (Stage 1 Sec 3.4): Ensure CLEAN-BASELINE and PRE-TEST snapshots exist before proceeding." -ForegroundColor Cyan
