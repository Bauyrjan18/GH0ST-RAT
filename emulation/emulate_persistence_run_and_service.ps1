<#
.SYNOPSIS
    VNVP Team 4 (CYB3003-ENG-1) — Benign Persistence & Proxy-Execution Safe-Emulation Script
.DESCRIPTION
    Strictly BENIGN emulation of Gh0st RAT persistence and proxy execution patterns
    documented in Stage 1 (S2, S7, S8, S9) for testing Sysmon + Sigma rules in VM1.
    NO malicious binaries, NO code injection, NO network exploitation.

    Actions in -Mode LabVM (run inside isolated VM1 only):
      1. Creates benign marker folder %TEMP%\vnvp_emulation\ and writes a harmless text
         file renamed with a non-standard extension (benign_test.dat) to emulate S8 staging.
      2. Launches benign Windows calc/notepad or harmless rundll32 user32.dll call with a
         non-malicious test command line (emulating T1218.011 telemetry).
      3. Adds a benign HKCU\Software\Microsoft\Windows\CurrentVersion\Run value
         ("VNVP_Gh0stEmu_Run") pointing to "notepad.exe" (T1547.001).
      4. If running as Administrator inside VM1, creates (and leaves Stopped) a benign
         dummy Windows Service ("VNVP_GhostEmu_Svc") pointing to "cmd.exe /c exit 0"
         to generate Event ID 7045 and Sysmon EID 12/13 (T1543.003).

    Actions in -Mode SafeSandbox (for non-privileged verification):
      - Writes telemetry simulation artifacts only inside the specified -WorkDir and
        emits structured JSON Sysmon-like event records without touching HKCU/HKLM.

    Running with -Cleanup removes every artifact, registry entry, and dummy service.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\emulation\emulate_persistence_run_and_service.ps1 -Mode LabVM
    powershell -ExecutionPolicy Bypass -File .\emulation\emulate_persistence_run_and_service.ps1 -Mode LabVM -Cleanup
#>
[CmdletBinding()]
param(
    [ValidateSet("LabVM", "SafeSandbox")]
    [string]$Mode = "SafeSandbox",
    [string]$WorkDir = "$env:TEMP\vnvp_emulation",
    [switch]$Cleanup
)

$ErrorActionPreference = "Stop"
$RunKeyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$RunValueName = "VNVP_Gh0stEmu_Run"
$DummyServiceName = "VNVP_GhostEmu_Svc"

function Invoke-Cleanup {
    Write-Host "[*] Running benign emulation cleanup..." -ForegroundColor Cyan

    if ($Mode -eq "LabVM") {
        # Remove HKCU Run test value
        if (Get-ItemProperty -Path $RunKeyPath -Name $RunValueName -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -Path $RunKeyPath -Name $RunValueName -Force
            Write-Host "  [+] Removed HKCU Run value: $RunValueName" -ForegroundColor Green
        }

        # Remove dummy service if present and elevated
        $svc = Get-Service -Name $DummyServiceName -ErrorAction SilentlyContinue
        if ($svc) {
            sc.exe delete $DummyServiceName | Out-Null
            Write-Host "  [+] Deleted dummy test service: $DummyServiceName" -ForegroundColor Green
        }
    }

    if (Test-Path $WorkDir) {
        Remove-Item -Path $WorkDir -Recurse -Force
        Write-Host "  [+] Removed staging directory: $WorkDir" -ForegroundColor Green
    }
    Write-Host "[+] Cleanup complete." -ForegroundColor Green
}

if ($Cleanup) {
    Invoke-Cleanup
    exit 0
}

Write-Host "=== VNVP Team 4 — Benign Persistence Emulation (Mode: $Mode) ===" -ForegroundColor Cyan
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

# 1. Stage benign dummy artifact with non-standard extension (S8 pattern)
$stagedFile = Join-Path $WorkDir "benign_module.dat"
"VNVP_TEAM04_BENIGN_EMULATION_MARKER_NOT_MALWARE" | Out-File -FilePath $stagedFile -Encoding ascii
Write-Host "[1] Staged benign marker file: $stagedFile (Sysmon EID 11)"

if ($Mode -eq "LabVM") {
    # 2. Benign Run-key persistence pointing to notepad.exe (T1547.001)
    Set-ItemProperty -Path $RunKeyPath -Name $RunValueName -Value "`"$env:WINDIR\System32\notepad.exe`" `"$stagedFile`""
    Write-Host "[2] Created benign HKCU Run entry: $RunValueName -> notepad.exe (Sysmon EID 12/13)"

    # 3. Benign rundll32 proxy execution telemetry (T1218.011) using safe built-in shell32 export
    #    Control_RunDLL with no harmful target simply opens/closes safely or we invoke rundll32 on benign dummy syntax
    $proc = Start-Process -FilePath "$env:WINDIR\System32\rundll32.exe" -ArgumentList "shell32.dll,Control_RunDLL" -PassThru
    Start-Sleep -Milliseconds 700
    if (-not $proc.HasExited) { $proc.Kill() }
    Write-Host "[3] Generated benign rundll32.exe process telemetry (Sysmon EID 1)"

    # 4. Dummy service creation if Admin inside VM1 (T1543.003 + System EID 7045)
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) {
        sc.exe create $DummyServiceName binPath= "C:\Windows\System32\cmd.exe /c echo VNVP_BENIGN" start= demand DisplayName= "VNVP Benign Emulation Service" | Out-Null
        Write-Host "[4] Created dummy Windows Service '$DummyServiceName' (System EID 7045 + Sysmon EID 12/13)"
    } else {
        Write-Host "[4] Skipped dummy service creation (non-admin shell; run Admin PowerShell in VM1 for EID 7045)" -ForegroundColor Yellow
    }

    Write-Host "`n[!] Remember to run with -Cleanup (or revert VM1 to CLEAN-BASELINE) after capturing Event Viewer logs." -ForegroundColor Yellow
} else {
    # SafeSandbox mode: record simulated telemetry event log in WorkDir without modifying Windows Registry/Services
    $simLog = Join-Path $WorkDir "simulated_emulation_trace.json"
    $trace = [ordered]@{
        timestamp = (Get-Date -Format o)
        mode = "SafeSandbox"
        staged_file = $stagedFile
        simulated_events = @(
            @{ EventID = 11; Technique = "T1105"; TargetFilename = $stagedFile },
            @{ EventID = 13; Technique = "T1547.001"; TargetObject = "$RunKeyPath\$RunValueName"; Details = "notepad.exe" },
            @{ EventID = 1;  Technique = "T1218.011"; Image = "C:\Windows\System32\rundll32.exe"; CommandLine = "rundll32.exe $stagedFile,Shellex" },
            @{ EventID = 7045; Technique = "T1543.003"; ServiceName = $DummyServiceName; ImagePath = "cmd.exe /c echo VNVP_BENIGN" }
        )
    }
    $trace | ConvertTo-Json -Depth 4 | Out-File -FilePath $simLog -Encoding utf8
    Write-Host "[2] SafeSandbox trace written to: $simLog (host registry/services untouched)" -ForegroundColor Green
}
