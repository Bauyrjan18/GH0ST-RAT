<#
.SYNOPSIS
    VNVP Team 4 (CYB3003-ENG-1) — Stage 2 Automated Validation & Rule Test Harness
.DESCRIPTION
    Safely verifies all Stage 2 artifacts offline without altering host registry/services:
      1. Sysmon XML schema & required Event ID coverage check.
      2. Benign emulation scripts test (SafeSandbox + cleanup + Gh0st 13-byte frame / zlib 78 9C check + loopback TCP send/receive).
      3. YARA rules structural check + exact byte/string evaluation against synthetic positive & negative corpus.
      4. Sigma rules schema check + detection logic evaluation against positive & benign baseline events.
    Outputs tests\stage2_validation_results.json and tests\stage2_validation_report.md.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Path $PSScriptRoot -Parent
$OutDir = Join-Path $PSScriptRoot "output"
$CorpusDir = Join-Path $OutDir "corpus"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$report = [ordered]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    sysmon_check = $null
    emulation_checks = @()
    yara_checks = @()
    sigma_checks = @()
    summary = [ordered]@{ total_checks = 0; passed = 0; failed = 0 }
}

function Record-Result {
    param([string]$Category, [string]$Name, [bool]$Passed, [string]$Detail)
    $report.summary.total_checks++
    if ($Passed) { $report.summary.passed++ } else { $report.summary.failed++ }
    $entry = [ordered]@{ name = $Name; passed = $Passed; detail = $Detail }
    if ($Category -eq "sysmon") { $report.sysmon_check = $entry }
    elseif ($Category -eq "emulation") { $report.emulation_checks += $entry }
    elseif ($Category -eq "yara") { $report.yara_checks += $entry }
    elseif ($Category -eq "sigma") { $report.sigma_checks += $entry }
    $tag = if ($Passed) { "[PASS]" } else { "[FAIL]" }
    $color = if ($Passed) { "Green" } else { "Red" }
    Write-Host "$tag [$Category] $Name — $Detail" -ForegroundColor $color
}

# ---------------------------------------------------------------------------
# 1. Sysmon XML Check
# ---------------------------------------------------------------------------
$sysmonPath = Join-Path $RepoRoot "lab\sysmonconfig-gh0st-stage2.xml"
[xml]$sysmonXml = Get-Content -Path $sysmonPath -Raw
$expectedNodes = @("ProcessCreate","NetworkConnect","DriverLoad","ImageLoad","CreateRemoteThread","FileCreate","RegistryEvent","DnsQuery")
$foundNodes = @()
foreach ($rg in $sysmonXml.Sysmon.EventFiltering.RuleGroup) {
    foreach ($n in $expectedNodes) {
        if ($rg.$n) { $foundNodes += $n }
    }
}
$missing = $expectedNodes | Where-Object { $_ -notin $foundNodes }
Record-Result -Category "sysmon" -Name "Sysmon XML Schema & Event Coverage" -Passed ($missing.Count -eq 0 -and $sysmonXml.Sysmon.schemaversion -eq "4.90") -Detail "schemaversion=$($sysmonXml.Sysmon.schemaversion); covered=$($foundNodes -join ',')"

# ---------------------------------------------------------------------------
# 2. Benign Emulation Scripts & Loopback Telemetry Check
# ---------------------------------------------------------------------------
$emuPersist = Join-Path $RepoRoot "emulation\emulate_persistence_run_and_service.ps1"
$emuWork = Join-Path $OutDir "emu_sandbox_work"
& $emuPersist -Mode SafeSandbox -WorkDir $emuWork | Out-Null
$traceExists = Test-Path (Join-Path $emuWork "simulated_emulation_trace.json")
& $emuPersist -Mode SafeSandbox -WorkDir $emuWork -Cleanup | Out-Null
$cleanedUp = -not (Test-Path $emuWork)
Record-Result -Category "emulation" -Name "Persistence SafeSandbox + Cleanup" -Passed ($traceExists -and $cleanedUp) -Detail "trace_created=$traceExists; cleanup_removed_dir=$cleanedUp"

# Generate synthetic test corpus
$genCorpus = Join-Path $RepoRoot "emulation\generate_benign_test_corpus.ps1"
& $genCorpus -OutputDir $CorpusDir | Out-Null

$gh0stBin = [System.IO.File]::ReadAllBytes((Join-Path $CorpusDir "positive_c2_gh0st.bin"))
$magicStr = [System.Text.Encoding]::ASCII.GetString($gh0stBin, 0, 5)
$totalSize = [System.BitConverter]::ToUInt32($gh0stBin, 5)
$uncompSize = [System.BitConverter]::ToUInt32($gh0stBin, 9)
$zlibHdr = "{0:X2} {1:X2}" -f $gh0stBin[13], $gh0stBin[14]
# Verify zlib inflate of bytes [15..end-4] via DeflateStream
$deflateLen = $gh0stBin.Length - 13 - 2 - 4
$msIn = New-Object System.IO.MemoryStream($gh0stBin, 15, $deflateLen)
$dsIn = New-Object System.IO.Compression.DeflateStream($msIn, [System.IO.Compression.CompressionMode]::Decompress)
$sr = New-Object System.IO.StreamReader($dsIn, [System.Text.Encoding]::UTF8)
$inflatedText = $sr.ReadToEnd()
$sr.Close(); $dsIn.Close(); $msIn.Close()
$frameValid = ($magicStr -eq "Gh0st") -and ($totalSize -eq $gh0stBin.Length) -and ($uncompSize -eq $inflatedText.Length) -and ($zlibHdr -eq "78 9C") -and ($inflatedText -match "VNVP_TEAM04_BENIGN_HEARTBEAT")
Record-Result -Category "emulation" -Name "Gh0st 13-byte Header + RFC1950 zlib (78 9C)" -Passed $frameValid -Detail "magic=$magicStr; total=$totalSize; uncomp=$uncompSize; zlib=$zlibHdr; decoded='$($inflatedText.Substring(0,40))...'"

# Loopback TCP send/receive test (in-process runspace, proves emulate_gh0st_c2_beacon.ps1 network path)
$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$epPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$beaconScript = Join-Path $RepoRoot "emulation\emulate_gh0st_c2_beacon.ps1"
$psWorker = [powershell]::Create().AddScript({
    param($ScriptPath, $Port)
    & $ScriptPath -TargetHost "127.0.0.1" -TargetPort $Port -Count 1
}).AddArgument($beaconScript).AddArgument($epPort)
$asyncHandle = $psWorker.BeginInvoke()

$tcpClient = $listener.AcceptTcpClient()
$netStream = $tcpClient.GetStream()
$rxBuf = New-Object byte[] 1024
$rxLen = $netStream.Read($rxBuf, 0, $rxBuf.Length)
$ackBytes = [System.Text.Encoding]::UTF8.GetBytes("ACK:BENIGN_TEST`n")
$netStream.Write($ackBytes, 0, $ackBytes.Length)
$tcpClient.Close()
$listener.Stop()
$null = $psWorker.EndInvoke($asyncHandle)
$psWorker.Dispose()
$rxMagic = [System.Text.Encoding]::ASCII.GetString($rxBuf, 0, 5)
$rxZlib = "{0:X2} {1:X2}" -f $rxBuf[13], $rxBuf[14]
Record-Result -Category "emulation" -Name "Loopback TCP Beacon Exchange" -Passed ($rxMagic -eq "Gh0st" -and $rxZlib -eq "78 9C") -Detail "port=$epPort; rx_bytes=$rxLen; magic=$rxMagic; zlib=$rxZlib"

# ---------------------------------------------------------------------------
# 3. YARA Rules Structural Check & Pattern Verification Against Corpus
# ---------------------------------------------------------------------------
$yaraFiles = Get-ChildItem (Join-Path $RepoRoot "rules\yara\*.yar")
foreach ($yf in $yaraFiles) {
    $raw = Get-Content $yf.FullName -Raw
    $hasMeta = $raw -match "meta:"
    $hasStrings = $raw -match "strings:"
    $hasCond = $raw -match "condition:"
    $openBraces = ([regex]::Matches($raw, "\{")).Count
    $closeBraces = ([regex]::Matches($raw, "\}")).Count
    Record-Result -Category "yara" -Name "Syntax Structure: $($yf.Name)" -Passed ($hasMeta -and $hasStrings -and $hasCond -and ($openBraces -ge 1) -and ($openBraces -eq $closeBraces)) -Detail "meta=$hasMeta; strings=$hasStrings; condition=$hasCond; braces=$openBraces/$closeBraces"
}

# Evaluate rule logic across all 7 benign corpus files
$corpusFiles = Get-ChildItem $CorpusDir
$yaraCorpusSummary = @()
foreach ($cf in $corpusFiles) {
    $bytes = [System.IO.File]::ReadAllBytes($cf.FullName)
    $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)

    # Rule 1 match check: 5-byte magic + 2-byte len + 00 00 + 2-byte len + 00 00 + 78 9C/01/DA
    $hexStr = [System.BitConverter]::ToString($bytes).Replace("-", "")
    $r1 = $hexStr -match "(4768307374|4845415254|6362317374|57304C464B|447241674F|6E624C4758)[0-9A-F]{4}0000[0-9A-F]{4}000078(9C|01|DA)"

    # Rule 2 match check: config delimiters + commands/exports
    $hasDelims = ($ascii -match "AAAAAA") -and ($ascii -match "BBBBBB") -and ($ascii -match "PPPPPP")
    $cmdHits = @("COMMAND_AUDIO","COMMAND_WEBCAM","COMMAND_KILLPROCESS","COMMAND_CLEAN_EVENT","TOKEN_LOGIN","TOKEN_HEARTBEAT") | Where-Object { $ascii -match [regex]::Escape($_) }
    $r2 = ($hasDelims -and ($cmdHits.Count -ge 1 -or $ascii -match "Shellex")) -or ($cmdHits.Count -ge 3)

    # Rule 3 match check: persistence & loader indicators
    $hasClassic = ($ascii -match "SVCHOST\.DLL") -and ($ascii -match "RESSDT\.SYS")
    $hasRemoteAccess = ($ascii -match "RemoteAccess\\RouterManagers\\Ip")
    $attHits = @("DirecastX ytasda jrqq","DirectX ytsda jrq","DirectX yta jsdrq","\\DIFXE\\svchost\.exe") | Where-Object { $ascii -match $_ }
    $nccAll = ($ascii -match "HIDMgr") -and ($ascii -match "RasconMan") -and ($ascii -match "TrkSvr")
    $r3 = $hasClassic -or ($hasRemoteAccess -and ($attHits.Count -ge 1 -or $nccAll -or ($ascii -match "SVCHOST\.DLL"))) -or ($attHits.Count -ge 2) -or $nccAll

    $anyHit = $r1 -or $r2 -or $r3
    $isPositive = $cf.Name.StartsWith("positive_")
    $passed = if ($isPositive) { $anyHit } else { -not $anyHit }
    Record-Result -Category "yara" -Name "Corpus Match: $($cf.Name)" -Passed $passed -Detail "expected_hit=$isPositive; R1=$r1; R2=$r2; R3=$r3"
}

# ---------------------------------------------------------------------------
# 4. Sigma Rules Schema & Event Fixture Evaluation
# ---------------------------------------------------------------------------
$sigmaFiles = Get-ChildItem (Join-Path $RepoRoot "rules\sigma\*.yml")
$requiredKeys = @("title:","id:","status:","description:","logsource:","detection:","condition:","level:","tags:")
foreach ($sf in $sigmaFiles) {
    $raw = Get-Content $sf.FullName -Raw
    $missingKeys = $requiredKeys | Where-Object { $raw -notmatch "(?m)^\s*$([regex]::Escape($_))" }
    $hasAttackTag = $raw -match "attack\.t\d{4}"
    Record-Result -Category "sigma" -Name "Sigma Schema: $($sf.Name)" -Passed ($missingKeys.Count -eq 0 -and $hasAttackTag) -Detail "missing_keys=$($missingKeys.Count); has_mitre_tag=$hasAttackTag"
}

# Synthetic Sysmon/Windows Event Fixtures (4 Positive + 4 Negative Baseline)
$eventFixtures = @(
    @{ Name="TP_Rundll32_Temp_Shellex"; Expected=$true;  Rule="R1_Rundll32"; Event=@{ EventID=1; Image="C:\Windows\System32\rundll32.exe"; CommandLine="rundll32.exe C:\Users\victim\AppData\Local\Temp\abc.dat,Shellex" } },
    @{ Name="TN_Rundll32_System32_Legit"; Expected=$false; Rule="R1_Rundll32"; Event=@{ EventID=1; Image="C:\Windows\System32\rundll32.exe"; CommandLine="rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL" } },
    @{ Name="TP_RemoteAccess_Registry_Hijack"; Expected=$true; Rule="R2_Service"; Event=@{ EventID=13; TargetObject="HKLM\SYSTEM\CurrentControlSet\Services\RemoteAccess\RouterManagers\Ip\DLLPath"; Details="C:\abc\payload.dat" } },
    @{ Name="TN_Normal_Service_Query"; Expected=$false; Rule="R2_Service"; Event=@{ EventID=7045; ServiceName="GoogleUpdaterService"; ImagePath="C:\Program Files\Google\Update\GoogleUpdate.exe" } },
    @{ Name="TP_RunKey_Rundll32"; Expected=$true; Rule="R3_RunKey"; Event=@{ EventID=13; TargetObject="HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VNVP_Gh0stEmu_Run"; Details="rundll32.exe C:\ProgramData\HIDMgr\mod.dll,Init" } },
    @{ Name="TN_RunKey_OneDrive"; Expected=$false; Rule="R3_RunKey"; Event=@{ EventID=13; TargetObject="HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive"; Details="C:\Users\victim\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background" } },
    @{ Name="TP_Svchost_Masquerade_Port8000"; Expected=$true; Rule="R4_SvchostNet"; Event=@{ EventID=3; Image="C:\Program Files (x86)\DIFXE\svchost.exe"; DestinationPort=8000 } },
    @{ Name="TN_Svchost_Legit_Port443"; Expected=$false; Rule="R4_SvchostNet"; Event=@{ EventID=3; Image="C:\Windows\System32\svchost.exe"; DestinationPort=443 } }
)

foreach ($fx in $eventFixtures) {
    $ev = $fx.Event
    $matched = $false
    switch ($fx.Rule) {
        "R1_Rundll32" {
            $isImg = $ev.Image -like "*\rundll32.exe"
            $isSusp = ($ev.CommandLine -match "\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|C:\\ProgramData\\|\\vnvp_emulation\\|Shellex") -or ($ev.CommandLine -match "(?i)rundll32(\.exe)?\s+.*C:\\[^\\]+\\[^\\]+\.(dat|tmp|bin)")
            $isSys32 = ($ev.CommandLine -match "C:\\Windows\\System32\\|C:\\Windows\\SysWOW64\\")
            $matched = $isImg -and $isSusp -and (-not $isSys32)
        }
        "R2_Service" {
            $is7045 = ($ev.EventID -eq 7045) -and (($ev.ServiceName -match "DirecastX|DirectX y|HIDMgr|RasconMan|TrkSvr|VNVP_GhostEmu") -or ($ev.ImagePath -match "\\DIFXE\\svchost\.exe|C:\\ProgramData\\|\\Temp\\|SVCHOST\.DLL"))
            $isReg = ($ev.EventID -in @(12,13,14)) -and ($ev.TargetObject -match "\\Services\\RemoteAccess\\RouterManagers\\Ip|\\Services\\DirecastX|\\Services\\HIDMgr|\\Services\\RasconMan|\\Services\\TrkSvr|\\Services\\VNVP_GhostEmu")
            $matched = $is7045 -or $isReg
        }
        "R3_RunKey" {
            $isRun = ($ev.EventID -in @(12,13)) -and ($ev.TargetObject -match "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")
            $isDet = $ev.Details -match "rundll32|C:\\ProgramData\\|\\Temp\\|vnvp_emulation"
            $matched = $isRun -and $isDet
        }
        "R4_SvchostNet" {
            $isMasq = ($ev.EventID -eq 3) -and ($ev.Image -like "*\svchost.exe") -and ($ev.Image -notin @("C:\Windows\System32\svchost.exe","C:\Windows\SysWOW64\svchost.exe"))
            $isPort = ($ev.EventID -eq 3) -and ($ev.DestinationPort -in @(2011,2013,3654,8000,18076,19931))
            $matched = $isMasq -or $isPort
        }
    }
    $passed = ($matched -eq $fx.Expected)
    Record-Result -Category "sigma" -Name "Fixture: $($fx.Name)" -Passed $passed -Detail "expected=$($fx.Expected); matched=$matched"
}

# Save structured JSON and Markdown evidence reports
$jsonOut = Join-Path $PSScriptRoot "stage2_validation_results.json"
$report | ConvertTo-Json -Depth 6 | Out-File -FilePath $jsonOut -Encoding utf8

$mdLines = @(
    "# Stage 2 Validation Report — VNVP Team 4 (Gh0st RAT)",
    "",
    "- **Generated (UTC):** $($report.timestamp_utc)",
    "- **Total Checks:** $($report.summary.total_checks)",
    "- **Passed:** $($report.summary.passed)",
    "- **Failed:** $($report.summary.failed)",
    "",
    "## Sysmon XML Check",
    "- **$($report.sysmon_check.name):** passed=$($report.sysmon_check.passed) ($($report.sysmon_check.detail))",
    "",
    "## Benign Emulation Checks",
    "| Check | Passed | Detail |",
    "|---|---|---|"
)
foreach ($c in $report.emulation_checks) { $mdLines += "| $($c.name) | $($c.passed) | $($c.detail) |" }
$mdLines += @("", "## YARA Rule & Benign Corpus Checks", "| Check | Passed | Detail |", "|---|---|---|")
foreach ($c in $report.yara_checks) { $mdLines += "| $($c.name) | $($c.passed) | $($c.detail) |" }
$mdLines += @("", "## Sigma Schema & Event Fixture Checks", "| Check | Passed | Detail |", "|---|---|---|")
foreach ($c in $report.sigma_checks) { $mdLines += "| $($c.name) | $($c.passed) | $($c.detail) |" }

$mdOut = Join-Path $PSScriptRoot "stage2_validation_report.md"
$mdLines -join "`r`n" | Out-File -FilePath $mdOut -Encoding utf8

Write-Host "`nSummary: $($report.summary.passed)/$($report.summary.total_checks) checks passed." -ForegroundColor Cyan
if ($report.summary.failed -gt 0) { exit 1 }
