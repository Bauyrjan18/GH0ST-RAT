<#
.SYNOPSIS
    VNVP Team 4 (CYB3003-ENG-1) — Synthetic Benign Test Corpus Generator for YARA Testing
.DESCRIPTION
    Generates strictly harmless synthetic binary/text files inside -OutputDir
    representing:
      - Positive test fixtures (exact byte layouts documented in S2, S3, S6, S7, S8, S9, S10)
      - Negative baseline fixtures (ordinary benign Windows/text/JSON files)
    Used by tests\run_stage2_validation.ps1 to verify True Positives and zero False Positives.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "$PSScriptRoot\..\tests\output\corpus"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

# Helper: call our benign Gh0st frame builder to generate authentic magic+size+78 9C samples
$beaconScript = Join-Path $PSScriptRoot "emulate_gh0st_c2_beacon.ps1"

# Positive 1: Standard "Gh0st" magic + 13-byte header + zlib 78 9C stream (S2, S3, S6)
& $beaconScript -Magic "Gh0st" -OutputBinPath (Join-Path $OutputDir "positive_c2_gh0st.bin") | Out-Null

# Positive 2: Variant "HEART" magic + 13-byte header + zlib 78 9C stream (S6)
& $beaconScript -Magic "HEART" -OutputBinPath (Join-Path $OutputDir "positive_c2_heart.bin") | Out-Null

# Positive 3: Appended config delimiters + command/token strings + Shellex export (S3, S7, S10)
$cfgText = @"
VNVP_TEAM04_SYNTHETIC_PE_FIXTURE
ExportTable: Shellex
ConfigDelimiters: AAAAAABase64MockConfig==BBBBBBMockKeyPPPPPP
ProtocolStrings:
  TOKEN_LOGIN
  TOKEN_HEARTBEAT
  COMMAND_AUDIO
  COMMAND_WEBCAM
  COMMAND_KILLPROCESS
  COMMAND_CLEAN_EVENT
  Gh0st Update
"@
[System.IO.File]::WriteAllText((Join-Path $OutputDir "positive_config_and_commands.bin"), $cfgText, [System.Text.Encoding]::ASCII)

# Positive 4: Persistence & loader indicator strings from S2, S7, S8, S9
$persText = @"
VNVP_TEAM04_SYNTHETIC_LOADER_FIXTURE
SYSTEM\CurrentControlSet\Services\RemoteAccess\RouterManagers\Ip
RESSDT.SYS
SVCHOST.DLL
DirecastX ytasda jrqq
DirectX ytsda jrq
HIDMgr
RasconMan
TrkSvr
C:\ProgramData\Rascon
"@
[System.IO.File]::WriteAllText((Join-Path $OutputDir "positive_persistence_indicators.bin"), $persText, [System.Text.Encoding]::ASCII)

# Negative 1: Benign text log
[System.IO.File]::WriteAllText((Join-Path $OutputDir "negative_clean_readme.txt"), "Normal administrative log entry: service DNS Client started cleanly at 10:00 UTC.", [System.Text.Encoding]::UTF8)

# Negative 2: Benign zlib stream WITHOUT Gh0st magic header (verifies rule does not match arbitrary zlib files)
[byte[]]$benignBytes = @(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01)
[System.IO.File]::WriteAllBytes((Join-Path $OutputDir "negative_clean_zip_zlib.bin"), $benignBytes)

# Negative 3: Benign Windows svchost reference without RAT indicators
[System.IO.File]::WriteAllText((Join-Path $OutputDir "negative_clean_sysinfo.txt"), "C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule", [System.Text.Encoding]::ASCII)

Write-Host "[+] Generated 4 positive and 3 negative benign test fixtures in: $OutputDir" -ForegroundColor Green
