<#
.SYNOPSIS
    VNVP Team 4 (CYB3003-ENG-1) — Benign Gh0st-Framed C2 Heartbeat Emulation Script
.DESCRIPTION
    Constructs a strictly BENIGN telemetry frame matching the documented Gh0st RAT
    13-byte header + RFC 1950 zlib (0x78 0x9C) payload format (Infosec Part 2 [S3],
    Cysinfo [S6]):
      - Bytes 0..4   : 5-byte cleartext magic ("Gh0st" by default, or variant tag)
      - Bytes 5..8   : 4-byte uint32 little-endian total packet size
      - Bytes 9..12  : 4-byte uint32 little-endian uncompressed payload size
      - Bytes 13..N  : Standard RFC 1950 zlib stream (78 9C ... + Adler-32)

    The uncompressed payload contains ONLY a harmless JSON/ASCII string:
      "VNVP_TEAM04_BENIGN_HEARTBEAT|TOKEN_HEARTBEAT|NO_MALICIOUS_PAYLOAD"

    Supports:
      - Sending to isolated VM2 listener (e.g., 192.168.56.20:8000) for Sysmon EID 3
        and tcpdump/Wireshark verification.
      - Writing the benign framed bytes to -OutputBinPath for offline YARA/decoder verification.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\emulation\emulate_gh0st_c2_beacon.ps1 -OutputBinPath .\tests\output\benign_gh0st_frame.bin
    powershell -ExecutionPolicy Bypass -File .\emulation\emulate_gh0st_c2_beacon.ps1 -TargetHost 192.168.56.20 -TargetPort 8000 -Count 3
#>
[CmdletBinding()]
param(
    [string]$Magic = "Gh0st",
    [string]$TargetHost = "",
    [int]$TargetPort = 8000,
    [int]$Count = 1,
    [int]$IntervalSeconds = 2,
    [string]$OutputBinPath = ""
)

$ErrorActionPreference = "Stop"

if ($Magic.Length -ne 5) {
    throw "Magic header must be exactly 5 ASCII characters (got '$Magic')."
}

function New-Rfc1950ZlibBytes {
    param([byte[]]$PlainBytes)

    # Raw DEFLATE stream via .NET DeflateStream
    $ms = New-Object System.IO.MemoryStream
    $ds = New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
    $ds.Write($PlainBytes, 0, $PlainBytes.Length)
    $ds.Close()
    $deflateBytes = $ms.ToArray()
    $ms.Dispose()

    # Compute RFC 1950 Adler-32 checksum (big-endian)
    [uint32]$s1 = 1
    [uint32]$s2 = 0
    foreach ($b in $PlainBytes) {
        $s1 = ($s1 + $b) % 65521
        $s2 = ($s2 + $s1) % 65521
    }
    [uint32]$adler = ($s2 -shl 16) -bor $s1
    $adlerBE = [byte[]]@(
        [byte](($adler -shr 24) -band 0xFF),
        [byte](($adler -shr 16) -band 0xFF),
        [byte](($adler -shr 8)  -band 0xFF),
        [byte]($adler -band 0xFF)
    )

    # Prepend standard zlib CMF/FLG header (0x78 0x9C)
    $zlibStream = New-Object System.Collections.Generic.List[byte]
    $zlibStream.Add(0x78)
    $zlibStream.Add(0x9C)
    $zlibStream.AddRange($deflateBytes)
    $zlibStream.AddRange($adlerBE)
    return ,([byte[]]$zlibStream.ToArray())
}

function New-BenignGh0stFrame {
    param(
        [string]$MagicWord,
        [int]$SequenceNumber
    )

    $payloadText = "VNVP_TEAM04_BENIGN_HEARTBEAT|SEQ=$SequenceNumber|TOKEN_HEARTBEAT|HOST=$env:COMPUTERNAME|SAFE_EMULATION_ONLY"
    [byte[]]$plainBytes = [System.Text.Encoding]::UTF8.GetBytes($payloadText)
    [byte[]]$zlibBytes = New-Rfc1950ZlibBytes -PlainBytes $plainBytes

    [uint32]$totalSize = 13 + $zlibBytes.Length
    [uint32]$uncompressedSize = $plainBytes.Length

    [byte[]]$magicBytes = [System.Text.Encoding]::ASCII.GetBytes($MagicWord)
    [byte[]]$totalSizeBytes = [System.BitConverter]::GetBytes($totalSize)
    [byte[]]$uncompSizeBytes = [System.BitConverter]::GetBytes($uncompressedSize)

    $frame = New-Object System.Collections.Generic.List[byte]
    $frame.AddRange($magicBytes)
    $frame.AddRange($totalSizeBytes)
    $frame.AddRange($uncompSizeBytes)
    $frame.AddRange($zlibBytes)

    return [PSCustomObject]@{
        FrameBytes       = [byte[]]$frame.ToArray()
        TotalSize        = $totalSize
        UncompressedSize = $uncompressedSize
        ZlibHeaderHex    = ("{0:X2} {1:X2}" -f $zlibBytes[0], $zlibBytes[1])
        PayloadText      = $payloadText
    }
}

$sample = New-BenignGh0stFrame -MagicWord $Magic -SequenceNumber 1
Write-Host "=== VNVP Team 4 — Benign Gh0st-Framed Packet Builder ===" -ForegroundColor Cyan
Write-Host "  Magic Header      : $Magic"
Write-Host "  Total Packet Size : $($sample.TotalSize) bytes"
Write-Host "  Uncompressed Size : $($sample.UncompressedSize) bytes"
Write-Host "  zlib Header Bytes : $($sample.ZlibHeaderHex)"

if ($OutputBinPath -ne "") {
    $parentDir = Split-Path -Path $OutputBinPath -Parent
    if ($parentDir -and -not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    [System.IO.File]::WriteAllBytes($OutputBinPath, $sample.FrameBytes)
    Write-Host "[+] Wrote benign sample frame to: $OutputBinPath" -ForegroundColor Green
}

if ($TargetHost -ne "") {
    for ($i = 1; $i -le $Count; $i++) {
        $pkt = New-BenignGh0stFrame -MagicWord $Magic -SequenceNumber $i
        Write-Host "`n[$i/$Count] Connecting to ${TargetHost}:${TargetPort}..." -ForegroundColor Cyan
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect($TargetHost, $TargetPort)
        $stream = $client.GetStream()
        $stream.Write($pkt.FrameBytes, 0, $pkt.FrameBytes.Length)
        $stream.Flush()

        $buf = New-Object byte[] 512
        $stream.ReadTimeout = 3000
        $read = $stream.Read($buf, 0, $buf.Length)
        $resp = [System.Text.Encoding]::UTF8.GetString($buf, 0, $read).Trim()
        Write-Host "  [+] Sent $($pkt.FrameBytes.Length) bytes; Listener replied: $resp" -ForegroundColor Green
        $client.Close()
        if ($i -lt $Count) {
            Start-Sleep -Seconds $IntervalSeconds
        }
    }
}
