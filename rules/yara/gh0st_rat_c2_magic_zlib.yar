/*
  VNVP Course Project — Team 4 (CYB3003-ENG-1)
  Rule 1: Gh0st RAT C2 Magic Header + Zlib Stream Detection (Memory, PCAP, Binary)
  References:
    - S2: Infosec Institute, Gh0st RAT Part 1 ("Gh0st" default magic word)
    - S3: Infosec Institute, Gh0st RAT Part 2 (13-byte header + zlib payload)
    - S6: Cysinfo, Hunting and Decrypting Communications of Gh0st RAT in Memory
    - S7: AT&T Cybersecurity (2019 variant static encrypted header EA EE CC D3 B8)
*/

rule Gh0st_RAT_C2_Magic_Zlib_Frame
{
    meta:
        author = "Estai Zhassulan (Team 4 - CYB3003-ENG-1)"
        description = "Detects Gh0st RAT 13-byte C2 framing (5-byte magic + 8-byte LE lengths + 78 9C zlib header) in buffers, memory dumps, or pcaps"
        mitre_attack = "T1095, T1132.001"
        reference = "https://cysinfo.com/hunting-and-decrypting-communications-of-gh0st-rat-in-memory/"
        date = "2026-12-05"
        severity = "high"

    strings:
        // Classic "Gh0st" 5-byte magic + 4-byte total size (<64KB) + 4-byte uncompressed size (<64KB) + zlib 78 9C/01/DA
        $gh0st_exact = { 47 68 30 73 74 ?? ?? 00 00 ?? ?? 00 00 78 ( 9C | 01 | DA ) }

        // Known 5-byte variant magic words from S6 & S7 + size layout + zlib header
        $heart_exact = { 48 45 41 52 54 ?? ?? 00 00 ?? ?? 00 00 78 ( 9C | 01 | DA ) }
        $cb1st_exact = { 63 62 31 73 74 ?? ?? 00 00 ?? ?? 00 00 78 ( 9C | 01 | DA ) }
        $w0lfk_exact = { 57 30 4C 46 4B ?? ?? 00 00 ?? ?? 00 00 78 ( 9C | 01 | DA ) }
        $drago_exact = { 44 72 41 67 4F ?? ?? 00 00 ?? ?? 00 00 78 ( 9C | 01 | DA ) }
        $nblgx_exact = { 6E 62 4C 47 58 ?? ?? 00 00 ?? ?? 00 00 78 ( 9C | 01 | DA ) }

        // Cysinfo general regex for custom 5..16 byte alphanumeric magic headers before zlib stream
        $cysinfo_regex = /[a-zA-Z0-9:]{5,16}..\x00\x00..\x00\x00\x78\x9c/

    condition:
        any of ($gh0st_exact, $heart_exact, $cb1st_exact, $w0lfk_exact, $drago_exact, $nblgx_exact) or
        ($cysinfo_regex and filesize < 50MB)
}
