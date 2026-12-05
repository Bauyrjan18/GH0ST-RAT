/*
  VNVP Course Project — Team 4 (CYB3003-ENG-1)
  Rule 2: Gh0st RAT Config Delimiters, Protocol Commands & Export Markers
  References:
    - S3: Infosec Institute Part 2 (COMMAND_* and TOKEN_* protocol constants)
    - S7: AT&T Cybersecurity (Shellex export, Command_Clean_Event, "Gh0st Update")
    - S10: SentinelOne (AAAAAA / BBBBBB / PPPPPP appended encrypted config delimiters)
*/

rule Gh0st_RAT_Config_Delimiters_And_Commands
{
    meta:
        author = "Estai Zhassulan (Team 4 - CYB3003-ENG-1)"
        description = "Detects Gh0st RAT binaries or memory artifacts via appended config delimiters (AAAAAA/BBBBBB/PPPPPP), protocol command/token strings, or Shellex export markers"
        mitre_attack = "T1027, T1059, T1056.001, T1113, T1685.005"
        reference = "https://www.sentinelone.com/blog/the-curious-case-of-gh0st-malware/"
        date = "2026-12-05"
        severity = "high"

    strings:
        // Appended configuration delimiters documented by SentinelOne (S10)
        $delim_a = "AAAAAA" ascii
        $delim_b = "BBBBBB" ascii
        $delim_p = "PPPPPP" ascii

        // Protocol command and token names documented in Infosec Part 2 (S3) & AT&T (S7)
        $cmd_audio   = "COMMAND_AUDIO" ascii wide
        $cmd_webcam  = "COMMAND_WEBCAM" ascii wide
        $cmd_kill    = "COMMAND_KILLPROCESS" ascii wide
        $cmd_clean   = "COMMAND_CLEAN_EVENT" ascii wide nocase
        $tok_login   = "TOKEN_LOGIN" ascii wide
        $tok_hb      = "TOKEN_HEARTBEAT" ascii wide

        // Variant dropper markers documented in AT&T Cybersecurity (S7)
        $exp_shellex = "Shellex" ascii
        $upd_str     = "Gh0st Update" ascii wide

    condition:
        (all of ($delim_*) and (1 of ($cmd_*, $tok_*) or $exp_shellex or $upd_str)) or
        (3 of ($cmd_*, $tok_*)) or
        ($exp_shellex and $upd_str)
}
