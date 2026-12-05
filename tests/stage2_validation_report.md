# Stage 2 Validation Report — VNVP Team 4 (Gh0st RAT)

- **Generated (UTC):** 2026-12-05T11:27:06.3676780Z
- **Total Checks:** 26
- **Passed:** 26
- **Failed:** 0

## Sysmon XML Check
- **Sysmon XML Schema & Event Coverage:** passed=True (schemaversion=4.90; covered=ProcessCreate,NetworkConnect,DriverLoad,ImageLoad,CreateRemoteThread,FileCreate,RegistryEvent,DnsQuery)

## Benign Emulation Checks
| Check | Passed | Detail |
|---|---|---|
| Persistence SafeSandbox + Cleanup | True | trace_created=True; cleanup_removed_dir=True |
| Gh0st 13-byte Header + RFC1950 zlib (78 9C) | True | magic=Gh0st; total=89; uncomp=82; zlib=78 9C; decoded='VNVP_TEAM04_BENIGN_HEARTBEAT|SEQ=1|TOKEN...' |
| Loopback TCP Beacon Exchange | True | port=63778; rx_bytes=89; magic=Gh0st; zlib=78 9C |

## YARA Rule & Benign Corpus Checks
| Check | Passed | Detail |
|---|---|---|
| Syntax Structure: gh0st_rat_c2_magic_zlib.yar | True | meta=True; strings=True; condition=True; braces=8/8 |
| Syntax Structure: gh0st_rat_config_delimiters_and_exports.yar | True | meta=True; strings=True; condition=True; braces=1/1 |
| Syntax Structure: gh0st_rat_persistence_and_loader_indicators.yar | True | meta=True; strings=True; condition=True; braces=1/1 |
| Corpus Match: negative_clean_readme.txt | True | expected_hit=False; R1=False; R2=False; R3=False |
| Corpus Match: negative_clean_sysinfo.txt | True | expected_hit=False; R1=False; R2=False; R3=False |
| Corpus Match: negative_clean_zip_zlib.bin | True | expected_hit=False; R1=False; R2=False; R3=False |
| Corpus Match: positive_c2_gh0st.bin | True | expected_hit=True; R1=True; R2=False; R3=False |
| Corpus Match: positive_c2_heart.bin | True | expected_hit=True; R1=True; R2=False; R3=False |
| Corpus Match: positive_config_and_commands.bin | True | expected_hit=True; R1=False; R2=True; R3=False |
| Corpus Match: positive_persistence_indicators.bin | True | expected_hit=True; R1=False; R2=False; R3=True |

## Sigma Schema & Event Fixture Checks
| Check | Passed | Detail |
|---|---|---|
| Sigma Schema: win_sysmon_gh0st_rundll32_nonstandard_path.yml | True | missing_keys=0; has_mitre_tag=True |
| Sigma Schema: win_sysmon_gh0st_run_key_rundll32_persistence.yml | True | missing_keys=0; has_mitre_tag=True |
| Sigma Schema: win_sysmon_gh0st_service_and_remoteaccess_persistence.yml | True | missing_keys=0; has_mitre_tag=True |
| Sigma Schema: win_sysmon_gh0st_svchost_anomalous_network_or_injection.yml | True | missing_keys=0; has_mitre_tag=True |
| Fixture: TP_Rundll32_Temp_Shellex | True | expected=True; matched=True |
| Fixture: TN_Rundll32_System32_Legit | True | expected=False; matched=False |
| Fixture: TP_RemoteAccess_Registry_Hijack | True | expected=True; matched=True |
| Fixture: TN_Normal_Service_Query | True | expected=False; matched=False |
| Fixture: TP_RunKey_Rundll32 | True | expected=True; matched=True |
| Fixture: TN_RunKey_OneDrive | True | expected=False; matched=False |
| Fixture: TP_Svchost_Masquerade_Port8000 | True | expected=True; matched=True |
| Fixture: TN_Svchost_Legit_Port443 | True | expected=False; matched=False |
