# VNVP Team 4 (`CYB3003-ENG-1`) — Week 15 Live Demo & Q&A Runbook
**Format:** 7-Minute Live Demo + 5-Minute Individual Q&A  
**Specimen:** Gh0st RAT (2009) — Strictly Benign Safe-Emulation Only  

---

## 1. Seven-Minute Live Demo Timing Plan

| Time | Speaker | Action on Screen | Exact Command / Artifact |
|---|---|---|---|
| **0:00 – 1:00** | **Tanirbergen Bekzhan** (Defense Lead) | Show VM1 (`192.168.56.10`) & VM2 (`192.168.56.20`) Host-Only adapter settings; run isolation check proving `8.8.8.8` fails & VM2 responds; confirm Sysmon service is Running. | `.\lab\verify_isolation.ps1` |
| **1:00 – 2:30** | **Balkybek Bauyrzhan** (Captain & Malware Analyst) | Briefly explain the 2+ analysed techniques: (1) Persistence & Masquerading (`RemoteAccess\RouterManagers\Ip`, `DirecastX`/`HIDMgr` service names, `rundll32.exe` from `%TEMP%`) and (2) `"Gh0st"` 13-byte header + zlib `78 9C` C2 framing. | `docs/VNVP_Team04_Stage2.pdf` (diagrams) |
| **2:30 – 4:15** | **Estai Zhassulan** (Detection Engineer) | On VM1, run benign persistence emulation (`Run` key + `rundll32.exe` + dummy service `VNVP_GhostEmu_Svc`). Open Event Viewer (`Sysmon/Operational` EID 1, 11, 12, 13 & `System` EID 7045) and show matching Sigma rules. | `.\emulation\emulate_persistence_run_and_service.ps1 -Mode LabVM` |
| **4:15 – 5:45** | **Estai Zhassulan** & **Tanirbergen Bekzhan** | On VM2, start `vm2_fake_c2_listener.py`. On VM1, run `emulate_gh0st_c2_beacon.ps1 -TargetHost 192.168.56.20 -TargetPort 8000 -Count 3`. Show VM2 decoding `"Gh0st"` + `78 9C` zlib payload, Sysmon EID 3 alert, and YARA test results (`26/26` validation). | `python3 lab/vm2_fake_c2_listener.py` & `.\tests\run_stage2_validation.ps1` |
| **5:45 – 7:00** | **Tanirbergen Bekzhan** | Run `-Cleanup` on VM1, confirm registry/service/files are removed, revert to `CLEAN-BASELINE` snapshot (or verify clean Event Viewer quietness / false-positive check). | `.\emulation\emulate_persistence_run_and_service.ps1 -Mode LabVM -Cleanup` |

---

## 2. Five-Minute Q&A Preparation (Every Member Ready for Any Question)

1. **Why does Gh0st RAT use `78 9C` in its C2 traffic, and how do we detect variants that encrypt it?**  
   - `78 9C` is the standard RFC 1950 zlib default-compression header following the 5-byte magic (`Gh0st`, `HEART`, `cb1st`, etc.) and 8-byte little-endian size header (`total_size`, `uncompressed_size`) [S3, S6]. When variants wrap or replace the payload with XOR/MyEncode or per-request RC4 (`S9`, `S10`), static `78 9C` byte matching breaks — so we layer **behavioral detections**: Sysmon EID 3 (`svchost.exe` outside `System32` or unusual outbound ports), EID 8 (`CreateRemoteThread`), and EID 22 (dynamic DNS / dead-drop queries) [S6, S7, S8].
2. **What is the difference between `T1685.005` and `T1070.001` for `Command_Clean_Event`?**  
   - In Stage 1 we flagged `T1685.005` (`Disable or Modify Tools: Clear Windows Event Logs`) as printed on ATT&CK Software `S0032`. Modern ATT&CK also tracks log clearing under `T1070.001` (`Indicator Removal: Clear Windows Event Logs`). Both map to Windows Security EID `1102` and System EID `104`, and our defensive control is **real-time off-host log forwarding** to VM2/SIEM so local wiping cannot destroy evidence.
3. **Why did Stage 1 mention `RemoteAccess\RouterManagers\Ip`?**  
   - Per Splunk STRT [S8], a Gh0st loader writes its DLL path into `HKLM\SYSTEM\CurrentControlSet\Services\RemoteAccess\RouterManagers\Ip` and restarts the `RemoteAccess` service, causing Windows to load the DLL under `SYSTEM` privileges without creating a new visible service entry. Our Sigma Rule 2 (`win_sysmon_gh0st_service_and_remoteaccess_persistence.yml`) and Sysmon EID 12/13 config catch this immediately.
4. **How do you ensure your emulation scripts are safe and cause zero false positives?**  
   - Scripts perform strictly benign actions (`notepad.exe`, harmless `"VNVP_TEAM04_BENIGN_HEARTBEAT"` text), never use real malware or shellcode, include mandatory `-Cleanup`, and are tested against negative clean baselines (e.g., legitimate `C:\Windows\System32\svchost.exe` on port 443, `rundll32.exe` on `System32\shell32.dll`, and OneDrive `Run` entries) with 0/4 false positives in Sigma and 0/3 false positives in YARA.
