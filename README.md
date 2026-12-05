# VNVP Course Project — Team 4 (`CYB3003-ENG-1`)
## Specimen: Gh0st RAT (2009) — Stage 2 (Endterm: Technique Analysis & Detection Engineering)

**University:** Narxoz University, School of Digital Technology  
**Course:** VNVP: Introduction to Undetectable Malware  
**Team 4:**
- **Balkybek Bauyrzhan** (Team Captain) — *Malware Analyst* (Technique deep-dives, source verification, Stage 2 analysis)
- **Estai Zhassulan** — *Detection Engineer* (YARA & Sigma rules, benign emulation scripts, validation tests)
- **Tanirbergen Bekzhan** — *Defense Lead* (Isolated lab build, Sysmon configuration, VM2 listener, demo & Q&A prep)

> **Strictly Defensive Purpose (Course Requirements Section 8):**  
> This repository contains **zero live malware**, **zero functional attack code**, and **zero leaked Gh0st RAT source code**. All emulation scripts perform strictly **benign** actions with explicit cleanup routines and are designed to run inside an isolated Host-Only lab (`VM1: 192.168.56.10` ↔ `VM2: 192.168.56.20`).

---

## Repository Structure

```text
GH0ST-RAT/
├── README.md
├── .gitignore
├── lab/
│   ├── sysmonconfig-gh0st-stage2.xml       # Tuned Sysmon baseline (Events 1,3,6,7,8,11,12,13,14,22)
│   ├── verify_isolation.ps1                # Pre-session network isolation & Sysmon check
│   └── vm2_fake_c2_listener.py             # Benign VM2 listener decoding "Gh0st" + zlib frames
├── emulation/
│   ├── emulate_persistence_run_and_service.ps1  # Benign Run-key, rundll32 & service test (+ cleanup)
│   ├── emulate_gh0st_c2_beacon.ps1              # Benign "Gh0st"-framed zlib heartbeat generator
│   └── generate_benign_test_corpus.ps1          # Synthetic benign positive/negative YARA test corpus
├── rules/
│   ├── yara/
│   │   ├── gh0st_rat_c2_magic_zlib.yar
│   │   ├── gh0st_rat_config_delimiters_and_exports.yar
│   │   └── gh0st_rat_persistence_and_loader_indicators.yar
│   └── sigma/
│       ├── win_sysmon_gh0st_rundll32_nonstandard_path.yml
│       ├── win_sysmon_gh0st_service_and_remoteaccess_persistence.yml
│       ├── win_sysmon_gh0st_run_key_rundll32_persistence.yml
│       └── win_sysmon_gh0st_svchost_anomalous_network_or_injection.yml
├── tests/
│   ├── run_stage2_validation.ps1           # Automated offline validation & TP/TN rule test suite
│   ├── stage2_validation_report.md         # Observed validation test output (auto-generated)
│   └── stage2_validation_results.json      # Structured test evidence (auto-generated)
└── docs/
    ├── VNVP_Team04_Stage2.html             # Printable HTML source for Stage 2 report
    ├── VNVP_Team04_Stage2.pdf              # Final Stage 2 Endterm deliverable PDF
    └── Stage2_Demo_Script_7min.md          # Week 15 7-minute live demo + 5-minute Q&A guide
```

---

## Quick Start (Isolated Lab & Local Validation)

### 1. Run Offline Validation Suite (Safe on Any Host)
Validates XML well-formedness, Sigma YAML schemas + True Positive / True Negative event matching, and YARA rule pattern coverage against synthetic benign artifacts inside `tests/output/` (never modifies system registry or services):
```powershell
powershell -ExecutionPolicy Bypass -File .\tests\run_stage2_validation.ps1
```

### 2. Lab VM Setup (Inside Isolated Host-Only Lab Only)
1. **VM2 (Ubuntu Monitor, `192.168.56.20`):**
   ```bash
   sudo tcpdump -i eth0 -w gh0st_emulation.pcap tcp port 8000 &
   python3 lab/vm2_fake_c2_listener.py --host 192.168.56.20 --port 8000
   ```
2. **VM1 (Windows 10/11 Victim, `192.168.56.10`):**
   ```powershell
   # Verify internet is blocked and VM2 is reachable
   powershell -ExecutionPolicy Bypass -File .\lab\verify_isolation.ps1

   # Install tuned Sysmon config (Admin PowerShell)
   sysmon64.exe -accepteula -i .\lab\sysmonconfig-gh0st-stage2.xml

   # Run benign persistence emulation + clean up
   powershell -ExecutionPolicy Bypass -File .\emulation\emulate_persistence_run_and_service.ps1 -Mode LabVM
   powershell -ExecutionPolicy Bypass -File .\emulation\emulate_persistence_run_and_service.ps1 -Mode LabVM -Cleanup

   # Run benign Gh0st-framed beacon to VM2
   powershell -ExecutionPolicy Bypass -File .\emulation\emulate_gh0st_c2_beacon.ps1 -TargetHost 192.168.56.20 -TargetPort 8000 -Count 3
   ```
