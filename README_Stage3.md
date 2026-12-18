# Team 4 | Final defense supplement

Merge this text into the existing README. Preserve the Stage 1 and Stage 2 instructions. This package supplements the existing rules, emulation and lab directories.

## Current demonstration

Use only the team’s host-only guests. Keep both consoles open and preserve their histories. No samples or outside connections are required.

1. On Windows 10 Lab, open the existing elevated PowerShell session. Show the stored before/after result in docs/evidence/s3_02_firewall_blocks_c2.png. Run Get-Command Probe and then Probe in that session. This helper opens and closes a TCP socket to 192.168.56.20 on 8000. A local denial is expected. The original success requires the pre-block state.
2. Inspect Get-NetFirewallRule -DisplayName 'VNVP*' and the remote address filter. Both blocks remain active. Neither server on Kali should be reachable from Windows while the address block applies.
3. Show the benign marker in the saved Event 1 screenshot. For a fresh event use cmd /c echo VNVP_TEAM04_TRIAGE and inspect the newest Sysmon process creation records. The old event may have rotated out.
4. With this supplement copied to the project root, run .\defense\Check-Baseline.ps1 and .\defense\Read-Triage.ps1 in the guest. These read-only scripts require sufficient log access. Compare with images 01, 03, 04 and 05. A missing record is inconclusive.
5. From ~/GH0ST-RAT on Kali, run python3 tests/stage3_yara.py with yara-python and python3 tests/stage3_sigma.py with PyYAML. Expected results are three individual positive rule names, one empty negative and four YAML conditions. Run capinfos -c -s gh0st_stage2_demo.pcap separately. Zero packets invalidates the capture. The screenshots show the original inline commands. The packaged scripts add checks for replay.
6. Keep docs/evidence next to the HTML. Verify PNG integrity from that directory with sha256sum -c SHA256SUMS.txt on Linux.

## Separate retest after the presentation

Use clean disposable copies of the lab guests. Confirm no NAT or bridge. On Kali start an empty test endpoint with python3 -m http.server 8000 --bind 192.168.56.20 --directory /var/empty. Check the address first. Use a fresh Windows TCP client for each attempt. Record success before applying the destination-scoped outbound TCP block described on report page 13. Repeat and record denial. Review the address rule independently in a separate copy. Preserve the evidence before restoring disposable copies.

Validate a new capture with capinfos and sha256sum. Verify the Sysmon NetworkConnect policy and replay the Stage 2 fixtures using tests/run_stage2_validation.ps1 in the original test environment. Compare tests/stage2_validation_report.md. A Sigma backend must separately ingest the corresponding positive and clean events. Record the backend, mapping, hits and misses. These checks are pending.

## After the panel

With team approval, end the temporary port 8000 job and retire only the two named Stage 3 rules after recording their IDs. Preserve the pre-existing 9000 job and all logs. Confirm approved connectivity, logging and absence of the three lab markers. No cleanup has been executed by this supplement.
