## Triage starts with a verifiable event

The benign marker VNVP_TEAM04_TRIAGE produced Sysmon Event 1. The record shows cmd.exe, its PowerShell parent, process ID 4520 and the command line. [8]

The analyst should record UTC, host, user, ProcessGuid, parent and image hash. Preserve original logs before making changes. Check service and Run events within the same time window.

The current query returned no Event 3. The process record proves that the marker ran. It cannot confirm network telemetry or persistence.

## Containment blocks the lab destination

The defense lead added VNVP_IR_Contain_C2_IP. Windows shows an enabled outbound block for 192.168.56.20. The address rule covers more traffic than the earlier port list.

Both rules remained enabled. The second denial is consistent with this configuration. Testing the address rule independently would require a separate controlled comparison.

For a real alert, preserve evidence, confirm the destination and obtain approval for isolation. Maintain access for the response team. Check whether other hosts contacted the same endpoint. [12]

Blocking one address leaves other routes available. Escalate to endpoint isolation if the evidence indicates continuing control.

## Recovery checks before release

The read-only checks found no matching service, Run value or temporary directory. Sysmon64 was running and both outbound blocks remained enabled. No cleanup or snapshot rollback took place during Stage 3.

Eradicate. After preserving evidence, remove confirmed unauthorized entries through approved endpoint tooling. Rebuild from a trusted image if integrity is uncertain. Reset exposed credentials from a trusted system. [12]

Recover. Test approved connectivity, verify logging and check for recurring startup entries after a restart. The incident lead authorizes release after the service owner signs off. This lab remains contained for the demo.

Learn. Assign owners to the missing Event 3 and empty PCAP. Repeat the checks and retain dated results before closing the case.

## Why we still need a network retest

The earlier Event Viewer screenshot belongs to Stage 2. Use the original event fields to compare the destination with the historical report. [7]

The current Sysmon query did not return Event 3. Verify the active configuration, log retention and filters. Repeat a benign connection in a later authorized session and confirm that the expected host, port and process appear together.

For the packet capture, check interface selection, packet count and file length before testing YARA. Store the raw artifact separately and calculate SHA-256. Do not reuse the empty file as a clean control.