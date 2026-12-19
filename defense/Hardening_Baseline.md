## Windows baseline and audit gaps

Windows reported SMBv1 off and SMBv2 on. Defender antivirus, real-time protection and behavior monitoring all returned True.

The Security log limit was 20,971,520 bytes (20 MiB). The proposed 128 MiB pilot would provide 6.4 times the capacity. Measure daily volume and forwarding delay before selecting a retention period.

The displayed audit policy has mixed settings. Check service installation and registry auditing separately. A running Sysmon service does not guarantee network event collection. [8]

SMBv1 removal reduces unrelated legacy exposure. It does not establish protection against the delivery routes discussed here.

## Ten controls mapped to the attack chain

The controls below are proposed unless marked observed. Each owner must verify the outcome on a pilot workstation. [2–4, 8, 12]

01   Get in   /   IT distributes signed installers through a managed catalog. Test that an unapproved installer is rejected.

02   Get in   /   Mail administrators quarantine executable attachments. Verify with a harmless test attachment.

03   Run   /   Endpoint engineering pilots application control for user-writable paths. Check denial logs and business exceptions.

04   Run   /   Defender real-time and behavior monitoring were enabled. Verify policy health centrally before relying on them.

05   Stay   /   Remove routine local administrator rights. A standard user should lack service installation privileges.

06   Stay   /   Restrict writes to machine startup locations. Alert on user Run changes and inspect the writer.

07   Hide   /   Compare service paths and publishers to an approved inventory. Escalate unmatched paths for review.

08   Hide   /   Monitor cross-process activity and image loads. Validate event fields with controlled telemetry.

09   Act   /   Restrict outbound traffic. The lab blocked the target on TCP 8000. Test approved services separately.

10   Act   /   Limit microphone access to approved applications. Check permissions and investigate unexpected access.

## The firewall changed the connection result

First, Windows opened a TCP socket to 192.168.56.20 on port 8000. The terminal records connected = True. This establishes that the endpoint was reachable.

Next, VNVP_Block_Gh0st_C2_Egress blocked outbound TCP to the lab address on ports 2011, 2013, 3654, 8000, 18076 and 19931. The repeated socket call returned a Windows access-denied error.

Only port 8000 was exercised. The test demonstrates local enforcement for that destination. It cannot establish coverage of other destinations, ports or protocols.

In production, inventory approved destinations first. Pilot a default-deny outbound policy with time-limited exceptions, and monitor failed business transactions.

## The lowest-cost interruption at each step

These are relative implementation costs for an organization with managed Windows endpoints. The estimates assume existing endpoint and mail policies.

Get in. Direct staff to the managed installer catalog and quarantine executable attachments. This reduces the chance that a deceptive download reaches a user.

Run. Block unapproved executables from writable folders using existing policy. Pilot in audit mode to identify exceptions before enforcement.

Stay. Remove routine admin rights to prevent service creation. User Run entries still require a separate policy and monitoring.

Hide. Compare service paths with a trusted inventory. The comparison exposes masquerading. Application control can then prevent the unknown binary from loading.

Act. Block a confirmed destination immediately. A wider outbound allowlist costs more to maintain but limits the effect of changing infrastructure.

Current relevance. In 2024 eSentire documented Gh0stGambit infections associated with fake Chrome installers. Managed distribution can interrupt that route before a family-specific network rule has a chance to fire. [3]