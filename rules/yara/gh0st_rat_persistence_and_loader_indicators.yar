/*
  VNVP Course Project — Team 4 (CYB3003-ENG-1)
  Rule 3: Gh0st RAT Service Masquerading, Kernel Driver & Loader Artifacts
  References:
    - S2: Infosec Institute Part 1 (SVCHOST.DLL, RESSDT.SYS)
    - S7: AT&T Cybersecurity (2019 DirectX/DirecastX masqueraded service names, DIFXE)
    - S8: Splunk STRT (RemoteAccess\RouterManagers\Ip SYSTEM DLL persistence)
    - S9: NCC Group (2018 HIDMgr, RasconMan, TrkSvr services and directories)
*/

rule Gh0st_RAT_Persistence_And_Loader_Indicators
{
    meta:
        author = "Estai Zhassulan (Team 4 - CYB3003-ENG-1)"
        description = "Detects documented Gh0st RAT dropper, loader, kernel driver, and masqueraded service indicators across classic and 2018/2019/Splunk variants"
        mitre_attack = "T1543.003, T1574.001, T1036, T1014"
        reference = "https://www.splunk.com/en_us/blog/security/detecting-ghost-rat-cloverplus-adware-loader-analysis.html"
        date = "2026-12-05"
        severity = "medium"

    strings:
        // Classic package artifacts (S2)
        $classic_dll = "SVCHOST.DLL" ascii wide nocase
        $classic_drv = "RESSDT.SYS" ascii wide nocase

        // Splunk loader variant RemoteAccess registry hijack (S8)
        $splunk_reg  = "RemoteAccess\\RouterManagers\\Ip" ascii wide nocase

        // 2019 AT&T variant masqueraded services & path (S7)
        $att_svc1    = "DirecastX ytasda jrqq" ascii wide
        $att_svc2    = "DirectX ytsda jrq" ascii wide
        $att_svc3    = "DirectX yta jsdrq" ascii wide
        $att_dir     = "\\DIFXE\\svchost.exe" ascii wide nocase

        // 2018 NCC Group variant services & directories (S9)
        $ncc_hid     = "HIDMgr" ascii wide
        $ncc_ras     = "RasconMan" ascii wide
        $ncc_trk     = "TrkSvr" ascii wide

    condition:
        ($classic_dll and $classic_drv) or
        ($splunk_reg and (1 of ($classic_*, $ncc_*, $att_*))) or
        (2 of ($att_*)) or
        (all of ($ncc_*))
}
