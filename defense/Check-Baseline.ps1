# Read-only. Run in elevated Windows PowerShell inside Windows 10 Lab.
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol
Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled
Get-WinEvent -ListLog Security | Select-Object LogName,MaximumSizeInBytes,RecordCount
auditpol /get /category:*
Get-Service Sysmon64
Get-NetFirewallRule -DisplayName 'VNVP*' | ForEach-Object {
    $_ | Select-Object DisplayName,Enabled,Action,Direction
    $_ | Get-NetFirewallAddressFilter | Select-Object RemoteAddress
    $_ | Get-NetFirewallPortFilter | Select-Object Protocol,RemotePort
}
