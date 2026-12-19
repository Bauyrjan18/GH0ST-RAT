# Query the lab guest only. Preserve all logs and running services.
$log = 'Microsoft-Windows-Sysmon/Operational'
foreach ($id in 1,3,13,7045) {
    $source = if ($id -eq 7045) { 'System' } else { $log }
    try {
        $events = Get-WinEvent -FilterHashtable @{LogName=$source;Id=$id} -MaxEvents 1000 -ErrorAction Stop
        $hits = @($events | Where-Object Message -Match 'VNVP_|192\.168\.56\.20')
        "Event $id - $($hits.Count) relevant records in latest $($events.Count)"
        $hits | Select-Object -First 2 TimeCreated,Id,Message | Format-List
    } catch { Write-Warning "Event $id - $($_.Exception.Message)" }
}
$run = Get-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction Stop
[pscustomobject]@{
 RunPresent = $run.GetValueNames() -contains 'VNVP_Gh0stEmu_Run'
 ServicePresent = [bool](Get-Service -Name VNVP_GhostEmu_Svc -ErrorAction SilentlyContinue)
 TempPresent = Test-Path "$env:TEMP\vnvp_emulation"
}
Get-NetFirewallRule -DisplayName 'VNVP*' | Format-Table DisplayName,Enabled,Direction,Action
