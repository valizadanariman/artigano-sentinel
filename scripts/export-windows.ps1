# Export a bounded local Windows Event Log snapshot as UTF-8 JSON.
# Run only on systems you are authorized to inspect. Security log may require elevation.
param([ValidateSet('Security','System','Microsoft-Windows-Sysmon/Operational')][string]$LogName='Security', [ValidateRange(1,10000)][int]$MaxEvents=1000, [string]$Output='windows-events.json')
$ErrorActionPreference='Stop'
$events = @(Get-WinEvent -LogName $LogName -MaxEvents $MaxEvents | ForEach-Object {
    $event = $_; [xml]$xml = $event.ToXml()
    $row = [ordered]@{ timestamp=$event.TimeCreated.ToUniversalTime().ToString('o'); EventID=$event.Id; Computer=$event.MachineName; RecordId=$event.RecordId; Channel=$event.LogName; Provider=$event.ProviderName; Message=$event.Message }
    foreach ($entry in $xml.Event.EventData.Data) { if ($entry.Name -and -not $row.Contains($entry.Name)) { $row[$entry.Name]=[string]$entry.'#text' } }
    $row
})
$json = ConvertTo-Json -InputObject $events -Depth 6
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Output),$json,[Text.UTF8Encoding]::new($false))
Write-Host "Exported $($events.Count) events to $Output"
