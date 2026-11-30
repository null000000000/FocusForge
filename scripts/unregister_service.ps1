[CmdletBinding()]
param(
    [string]$TaskName = "FocusForgeDaemon"
)

$ErrorActionPreference = "Stop"

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output "Unregistered scheduled task '$TaskName'."
} else {
    Write-Output "Scheduled task '$TaskName' is not registered."
}

exit 0
