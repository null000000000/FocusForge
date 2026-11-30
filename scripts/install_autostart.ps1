# Register FocusForge background daemon to start at user logon (non-admin Task Scheduler)
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PythonW = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $PythonW) { $PythonW = "pythonw.exe" }
$ScriptPath = Join-Path $ProjectRoot "start_service.pyw"

$Action = New-ScheduledTaskAction -Execute $PythonW -Argument "`"$ScriptPath`"" -WorkingDirectory $ProjectRoot
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
Register-ScheduledTask -TaskName "FocusForgeDaemon" -Action $Action -Trigger $Trigger -Description "FocusForge Background Enforcement Daemon" -Force
Write-Host "Registered FocusForgeDaemon scheduled task."
