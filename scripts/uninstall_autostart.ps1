# Unregister FocusForge background daemon from Task Scheduler
Unregister-ScheduledTask -TaskName "FocusForgeDaemon" -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "Unregistered FocusForgeDaemon scheduled task."
