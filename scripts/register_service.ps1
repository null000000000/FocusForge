[CmdletBinding()]
param(
    [string]$TaskName = "FocusForgeDaemon",
    [switch]$Elevated
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot

function Resolve-RealPythonw {
    $candidates = @()
    $pyCmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($pyCmd -and $pyCmd.Source) {
        $candidates += @{ Exe = $pyCmd.Source; PrefixArgs = @() }
    }
    $pyLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($pyLauncher -and $pyLauncher.Source) {
        $candidates += @{ Exe = $pyLauncher.Source; PrefixArgs = @("-3") }
    }

    foreach ($cand in $candidates) {
        try {
            $args = @()
            $args += $cand.PrefixArgs
            $args += @("-c", "import sys; print(sys.executable)")
            $realPy = (& $cand.Exe @args 2>$null | Select-Object -First 1)
            if ($realPy) {
                $realPy = $realPy.Trim()
                if ($realPy -and (Test-Path -LiteralPath $realPy)) {
                    $pyw = Join-Path (Split-Path -Parent $realPy) "pythonw.exe"
                    if (Test-Path -LiteralPath $pyw) {
                        $item = Get-Item -LiteralPath $pyw
                        if ($item.Length -gt 0) {
                            return $pyw
                        }
                    }
                }
            }
        } catch {
            continue
        }
    }

    $pywCmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
    if ($pywCmd -and $pywCmd.Source -and (Test-Path -LiteralPath $pywCmd.Source)) {
        $item = Get-Item -LiteralPath $pywCmd.Source
        if ($item.Length -gt 0) {
            return $pywCmd.Source
        }
    }

    throw "Could not locate a real pythonw.exe installation (excluding 0-byte WindowsApps alias)."
}

$PythonwExe = Resolve-RealPythonw

# Session-1 user-space ONLOGON scheduled task by default (zero UAC);
# pass -Elevated for ONLOGON /RL HIGHEST when Administrator hosts enforcement is desired.
$Action = New-ScheduledTaskAction -Execute "$PythonwExe" -Argument "-m focusforge.service.daemon" -WorkingDirectory "$ProjectRoot"
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$RunLevel = if ($Elevated) { "Highest" } else { "Limited" }
$Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel $RunLevel
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Days 0) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Description "FocusForge background distraction enforcement daemon (Session 1)" `
    -Force | Out-Null

Write-Output "Registered scheduled task '$TaskName' (RunLevel=$RunLevel, Trigger=ONLOGON)."
exit 0
