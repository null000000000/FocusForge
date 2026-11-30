[CmdletBinding()]
param(
    [switch]$Console
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$StartDaemonScript = Join-Path $PSScriptRoot "start_daemon.ps1"

function Resolve-RealPython {
    param([switch]$Windowless)

    $targetName = if ($Windowless) { "pythonw.exe" } else { "python.exe" }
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
                    $resolved = Join-Path (Split-Path -Parent $realPy) $targetName
                    if (Test-Path -LiteralPath $resolved) {
                        $item = Get-Item -LiteralPath $resolved
                        if ($item.Length -gt 0) {
                            return $resolved
                        }
                    }
                }
            }
        } catch {
            continue
        }
    }

    $cmd = Get-Command $targetName -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source)) {
        $item = Get-Item -LiteralPath $cmd.Source
        if ($item.Length -gt 0) {
            return $cmd.Source
        }
    }

    throw "Could not locate a real $targetName installation."
}

if (Test-Path -LiteralPath $StartDaemonScript) {
    & "$StartDaemonScript"
}

$PythonExe = Resolve-RealPython -Windowless:(-not $Console)
Start-Process -FilePath $PythonExe -ArgumentList @("-m", "focusforge.ui.app") -WorkingDirectory "$ProjectRoot"
Write-Output "FocusForge UI launched."
exit 0
