[CmdletBinding()]
param()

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

function Test-DaemonAlreadyRunning {
    try {
        $procs = Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe' OR Name = 'python.exe'" -ErrorAction SilentlyContinue
        foreach ($proc in $procs) {
            if ($proc.CommandLine -and ($proc.CommandLine -like "*focusforge.service.daemon*")) {
                return $true
            }
        }
    } catch {
        # Fall through to loopback port probe
    }

    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect("127.0.0.1", 48921, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne(250, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($async)
            $client.Close()
            try {
                $status = Invoke-RestMethod -Uri "http://127.0.0.1:48921/status" -Method Get -TimeoutSec 1 -ErrorAction Stop
                if ($null -ne $status -and ($status.service_running -eq $true -or $null -ne $status.service_pid)) {
                    return $true
                }
            } catch {
                return $false
            }
        } else {
            $client.Close()
        }
    } catch {
        # Not listening
    }

    return $false
}

if (Test-DaemonAlreadyRunning) {
    Write-Output "FocusForge daemon is already running."
    exit 0
}

$PythonwExe = Resolve-RealPythonw
Start-Process -FilePath $PythonwExe -ArgumentList @("-m", "focusforge.service.daemon") -WorkingDirectory "$ProjectRoot" -WindowStyle Hidden
Write-Output "FocusForge daemon started."
exit 0
