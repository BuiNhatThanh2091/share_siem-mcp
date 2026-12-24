$ErrorActionPreference = 'Stop'
$rawProfilePath = if ($env:SIEM_EDGE_PROFILE_DIR) { $env:SIEM_EDGE_PROFILE_DIR } else { Join-Path $PSScriptRoot 'data/profile' }
New-Item -ItemType Directory -Path $rawProfilePath -Force | Out-Null
$profilePath = (Resolve-Path -LiteralPath $rawProfilePath).Path
$edgePath = Join-Path ${env:ProgramFiles(x86)} 'Microsoft/Edge/Application/msedge.exe'
function Get-SiemBrowserStatus {
    $listener = Get-NetTCPConnection -LocalPort 43139 -State Listen -ErrorAction SilentlyContinue
    if (!$listener) { return $false }
    if (@($listener).Count -ne 1 -or $listener.LocalAddress -ne '127.0.0.1') { throw 'Unexpected CDP listener' }
    $process = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
    if ($process.Name -ne 'msedge.exe' -or !$process.CommandLine.Contains('--user-data-dir="' + $profilePath + '"') -and !$process.CommandLine.Contains('"--user-data-dir=' + $profilePath + '"')) {
        throw 'Port 43139 belongs to a different profile'
    }
    return $true
}
if (!(Get-SiemBrowserStatus)) {
    $argsEdge = '--user-data-dir="' + $profilePath + '" --profile-directory=Default --remote-debugging-address=127.0.0.1 --remote-debugging-port=43139 --restore-last-session --no-first-run --no-default-browser-check'
    Start-Process -FilePath $edgePath -ArgumentList $argsEdge -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(30)
    while (!(Get-SiemBrowserStatus)) {
        if ((Get-Date) -gt $deadline) { throw 'Edge profile unavailable or already open without CDP' }
        Start-Sleep -Milliseconds 500
    }
}
Write-Output 'SIEM Edge ready on 127.0.0.1:43139. Check application sign-in separately.'
