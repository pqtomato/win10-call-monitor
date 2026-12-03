param([string]$DistDir = (Join-Path $PSScriptRoot '..\dist\Win10CallMonitor'))
$ErrorActionPreference = 'Stop'
$DistDir = [IO.Path]::GetFullPath($DistDir)
$workerExe = Join-Path $DistDir 'CallMonitorWorker.exe'
$guiExe = Join-Path $DistDir 'CallMonitor.exe'
foreach ($path in @($workerExe, $guiExe)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing artifact: $path" }
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($path))
    try {
        $reader.BaseStream.Position = 0x3c
        $reader.BaseStream.Position = $reader.ReadInt32()
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) { throw "Not an x64 PE: $path" }
    } finally { $reader.Dispose() }
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) ('call-monitor-smoke-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$worker = $null
$gui = $null
try {
    $check = Start-Process -FilePath $workerExe -ArgumentList '--self-check' -PassThru -Wait `
        -RedirectStandardOutput (Join-Path $scratch 'self-check.txt')
    $output = Get-Content (Join-Path $scratch 'self-check.txt') -Raw
    if ($check.ExitCode -ne 0 -or $output -notmatch 'SELF-CHECK OK') { throw 'Worker self-check failed' }
    Write-Output $output.Trim()

    $location = '"' + $scratch + '"'
    $worker = Start-Process -FilePath $workerExe -ArgumentList "--data-dir $location" -WindowStyle Hidden -PassThru
    $ready = Join-Path $scratch 'monitor.sqlite3'
    for ($i = 0; $i -lt 40 -and -not (Test-Path $ready); $i++) {
        if ($worker.HasExited) { throw "Collector exited: $($worker.ExitCode)" }
        Start-Sleep -Milliseconds 125
    }
    if (-not (Test-Path $ready)) { throw 'Collector did not initialize' }
    $second = Start-Process -FilePath $workerExe -ArgumentList "--data-dir $location" -WindowStyle Hidden -PassThru
    if (-not $second.WaitForExit(15000)) { $second.Kill(); throw 'Second worker failed to exit' }
    if ($second.ExitCode -ne 2) { throw "Second worker exit code: $($second.ExitCode)" }

    $gui = Start-Process -FilePath $guiExe -ArgumentList "--data-dir $location --smoke-check" -PassThru
    if (-not $gui.WaitForExit(15000)) { throw 'GUI smoke did not exit' }
    $result = Join-Path $scratch 'gui-smoke.txt'
    if ($gui.ExitCode -ne 0 -or -not (Test-Path $result) -or
        (Get-Content -LiteralPath $result -Raw -Encoding UTF8) -notmatch 'GUI SMOKE OK') { throw 'GUI smoke failed' }
    Write-Output (Get-Content -LiteralPath $result -Raw -Encoding UTF8).Trim()
    $before = (Get-Item -LiteralPath $ready).LastWriteTimeUtc
    for ($i = 0; $i -lt 30 -and (Get-Item -LiteralPath $ready).LastWriteTimeUtc -le $before; $i++) {
        if ($worker.HasExited) { throw 'Collector exited with GUI' }
        Start-Sleep -Milliseconds 150
    }
    if ((Get-Item -LiteralPath $ready).LastWriteTimeUtc -le $before) { throw 'Collector did not update after GUI exit' }
    Write-Output 'SMOKE OK: x64 directory, single worker, independent heartbeat after GUI exit'
} finally {
    foreach ($process in @($gui, $worker)) {
        if ($null -ne $process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    }
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
