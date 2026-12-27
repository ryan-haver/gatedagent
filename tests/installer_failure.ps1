# Simulate doctor failure without writing to an installed environment.
$ErrorActionPreference = "Stop"
$source = Get-Content -Raw -LiteralPath "$PSScriptRoot\..\deploy\install.ps1"
$test = $source.Substring($source.IndexOf('if ($InitDir)'))
$InitDir = ""
$Cli = (Get-Process -Id $PID).Path
# Invoke the native shell with a deterministic failure code instead of the doctor executable.
$test = $test.Replace('& $Cli doctor', '& $Cli -NoProfile -NonInteractive -Command "exit 17"')
try {
    & ([scriptblock]::Create($test))
    throw "Installer ignored failed doctor"
} catch {
    if ($_.Exception.Message -ne "GatedAgent doctor failed with exit code 17") { throw }
}
exit 0
