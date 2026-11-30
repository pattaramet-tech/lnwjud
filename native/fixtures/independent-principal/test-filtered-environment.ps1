# Non-mutating regression: no fixture root or accounts are created.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$hostExe=Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
$dll=Join-Path $PSScriptRoot 'child\bin\Release\net8.0-windows\PrincipalWriter.dll'
$root=Join-Path $env:ProgramData ('lnwjud-r10-'+[guid]::NewGuid().ToString('N'))
$wrong=Join-Path $env:ProgramData ('lnwjud-invalid-'+[guid]::NewGuid().ToString('N'))
if ((Test-Path $root) -or (Test-Path $wrong)) { throw 'R15_PROBE_PATH_EXISTS' }
function Test-Guard([string]$path,[bool]$includeDrive,[int]$expected) {
    $si=[Diagnostics.ProcessStartInfo]::new()
    $si.FileName=$hostExe
    $si.Arguments=('"{0}" "{1}" "{2}" "{3}" "S-1-0-0"' -f $dll,$path,(Join-Path $path 'new'),(Join-Path $path 'old'))
    $si.UseShellExecute=$false
    $si.RedirectStandardError=$true
    $si.EnvironmentVariables.Clear()
    foreach($k in @('SystemRoot','windir','ProgramData','ProgramFiles','ProgramFiles(x86)','PATH','TEMP','TMP')){
        $v=[Environment]::GetEnvironmentVariable($k)
        if($v){$si.EnvironmentVariables[$k]=$v}
    }
    if($includeDrive){$si.EnvironmentVariables['SystemDrive']=$env:SystemDrive}
    $proc=[Diagnostics.Process]::Start($si)
    try {
        if(-not $proc.WaitForExit(10000)){ $proc.Kill(); throw 'R15_GUARD_TIMEOUT' }
        $trace=$proc.StandardError.ReadToEnd()
        if($proc.ExitCode -ne $expected){throw ('R15_GUARD_EXIT_'+$proc.ExitCode+'_EXPECTED_'+$expected)}
        if(($expected -eq 12) -ne $trace.Contains('R14_CHILD_PATHS_VALID')){throw 'R15_GUARD_TRACE_MISMATCH'}
        if($trace.Contains('R14_CHILD_IDENTITY_VALID')){throw 'R15_GUARD_IDENTITY_ACCEPTED'}
        Write-Host ('PASS SystemDrive present='+$includeDrive+' expected exit='+$expected)
    }finally{$proc.Dispose()}
}
Test-Guard $root $false 12
Test-Guard $root $true 12
Test-Guard $wrong $false 11
if ((Test-Path $root) -or (Test-Path $wrong)) { throw 'R15_GUARD_MUTATED_PATH' }
Write-Output 'R15_FILTERED_ENVIRONMENT_PATH_GUARD_PASS'
