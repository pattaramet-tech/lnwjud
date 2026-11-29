param([Parameter(Mandatory)][string]$FixtureRoot,[Parameter(Mandatory)][string]$Own,[Parameter(Mandatory)][string]$Other,[Parameter(Mandatory)][string]$ExpectedSid)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
try {
    $root = [IO.Path]::GetFullPath($FixtureRoot)
    if ([IO.Path]::GetDirectoryName($root) -ne $env:ProgramData -or [IO.Path]::GetFileName($root) -notmatch '^lnwjud-r10-[a-f0-9]{32}$') { exit 10 }
    $ownPath = [IO.Path]::GetFullPath($Own); $otherPath = [IO.Path]::GetFullPath($Other)
    if ($ownPath -eq $otherPath -or @($ownPath,$otherPath | Where-Object {$_ -notin @((Join-Path $root 'old'),(Join-Path $root 'new'))}).Count -ne 0) { exit 11 }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = [Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($id.User.Value -ne $ExpectedSid -or $admin) { exit 12 }
    [IO.File]::WriteAllText((Join-Path $ownPath 'existing.txt'),'own-write')
    $created = Join-Path $ownPath 'created.txt'
    [IO.File]::WriteAllText($created,'own')
    [IO.File]::Move($created,(Join-Path $ownPath 'renamed.txt'))
    [IO.File]::Delete((Join-Path $ownPath 'renamed.txt'))
    [IO.Directory]::CreateDirectory((Join-Path $ownPath 'dir')) | Out-Null
    [IO.Directory]::Delete((Join-Path $ownPath 'dir'))
    $target = Join-Path $otherPath 'existing.txt'
    $denied = 0
    # .NET may mask denied source visibility as FileNotFound on rename.
    # Parent verifies the entire opposite tree and checks each success flag.
    $ops = @(
        { [IO.File]::WriteAllText($target,'cross') },
        { [IO.File]::WriteAllText((Join-Path $otherPath 'cross.txt'),'cross') },
        { [IO.File]::Move($target,(Join-Path $otherPath 'cross-rename.txt')) },
        { [IO.File]::Delete($target) },
        { [IO.Directory]::CreateDirectory((Join-Path $otherPath 'cross-dir')) | Out-Null }
    )
    for ($i=0; $i -lt $ops.Count; $i++) {
        try { & $ops[$i]; exit (20+$i) }
        catch {
            $e=$_.Exception
            while ($null -ne $e.InnerException) { $e=$e.InnerException }
            $code=$e.HResult -band 65535
            if ($e -is [UnauthorizedAccessException] -or $code -eq 5 -or ($i -eq 2 -and $e -is [IO.FileNotFoundException])) { $denied++ }
            else { exit (30+$i) }
        }
    }
    @{sid=$id.User.Value;pid=$PID;admin=$admin;denied=$denied} | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $ownPath 'result.json')
    exit 0
} catch { exit 90 }
