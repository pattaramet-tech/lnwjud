# Disposable hosted CI fixture ONLY. Never run on an installed user host.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:LNWJUD_R10_RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GITHUB_REF -ne 'refs/heads/test/fix09-r10-principal-isolation' -or
    $env:GITHUB_RUN_ID -notmatch '^\d+$') { throw 'R10_DISPOSABLE_RUNNER_REQUIRED' }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'R10_ADMIN_REQUIRED' }
if (Get-Service LnwjudContainment -ErrorAction SilentlyContinue) { throw 'R10_EXISTING_RUNTIME_REFUSED' }
$nonce = [guid]::NewGuid().ToString('N')
$root = Join-Path $env:ProgramData ('lnwjud-r10-' + $nonce)
$names = @(('r10a' + $nonce.Substring(0,12)), ('r10b' + $nonce.Substring(0,12)))
$created = [Collections.Generic.List[string]]::new()
$accounts = @()
$createdRoot = $false
$owner = $id.User
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
function Set-FixtureAcl([string]$path, [object[]]$grants) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in @($owner,$system,$admins)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))
    }
    foreach ($grant in $grants) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($grant.Sid,$grant.Rights,$grant.Inherit,'None','Allow'))
    }
    [IO.DirectoryInfo]::new($path).SetAccessControl($acl)
}
function Snapshot([string]$path) {
    $items = @(Get-ChildItem -LiteralPath $path -Recurse -Force | Sort-Object FullName)
    $lines = @((Get-Acl -LiteralPath $path).Sddl)
    foreach ($item in $items) {
        $hash = if ($item.PSIsContainer) { 'dir' } else { (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash }
        $lines += ($item.FullName.Substring($path.Length) + '|' + $hash + '|' + (Get-Acl -LiteralPath $item.FullName).Sddl)
    }
    return ($lines -join "`n")
}
function Invoke-Writer($account, [string]$own, [string]$other) {
    $before = Snapshot $other
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $root 'child\PrincipalWriter.exe'
    $start.Arguments = ('"{0}" "{1}" "{2}" "{3}"' -f $root,$own,$other,$account.Sid.Value)
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.UserName = $account.Name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $account.Password
    $start.LoadUserProfile = $false
    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo = $start
    try {
        if (-not $proc.Start()) { throw 'R10_CHILD_START_FAILED' }
        # Keep the handle returned by the original credentialed launch.
        $handle = $proc.SafeHandle
        if ($handle.IsInvalid -or $handle.IsClosed) { throw 'R10_CHILD_HANDLE_INVALID' }
        if (-not $proc.WaitForExit(90000)) { $proc.Kill(); $proc.WaitForExit(); throw 'R10_CHILD_TIMEOUT' }
        $exitCode = $proc.ExitCode
        if ($null -eq $exitCode) { throw 'R10_CHILD_EXIT_UNAVAILABLE' }
        if ($exitCode -ne 0) {
            $failure = Join-Path $own 'failure.json'
            if (Test-Path -LiteralPath $failure -PathType Leaf) { Write-Host ('Child fixture diagnostic: ' + (Get-Content -LiteralPath $failure -Raw)) }
            throw "R10_CHILD_EXIT_$exitCode"
        }
        $result = Get-Content -LiteralPath (Join-Path $own 'result.json') -Raw | ConvertFrom-Json
        if ($result.sid -ne $account.Sid.Value -or $result.pid -ne $proc.Id -or $result.admin -ne $false -or $result.denied -ne 5) { throw 'R10_CHILD_IDENTITY_OR_RESULT_MISMATCH' }
        if ((Snapshot $other) -cne $before) { throw 'R10_OTHER_TREE_CHANGED' }
        if ([IO.File]::ReadAllText((Join-Path $own 'existing.txt')) -ne 'own-write') { throw 'R10_OWN_WRITE_MISSING' }
        Write-Output ("PASS distinct non-admin child PID="+$proc.Id+"; own write; five cross-tree refusals; other snapshot unchanged")
        return $result
    } finally { $proc.Dispose() }
}
try {
    if (Test-Path -LiteralPath $root) { throw 'R10_ROOT_EXISTS' }
    New-Item -ItemType Directory -Path $root | Out-Null
    $createdRoot = $true
    Set-FixtureAcl $root @()
    foreach ($name in $names) {
        if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'R10_ACCOUNT_EXISTS' }
        $password = ConvertTo-SecureString ([guid]::NewGuid().ToString('N') + '!Aa7') -AsPlainText -Force
        $user = New-LocalUser -Name $name -Password $password -Description 'Disposable R10 CI fixture'
        $created.Add($name)
        $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
        if (-not @(Get-LocalGroupMember -Group $usersGroup | Where-Object {$_.SID.Value -eq $user.SID.Value}).Count) { Add-LocalGroupMember -Group $usersGroup -Member $user }
        $accounts += [pscustomobject]@{Name=$name;Password=$password;Sid=$user.SID}
    }
    if ($accounts[0].Sid.Value -eq $accounts[1].Sid.Value) { throw 'R10_SID_COLLISION' }
    Set-FixtureAcl $root @(
        @{Sid=$accounts[0].Sid;Rights='ReadAndExecute';Inherit=$inherit},
        @{Sid=$accounts[1].Sid;Rights='ReadAndExecute';Inherit=$inherit}
    )
    $childSource = Join-Path $PSScriptRoot 'child\bin\Release\net8.0-windows'
    if (-not (Test-Path -LiteralPath (Join-Path $childSource 'PrincipalWriter.exe') -PathType Leaf)) { throw 'R10_COMPILED_CHILD_MISSING' }
    Copy-Item -LiteralPath $childSource -Destination (Join-Path $root 'child') -Recurse
    $old = Join-Path $root 'old'
    $new = Join-Path $root 'new'
    foreach ($pair in @(@{Path=$old;Account=$accounts[0]},@{Path=$new;Account=$accounts[1]})) {
        New-Item -ItemType Directory -Path $pair.Path | Out-Null
        Set-FixtureAcl $pair.Path @(@{Sid=$pair.Account.Sid;Rights='Modify';Inherit=$inherit})
        [IO.File]::WriteAllText((Join-Path $pair.Path 'existing.txt'),'initial')
    }
    $first = @(Invoke-Writer $accounts[0] $old $new)
    $second = @(Invoke-Writer $accounts[1] $new $old)
    $a = $first[-1]; $b = $second[-1]
    if ($a.sid -eq $b.sid -or $a.pid -eq $b.pid) { throw 'R10_NOT_DISTINCT' }
    Write-Output 'R10_DISTINCT_PRINCIPAL_PROCESS_FIXTURE_PASS'
} finally {
    foreach ($name in $created) { Remove-LocalUser -Name $name -ErrorAction Stop }
    if ($createdRoot -and (Test-Path -LiteralPath $root)) { Remove-Item -LiteralPath $root -Recurse -Force }
}
