# Disposable hosted CI fixture ONLY. Never run on an installed user host.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:LNWJUD_R10_RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GITHUB_REF -ne 'refs/heads/test/fix09-r13-managed-writer' -or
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
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()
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
function Snapshot([string]$path, [string]$exclude = '') {
    $items = @(Get-ChildItem -LiteralPath $path -Recurse -Force | Sort-Object FullName)
    $lines = @((Get-Acl -LiteralPath $path).Sddl)
    foreach ($item in $items) {
        if ($exclude -and $item.FullName -eq $exclude) { continue }
        $hash = if ($item.PSIsContainer) { 'dir' } else { (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash }
        $lines += ($item.FullName.Substring($path.Length) + '|' + $hash + '|' + (Get-Acl -LiteralPath $item.FullName).Sddl)
    }
    return ($lines -join "`n")
}
function Start-Writer($account, [string]$own, [string]$other, [string]$control) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $root 'child\PrincipalWriter.exe'
    $start.Arguments = ('"{0}" "{1}" "{2}" "{3}" "{4}"' -f $root,$own,$other,$account.Sid.Value,$control)
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.UserName = $account.Name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $account.Password
    $start.LoadUserProfile = $false
    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo = $start
    if (-not $proc.Start()) { $proc.Dispose(); throw 'R11_CHILD_START_FAILED' }
    $processes.Add($proc)
    $handle = $proc.SafeHandle
    if ($handle.IsInvalid -or $handle.IsClosed) { throw 'R11_CHILD_HANDLE_INVALID' }
    return $proc
}
function Assert-Ready($proc,$account,[string]$control) {
    if ($proc.HasExited) { throw "R11_CHILD_EXIT_BEFORE_BARRIER_$($proc.ExitCode)" }
    $ready = Get-Content -LiteralPath (Join-Path $control 'ready.json') -Raw | ConvertFrom-Json
    if ($ready.pid -ne $proc.Id -or $ready.sid -ne $account.Sid.Value) { throw 'R11_READY_IDENTITY_MISMATCH' }
}
function Complete-Writer($proc,$account,[string]$control) {
    if (-not $proc.WaitForExit(90000)) { throw 'R11_CHILD_TIMEOUT' }
    $code = $proc.ExitCode
    if ($null -eq $code -or $code -ne 0) {
        $failure = Join-Path $control 'failure.json'
        if (Test-Path -LiteralPath $failure -PathType Leaf) { Write-Host ('Child fixture diagnostic: ' + (Get-Content -LiteralPath $failure -Raw)) }
        throw "R11_CHILD_EXIT_$code"
    }
    $result = Get-Content -LiteralPath (Join-Path $control 'result.json') -Raw | ConvertFrom-Json
    if ($result.sid -ne $account.Sid.Value -or $result.pid -ne $proc.Id -or $result.admin -ne $false -or $result.denied -ne 6) { throw 'R11_RESULT_MISMATCH' }
    Write-Host 'PASS exact child identity and six denied mutations'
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
    $oldControl = Join-Path $root 'control-old'
    $newControl = Join-Path $root 'control-new'
    foreach ($pair in @(@{Path=$oldControl;Account=$accounts[0]},@{Path=$newControl;Account=$accounts[1]})) {
        New-Item -ItemType Directory -Path $pair.Path | Out-Null
        Set-FixtureAcl $pair.Path @(@{Sid=$pair.Account.Sid;Rights='Modify';Inherit=$inherit})
    }
    $historical = Join-Path $root 'historical-fixture.json'
    [IO.File]::WriteAllText($historical,'{"reservationHeld":true,"terminalProof":"not_observed","fixture":true}')
    $recordBefore = (Get-FileHash -LiteralPath $historical -Algorithm SHA256).Hash
    $recordAcl = (Get-Acl -LiteralPath $historical).Sddl
    $a = Start-Writer $accounts[0] $old $new $oldControl
    $b = Start-Writer $accounts[1] $new $old $newControl
    if ($a.Id -eq $b.Id) { throw 'R11_PID_COLLISION' }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not ((Test-Path -LiteralPath (Join-Path $oldControl 'ready.json')) -and (Test-Path -LiteralPath (Join-Path $newControl 'ready.json')))) {
        if ($a.HasExited -or $b.HasExited) { throw 'R11_CHILD_EXIT_BEFORE_READY' }
        if ($clock.Elapsed.TotalSeconds -ge 45) { throw 'R11_READY_TIMEOUT' }
        Start-Sleep -Milliseconds 50
    }
    Assert-Ready $a $accounts[0] $oldControl
    Assert-Ready $b $accounts[1] $newControl
    foreach ($tree in @($old,$new)) {
        if ([IO.File]::ReadAllText((Join-Path $tree 'existing.txt')) -ne 'own-write') { throw 'R11_OWN_WRITE_MISSING' }
    }
    $oldBefore = Snapshot $old
    $newBefore = Snapshot $new
    if ($a.HasExited -or $b.HasExited) { throw 'R11_CHILD_EXIT_BEFORE_RELEASE' }
    Write-Host 'PASS distinct live children reached common barrier'
    [IO.File]::WriteAllText((Join-Path $root 'release-cross-checks'),'release')
    $clock.Restart()
    while (-not ((Test-Path -LiteralPath (Join-Path $oldControl 'result.json')) -and (Test-Path -LiteralPath (Join-Path $newControl 'result.json')))) {
        if ($a.HasExited -or $b.HasExited) { throw 'R11_CHILD_EXIT_BEFORE_RESULTS' }
        if ($clock.Elapsed.TotalSeconds -ge 45) { throw 'R11_RESULT_TIMEOUT' }
        Start-Sleep -Milliseconds 50
    }
    if ($a.HasExited -or $b.HasExited) { throw 'R11_CHILD_EXIT_BEFORE_SNAPSHOT' }
    if ((Snapshot $old) -cne $oldBefore -or (Snapshot $new) -cne $newBefore) { throw 'R11_WORKSPACE_CHANGED' }
    if ((Get-FileHash -LiteralPath $historical -Algorithm SHA256).Hash -ne $recordBefore -or (Get-Acl -LiteralPath $historical).Sddl -cne $recordAcl) { throw 'R11_HISTORICAL_RECORD_CHANGED' }
    if ($a.HasExited -or $b.HasExited) { throw 'R11_CHILD_EXIT_BEFORE_ACK' }
    Write-Host 'PASS both exact children remained live across all cross-checks'
    # Both exact credentialed fixture processes are still waiting at exit.
    foreach ($entry in @(@{Proc=$a;Account=$accounts[0];Control=$oldControl},@{Proc=$b;Account=$accounts[1];Control=$newControl})) {
        $result = Get-Content -LiteralPath (Join-Path $entry.Control 'result.json') -Raw | ConvertFrom-Json
        if ($result.sid -ne $entry.Account.Sid.Value -or $result.pid -ne $entry.Proc.Id -or $result.admin -ne $false -or $result.denied -ne 6) { throw 'R12_OBSERVATION_MISMATCH' }
    }
    $state = Join-Path $root 'integration-state'
    New-Item -ItemType Directory -Path $state | Out-Null
    Set-FixtureAcl $state @()
    $observation = @{
        kind='r12-hosted-fixture-observation'; ownerSid=$owner.Value
        oldSid=$accounts[0].Sid.Value; newSid=$accounts[1].Sid.Value
        oldPid=$a.Id; newPid=$b.Id; oldDenied=6; newDenied=6
        historicalSha256=$recordBefore.ToLowerInvariant()
    } | ConvertTo-Json -Compress
    [IO.File]::WriteAllText((Join-Path $state 'observation.json'),$observation,[Text.UTF8Encoding]::new($false))
    $env:LNWJUD_R12_FIXTURE_ROOT=$root
    try {
        $node = (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
        $vitest = Join-Path (Get-Location) 'node_modules\vitest\vitest.mjs'
        if (-not (Test-Path -LiteralPath $vitest -PathType Leaf)) { throw 'R13_VITEST_MISSING' }
        $testProc = [Diagnostics.Process]::new()
        $testProc.StartInfo.FileName = $node
        $testProc.StartInfo.Arguments = ('"{0}" run packages/capabilities/src/owner-takeover-managed-fixture.test.ts --fileParallelism=false' -f $vitest)
        $testProc.StartInfo.WorkingDirectory = (Get-Location).Path
        $testProc.StartInfo.UseShellExecute = $false
        if (-not $testProc.Start()) { $testProc.Dispose(); throw 'R13_TEST_START_FAILED' }
        $processes.Add($testProc)
        $testHandle = $testProc.SafeHandle
        if ($testHandle.IsInvalid -or $testHandle.IsClosed) { throw 'R13_TEST_HANDLE_INVALID' }
        $requestPath = Join-Path $state 'managed-request.json'
        $clock.Restart()
        while (-not (Test-Path -LiteralPath $requestPath -PathType Leaf)) {
            if ($testProc.HasExited -or $a.HasExited -or $b.HasExited) { throw 'R13_PRE_REQUEST_EXIT' }
            if ($clock.Elapsed.TotalSeconds -ge 20) { throw 'R13_REQUEST_TIMEOUT' }
            Start-Sleep -Milliseconds 50
        }
        $request = Get-Content -LiteralPath $requestPath -Raw | ConvertFrom-Json
        if ($request.nonce -notmatch '^[a-f0-9]{32}$' -or $request.reservationId -notmatch '^managed-writer-[a-f0-9-]{36}$' -or $request.generation -lt 1 -or $request.newSid -ne $accounts[1].Sid.Value) { throw 'R13_REQUEST_INVALID' }
        if (Test-Path -LiteralPath (Join-Path $new 'managed-authorized-write.txt')) { throw 'R13_PREEXISTING_OUTPUT' }
        # Launch only the fixed fixture program after protected admission request.
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = Join-Path $root 'child\PrincipalWriter.exe'
        $start.Arguments = ('"{0}" "{1}" "{2}" "{3}" "{4}" "{5}"' -f $root,$new,$old,$accounts[1].Sid.Value,$newControl,$request.nonce)
        $start.WorkingDirectory = $root
        $start.UseShellExecute = $false
        $start.UserName = $accounts[1].Name
        $start.Domain = $env:COMPUTERNAME
        $start.Password = $accounts[1].Password
        $start.LoadUserProfile = $false
        $writer = [Diagnostics.Process]::new()
        $writer.StartInfo = $start
        if (-not $writer.Start()) { $writer.Dispose(); throw 'R13_WRITER_START_FAILED' }
        $processes.Add($writer)
        $handle = $writer.SafeHandle
        if ($handle.IsInvalid -or $handle.IsClosed) { throw 'R13_WRITER_HANDLE_INVALID' }
        if ($writer.Id -eq $a.Id -or $writer.Id -eq $b.Id) { throw 'R13_PID_COLLISION' }
        if (-not $writer.WaitForExit(15000)) { throw 'R13_WRITER_TIMEOUT' }
        if ($writer.ExitCode -ne 0) { throw "R13_WRITER_EXIT_$($writer.ExitCode)" }
        $result = Get-Content -LiteralPath (Join-Path $newControl 'managed-result.json') -Raw | ConvertFrom-Json
        if ($result.sid -ne $accounts[1].Sid.Value -or $result.pid -ne $writer.Id -or $result.nonce -ne $request.nonce -or $result.denied -ne 3) { throw 'R13_WRITER_RESULT_MISMATCH' }
        if ($a.HasExited -or $b.HasExited) { throw 'R13_PROBE_EXIT_DURING_WRITE' }
        if ([IO.File]::ReadAllText((Join-Path $new 'managed-authorized-write.txt')) -cne $request.nonce) { throw 'R13_WRITER_OUTPUT_MISMATCH' }
        # Local fixture supervisor report, not a native containment receipt.
        $exitRecord = @{
            nonce=$request.nonce;reservationId=$request.reservationId;sid=$result.sid
            pid=$writer.Id;exitCode=$writer.ExitCode;denied=$result.denied
        } | ConvertTo-Json -Compress
        $exitPath = Join-Path $state 'managed-exit.json'
        [IO.File]::WriteAllText($exitPath+'.tmp',$exitRecord,[Text.UTF8Encoding]::new($false))
        [IO.File]::Move($exitPath+'.tmp',$exitPath)
        if (-not $testProc.WaitForExit(15000) -or $testProc.ExitCode -ne 0) { throw 'R13_INTEGRATION_TEST_FAILED' }
        Write-Host 'PASS exact non-admin writer process launched after admission and verified exited before release'
    } finally { Remove-Item Env:LNWJUD_R12_FIXTURE_ROOT -ErrorAction SilentlyContinue }
    if ($a.HasExited -or $b.HasExited) { throw 'R12_CHILD_EXIT_DURING_INTEGRATION' }
    $verified = Get-Content -LiteralPath (Join-Path $state 'integration-result.json') -Raw | ConvertFrom-Json
    if ($verified.fixture -ne $true -or $verified.oldHeld -ne $true -or $verified.historicalTermination -ne 'unknown' -or $verified.newWrite -ne 'verified') { throw 'R12_INTEGRATION_RESULT_MISSING' }
    $written = Join-Path $new 'managed-authorized-write.txt'
    if ([IO.File]::ReadAllText($written) -cne $request.nonce) { throw 'R12_AUTHORIZED_WRITE_MISSING' }
    if ((Snapshot $old) -cne $oldBefore -or (Snapshot $new $written) -cne $newBefore) { throw 'R12_UNEXPECTED_WORKSPACE_CHANGE' }
    if ((Get-FileHash -LiteralPath $historical -Algorithm SHA256).Hash -ne $recordBefore -or (Get-Acl -LiteralPath $historical).Sddl -cne $recordAcl) { throw 'R12_HISTORICAL_RECORD_CHANGED' }
    Write-Host 'PASS independent writer write while both isolated fixture children remain live'
    [IO.File]::WriteAllText((Join-Path $root 'release-exit'),'release')
    Complete-Writer $a $accounts[0] $oldControl
    Complete-Writer $b $accounts[1] $newControl
    Write-Host 'PASS both workspace snapshots and synthetic historical record unchanged'
    Write-Output 'R13_MANAGED_WRITER_FIXTURE_PASS'
} finally {
    # Only processes launched by this disposable fixture are affected.
    foreach ($proc in $processes) {
        if (-not $proc.HasExited) { $proc.Kill(); if (-not $proc.WaitForExit(10000)) { throw 'R11_FIXTURE_TERMINATION_UNVERIFIED' } }
        $proc.Dispose()
    }
    foreach ($name in $created) { Remove-LocalUser -Name $name -ErrorAction Stop }
    if ($createdRoot -and (Test-Path -LiteralPath $root)) { Remove-Item -LiteralPath $root -Recurse -Force }
}
