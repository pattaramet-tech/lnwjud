# Disposable hosted CI fixture ONLY. Never run on an installed user host.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:LNWJUD_R10_RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GITHUB_REF -ne 'refs/heads/test/fix09-r19-call-fence-recovery' -or
    $env:GITHUB_RUN_ID -notmatch '^\d+$') { throw 'R10_DISPOSABLE_RUNNER_REQUIRED' }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'R10_ADMIN_REQUIRED' }
$service = Get-CimInstance Win32_Service -Filter "Name='LnwjudContainment'"
$expectedImage = Join-Path $env:ProgramFiles ('lnwjud-ci-' + $env:GITHUB_RUN_ID + '\resources\native-containment\lnwjud-containment.exe')
if ($null -eq $service -or $service.State -ne 'Running' -or $service.PathName -notlike "*$expectedImage*") { throw 'R14_MATCHING_DISPOSABLE_SERVICE_REQUIRED' }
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
# Authority is the actual elevated runner owner, not an MCP/client field.
function Assert-FixtureOwner([string]$authorityPath) {
    $actual = [Security.Principal.WindowsIdentity]::GetCurrent()
    $actualPrincipal = [Security.Principal.WindowsPrincipal]::new($actual)
    $acl = Get-Acl -LiteralPath $authorityPath
    if ($actual.User.Value -ne $owner.Value -or -not $actualPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $actual.User.Value -or -not $acl.AreAccessRulesProtected) { throw 'R16_OWNER_AUTHORITY_REFUSED' }
}
function Publish-OwnerRecord([string]$directory,[string]$name,$record) {
    Assert-FixtureOwner $directory
    if ($name -notin @('plan.json','approval.json')) { throw 'R16_RECORD_NAME_INVALID' }
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($record | ConvertTo-Json -Compress -Depth 5))
    $file = [IO.File]::Open((Join-Path $directory $name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $file.Write($bytes,0,$bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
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
    $start.Arguments = ('"{0}" "{1}" "{2}" "{3}" "{4}" "owner-probe"' -f $root,$own,$other,$account.Sid.Value,$control)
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
    $expectedDenied=if($control -eq $oldControl){11}else{10}
    if ($result.sid -ne $account.Sid.Value -or $result.pid -ne $proc.Id -or $result.admin -ne $false -or $result.denied -ne $expectedDenied) { throw 'R11_RESULT_MISMATCH' }
    Write-Host ('PASS exact child identity and '+$expectedDenied+' denied mutations')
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
    $authorityPath = Join-Path $root 'owner-authority'
    New-Item -ItemType Directory -Path $authorityPath | Out-Null
    Set-FixtureAcl $authorityPath @(
        @{Sid=$accounts[0].Sid;Rights='ReadAndExecute';Inherit=$inherit},
        @{Sid=$accounts[1].Sid;Rights='ReadAndExecute';Inherit=$inherit}
    )
    $authorityAcl = Get-Acl -LiteralPath $authorityPath
    $authorityAcl.SetOwner($owner)
    [IO.DirectoryInfo]::new($authorityPath).SetAccessControl($authorityAcl)
    Assert-FixtureOwner $authorityPath
    $newState = Join-Path $root 'native-writer-state'
    New-Item -ItemType Directory -Path $newState | Out-Null
    Set-FixtureAcl $newState @(@{Sid=$accounts[1].Sid;Rights='Modify';Inherit=$inherit})
    $executionNonce = [guid]::NewGuid().ToString('N')
    $plan = @{kind='r16-owner-plan';ownerSid=$owner.Value;oldSid=$accounts[0].Sid.Value;newSid=$accounts[1].Sid.Value;
        runId=$env:GITHUB_RUN_ID;nonce=$executionNonce;historicalSha256=$recordBefore.ToLowerInvariant();
        destination='new';state='native-writer-state';historicalTermination='unknown'}
    Publish-OwnerRecord $authorityPath 'plan.json' $plan
    $planBefore = Snapshot $authorityPath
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
        $expectedDenied=if($entry.Control -eq $oldControl){11}else{10}
        if ($result.sid -ne $entry.Account.Sid.Value -or $result.pid -ne $entry.Proc.Id -or $result.admin -ne $false -or $result.denied -ne $expectedDenied) { throw 'R12_OBSERVATION_MISMATCH' }
    }
    $state = Join-Path $root 'integration-state'
    New-Item -ItemType Directory -Path $state | Out-Null
    Set-FixtureAcl $state @()
    $bundleSource = Join-Path $PSScriptRoot 'out\call-fence-recovery-fixture.mjs'
    if (-not (Test-Path -LiteralPath $bundleSource -PathType Leaf)) { throw 'R14_BUNDLE_MISSING' }
    $bundle = Join-Path $root 'call-fence-recovery-fixture.mjs'
    Copy-Item -LiteralPath $bundleSource -Destination $bundle
    $node = (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
    $nodeFixture = Join-Path $root 'node.exe'
    Copy-Item -LiteralPath $node -Destination $nodeFixture
    & $nodeFixture $bundle seed $root $owner.Value $env:GITHUB_RUN_ID $executionNonce
    if ($LASTEXITCODE -ne 0) { throw 'R14_OLD_SEED_FAILED' }
    if ((Snapshot $authorityPath) -cne $planBefore) { throw 'R16_OWNER_PLAN_CHANGED' }
    if (@(Get-ChildItem -LiteralPath $newState -Force).Count -ne 0) { throw 'R16_DESTINATION_NOT_FRESH' }
    $witness=Get-Content -LiteralPath (Join-Path $state 'old-witness.json') -Raw | ConvertFrom-Json
    if ($witness.markerSha -notmatch '^[a-f0-9]{64}$' -or $witness.recordSha -ne $recordBefore.ToLowerInvariant()) { throw 'R16_HISTORICAL_WITNESS_INVALID' }
    $approval=@{kind='r16-owner-approval';ownerSid=$owner.Value;newSid=$accounts[1].Sid.Value;runId=$env:GITHUB_RUN_ID;
        nonce=$executionNonce;planSha256=(Get-FileHash -LiteralPath (Join-Path $authorityPath 'plan.json') -Algorithm SHA256).Hash.ToLowerInvariant();
        historicalMarkerSha256=$witness.markerSha;historicalTermination='unknown'}
    Publish-OwnerRecord $authorityPath 'approval.json' $approval
    $approvalBefore=Snapshot $authorityPath
    Write-Host 'R16_PROTECTED_OWNER_APPROVAL_PUBLISHED'
    $stateAcl=Get-Acl -LiteralPath $state
    $stateAcl.SetOwner($owner)
    [IO.DirectoryInfo]::new($state).SetAccessControl($stateAcl)
    Assert-FixtureOwner $state
    $transactionScript=Join-Path $PSScriptRoot 'call-fence-transaction-hosted.mjs'
    function Invoke-OwnerTransaction([string]$mode) {
        Assert-FixtureOwner $authorityPath
        Assert-FixtureOwner $state
        & $nodeFixture $transactionScript $mode $root
        if ($LASTEXITCODE -ne 0) { throw ('R17_TRANSACTION_'+$mode.ToUpperInvariant()+'_FAILED') }
    }
    Invoke-OwnerTransaction 'init'
    # Commit the one-shot claim BEFORE dispatch. A restart must not
    # treat a claimed transaction as permission to launch again.
    Invoke-OwnerTransaction 'claim'
    Invoke-OwnerTransaction 'replay-check'

    # The exact native service client runs as the new principal, not as the
    # supervisor. Native service authentication supplies the launch token.
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $nodeFixture
    $start.Arguments = ('"{0}" execute "{1}" "{2}" "{3}" "{4}"' -f $bundle,$root,$accounts[1].Sid.Value,$env:GITHUB_RUN_ID,$executionNonce)
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.UserName = $accounts[1].Name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $accounts[1].Password
    $start.LoadUserProfile = $false
    # Explicitly provide only required fixture/system variables; do not
    # inherit the runner's profile, credentials, or writable temp directory.
    $privateTemp = Join-Path $newState 'temp'
    New-Item -ItemType Directory -Path $privateTemp | Out-Null
    $start.EnvironmentVariables.Clear()
    foreach ($key in @('SystemRoot','windir','ProgramData','ProgramFiles','ProgramFiles(x86)','SystemDrive','ComSpec','DOTNET_ROOT')) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($value) { $start.EnvironmentVariables[$key] = $value }
    }
    $start.EnvironmentVariables['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot;$env:ProgramFiles\dotnet"
    $start.EnvironmentVariables['TEMP'] = $privateTemp
    $start.EnvironmentVariables['TMP'] = $privateTemp
    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo = $start
    if (-not $proc.Start()) { $proc.Dispose(); throw 'R14_NATIVE_CLIENT_START_FAILED' }
    $processes.Add($proc)
    $handle = $proc.SafeHandle
    if ($handle.IsInvalid -or $handle.IsClosed) { throw 'R14_NATIVE_CLIENT_HANDLE_INVALID' }
    $witnessPath=Join-Path $newState 'interrupted-witness.json'
    $clock.Restart()
    while (-not (Test-Path -LiteralPath $witnessPath -PathType Leaf)) {
        if ($proc.HasExited) { throw ('R18_CLIENT_EXIT_BEFORE_INTERRUPTION_'+$proc.ExitCode) }
        if ($clock.Elapsed.TotalSeconds -ge 15) { throw 'R18_INTERRUPTION_WITNESS_TIMEOUT' }
        Start-Sleep -Milliseconds 25
    }
    $w=Get-Content -LiteralPath $witnessPath -Raw | ConvertFrom-Json
    if ($w.clientPid -ne $proc.Id -or $w.sid -ne $accounts[1].Sid.Value -or $w.nonce -ne $executionNonce -or
        $w.childPid -eq $proc.Id -or $w.childPid -eq $a.Id -or $w.childPid -eq $b.Id -or $w.markerSha -notmatch '^[a-f0-9]{64}$' -or
        $w.markerName -notmatch '^[a-zA-Z0-9_.-]+$') { throw 'R18_INTERRUPTION_WITNESS_INVALID' }
    $ready=Get-Content -LiteralPath (Join-Path $newControl ('native-ready-'+$executionNonce+'.json')) -Raw | ConvertFrom-Json
    if ($ready.pid -ne $w.childPid -or $ready.sid -ne $w.sid -or $ready.nonce -ne $w.nonce -or $ready.admin -ne $false) { throw 'R18_READY_MISMATCH' }
    $marker=Join-Path (Join-Path $newState 'tasks\.index\v1\active') $w.markerName
    if ((Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash.ToLowerInvariant() -ne $w.markerSha -or $proc.HasExited) { throw 'R18_MARKER_OR_CLIENT_CHANGED' }
    if (Test-Path -LiteralPath (Join-Path $newState ('native-release-'+$executionNonce))) { throw 'R18_UNEXPECTED_GATE' }
    $interruptedPid=$proc.Id
    $journalBefore=(Get-FileHash -LiteralPath (Join-Path $state 'takeover.sqlite') -Algorithm SHA256).Hash
    $witnessBefore=(Get-FileHash -LiteralPath $witnessPath -Algorithm SHA256).Hash
    # Stop ONLY the exact fixture runtime client, not the native child or service.
    $proc.Kill()
    if (-not $proc.WaitForExit(10000)) { throw 'R18_CLIENT_EXIT_UNVERIFIED' }
    Write-Host 'R18_EXACT_RUNTIME_CLIENT_INTERRUPTED'
    Invoke-OwnerTransaction 'replay-check'
    if ((Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash.ToLowerInvariant() -ne $w.markerSha) { throw 'R18_MARKER_CHANGED_AFTER_INTERRUPTION' }
    $start.Arguments = ('"{0}" recover "{1}" "{2}" "{3}" "{4}"' -f $bundle,$root,$accounts[1].Sid.Value,$env:GITHUB_RUN_ID,$executionNonce)
    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo = $start
    if (-not $proc.Start()) { $proc.Dispose(); throw 'R18_RECOVERY_CLIENT_START_FAILED' }
    $processes.Add($proc)
    $handle=$proc.SafeHandle
    if ($handle.IsInvalid -or $handle.IsClosed -or $proc.Id -eq $interruptedPid) { throw 'R18_RECOVERY_CLIENT_HANDLE_INVALID' }
    $finished=$proc.WaitForExit(100000)
    $trace = Join-Path $newState 'native-client-trace.jsonl'
    if (Test-Path -LiteralPath $trace -PathType Leaf) {
        if ((Get-Item -LiteralPath $trace).Length -gt 16384) { throw 'R14_TRACE_TOO_LARGE' }
        foreach ($line in (Get-Content -LiteralPath $trace)) {
            $entry = $line | ConvertFrom-Json
            if ($entry.phase -notmatch '^[a-z-]{1,64}$' -or $entry.event -notin @('enter','failure','observation')) { throw 'R14_TRACE_INVALID' }
            $detail = if ($entry.event -in @('failure','observation')) { $entry.code } else { '' }
            if ($detail -and $detail -notmatch '^[A-Z0-9_:]{1,256}$') { throw 'R14_TRACE_CODE_INVALID' }
            Write-Host ("R14_CLIENT_TRACE " + $entry.phase + " " + $entry.event + " " + $detail)
        }
    } else { Write-Host 'R14_CLIENT_TRACE_MISSING' }
    if (-not $finished) { throw 'R14_NATIVE_CLIENT_TIMEOUT' }
    if ($proc.ExitCode -ne 0) {
        $failure = Join-Path $newControl 'failure.json'
        if (Test-Path -LiteralPath $failure -PathType Leaf) {
            if ((Get-Item -LiteralPath $failure).Length -gt 2048) { throw 'R14_CHILD_FAILURE_RECORD_TOO_LARGE' }
            $details = Get-Content -LiteralPath $failure -Raw | ConvertFrom-Json
            if ($details.phase -match '^[a-z-]{1,64}$' -and $details.error -match '^[A-Za-z0-9_]{1,64}$') {
                Write-Host ("R14_CHILD_FAILURE " + $details.phase + " " + $details.error + " HRESULT=" + [int]$details.hresult)
            }
        }
        throw "R14_NATIVE_CLIENT_EXIT_$($proc.ExitCode)"
    }
    $verified = Get-Content -LiteralPath (Join-Path $newState 'recovery-result.json') -Raw | ConvertFrom-Json
    if ($verified.fixture -ne $true -or $verified.sid -ne $accounts[1].Sid.Value -or $verified.nonce -ne $executionNonce -or
        $verified.nativeState -ne 'terminal_verified' -or $verified.activeProcesses -ne 0 -or $verified.exitCode -ne 0 -or
        $verified.childPid -ne $w.childPid -or $verified.clientPid -ne $proc.Id -or $verified.originalClientPid -ne $interruptedPid -or
        $verified.reservations -ne 0 -or $verified.activeCalls -ne 0 -or $verified.leaseState -ne 'unleased' -or $verified.previousGeneration -ne $w.leaseGeneration -or $verified.generation -ne ($w.leaseGeneration+1) -or $verified.historicalTermination -ne 'unknown' -or
        $verified.binding.attemptId -ne $w.binding.attemptId -or $verified.binding.requestDigest -ne $w.binding.requestDigest) { throw 'R18_RECOVERY_RESULT_MISMATCH' }
    if ((Get-FileHash -LiteralPath $witnessPath -Algorithm SHA256).Hash -ne $witnessBefore) { throw 'R18_WITNESS_CHANGED' }
    if ((Get-FileHash -LiteralPath (Join-Path $state 'takeover.sqlite') -Algorithm SHA256).Hash -ne $journalBefore) { throw 'R18_JOURNAL_CHANGED' }
    if (Test-Path -LiteralPath $marker) { throw 'R18_MARKER_STILL_PRESENT' }
    & $nodeFixture $bundle verify $root $owner.Value $env:GITHUB_RUN_ID $executionNonce
    if ($LASTEXITCODE -ne 0) { throw 'R14_OLD_VERIFY_FAILED' }
    $written = Join-Path $new 'managed-authorized-write.txt'
    if ([IO.File]::ReadAllText($written) -cne $executionNonce) { throw 'R14_AUTHORIZED_WRITE_MISSING' }
    if ((Snapshot $old) -cne $oldBefore -or (Snapshot $new $written) -cne $newBefore) { throw 'R14_UNEXPECTED_WORKSPACE_CHANGE' }
    if ((Get-FileHash -LiteralPath $historical -Algorithm SHA256).Hash -ne $recordBefore -or (Get-Acl -LiteralPath $historical).Sddl -cne $recordAcl) { throw 'R14_HISTORICAL_RECORD_CHANGED' }
    if ((Snapshot $authorityPath) -cne $approvalBefore) { throw 'R16_OWNER_APPROVAL_CHANGED' }
    if (Test-Path -LiteralPath (Join-Path $newState 'unauthorized.txt')) { throw 'R16_OLD_WRITER_STATE_MUTATION' }
    if ($a.HasExited -or $b.HasExited) { throw 'R14_PROBE_EXIT_DURING_NATIVE_WRITE' }
    Write-Host 'R16_PROTECTED_OWNER_RECORDS_UNCHANGED'
    Write-Host 'PASS native service terminal proof and distinct-principal write; historical hold unchanged'
    [IO.File]::WriteAllText((Join-Path $root 'release-exit'),'release')
    Complete-Writer $a $accounts[0] $oldControl
    Complete-Writer $b $accounts[1] $newControl
    Write-Host 'PASS both workspace snapshots and synthetic historical record unchanged'
    # Close only after the exact client exits and all recovery, owner and historical checks pass.
    if ((Get-FileHash -LiteralPath (Join-Path $state 'takeover.sqlite') -Algorithm SHA256).Hash -ne $journalBefore) { throw 'R18_JOURNAL_CHANGED' }
    Invoke-OwnerTransaction 'complete'
    Invoke-OwnerTransaction 'replay-check'
    Invoke-OwnerTransaction 'inspect'
    Write-Output 'R19_CALL_FENCE_RECOVERY_FIXTURE_PASS'
} finally {
    # Only processes launched by this disposable fixture are affected.
    foreach ($proc in $processes) {
        if (-not $proc.HasExited) { $proc.Kill(); if (-not $proc.WaitForExit(10000)) { throw 'R11_FIXTURE_TERMINATION_UNVERIFIED' } }
        $proc.Dispose()
    }
    foreach ($name in $created) { Remove-LocalUser -Name $name -ErrorAction Stop }
    if ($createdRoot -and (Test-Path -LiteralPath $root)) { Remove-Item -LiteralPath $root -Recurse -Force }
}
