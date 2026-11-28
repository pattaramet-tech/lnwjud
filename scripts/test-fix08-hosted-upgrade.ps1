$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -ne 'pattaramet-tech/lnwjud' -or
    $env:GITHUB_REF -ne 'refs/heads/test/fix08-r24-qualification') { throw 'HOSTED_RUNNER_ONLY' }
$old = Join-Path $env:RUNNER_TEMP 'fix07-package/lnwjud-Setup-5.9.6.exe'
$new = Join-Path $env:RUNNER_TEMP 'fix08-package/lnwjud-Setup-5.9.6.exe'
$oldHash = '98cfb7579ab43da72beb31681f2ae9d919d0965d819f07eed078d05ed6d8dac5'
$newHash = 'd57ee7ed13c64fada15182cf960b92c4a1fe2cee0c3c0c025a488f52dcf28cac'
$oldHelperHash = 'c0896bdb3f24b44c6ea06fe62455c9e144372d4b00d9e5303c3b269e6ce56b4d'
$install = Join-Path $env:ProgramFiles 'lnwjud'
$helper = Join-Path $install 'resources/native-containment/lnwjud-containment.exe'
$store = Join-Path $env:ProgramData 'lnwjud-containment'
$ledger = Join-Path $store 'attempts.json'
$root = Join-Path $env:RUNNER_TEMP 'fix08-real-legacy-import'
$driver = Join-Path $PSScriptRoot '../native/windows-containment-helper/tests/bin/Release/net8.0/win-x64/ContainmentNativeTests.exe'
$rollbackScript = Join-Path $PSScriptRoot 'controlled-fix07-rollback.ps1'
function Hash([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
function AssertHash([string]$p,[string]$expected) { if ((Hash $p) -cne $expected) { throw "HASH_MISMATCH $p" } }
function InstallPackage([string]$package) {
    $p = Start-Process -FilePath $package -ArgumentList @('/S','/allusers') -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit(180000)) { throw 'INSTALLER_TIMEOUT_PRESERVE_RUNNER_STATE' }
    if ($p.ExitCode -ne 0) { throw "INSTALLER_EXIT_$($p.ExitCode)" }
    $svc = Get-CimInstance Win32_Service -Filter "Name='LnwjudContainment'"
    if ($null -eq $svc -or $svc.State -ne 'Running' -or $svc.StartName -ne 'LocalSystem') { throw 'SERVICE_POSTSTATE_INVALID' }
    if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw 'HELPER_MISSING' }
}
function Probe([string]$action) {
    & $driver hosted-upgrade-fixture $action $helper $root
    if ($LASTEXITCODE -ne 0) { throw "HOSTED_PROBE_FAILED_$action" }
}
function AssertPreserved([string]$ledgerHash,[string]$txHash,[string]$tx,[string]$sentinelHash,[string]$sentinel) {
    AssertHash $ledger $ledgerHash
    AssertHash $tx $txHash
    AssertHash $sentinel $sentinelHash
}
AssertHash $old $oldHash
AssertHash $new $newHash
$oldProv = Get-Content -Raw -LiteralPath (Join-Path (Split-Path $old) 'PROVENANCE.json') | ConvertFrom-Json
$newProv = Get-Content -Raw -LiteralPath (Join-Path (Split-Path $new) 'PROVENANCE.json') | ConvertFrom-Json
if ($oldProv.source.commit -ne 'a5f471b90f9b7d0cfcf81a6139eb7371f37381f7' -or
    $newProv.source.commit -ne 'c99f457c78be28a1007497593ab9869db5a58ac4') { throw 'ARTIFACT_SOURCE_MISMATCH' }
if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $store) -or (Test-Path -LiteralPath $root) -or
    $null -ne (Get-CimInstance Win32_Service -Filter "Name='LnwjudContainment'")) { throw 'RUNNER_NOT_PRISTINE' }
InstallPackage $old
AssertHash $helper $oldHelperHash
Probe 'create'
$state = Get-Content -Raw -LiteralPath (Join-Path $root 'state.json') | ConvertFrom-Json
$txs = @(Get-ChildItem -LiteralPath (Join-Path $store 'imports') -Filter '*.json' -File)
if ($txs.Count -ne 1) { throw 'EXPECTED_ONE_IMPORT_TRANSACTION' }
$tx = $txs[0].FullName
$heldLedgerHash = Hash $ledger
$txHash = Hash $tx
$stage = $state.arguments.stagePath
$dest = Join-Path $state.arguments.workspaceRoot 'repo'
$stageId = (fsutil.exe file queryfileid $stage | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw 'STAGE_FILEID_UNVERIFIED' }
$destId = (fsutil.exe file queryfileid $dest | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $stageId -eq $destId) { throw 'DEST_FILEID_UNVERIFIED' }
# Only a benign sentinel in the disposable runner profile, not a fabricated native receipt.
$profileDir = Join-Path $env:APPDATA 'lnwjud'
New-Item -ItemType Directory -Path $profileDir -Force | Out-Null
$sentinel = Join-Path $profileDir 'fix08-hosted-qualification-sentinel.txt'
[IO.File]::WriteAllText($sentinel,'preserve-disposable-profile')
$sentinelHash = Hash $sentinel
Write-Output 'HOSTED_FIX07_REAL_HOLD_AND_PACKAGE_VERIFIED'
InstallPackage $new
$newHelperHash = Hash $helper
$manifest = Get-Content -Raw -LiteralPath (Join-Path (Split-Path $helper) 'manifest.json') | ConvertFrom-Json
if ($newHelperHash -eq $oldHelperHash -or $manifest.sha256 -cne $newHelperHash) { throw 'CANDIDATE_HELPER_NOT_INSTALLED' }
AssertPreserved $heldLedgerHash $txHash $tx $sentinelHash $sentinel
Probe 'held'
Write-Output "HOSTED_UPGRADE_RETAINED_LEDGER_SHA256=$heldLedgerHash"
$denied = $false
try {
    & $rollbackScript -RollbackSetup $old -ExpectedCurrentHelperSha256 $newHelperHash -Confirm:$false
} catch {
    if ($_.Exception.Message -notmatch '^ROLLBACK_PREFLIGHT_REFUSED_') { throw }
    $denied = $true
    Write-Output "HOSTED_ROLLBACK_REFUSAL=$($_.Exception.Message)"
}
if (-not $denied) { throw 'UNRESOLVED_ROLLBACK_NOT_REFUSED' }
AssertHash $helper $newHelperHash
AssertPreserved $heldLedgerHash $txHash $tx $sentinelHash $sentinel
Probe 'held'
Probe 'abort'
AssertHash $tx $txHash
$settledLedgerHash = Hash $ledger
if ($settledLedgerHash -eq $heldLedgerHash) { throw 'ABORT_DID_NOT_PERSIST' }
& $rollbackScript -RollbackSetup $old -ExpectedCurrentHelperSha256 $newHelperHash -Confirm:$false
AssertHash $helper $oldHelperHash
AssertPreserved $settledLedgerHash $txHash $tx $sentinelHash $sentinel
Probe 'settled'
$stageAfter = (fsutil.exe file queryfileid $stage | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $stageAfter -ne $stageId) { throw 'STAGE_ID_CHANGED' }
$destAfter = (fsutil.exe file queryfileid $dest | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $destAfter -ne $destId) { throw 'DEST_ID_CHANGED' }
Write-Output 'HOSTED_FIX08_UPGRADE_ABORT_CONTROLLED_ROLLBACK_QUALIFIED'
# No force-release, manual ledger write, service deletion, or cleanup on failure.
