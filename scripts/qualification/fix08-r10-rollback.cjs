'use strict';
// Test only on an ephemeral GitHub-hosted Windows runner. No host data, no
// service/ledger edits, no forced release; use genuine packaged installer/RPCs.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const assert = require('node:assert/strict');
if (process.platform !== 'win32' || process.env.GITHUB_ACTIONS !== 'true' ||
    process.env.RUNNER_ENVIRONMENT !== 'github-hosted' ||
    process.env.GITHUB_REPOSITORY !== 'pattaramet-tech/lnwjud' ||
    process.env.GITHUB_REF !== 'refs/heads/test/fix08-r10-rollback') throw Error('HOSTED_RUNNER_REQUIRED');
const scenario = process.env.FIX08_R10_SCENARIO;
assert.ok(['settled','terminal','registered','prepared','active','controlled-registered','controlled-prepared','controlled-active','interrupted'].includes(scenario));
const root = path.join(process.env.RUNNER_TEMP, 'fix08-r10');
const install = path.join(process.env.ProgramFiles, 'lnwjud');
const helper = path.join(install, 'resources','native-containment','lnwjud-containment.exe');
const store = path.join(process.env.ProgramData, 'lnwjud-containment');
const ledger = path.join(store, 'attempts.json');
const report = { scenario, sourceHead: '454400f40999eebdabde55ef754d7cb7b94bf64e', launcherSourceHead: 'e6fa4f5f132884010b4478726fd5d083075c1288', checks: [], result: 'FAIL' };
const reportPath = path.join(root, 'report.json');
const hash = f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const exists = f => fs.existsSync(f);
const json = f => JSON.parse(fs.readFileSync(f,'utf8').replace(/^\uFEFF/,''));
const save = () => fs.writeFileSync(reportPath, JSON.stringify(report,null,2));
function record(name, value) { report.checks.push({name,value}); save(); console.log(name, JSON.stringify(value)); }
function ps(command) {
  const r = spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',command],
    {encoding:'utf8',timeout:30000,windowsHide:true});
  if(r.error || r.status!==0) throw Error('POWERSHELL_FAILED '+String(r.error || r.stderr));
  return r.stdout.trim();
}
function service() {
  const s = ps("$s=Get-CimInstance Win32_Service -Filter \"Name='LnwjudContainment'\"; if($null -eq $s){'null'}else{$s | Select-Object State,StartName,ProcessId,PathName | ConvertTo-Json -Compress}");
  return JSON.parse(s);
}
function snapshot() {
  return { service:service(), helper:exists(helper)?hash(helper):null,
    launcher:exists(path.join(install,'lnwjud.exe'))?hash(path.join(install,'lnwjud.exe')):null,
    uninstaller:exists(path.join(install,'uninstall.exe'))?hash(path.join(install,'uninstall.exe')):null,
    fence:exists(path.join(store,'manual-removal-fence-v1'))?hash(path.join(store,'manual-removal-fence-v1')):null,
    ledger:exists(ledger)?hash(ledger):null,
    schema:exists(ledger)?json(ledger).schemaVersion:null,
    witnesses:exists(store)?Object.fromEntries(fs.readdirSync(store).filter(n=>/^managed-writer-witness-.*\.json$/.test(n)).sort().map(n=>[n,hash(path.join(store,n))])):{} };
}
function pkg(version) { return json(path.join(root,version,'PROVENANCE.json')); }
function setup(version) {
  const exe=path.join(root,version,'lnwjud-Setup-5.9.6.exe');
  const r=spawnSync(exe,['/S','/allusers'],{windowsHide:true,timeout:180000,encoding:'utf8'});
  if(r.error || r.signal || r.status===null) throw Error('INSTALLER_EXECUTION_FAILED '+String(r.error||r.signal));
  return r.status;
}
function controlledRollback() {
  const launcher=path.join(__dirname,'controlled-fix07-rollback.ps1');
  const rollback=path.join(root,'fix07','lnwjud-Setup-5.9.6.exe');
  const literal = value => "'" + value.replace(/'/g,"''") + "'";
  const command = "& " + literal(launcher) + " -RollbackSetup " + literal(rollback)
    + " -ExpectedCurrentHelperSha256 " + literal(hash(helper)) + " -Confirm:$false";
  const r=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-Command',command],
    {windowsHide:true,timeout:240000,encoding:'utf8'});
  // Use an explicit script invocation in a separate process; nonzero is a refusal
  // only if the expected protected preflight reason is actually observed.
  if(r.error || r.signal || r.status===null) throw Error('CONTROLLED_LAUNCH_FAILED '+String(r.error||r.signal));
  record('controlled_launcher',{exitCode:r.status,stdout:r.stdout,stderr:r.stderr});
  return r;
}
function preflight(expectedReason) {
  const r=spawnSync(helper,['service-rollback-preflight'],{windowsHide:true,timeout:45000,encoding:'utf8'});
  if(r.error || r.signal || r.status===null) throw Error('PREFLIGHT_EXECUTION_FAILED '+String(r.error||r.signal));
  record('preflight',{exitCode:r.status,stdout:r.stdout,stderr:r.stderr});
  if(expectedReason) assert.equal(r.stdout.trim(),expectedReason);
  return r.status;
}
function requireInstalled(version) {
  const s=service(); assert.equal(s?.State,'Running'); assert.equal(s?.StartName,'LocalSystem');
  assert.equal(hash(helper),pkg(version).containment.helper.sha256);
}
function rpc(command, identity, extra={}) {
  const body=Buffer.from(JSON.stringify({protocol:3,command,identity,...extra}));
  const size=Buffer.alloc(4); size.writeUInt32LE(body.length);
  const r=spawnSync(helper,['service-rpc',hash(helper)],{input:Buffer.concat([size,body]),timeout:45000,windowsHide:true,encoding:'utf8'});
  if(r.error || r.status!==0) throw Error('RPC_TRANSPORT_FAILED '+command+' '+String(r.error||r.status));
  const response=JSON.parse(r.stdout);
  assert.equal(response.protocol,3); assert.equal(typeof response.ok,'boolean');
  return response;
}
function ok(command,identity,extra) { const r=rpc(command,identity,extra); assert.equal(r.ok,true,command+': '+r.error); return r.result; }
function missing(command,identity,extra) { const r=rpc(command,identity,extra); assert.equal(r.ok,false); assert.equal(r.error,'SERVICE_RECOVERY_NATIVE_BINDING_REQUIRED'); }
function binding(managed=true) {
  const id=crypto.randomUUID();
  return { taskId:'r10-'+id,reservationId:(managed?'managed-writer-':'legacy-')+id,
    attemptId:id,generation:1,requestDigest:crypto.createHash('sha256').update(id).digest('hex'),
    ownerClientId:'r10-fixture-client',ownerSessionId:'r10-fixture-session',workspaceId:'r10-fixture-workspace' };
}
function abort(id) { return ok('abort',id,{reservationKey:store,operationDigest:id.requestDigest}); }
function assertSettled(r) { assert.equal(r.phase,2); assert.equal(r.reservationHeld,false); }
function witnessFile(id) { return path.join(store,'managed-writer-witness-'+crypto.createHash('sha256').update(id.attemptId).digest('hex')+'.json'); }
function operation() {
  const win=process.env.SystemRoot;
  return {kind:'run_process',executable:path.join(win,'System32','WindowsPowerShell','v1.0','powershell.exe'),
    args:['-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 180'],cwd:root,timeoutMs:200000,
    windowsVerbatimArguments:false,environment:{SystemRoot:win,WINDIR:win},maximumOutputBytes:1024};
}
try {
  assert.equal(service(),null,'runner service must be absent');
  assert.equal(exists(install),false,'runner install must be absent');
  assert.equal(exists(store),false,'runner native store must be absent');
  assert.equal(setup('fix07'),0); requireInstalled('fix07');
  const legacy=binding(false);
  assertSettled(abort(legacy));
  assert.equal(json(ledger).schemaVersion,2);
  const legacyBefore=ok('inspect',legacy);
  record('fix07_legacy_schema2',snapshot());
  assert.equal(setup('fix08'),0); requireInstalled('fix08');
  assert.deepEqual(ok('inspect',legacy),legacyBefore);
  record('fix07_to_fix08_legacy_preserved',snapshot());
  // Simulate exact old managed marker with no native attempt or witness.
  const lost=binding();
  const beforeMissing=snapshot();
  missing('inspect',lost);
  missing('abort',lost,{reservationKey:store,operationDigest:lost.requestDigest});
  missing('recover_after_reboot',lost,{recordedAt:'2000-01-01T00:00:00.000Z'});
  assert.deepEqual(snapshot(),beforeMissing);
  assert.equal(exists(witnessFile(lost)),false);
  record('legacy_missing_binding_refused_without_mutation',true);
  const reg=ok('register_managed_writer',binding());
  assert.equal(reg.phase,6); assert.equal(reg.reservationHeld,false);
  const id=reg.identity;
  assert.equal(json(ledger).schemaVersion,3);
  assert.ok(exists(witnessFile(id)));
  record('admission_registered_schema3',snapshot());
  if(['settled','terminal','interrupted'].includes(scenario)) {
    if(scenario==='terminal') {
      const op=operation(); op.args=['-NoProfile','-NonInteractive','-Command','exit 0'];
      ok('prepare',id,{operation:op}); ok('run',id,{operation:op});
      const deadline=Date.now()+45000;
      let state;
      do {
        state=ok('inspect',id);
        if(state.phase===4 && state.reservationHeld===false) break;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,250);
      } while(Date.now()<deadline);
      assert.equal(state.phase,4); assert.equal(state.reservationHeld,false);
      record('terminal_verified',state);
    } else assertSettled(abort(id));
    assert.equal(json(ledger).schemaVersion,2);
    const before=snapshot();
    const expected=ok('inspect',id);
    if(scenario==='interrupted') {
      assert.equal(preflight(),0);
      const fenced=snapshot();
      assert.ok(fenced.fence); assert.equal(fenced.ledger,before.ledger);
      assert.deepEqual(fenced.witnesses,before.witnesses);
      const denied=rpc('register_managed_writer',binding());
      assert.equal(denied.ok,false); assert.equal(denied.error,'SERVICE_REMOVE_ADMISSION_FENCED');
      assert.deepEqual(snapshot(),fenced);
      assert.equal(preflight(),0); assert.deepEqual(snapshot(),fenced);
      record('interrupted_before_installer_admission_fenced',fenced);
      const result=controlledRollback();
      assert.equal(result.status,0);
      assert.match(result.stdout,/CONTROLLED_FIX07_ROLLBACK_VERIFIED/);
    } else assert.equal(setup('fix07'),0);
    requireInstalled('fix07');
    assert.equal(snapshot().fence,null);
    assert.deepEqual(ok('inspect',id),expected);
    assert.deepEqual(ok('inspect',legacy),legacyBefore);
    assert.deepEqual(snapshot().witnesses,before.witnesses);
    record('settled_fix08_to_fix07',snapshot());
    assert.equal(setup('fix08'),0); requireInstalled('fix08');
    assert.deepEqual(ok('inspect',id),expected);
    assert.deepEqual(snapshot().witnesses,before.witnesses);
    record('settled_reupgrade',snapshot());
  } else {
    if(['active','controlled-active','prepared','controlled-prepared'].includes(scenario)) {
      const op=operation();
      assert.equal(ok('prepare',id,{operation:op}).phase,0);
      if(scenario.includes('prepared')) {
        assert.equal(ok('inspect',id).phase,0);
        record('prepared_schema3',snapshot());
      } else {
        const run=ok('run',id,{operation:op});
        assert.equal(run.phase,3); assert.equal(run.reservationHeld,true);
        assert.equal(ok('inspect',id).phase,3);
        record('active_job_schema3',snapshot());
      }
    }
    const before=snapshot();
    // Establish the exact native refusal independently before exercising either
    // route. The call itself must not mutate service identity, store or fence.
    assert.equal(preflight('SERVICE_REMOVE_ATTEMPTS_UNRESOLVED'),125);
    assert.deepEqual(snapshot(),before);
    assert.equal(ok('inspect',id).phase,scenario.includes('prepared')?0:scenario.includes('active')?3:6);
    record('native_preflight_refused_before_mutation',true);
    let result;
    if(scenario.startsWith('controlled-')) {
      const launch=controlledRollback();
      result=launch.status;
      assert.match(launch.stderr,/ROLLBACK_PREFLIGHT_REFUSED_125/);
    } else {
      // The historical installer may retry a refused uninstaller or present a
      // modal dialog even in silent mode. Capture the actual post-timeout state,
      // while the active fixture is still alive. Timeout is never a passing test.
      const executable=path.join(root,'fix07','lnwjud-Setup-5.9.6.exe');
      const direct=spawnSync(executable,['/S','/allusers'],{windowsHide:true,timeout:60000,encoding:'utf8'});
      if(direct.error || direct.signal || direct.status===null) {
        const afterTimeout=snapshot();
        record('direct_rollback_incomplete',{error:String(direct.error||direct.signal),before,after:afterTimeout});
        assert.deepEqual(afterTimeout,before,'incomplete direct rollback changed system');
        assert.equal(ok('inspect',id).phase,scenario.includes('prepared')?0:scenario.includes('active')?3:6);
        throw Error('DIRECT_ROLLBACK_NOT_QUALIFIED: no bounded installer refusal');
      }
      result=direct.status;
    }
    const after=snapshot();
    record('unsafe_rollback_observation',{exitCode:result,before,after});
    // Refusal after replacing the service/image or changing the ledger is a
    // FAIL, even when the installer exits nonzero. Never repair the fixture.
    assert.notEqual(result,0,'unsafe rollback was accepted');
    assert.deepEqual(after,before,'unsafe rollback changed system before refusal');
    assert.equal(ok('inspect',id).phase,scenario.includes('prepared')?0:scenario.includes('active')?3:6);
    assert.equal(snapshot().fence,null);
    record('unsafe_rollback_refused_before_mutation',true);
  }
  report.result='PASS'; save();
} catch(error) {
  report.failure=String(error); save(); console.error(error); process.exitCode=1;
}
