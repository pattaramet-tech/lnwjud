// Disposable hosted qualification only. Not a runtime entry point.
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { lstat, mkdir, readFile, realpath, readdir, rename, writeFile } from 'node:fs/promises';
import { appendFileSync } from 'node:fs';
import path from 'node:path';
import { DurableShellTaskIndex } from '../../../packages/capabilities/src/durable-shell-task-index.js';
import { SharedManagedWriterAdmission } from '../../../packages/capabilities/src/shared-managed-writer-admission.js';
import { SqliteWorkspaceWriterLease } from '../../../packages/capabilities/src/workspace-writer-lease.js';
import { createHostWindowsNativeAuthority } from '../../../packages/capabilities/src/host-native-authority.js';

import { ProcessService } from '../../../packages/application/src/process-service.js';
import { ProcessManager, parseNativeAttemptBinding } from '../../../packages/process/src/index.js';
import { permissionProfiles } from '../../../packages/permissions/src/index.js';
import type { Workspace, WorkspaceRepository } from '../../../packages/workspace/src/index.js';
import { validateOwnerRecords } from './owner-record-contract.mjs';

function check(value: unknown, code: string): asserts value {
  if (!value) throw new Error(code);
}
const hash = (value: Buffer) => createHash('sha256').update(value).digest('hex');
const normalize = (p: string) => path.normalize(p).toLowerCase();
const readJson = async (p: string) => JSON.parse(await readFile(p, 'utf8'));
const writeJson = async (p: string, value: unknown) => writeFile(p, JSON.stringify(value), {flag:'wx'});

let phase = 'arguments';
let trace: string | undefined;
function diagnostic(event: string, code?: string) {
  if (!trace) return;
  try { appendFileSync(trace,JSON.stringify({phase,event,...(code ? {code} : {})})+'\n',{encoding:'utf8'}); }
  catch { /* Diagnostics never authorize release or mask the original failure. */ }
}
function step(value: string) { phase=value; diagnostic('enter'); }

async function main() {
  const [mode, rootArg, expectedSid, runId, nonce] = process.argv.slice(2);
  check(process.platform === 'win32' && ['seed','execute','verify','recover'].includes(mode)
    && /^S-1-[0-9]+(?:-[0-9]+)+$/i.test(expectedSid ?? '')
    && /^\d+$/.test(runId ?? '') && /^[a-f0-9]{32}$/.test(nonce ?? ''), 'R14_ARGUMENT_INVALID');
  const root = path.resolve(rootArg);
  const programData = process.env.ProgramData ?? process.env.PROGRAMDATA;
  check(programData && normalize(path.dirname(root)) === normalize(programData)
    && /^lnwjud-r10-[a-f0-9]{32}$/.test(path.basename(root)), 'R14_FIXTURE_ROOT_INVALID');
  if (mode === 'execute'||mode==='recover') trace=path.join(root,'native-writer-state','native-client-trace.jsonl');
  step('caller-identity');
  const whoami = execFileSync(path.join(process.env.SystemRoot ?? 'C:\\Windows','System32','whoami.exe'), ['/user','/fo','csv','/nh'], {encoding:'utf8'});
  check(whoami.match(/S-1-[0-9]+(?:-[0-9]+)+/i)?.[0] === expectedSid,'R14_CALLER_SID_MISMATCH');
  const oldState = path.join(root,'integration-state');
  const newState = path.join(root,'native-writer-state');
  const data = mode === 'execute'||mode==='recover' ? newState : oldState;
  step('fixture-paths');
  for (const dir of [root,data]) {
    check((await lstat(dir)).isDirectory() && normalize(await realpath(dir)) === normalize(dir),'R14_ALIAS_REFUSED');
  }
  const record = path.join(root,'historical-fixture.json');
  if (mode === 'seed'||mode==='verify') {
    const tasks = path.join(oldState,'historical-tasks');
    const index = new DurableShellTaskIndex(tasks,{maxConcurrentTasks:16,inspectTask:async ()=>'missing' as const});
    const admission = new SharedManagedWriterAdmission(tasks, undefined, 'win32');
    const witness = path.join(oldState,'old-witness.json');
    if (mode === 'seed') {
      const reservationId = 'managed-writer-' + randomUUID(), taskId = randomUUID();
      const requestDigest = hash(Buffer.from(reservationId));
      const marker = await index.reserve({
        taskId:reservationId,requestDigest,capacityClass:'managed_writer',mutationKind:'opaque_contained_process',
        ownerClientId:'old-fixture-owner',ownerWorkspaceId:'old-workspace',
        nativeReceiptPath:path.join(oldState,taskId,'containment.receipt.json'),
        nativeBinding:{taskId,reservationId,attemptId:randomUUID(),generation:1,requestDigest,
          ownerClientId:'old-fixture-owner',ownerSessionId:'old-session',workspaceId:'old-workspace'},
      });
      check(marker.ok,'R14_OLD_SEED_FAILED');
      await writeJson(witness,{markerPath:marker.value.markerPath,markerSha:hash(await readFile(marker.value.markerPath)),recordSha:hash(await readFile(record))});
    }
    const saved = await readJson(witness);
    check(!(await admission.holdExclusiveProbe('old-workspace')).ok,'R14_OLD_ADMISSION_UNEXPECTED');
    const diag = await index.diagnostics();
    check(diag.unresolved_reservations === 1 && diag.exclusive_writer_blocked,'R14_OLD_HOLD_MISSING');
    check(hash(await readFile(saved.markerPath)) === saved.markerSha && hash(await readFile(record)) === saved.recordSha,'R14_OLD_EVIDENCE_CHANGED');
    console.log(mode === 'seed' ? 'R14_OLD_FIXTURE_HOLD_SEEDED' : 'R14_OLD_FIXTURE_HOLD_UNCHANGED');
    return;
  }
  // The protected hosted supervisor starts this CLI under the distinct
  // non-admin account. Service RPC must authenticate THIS caller's token.
  step('owner-approval');
  const authorityPath=path.join(root,'owner-authority');
  check((await lstat(authorityPath)).isDirectory()&&normalize(await realpath(authorityPath))===normalize(authorityPath),'R16_AUTHORITY_PATH_INVALID');
  const planPath=path.join(authorityPath,'plan.json'), approvalPath=path.join(authorityPath,'approval.json');
  for(const file of [planPath,approvalPath]){
    check((await lstat(file)).isFile()&&normalize(await realpath(file))===normalize(file),'R16_OWNER_RECORD_ALIAS');
  }
  const planBytes=await readFile(planPath);
  const accepted=validateOwnerRecords(JSON.parse(planBytes.toString('utf8')),await readJson(approvalPath),{
    sid:expectedSid,runId,nonce,planSha256:hash(planBytes),historicalSha256:hash(await readFile(record))});
  const contents=await readdir(newState);
  if(mode==='execute') check(contents.every(name=>name==='temp'||name==='native-client-trace.jsonl'),'R16_DESTINATION_NOT_FRESH');
  diagnostic('observation','PROTECTED_OWNER_RECORD_MATCHED');
  step('native-authority');
  const programFiles = process.env.ProgramFiles ?? process.env.PROGRAMFILES;
  check(programFiles,'R14_PROGRAM_FILES_MISSING');
  const runtime = path.join(programFiles,'lnwjud-ci-'+runId,'resources','native-containment');
  const authority = createHostWindowsNativeAuthority(newState,runtime);
  check(authority,'R14_NATIVE_AUTHORITY_MISSING');
  const target = path.join(root,'new');
  check(normalize(await realpath(target)) === normalize(target),'R14_TARGET_ALIAS');
  const tasks = path.join(newState,'tasks');
  const admission = new SharedManagedWriterAdmission(tasks,authority,'win32');
  const lease = new SqliteWorkspaceWriterLease(path.join(newState,'leases.sqlite'),Date.now,admission);
  const actor = 'fixture-native-'+expectedSid, session = 'r14-fixture-session', workspace = 'new-fixture';
  if(mode==='recover'){
    step('recovery-binding');
    const witness=await readJson(path.join(newState,'interrupted-witness.json'));
    const binding=parseNativeAttemptBinding(witness.binding);
    check(binding&&witness.nonce===nonce&&witness.sid===expectedSid&&witness.clientPid!==process.pid&&Number.isSafeInteger(witness.childPid)
      &&binding.ownerClientId===actor&&binding.ownerSessionId===session&&binding.workspaceId===workspace,'R18_WITNESS_INVALID');
    const active=path.join(tasks,'.index','v1','active');
    const markers=await readdir(active);
    check(markers.length===1&&markers[0]===witness.markerName,'R18_MARKER_MISMATCH');
    const markerBytes=await readFile(path.join(active,markers[0]));
    check(hash(markerBytes)===witness.markerSha&&JSON.stringify(parseNativeAttemptBinding(JSON.parse(markerBytes.toString()).nativeBinding))===JSON.stringify(binding),'R18_MARKER_CHANGED');
    const index=new DurableShellTaskIndex(tasks,{maxConcurrentTasks:16,inspectTask:async ()=>'missing' as const});
    const handle=authority.attachProcess(binding);
    const before=await handle.observe();
    check(before.state==='running'&&before.targetPid===witness.childPid,'R18_ATTEMPT_NOT_RUNNING');
    const held=await index.diagnostics();
    check(held.unresolved_reservations===1&&held.exclusive_writer_blocked,'R18_RESERVATION_LOST');
    const leaseBefore=await lease.inspect(workspace);
    check(leaseBefore.ok&&leaseBefore.value.activeCalls===1&&leaseBefore.value.generation===witness.leaseGeneration,'R18_CALL_FENCE_LOST');
    check(!(await admission.holdExclusiveProbe(workspace)).ok,'R18_RUNNING_PROBE_ACCEPTED');
    check((await handle.observe()).state==='running'&&hash(await readFile(path.join(active,markers[0])))===witness.markerSha,'R18_RUNNING_EVIDENCE_CHANGED');
    diagnostic('observation','EXACT_RUNNING_ATTEMPT_REATTACHED:RESERVATION_HELD');
    // Continue only the already launched fixed fixture child. No submit,
    // registration, second lease acquire, or replacement process.
    const gate=path.join(newState,'native-release-'+nonce);
    await writeFile(gate+'.tmp',nonce,{flag:'wx'});await rename(gate+'.tmp',gate);
    step('recovery-terminal');
    let observed=await handle.observe();
    const deadline=Date.now()+30000;
    while(observed.state==='running'&&Date.now()<deadline){await new Promise(r=>setTimeout(r,100));observed=await handle.observe();}
    check(observed.state==='terminal_verified'&&observed.outcome==='completed'&&observed.exitCode===0&&observed.activeProcesses===0,'R18_TERMINAL_UNVERIFIED');
    const result=await readJson(path.join(root,'control-new','managed-result.json'));
    check(result.sid===expectedSid&&result.pid===witness.childPid&&result.nonce===nonce&&result.denied===5,'R18_OUTPUT_IDENTITY_MISMATCH');
    check((await readFile(path.join(target,'managed-authorized-write.txt'),'utf8'))===nonce,'R18_OUTPUT_MISMATCH');
    // Existing admission reconciliation, not force release. No lease proof
    // is copied or recreated; the original call fence remains.
    const probe=await admission.holdExclusiveProbe(workspace);
    check(probe.ok,'R18_NATIVE_RECONCILIATION_REFUSED');
    await probe.value.releaseAfterVerifiedTermination();
    const after=await index.diagnostics();
    check(after.unresolved_reservations===0&&!after.exclusive_writer_blocked,'R18_NEW_RESERVATION_RETAINED');
    const leaseAfter=await lease.inspect(workspace);
    check(leaseAfter.ok&&leaseAfter.value.activeCalls===1&&leaseAfter.value.generation===witness.leaseGeneration,'R18_CALL_FENCE_CHANGED');
    // Real clock and existing recovery policy. Never synthesize a call end,
    // copy the original lease proof, or change the stale grace period.
    step('call-fence-recovery');
    const assessed=await lease.assessAbandonment(workspace,actor);
    check(assessed.ok&&assessed.value.generation===witness.leaseGeneration,'R19_ASSESSMENT_INVALID');
    check(assessed.value.live&&assessed.value.reason==='within_stale_grace','R19_EXPECTED_STALE_GRACE');
    check(!(await lease.revokeAbandoned(workspace,actor)).ok,'R19_EARLY_REVOCATION_ACCEPTED');
    const retained=await lease.inspect(workspace);
    check(retained.ok&&retained.value.activeCalls===1&&retained.value.generation===witness.leaseGeneration&&retained.value.staleRecoveryEligibleAt,'R19_EARLY_FENCE_CHANGED');
    diagnostic('observation','EARLY_REVOCATION_REFUSED');
    const eligibleAt=Date.parse(retained.value.staleRecoveryEligibleAt);
    check(Number.isFinite(eligibleAt)&&eligibleAt-Date.now()<=60000,'R19_GRACE_INVALID');
    const deadlineGrace=Date.now()+65000;
    while(Date.now()<eligibleAt+100&&Date.now()<deadlineGrace)await new Promise(r=>setTimeout(r,Math.min(250,Math.max(1,eligibleAt+100-Date.now()))));
    const eligible=await lease.assessAbandonment(workspace,actor);
    check(eligible.ok&&!eligible.value.live&&eligible.value.generation===witness.leaseGeneration&&eligible.value.reason==='idle_beyond_grace','R19_ABANDONMENT_UNVERIFIED');
    const terminalAgain=await handle.observe();
    check(terminalAgain.state==='terminal_verified'&&terminalAgain.outcome==='completed'&&terminalAgain.exitCode===0&&terminalAgain.activeProcesses===0,'R19_TERMINAL_CHANGED');
    const revoked=await lease.revokeAbandoned(workspace,actor);
    check(revoked.ok&&revoked.value.revoked&&revoked.value.previousGeneration===witness.leaseGeneration&&revoked.value.generation===witness.leaseGeneration+1,'R19_REVOCATION_FAILED');
    const closed=await lease.inspect(workspace);
    check(closed.ok&&closed.value.state==='unleased'&&closed.value.activeCalls===0&&closed.value.generation===revoked.value.generation,'R19_LEASE_NOT_CLOSED');
    const finalIndex=await index.diagnostics();
    check(finalIndex.unresolved_reservations===0&&!finalIndex.exclusive_writer_blocked,'R19_FINAL_RESERVATION_PRESENT');
    diagnostic('observation','STALE_GRACE_ELAPSED:CALL_FENCE_CLEARED:GENERATION_ROTATED');
    await writeJson(path.join(newState,'recovery-result.json'),{fixture:true,sid:expectedSid,nonce,clientPid:process.pid,originalClientPid:witness.clientPid,childPid:witness.childPid,binding,nativeState:observed.state,activeProcesses:observed.activeProcesses,exitCode:observed.exitCode,reservations:finalIndex.unresolved_reservations,activeCalls:closed.value.activeCalls,leaseState:closed.value.state,previousGeneration:witness.leaseGeneration,generation:closed.value.generation,historicalTermination:'unknown'});
    diagnostic('observation','NATIVE_TERMINAL_VERIFIED:NEW_RESERVATION_RECONCILED:CALL_FENCE_CLEARED');
    console.log('R19_NATIVE_AND_CALL_FENCE_RECOVERED');
    return;
  }
  step('lease-acquire');
  const proof = await lease.acquire(workspace,actor,session,180);
  check(proof.ok,'R14_LEASE_REFUSED');
  const callId = 'r14-'+nonce;
  check((await lease.begin(workspace,actor,session,callId,proof.value)).ok,'R14_BEGIN_REFUSED');
  const nativeRoot=path.join(newState,'native-managed-processes');
  const identity={clientId:actor,sessionId:session,clientName:'r15-fixture'};
  const workspaceRecord: Workspace={id:workspace,displayName:'isolated fixture',rootPath:target,realRootPath:target,createdAt:new Date(0).toISOString()};
  const repository: WorkspaceRepository={
    async list(){return [workspaceRecord];},
    async get(id){return id===workspace?workspaceRecord:null;},
    async insert(){throw new Error('R15_REPOSITORY_MUTATION_REFUSED');},
    async delete(){throw new Error('R15_REPOSITORY_MUTATION_REFUSED');},
  };
  const manager=new ProcessManager(undefined,undefined,undefined,undefined,nativeRoot,authority);
  const service=new ProcessService(repository,{writerAdmission:admission,nativeContainmentRoot:nativeRoot,nativeAuthority:authority,processManager:manager,profile:permissionProfiles.full});
  const authorization={mode:'standard',applicationApproved:true,bypassApplicationAuthorization:false,source:'host_approval'} as const;
  const index=new DurableShellTaskIndex(tasks,{maxConcurrentTasks:16,inspectTask:async ()=>'missing' as const});
  step('application-start');
  // Use the installed framework host explicitly, not apphost discovery.
  // ProcessManager deliberately filters the caller's environment; this
  // fixture must not require DOTNET_ROOT to survive that production filter.
  const dotnetHost=path.join(programFiles,'dotnet','dotnet.exe');
  check((await lstat(dotnetHost)).isFile()&&normalize(await realpath(dotnetHost))===normalize(dotnetHost),'R15_DOTNET_HOST_INVALID');
  const fixtureDll=path.join(root,'child','PrincipalWriter.dll');
  check((await lstat(fixtureDll)).isFile()&&normalize(await realpath(fixtureDll))===normalize(fixtureDll),'R15_FIXTURE_DLL_INVALID');
  const started=await service.start(identity,workspace,{executable:dotnetHost,
    args:[fixtureDll,root,target,path.join(root,'old'),expectedSid,path.join(root,'control-new'),nonce,'native-barrier','owner-provisioned'],
    timeoutMs:35000,userConfirmed:true},undefined,authorization);
  if(!started.ok) throw new Error('R15_APPLICATION_START_REFUSED:'+started.error.code);
  const processId=started.value.processId;
  check(started.value.state==='running' && Number.isSafeInteger(started.value.pid),'R15_APPLICATION_RUNNING_REQUIRED');
  const runningPid=started.value.pid;
  const active=path.join(tasks,'.index','v1','active');
  const markers=await readdir(active);
  check(markers.length===1,'R15_EXACT_MARKER_REQUIRED');
  const marker=await readJson(path.join(active,markers[0]));
  const binding=parseNativeAttemptBinding(marker.nativeBinding);
  check(binding && binding.taskId===processId && binding.reservationId===marker.taskId &&
    binding.ownerClientId===actor && binding.ownerSessionId===session && binding.workspaceId===workspace,'R15_APPLICATION_BINDING_MISMATCH');
  const handle=authority.attachProcess(binding);
  const reportNative=async(source:string, observation:Awaited<ReturnType<typeof handle.observe>>)=>{
    const outcome=observation.state==='terminal_verified'?':'+observation.outcome.toUpperCase()+':EXIT_'+String(observation.exitCode>>>0):'';
    diagnostic('observation',source+':'+observation.state.toUpperCase()+outcome);
    try {
      const output=await handle.readOutput({stdoutOffset:0,stderrOffset:0});
      if(output.state==='available'){
        const bytes=Buffer.concat([output.stdout,output.stderr]).toString('utf8');
        for(const code of new Set(bytes.match(/\bR14_CHILD_[A-Z_]+\b/g)??[])) diagnostic('observation',code);
        if(/hostfxr|\.NET (?:runtime|location)|You must install or update .NET/i.test(bytes)) diagnostic('observation','R15_CHILD_DOTNET_BOOTSTRAP_FAILURE');
      }
    }catch{diagnostic('observation','R15_CHILD_OUTPUT_UNAVAILABLE');}
  };
  await writeJson(path.join(newState,'native-start-audit.json'),{fixture:true,kind:'application-fixture-start',historicalTermination:'unknown',binding,nonce,ownerSid:accepted.ownerSid,historicalMarkerSha256:accepted.historicalMarkerSha256});
  const unauthorized=await service.status({...identity,sessionId:'different-session'},workspace,processId);
  check(!unauthorized.ok && unauthorized.error.code==='PERMISSION_DENIED','R15_FOREIGN_SESSION_ACCEPTED');
  const readyPath=path.join(root,'control-new','native-ready-'+nonce+'.json');
  step('child-readiness');
  const readyDeadline=Date.now()+12000;
  let ready: {sid:string;pid:number;nonce:string;admin:boolean}|undefined;
  while(Date.now()<readyDeadline) {
    try {ready=await readJson(readyPath);break;}
    catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    const state=await handle.observe();
    if(state.state!=='running'){
      await reportNative('BEFORE_READY',state);
      throw new Error('R15_CHILD_EXIT_BEFORE_READY');
    }
    await new Promise(resolve=>setTimeout(resolve,50));
  }
  if(!ready){await reportNative('READY_TIMEOUT',await handle.observe());throw new Error('R15_CHILD_READY_TIMEOUT');}
  check(ready.sid===expectedSid && ready.pid===runningPid && ready.nonce===nonce && ready.admin===false,'R15_CHILD_READY_MISMATCH');
  diagnostic('observation','CHILD_READY_VERIFIED');
  step('running-competition');
  const before=await handle.observe();
  check(before.state==='running'&&before.targetPid===runningPid,'R15_NATIVE_RUNNING_REQUIRED');
  check(!(await lease.acquire(workspace,'competing-client','competing-session',60)).ok,'R15_COMPETING_LEASE_ACCEPTED');
  const during=await index.diagnostics();
  const stillRunning=await handle.observe();
  check(stillRunning.state==='running'&&stillRunning.targetPid===runningPid,'R15_RUNNING_ATTEMPT_CHANGED');
  check(during.unresolved_reservations===1&&during.exclusive_writer_blocked,'R15_RUNNING_RESERVATION_LOST');
  diagnostic('observation','COMPETING_LEASE_REFUSED:RUNNING_RESERVATION_RETAINED');
  step('interruption-barrier');
  const witnessPath=path.join(newState,'interrupted-witness.json');
  await writeJson(witnessPath+'.tmp',{nonce,sid:expectedSid,clientPid:process.pid,childPid:runningPid,binding,markerName:markers[0],markerSha:hash(await readFile(path.join(active,markers[0]))),leaseGeneration:proof.value.generation});
  await rename(witnessPath+'.tmp',witnessPath);
  // Outer fixture supervisor terminates only this exact client handle.
  // Never release the child barrier from the original client.
  await new Promise(resolve=>setTimeout(resolve,60000));
  throw new Error('R18_INTERRUPTION_NOT_DELIVERED');

}
main().catch(error=>{
  const msg=error instanceof Error ? error.message : '';
  const symbolic=msg.match(/\b(?:R19|R18|R16|R15|R14|NATIVE|SERVICE|MANAGED_WRITER|PIPE|WRITER|ATTEMPT|TERMINAL|ACTIVE|UPDATE|OBSERVATION)_[A-Z0-9_]+\b/g) ?? [];
  const osCode=(error as NodeJS.ErrnoException | undefined)?.code;
  const code=[...symbolic,typeof osCode==='string' && /^[A-Z0-9_]+$/.test(osCode) ? osCode : ''].filter(Boolean).join(':').slice(0,256) || 'R14_FIXTURE_ERROR';
  diagnostic('failure',code);
  console.error('R14_CLIENT_FAILURE '+phase+' '+code);
  process.exitCode=1;
});
