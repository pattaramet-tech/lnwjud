// Disposable hosted qualification only. Not a runtime entry point.
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { lstat, mkdir, readFile, realpath, rename, writeFile } from 'node:fs/promises';
import { appendFileSync } from 'node:fs';
import path from 'node:path';
import { DurableShellTaskIndex } from '../../../packages/capabilities/src/durable-shell-task-index.js';
import { SharedManagedWriterAdmission } from '../../../packages/capabilities/src/shared-managed-writer-admission.js';
import { SqliteWorkspaceWriterLease } from '../../../packages/capabilities/src/workspace-writer-lease.js';
import { createHostWindowsNativeAuthority } from '../../../packages/capabilities/src/host-native-authority.js';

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
  check(process.platform === 'win32' && ['seed','execute','verify'].includes(mode)
    && /^S-1-[0-9]+(?:-[0-9]+)+$/i.test(expectedSid ?? '')
    && /^\d+$/.test(runId ?? '') && /^[a-f0-9]{32}$/.test(nonce ?? ''), 'R14_ARGUMENT_INVALID');
  const root = path.resolve(rootArg);
  const programData = process.env.ProgramData ?? process.env.PROGRAMDATA;
  check(programData && normalize(path.dirname(root)) === normalize(programData)
    && /^lnwjud-r10-[a-f0-9]{32}$/.test(path.basename(root)), 'R14_FIXTURE_ROOT_INVALID');
  if (mode === 'execute') trace=path.join(root,'native-writer-state','native-client-trace.jsonl');
  step('caller-identity');
  const whoami = execFileSync(path.join(process.env.SystemRoot ?? 'C:\\Windows','System32','whoami.exe'), ['/user','/fo','csv','/nh'], {encoding:'utf8'});
  check(whoami.match(/S-1-[0-9]+(?:-[0-9]+)+/i)?.[0] === expectedSid,'R14_CALLER_SID_MISMATCH');
  const oldState = path.join(root,'integration-state');
  const newState = path.join(root,'native-writer-state');
  const data = mode === 'execute' ? newState : oldState;
  step('fixture-paths');
  for (const dir of [root,data]) {
    check((await lstat(dir)).isDirectory() && normalize(await realpath(dir)) === normalize(dir),'R14_ALIAS_REFUSED');
  }
  const record = path.join(root,'historical-fixture.json');
  if (mode !== 'execute') {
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
  step('lease-acquire');
  const proof = await lease.acquire(workspace,actor,session,180);
  check(proof.ok,'R14_LEASE_REFUSED');
  const callId = 'r14-'+nonce;
  check((await lease.begin(workspace,actor,session,callId,proof.value)).ok,'R14_BEGIN_REFUSED');
  const taskId = randomUUID();
  const receiptDir = path.join(newState,taskId);
  await mkdir(receiptDir);
  step('native-registration');
  const entered = await admission.enter({actorClientId:actor,actorSessionId:session,workspaceId:workspace,
    kind:'contained_process',nativeTaskId:taskId,nativeReceiptPath:path.join(receiptDir,'containment.receipt.json')});
  if (!entered.ok) throw new Error('R14_NATIVE_REGISTRATION_REFUSED: '+entered.error.message);
  const binding = entered.value.nativeBinding;
  check(binding,'R14_BINDING_MISSING');
  step('reservation-check');
  const reservation = await new DurableShellTaskIndex(tasks,{maxConcurrentTasks:16,inspectTask:async ()=>'missing' as const}).diagnostics();
  check(reservation.unresolved_reservations === 1 && reservation.exclusive_writer_blocked,'R14_RESERVATION_NOT_HELD');
  // A competing exclusive lease probe can reconcile and abort an undispatched
  // registration. Do not run that mutating probe in the pre-dispatch window.
  const registered = await authority.inspect({directory:receiptDir,binding});
  check(registered.state==='termination_unknown' && registered.reason==='NATIVE_SERVICE_ATTEMPT_NOT_DISPATCHED','R14_REGISTRATION_STATE_UNEXPECTED');
  await writeJson(path.join(newState,'native-start-audit.json'),{fixture:true,kind:'native-fixture-start',historicalTermination:'unknown',binding,nonce});
  step('native-submit');
  const submission = await authority.submitProcess({
    binding, executable:path.join(root,'child','PrincipalWriter.exe'),
    args:[root,target,path.join(root,'old'),expectedSid,path.join(root,'control-new'),nonce,'native-barrier'],
    cwd:target, timeoutMs:35000, maximumOutputBytes:16384,
    environment:{SystemRoot:process.env.SystemRoot,windir:process.env.windir,ProgramData:programData,ProgramFiles:programFiles,
      SystemDrive:process.env.SystemDrive,ComSpec:process.env.ComSpec,DOTNET_ROOT:path.join(programFiles,'dotnet'),
      PATH:process.env.PATH,TEMP:process.env.TEMP,TMP:process.env.TMP},
  });
  step('native-observation');
  const describeObservation = (source: string, observation: typeof submission.observation) => {
    const state = observation.state.toUpperCase();
    const reason = observation.state === 'termination_unknown' && /^[A-Z][A-Z0-9_]{0,127}$/.test(observation.reason)
      ? ':'+observation.reason : '';
    const outcome = observation.state === 'terminal_verified'
      ? ':'+observation.outcome.toUpperCase()+':EXIT_'+(observation.exitCode < 0 ? 'NEG_'+Math.abs(observation.exitCode) : observation.exitCode)
      : '';
    diagnostic('observation', source+':'+state+reason+outcome);
  };
  let observed = submission.observation;
  describeObservation('SUBMISSION',observed);
  // An RPC response can be lost after dispatch. Inspect the SAME attempt
  // through the authenticated native authority, never resubmit or abort it.
  // A confirmed prelaunch refusal is not a successful execution.
  if (observed.state === 'termination_unknown') {
    observed = await submission.handle.observe();
    describeObservation('READ_ONLY_INSPECT',observed);
  }
  // The fixed child waits on a nonce-bound fixture barrier before writing.
  // This makes the actual running phase observable without a timing guess.
  check(observed.state==='running','R14_NATIVE_RUNNING_REQUIRED:'+observed.state.toUpperCase());
  const runningPid=observed.targetPid;
  // RUNNING means the service resumed the process; it does not mean the
  // executable initialized. Require an application readiness witness.
  const readyPath=path.join(root,'control-new','native-ready-'+nonce+'.json');
  const traceOutput=async()=> {
    try {
      const output=await submission.handle.readOutput({stdoutOffset:0,stderrOffset:0});
      if (output.state==='available') {
        const bytes=Buffer.concat([output.stdout,output.stderr]).toString('utf8');
        for(const code of new Set(bytes.match(/\bR14_CHILD_[A-Z_]+\b/g)??[])) diagnostic('observation',code);
        // Log only a classified runtime startup error, not arbitrary child text.
        if (/hostfxr|\.NET (?:runtime|location)|You must install or update .NET/i.test(bytes)) diagnostic('observation','R14_CHILD_DOTNET_BOOTSTRAP_FAILURE');
      }
    } catch { diagnostic('observation','R14_CHILD_OUTPUT_UNAVAILABLE'); }
  };
  step('child-readiness');
  const readyDeadline=Date.now()+12000;
  let ready: {sid:string;pid:number;nonce:string;admin:boolean}|undefined;
  while(Date.now()<readyDeadline) {
    try { ready=await readJson(readyPath); break; }
    catch(error) { if((error as NodeJS.ErrnoException).code!=='ENOENT') throw error; }
    observed=await submission.handle.observe();
    if(observed.state!=='running') {
      describeObservation('BEFORE_READY',observed);
      await traceOutput();
      throw new Error('R14_CHILD_EXIT_BEFORE_READY');
    }
    await new Promise(resolve=>setTimeout(resolve,50));
  }
  check(ready && ready.sid===expectedSid && ready.pid===runningPid && ready.nonce===nonce && ready.admin===false,'R14_CHILD_READY_MISMATCH');
  diagnostic('observation','CHILD_READY_VERIFIED');
  const preCompetition=await submission.handle.observe();
  describeObservation('BEFORE_COMPETITION',preCompetition);
  if(preCompetition.state!=='running'||preCompetition.targetPid!==runningPid) {
    await traceOutput(); throw new Error('R14_CHILD_NOT_RUNNING_BEFORE_COMPETITION');
  }
  step('running-competition');
  const competing=await lease.acquire(workspace,'competing-client','competing-session',60);
  check(!competing.ok,'R14_COMPETING_LEASE_ACCEPTED');
  const during=await new DurableShellTaskIndex(tasks,{maxConcurrentTasks:16,inspectTask:async ()=>'missing' as const}).diagnostics();
  const stillRunning=await submission.handle.observe();
  describeObservation('AFTER_COMPETITION',stillRunning);
  diagnostic('observation','RESERVATIONS_'+during.unresolved_reservations+':BLOCKED_'+String(during.exclusive_writer_blocked).toUpperCase());
  if(stillRunning.state!=='running'||stillRunning.targetPid!==runningPid) {
    await traceOutput(); throw new Error('R14_CHILD_EXIT_DURING_COMPETITION');
  }
  check(during.unresolved_reservations===1 && during.exclusive_writer_blocked,'R14_RUNNING_RESERVATION_LOST');
  diagnostic('observation','COMPETING_LEASE_REFUSED:RUNNING_RESERVATION_RETAINED');
  const gate=path.join(newState,'native-release-'+nonce);
  await writeFile(gate+'.tmp',nonce,{flag:'wx'});
  await rename(gate+'.tmp',gate);
  step('native-observation');
  const deadline = Date.now()+45000;
  let lastState: typeof submission.observation.state = observed.state;
  while (observed.state === 'running' && Date.now()<deadline) {
    await new Promise(resolve=>setTimeout(resolve,100));
    observed = await submission.handle.observe();
    if (observed.state !== lastState) {
      describeObservation('POLL',observed);
      lastState = observed.state;
    }
  }
  // Unknown state is not a terminal receipt. Retain all reservations on failure.
  if (observed.state !== 'terminal_verified') {
    const reason = observed.state === 'termination_unknown' && /^[A-Z][A-Z0-9_]{0,127}$/.test(observed.reason) ? ':'+observed.reason : '';
    throw new Error('R14_NATIVE_TERMINAL_UNVERIFIED:OBSERVATION_'+observed.state.toUpperCase()+reason);
  }
  if(observed.activeProcesses!==0 || observed.outcome!=='completed'||observed.exitCode!==0) {
    describeObservation('TERMINAL',observed); await traceOutput(); throw new Error('R14_NATIVE_TERMINAL_FAILURE');
  }
  step('output-verification');
  const result = await readJson(path.join(root,'control-new','managed-result.json'));
  check(result.sid===expectedSid && result.nonce===nonce && result.denied===3 && result.pid===runningPid && Number.isSafeInteger(result.pid) && result.pid>0,'R14_CHILD_RESULT_MISMATCH');
  check((await readFile(path.join(target,'managed-authorized-write.txt'),'utf8'))===nonce,'R14_CHILD_OUTPUT_MISMATCH');
  step('normal-release');
  await entered.value.releaseAfterVerifiedTermination(); // re-inspects protected native proof
  await lease.end(workspace,callId,proof.value.generation);
  check((await lease.release(workspace,actor,session,proof.value)).ok,'R14_LEASE_RELEASE_FAILED');
  const after = await new DurableShellTaskIndex(tasks,{maxConcurrentTasks:16,inspectTask:async ()=>'missing' as const}).diagnostics();
  check(after.unresolved_reservations===0 && !after.exclusive_writer_blocked,'R14_RESERVATION_RELEASE_FAILED');
  await writeJson(path.join(newState,'native-result.json'),{fixture:true,sid:expectedSid,nonce,childPid:result.pid,nativeState:observed.state,activeProcesses:observed.activeProcesses,exitCode:observed.exitCode,binding});
  step('complete');
  console.log('R14_NATIVE_MANAGED_WRITER_TERMINAL_VERIFIED');
}
main().catch(error=>{
  const msg=error instanceof Error ? error.message : '';
  const symbolic=msg.match(/\b(?:R14|NATIVE|SERVICE|MANAGED_WRITER|PIPE|WRITER|ATTEMPT|TERMINAL|ACTIVE|UPDATE|OBSERVATION)_[A-Z0-9_]+\b/g) ?? [];
  const osCode=(error as NodeJS.ErrnoException | undefined)?.code;
  const code=[...symbolic,typeof osCode==='string' && /^[A-Z0-9_]+$/.test(osCode) ? osCode : ''].filter(Boolean).join(':').slice(0,256) || 'R14_FIXTURE_ERROR';
  diagnostic('failure',code);
  console.error('R14_CLIENT_FAILURE '+phase+' '+code);
  process.exitCode=1;
});
