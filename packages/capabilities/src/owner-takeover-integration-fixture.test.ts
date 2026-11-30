// R12 hosted integration fixture only; not imported by runtime.
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { lstat, mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { DurableShellTaskIndex } from './durable-shell-task-index.js';
import { SharedManagedWriterAdmission } from './shared-managed-writer-admission.js';
import { SqliteWorkspaceWriterLease } from './workspace-writer-lease.js';

interface FixtureObservation {
  kind: 'r12-hosted-fixture-observation';
  ownerSid: string;
  oldSid: string;
  newSid: string;
  oldPid: number;
  newPid: number;
  historicalSha256: string;
  oldDenied: number;
  newDenied: number;
}
const hash = (value: Buffer) => createHash('sha256').update(value).digest('hex');
const sid = /^S-1-[0-9]+(?:-[0-9]+)+$/i;
function authorizeFixture(owner: string, observation: FixtureObservation): void {
  if (observation.kind !== 'r12-hosted-fixture-observation' ||
      !sid.test(owner) || owner !== observation.ownerSid) throw new Error('FIXTURE_OWNER_MISMATCH');
  if (![observation.oldSid, observation.newSid].every(value => sid.test(value)) ||
      new Set([owner, observation.oldSid, observation.newSid]).size !== 3 ||
      ![observation.oldPid, observation.newPid].every(value => Number.isSafeInteger(value) && value > 0) ||
      observation.oldPid === observation.newPid ||
      observation.oldDenied !== 6 || observation.newDenied !== 6 ||
      !/^[a-f0-9]{64}$/i.test(observation.historicalSha256)) throw new Error('FIXTURE_OBSERVATION_INVALID');
}
const sample: FixtureObservation = {
  kind: 'r12-hosted-fixture-observation', ownerSid: 'S-1-5-21-1-1001',
  oldSid: 'S-1-5-21-1-1002', newSid: 'S-1-5-21-1-1003', oldPid: 100, newPid: 101,
  oldDenied: 6, newDenied: 6, historicalSha256: 'a'.repeat(64),
};
describe('R12 fixture authorization contract', () => {
  it('accepts the distinct fixture observation', () => expect(() => authorizeFixture(sample.ownerSid, sample)).not.toThrow());
  it('rejects a different owner', () => expect(() => authorizeFixture(sample.oldSid, sample)).toThrow('FIXTURE_OWNER_MISMATCH'));
  it('rejects the same principal', () => expect(() => authorizeFixture(sample.ownerSid, {...sample, newSid: sample.oldSid})).toThrow('FIXTURE_OBSERVATION_INVALID'));
  it('rejects the same process', () => expect(() => authorizeFixture(sample.ownerSid, {...sample, newPid: sample.oldPid})).toThrow('FIXTURE_OBSERVATION_INVALID'));
  it('rejects incomplete denial evidence', () => expect(() => authorizeFixture(sample.ownerSid, {...sample, newDenied: 5})).toThrow('FIXTURE_OBSERVATION_INVALID'));
});
const hosted = process.platform === 'win32' && process.env.GITHUB_ACTIONS === 'true' &&
  process.env.RUNNER_OS === 'Windows' && process.env.GITHUB_REF === 'refs/heads/test/fix09-r12-takeover-integration' &&
  process.env.LNWJUD_R12_RUNNER_ENVIRONMENT === 'github-hosted' && /^\d+$/.test(process.env.GITHUB_RUN_ID ?? '');
describe.skipIf(!hosted)('R12 hosted owner integration', () => {
  it('preserves old hold, checks actual supervisor identity, and writes under ordinary fixture admission', async () => {
    const root = path.resolve(process.env.LNWJUD_R12_FIXTURE_ROOT ?? '');
    const normalize = (p: string) => path.normalize(p).toLowerCase();
    const programData = process.env.ProgramData ?? process.env.PROGRAMDATA;
    if (!programData || normalize(path.dirname(root)) !== normalize(programData) ||
        !/^lnwjud-r10-[a-f0-9]{32}$/.test(path.basename(root))) throw new Error('FIXTURE_ROOT_INVALID');
    const state = path.join(root, 'integration-state'), destination = path.join(root, 'new');
    for (const dir of [root, state, destination]) {
      if (!(await lstat(dir)).isDirectory() || normalize(await realpath(dir)) !== normalize(dir)) throw new Error('FIXTURE_ALIAS_REFUSED');
    }
    const observation = JSON.parse(await readFile(path.join(state, 'observation.json'), 'utf8')) as FixtureObservation;
    // The disposable runner supervisor establishes the protected observation.
    // This is an OS identity check for that supervisor, not a production RPC
    // authentication mechanism or independently signed isolation attestation.
    const whoami = execFileSync(path.join(process.env.SystemRoot ?? 'C:\\Windows','System32','whoami.exe'), ['/user','/fo','csv','/nh'], {encoding:'utf8'});
    const current = whoami.match(/S-1-[0-9]+(?:-[0-9]+)+/i)?.[0] ?? '';
    authorizeFixture(current, observation);
    expect(() => authorizeFixture(observation.oldSid, observation)).toThrow('FIXTURE_OWNER_MISMATCH');
    const originalRecord = path.join(root, 'historical-fixture.json');
    expect(hash(await readFile(originalRecord))).toBe(observation.historicalSha256);
    const oldTasks = path.join(state, 'historical-tasks');
    const oldIndex = new DurableShellTaskIndex(oldTasks, {maxConcurrentTasks:16,inspectTask:async ()=>'missing' as const});
    const reservationId = 'managed-writer-' + randomUUID(), taskId = randomUUID();
    const requestDigest = hash(Buffer.from(reservationId));
    const marker = await oldIndex.reserve({
      taskId:reservationId, requestDigest, capacityClass:'managed_writer', mutationKind:'opaque_contained_process',
      ownerClientId:'old-fixture-owner', ownerWorkspaceId:'old-workspace',
      nativeReceiptPath:path.join(state,taskId,'containment.receipt.json'),
      nativeBinding:{taskId,reservationId,attemptId:randomUUID(),generation:1,requestDigest,
        ownerClientId:'old-fixture-owner',ownerSessionId:'old-session',workspaceId:'old-workspace'},
    });
    if (!marker.ok) throw new Error(marker.error.message);
    const originalMarker = await readFile(marker.value.markerPath);
    const originalAdmission = new SharedManagedWriterAdmission(oldTasks, undefined, 'win32');
    expect(await originalAdmission.holdExclusiveProbe('old-workspace')).toMatchObject({ok:false});
    // New fixture index is intentionally separate, under a supervisor-only
    // ACL. Never open a real runtime index or waive the existing fence.
    const fresh = path.join(state,'destination-admission');
    await mkdir(fresh);
    const admission = new SharedManagedWriterAdmission(path.join(fresh,'tasks'));
    const lease = new SqliteWorkspaceWriterLease(path.join(fresh,'leases.sqlite'),Date.now,admission);
    const acquired = await lease.acquire('new-fixture',current,'r12-supervisor-session',60);
    if (!acquired.ok) throw new Error(acquired.error.message);
    const proof = acquired.value;
    const call = await lease.begin('new-fixture',current,'r12-supervisor-session','r12-write',proof);
    if (!call.ok) throw new Error(call.error.message);
    try {
      const entered = await admission.enter({actorClientId:current,actorSessionId:'r12-supervisor-session',workspaceId:'new-fixture',kind:'synchronous_mutation'});
      if (!entered.ok) throw new Error(entered.error.message);
      try {
        await writeFile(path.join(state,'takeover-audit.json'), JSON.stringify({
          kind:'fixture-owner-takeover-start', ownerSid:current, historicalTermination:'unknown',
          historicalMarkerSha256:hash(originalMarker), observation,
        }), {flag:'wx'});
        // Only this supervisor's synchronous write is admitted. The two
        // credentialed child processes are independent test probes, not
        // managed shell jobs, and do not use this lease.
        await writeFile(path.join(destination,'owner-authorized-write.txt'),'r12-owner-fixture-write',{flag:'wx'});
      } finally { await entered.value.releaseAfterVerifiedTermination(); }
    } finally {
      await lease.end('new-fixture','r12-write',proof.generation);
      expect(await lease.release('new-fixture',current,'r12-supervisor-session',proof)).toMatchObject({ok:true});
    }
    expect(await readFile(marker.value.markerPath)).toEqual(originalMarker);
    expect(await oldIndex.diagnostics()).toMatchObject({unresolved_reservations:1,exclusive_writer_blocked:true});
    expect(await originalAdmission.holdExclusiveProbe('old-workspace')).toMatchObject({ok:false});
    expect(hash(await readFile(originalRecord))).toBe(observation.historicalSha256);
    expect(await readFile(path.join(destination,'owner-authorized-write.txt'),'utf8')).toBe('r12-owner-fixture-write');
    await writeFile(path.join(state,'integration-result.json'), JSON.stringify({
      fixture:true, oldHeld:true, historicalTermination:'unknown', newWrite:'verified',
      originalMarkerSha256:hash(originalMarker),
    }), {flag:'wx'});
    console.log('R12_NORMAL_FIXTURE_ADMISSION_AND_HISTORICAL_HOLD_PASS');
  }, 30000);
});
