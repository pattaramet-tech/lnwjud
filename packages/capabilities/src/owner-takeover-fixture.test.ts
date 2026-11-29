// Isolated feasibility prototype only. Never import from a runtime entry point.
import { createHash, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { afterEach, describe, expect, it } from 'vitest';
import { DurableShellTaskIndex } from './durable-shell-task-index.js';
import { SharedManagedWriterAdmission } from './shared-managed-writer-admission.js';
import { SqliteWorkspaceWriterLease } from './workspace-writer-lease.js';

// Windows enforces share-mode exclusion on the open file object. This is not
// a general directory/process sandbox and makes no claim about other resources.
const brokerScript = String.raw`
$ErrorActionPreference = 'Stop'
$p = [IO.Path]::GetFullPath($env:LNWJUD_R08_FIXTURE_FILE)
$root = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
if (-not $p.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetFileName($p) -ne 'resource.txt' -or
    [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($p)) -notmatch '^lnwjud-r08-[A-Za-z0-9]+$') { exit 9 }
try { $f = [IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
catch [IO.IOException] {
  if (($_.Exception.HResult -band 65535) -eq 32) { [Console]::WriteLine('BUSY'); exit 0 }
  throw
}
try {
  [Console]::WriteLine('READY')
  while ($null -ne ($cmd = [Console]::ReadLine())) {
    if ($cmd -eq 'STOP') { break }
    if ($cmd -ne 'WRITE') { exit 8 }
    $b = [Text.Encoding]::UTF8.GetBytes('fixture-write')
    $f.SetLength(0); $f.Write($b,0,$b.Length); $f.Flush($true)
    [Console]::WriteLine('WROTE')
  }
} finally { $f.Dispose() }
`;
const roots: string[] = [];
afterEach(async () => {
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});
async function fixture() {
  const root = await mkdtemp(path.join(os.tmpdir(), 'lnwjud-r08-'));
  roots.push(root);
  const target = path.join(root, 'resource.txt');
  await writeFile(target, 'original');
  return { root, target };
}
function startBroker(target: string) {
  const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(brokerScript, 'utf16le').toString('base64')], {
    env: { ...process.env, LNWJUD_R08_FIXTURE_FILE: target }, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
  });
  const done = once(child, 'exit');
  const reader = createInterface({ input: child.stdout });
  const lines = reader[Symbol.asyncIterator]();
  let errors = '';
  child.stderr.on('data', (b: Buffer) => { errors += b.toString(); });
  async function line() {
    const next = await lines.next();
    if (next.done) throw new Error('Fixture broker exited: ' + errors);
    return next.value;
  }
  async function stop() {
    if (child.exitCode === null && child.signalCode === null) child.stdin.end('STOP\n');
    await done;
    reader.close();
  }
  return { child, done, line, stop, write: () => child.stdin.write('WRITE\n') };
}
function authorize(expectedOwner: string, requester: string) {
  // Test identity only, not a real authentication boundary.
  if (expectedOwner !== requester) throw new Error('FIXTURE_OWNER_MISMATCH');
}
async function seedHistoricalHold(root: string) {
  const taskDirectory = path.join(root, 'historical-fixture');
  const index = new DurableShellTaskIndex(taskDirectory, { maxConcurrentTasks: 16, inspectTask: async () => 'missing' as const });
  const reservationId = 'managed-writer-' + randomUUID();
  const taskId = randomUUID();
  const requestDigest = createHash('sha256').update(reservationId).digest('hex');
  const marker = await index.reserve({
    taskId: reservationId, requestDigest, capacityClass: 'managed_writer', mutationKind: 'opaque_contained_process',
    ownerClientId: 'old-fixture-owner', ownerWorkspaceId: 'old-workspace',
    nativeReceiptPath: path.join(root, taskId, 'containment.receipt.json'),
    nativeBinding: { taskId, reservationId, attemptId: randomUUID(), generation: 1, requestDigest,
      ownerClientId: 'old-fixture-owner', ownerSessionId: 'old-session', workspaceId: 'old-workspace' },
  });
  if (!marker.ok) throw new Error(marker.error.message);
  const markerPath = marker.value.markerPath;
  return { index, markerPath, before: await readFile(markerPath),
    originalAdmission: new SharedManagedWriterAdmission(taskDirectory, undefined, 'win32') };
}
describe.skipIf(process.platform !== 'win32')('FIX-09-R08 bounded resource feasibility (test only)', () => {
  it('rejects a different synthetic owner before starting a broker', () => {
    expect(() => authorize('fixture-owner', 'other')).toThrow('FIXTURE_OWNER_MISMATCH');
    expect(() => authorize('fixture-owner', 'fixture-owner')).not.toThrow();
  });
  it('allows a normal fixture lease and bounded write while a competing process is denied; preserves historical marker', async () => {
    const { root, target } = await fixture();
    const old = await seedHistoricalHold(root);
    expect(await old.originalAdmission.holdExclusiveProbe('old-workspace')).toMatchObject({ ok: false });
    authorize('fixture-owner', 'fixture-owner');
    const broker = startBroker(target);
    try {
      expect(await broker.line()).toBe('READY');
      const competitor = startBroker(target);
      try { expect(await competitor.line()).toBe('BUSY'); } finally { await competitor.stop(); }
      // Separate synthetic index, not an independent production environment.
      const data = path.join(root, 'new-fixture');
      await mkdir(data);
      const admission = new SharedManagedWriterAdmission(path.join(data, 'tasks'));
      const lease = new SqliteWorkspaceWriterLease(path.join(data, 'leases.sqlite'), Date.now, admission);
      const acquired = await lease.acquire('new-fixture', 'fixture-owner', 'new-session', 60);
      if (!acquired.ok) throw new Error(acquired.error.message);
      const proof = acquired.value;
      const call = await lease.begin('new-fixture', 'fixture-owner', 'new-session', 'bounded-call', proof);
      if (!call.ok) throw new Error(call.error.message);
      try {
        const entered = await admission.enter({ actorClientId: 'fixture-owner', actorSessionId: 'new-session', workspaceId: 'new-fixture', kind: 'synchronous_mutation' });
        if (!entered.ok) throw new Error(entered.error.message);
        try {
          await writeFile(path.join(root, 'fixture-audit.json'), JSON.stringify({
            kind: 'bounded-fixture-start', historicalTermination: 'unknown',
            historicalMarkerSha256: createHash('sha256').update(old.before).digest('hex'),
          }), { flag: 'wx' });
          broker.write();
          expect(await broker.line()).toBe('WROTE');
          await broker.stop();
        } finally {
          await broker.stop(); // verify the exact fixture child exited before releasing admission
          await entered.value.releaseAfterVerifiedTermination();
        }
      } finally {
        await lease.end('new-fixture', 'bounded-call', proof.generation);
        expect(await lease.release('new-fixture', 'fixture-owner', 'new-session', proof)).toMatchObject({ ok: true });
      }
      expect(await readFile(target, 'utf8')).toBe('fixture-write');
      expect(await readFile(old.markerPath)).toEqual(old.before);
      expect(await old.index.diagnostics()).toMatchObject({ unresolved_reservations: 1, exclusive_writer_blocked: true });
      expect(await old.originalAdmission.holdExclusiveProbe('old-workspace')).toMatchObject({ ok: false });
    } finally { await broker.stop(); }
  }, 30000);
  it('refuses acquisition while a pre-existing writer has an exclusive handle', async () => {
    const { target } = await fixture();
    const old = startBroker(target);
    try {
      expect(await old.line()).toBe('READY');
      const candidate = startBroker(target);
      try { expect(await candidate.line()).toBe('BUSY'); } finally { await candidate.stop(); }
    } finally { await old.stop(); }
    expect(await readFile(target, 'utf8')).toBe('original');
  }, 15000);
  it('simultaneous broker attempts grant exactly one exclusive handle', async () => {
    const { target } = await fixture();
    const a = startBroker(target), b = startBroker(target);
    try { expect((await Promise.all([a.line(), b.line()])).sort()).toEqual(['BUSY', 'READY']); }
    finally { await Promise.all([a.stop(), b.stop()]); }
  }, 15000);
  it('bounds isolation to the held file and only to the lifetime of the handle', async () => {
    const first = await fixture();
    const other = await fixture();
    const broker = startBroker(first.target);
    try {
      expect(await broker.line()).toBe('READY');
      const otherWriter = startBroker(other.target);
      try { expect(await otherWriter.line()).toBe('READY'); } finally { await otherWriter.stop(); }
    } finally { await broker.stop(); }
    const later = startBroker(first.target);
    try { expect(await later.line()).toBe('READY'); } finally { await later.stop(); }
  }, 15000);
  it('interrupted fixture broker leaves only start audit and no historical terminal claim', async () => {
    const { root, target } = await fixture();
    const audit = path.join(root, 'fixture-audit.json');
    const broker = startBroker(target);
    try {
      expect(await broker.line()).toBe('READY');
      await writeFile(audit, JSON.stringify({ kind: 'bounded-fixture-start', historicalTermination: 'unknown' }), { flag: 'wx' });
      // Kill only this test's own process, not any installed service or writer.
      broker.child.kill();
      await broker.done;
      const next = startBroker(target);
      try { expect(await next.line()).toBe('READY'); } finally { await next.stop(); }
      expect(JSON.parse(await readFile(audit, 'utf8'))).toEqual({ kind: 'bounded-fixture-start', historicalTermination: 'unknown' });
      expect(await readFile(target, 'utf8')).toBe('original');
    } finally { await broker.stop(); }
  }, 15000);
});
