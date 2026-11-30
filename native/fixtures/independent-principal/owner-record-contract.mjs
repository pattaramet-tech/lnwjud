// Fixture-only record validation. Trust comes from the protected runner
// owner and Windows ACLs, not from this JSON schema or a caller assertion.
const sid = /^S-1-[0-9]+(?:-[0-9]+)+$/;
const sha = /^[a-f0-9]{64}$/;
export function validateOwnerRecords(plan, approval, expected) {
  const fail = () => { throw new Error('R16_OWNER_RECORD_REFUSED'); };
  if (!plan || !approval || !expected ||
      plan.kind !== 'r16-owner-plan' || approval.kind !== 'r16-owner-approval' ||
      ![plan.ownerSid, plan.oldSid, plan.newSid].every(x => typeof x === 'string' && sid.test(x)) ||
      new Set([plan.ownerSid,plan.oldSid,plan.newSid]).size !== 3 ||
      plan.newSid !== expected.sid || approval.newSid !== expected.sid ||
      approval.ownerSid !== plan.ownerSid ||
      typeof expected.runId !== 'string' || !/^\d+$/.test(expected.runId) ||
      plan.runId !== expected.runId || approval.runId !== expected.runId ||
      typeof expected.nonce !== 'string' || !/^[a-f0-9]{32}$/.test(expected.nonce) ||
      plan.nonce !== expected.nonce || approval.nonce !== expected.nonce ||
      plan.destination !== 'new' || plan.state !== 'native-writer-state' ||
      plan.historicalTermination !== 'unknown' || approval.historicalTermination !== 'unknown' ||
      typeof plan.historicalSha256 !== 'string' || !sha.test(plan.historicalSha256) ||
      plan.historicalSha256 !== expected.historicalSha256 ||
      typeof approval.planSha256 !== 'string' || !sha.test(approval.planSha256) ||
      approval.planSha256 !== expected.planSha256 ||
      typeof approval.historicalMarkerSha256 !== 'string' || !sha.test(approval.historicalMarkerSha256)) fail();
  return {ownerSid:plan.ownerSid, historicalMarkerSha256:approval.historicalMarkerSha256};
}
