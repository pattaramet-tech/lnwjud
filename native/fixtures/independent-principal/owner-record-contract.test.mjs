import {test} from 'node:test';
import assert from 'node:assert/strict';
import {validateOwnerRecords} from './owner-record-contract.mjs';
const expected={sid:'S-1-5-21-1-1003',runId:'123',nonce:'a'.repeat(32),historicalSha256:'b'.repeat(64),planSha256:'c'.repeat(64)};
const plan={kind:'r16-owner-plan',ownerSid:'S-1-5-21-1-1001',oldSid:'S-1-5-21-1-1002',newSid:expected.sid,runId:expected.runId,nonce:expected.nonce,historicalSha256:expected.historicalSha256,destination:'new',state:'native-writer-state',historicalTermination:'unknown'};
const approval={kind:'r16-owner-approval',ownerSid:plan.ownerSid,newSid:expected.sid,runId:expected.runId,nonce:expected.nonce,planSha256:expected.planSha256,historicalMarkerSha256:'d'.repeat(64),historicalTermination:'unknown'};
test('exact bounded owner record',()=>assert.deepEqual(validateOwnerRecords(plan,approval,expected),{ownerSid:plan.ownerSid,historicalMarkerSha256:approval.historicalMarkerSha256}));
for(const [label,p,a,e] of [
  ['old SID',plan,approval,{...expected,sid:plan.oldSid}],
  ['owner SID reused', {...plan,ownerSid:plan.newSid}, {...approval,ownerSid:plan.newSid}, expected],
  ['wrong nonce',plan,approval,{...expected,nonce:'e'.repeat(32)}],
  ['wrong run',plan,approval,{...expected,runId:'124'}],
  ['wrong owner',plan,{...approval,ownerSid:plan.oldSid},expected],
  ['wrong target',{...plan,destination:'old'},approval,expected],
  ['wrong state',{...plan,state:'integration-state'},approval,expected],
  ['historical claim',plan,{...approval,historicalTermination:'verified'},expected],
  ['plan digest mismatch',plan,{...approval,planSha256:'f'.repeat(64)},expected],
  ['record digest mismatch',plan,approval,{...expected,historicalSha256:'f'.repeat(64)}],
  ['invalid marker hash',plan,{...approval,historicalMarkerSha256:'bad'},expected],
  ['missing approval',plan,null,expected],
])test('reject '+label,()=>assert.throws(()=>validateOwnerRecords(p,a,e),/R16_OWNER_RECORD_REFUSED/));
