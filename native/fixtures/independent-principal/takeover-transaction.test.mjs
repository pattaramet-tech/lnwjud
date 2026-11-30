import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {initialize,claim,inspect,complete} from './takeover-transaction.mjs';
const scope={runId:'123',nonce:'a'.repeat(32),newSid:'S-1-5-21-1-1003',approvalSha:'b'.repeat(64),markerSha:'c'.repeat(64)};
const evidence='d'.repeat(64);
function fixture(t){const root=mkdtempSync(path.join(tmpdir(),'lnwjud-r17-'));t.after(()=>rmSync(root,{recursive:true,force:true}));return path.join(root,'owner.sqlite');}
test('one claim, exact completion, reopen closed',t=>{
 const f=fixture(t);initialize(f,scope);assert.equal(inspect(f,scope).state,'approved');
 assert.equal(claim(f,scope),'claimed');assert.equal(complete(f,scope,evidence),'completed');
 assert.deepEqual(inspect(f,scope),{state:'completed',recovery:'closed',historicalTermination:'unknown',evidenceSha:evidence});
 assert.throws(()=>claim(f,scope),/R17_APPROVAL_ALREADY_CONSUMED/);
 assert.throws(()=>complete(f,scope,evidence),/R17_COMPLETION_REFUSED/);
});
test('never initialize twice or recreate incomplete journal',t=>{
 const f=fixture(t);writeFileSync(f,'');assert.throws(()=>initialize(f,scope),/EEXIST/);
 assert.throws(()=>claim(f,scope));assert.equal(readFileSync(f).length,0);
});
test('missing journal is not initialized by recovery',t=>{const f=fixture(t);assert.throws(()=>inspect(f,scope),/ENOENT/);assert.throws(()=>claim(f,scope),/ENOENT/);});
test('reject wrong scope and preserve approved state',t=>{
 const f=fixture(t);initialize(f,scope);
 for(const wrong of [{runId:'124'},{nonce:'e'.repeat(32)},{newSid:'S-1-5-21-1-1004'},{approvalSha:'e'.repeat(64)},{markerSha:'e'.repeat(64)}])
   assert.throws(()=>claim(f,{...scope,...wrong}),/R17_SCOPE_MISMATCH/);
 assert.equal(inspect(f,scope).state,'approved');assert.throws(()=>complete(f,scope,evidence),/R17_COMPLETION_REFUSED/);
});
const moduleUrl=new URL('./takeover-transaction.mjs',import.meta.url).href;
const code="import {claim} from "+JSON.stringify(moduleUrl)+";try{claim(process.argv[1],JSON.parse(process.argv[2]));process.exit(77)}catch(e){process.exit(e.message==='R17_APPROVAL_ALREADY_CONSUMED'?78:79)}";
const args=f=>['--input-type=module','-e',code,f,JSON.stringify(scope)];
test('abrupt client exit after committed claim: reopen retains unknown, no redispatch',t=>{
 const f=fixture(t);initialize(f,scope);const child=spawnSync(process.execPath,args(f),{timeout:10000});
 assert.equal(child.status,77);assert.deepEqual(inspect(f,scope),{state:'claimed',recovery:'manual_review_no_redispatch',historicalTermination:'unknown',evidenceSha:null});
 assert.throws(()=>claim(f,scope),/R17_APPROVAL_ALREADY_CONSUMED/);
 assert.throws(()=>complete(f,scope,'bad'),/R17_EVIDENCE_INVALID/);
 assert.equal(inspect(f,scope).state,'claimed');
});
test('two independent claim processes: exactly one wins',async t=>{
 const f=fixture(t);initialize(f,scope);
 const run=()=>new Promise((resolve,reject)=>{const child=spawn(process.execPath,args(f),{stdio:'ignore'});child.on('error',reject);child.on('exit',resolve);});
 assert.deepEqual((await Promise.all([run(),run()])).sort(),[77,78]);assert.equal(inspect(f,scope).state,'claimed');
});
