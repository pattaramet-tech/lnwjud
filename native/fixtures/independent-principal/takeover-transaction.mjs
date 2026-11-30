// Fixture-only durable transaction. The caller must be the protected
// owner of the journal directory. This is not a production trust root.
import { DatabaseSync } from 'node:sqlite';
import { openSync, closeSync, lstatSync } from 'node:fs';
const sha=/^[a-f0-9]{64}$/;
const noncePattern=/^[a-f0-9]{32}$/;
const sidPattern=/^S-1-[0-9]+(?:-[0-9]+)+$/;
function valid(s) {
  return s && typeof s.runId==='string' && /^\d+$/.test(s.runId)
    && typeof s.nonce==='string' && noncePattern.test(s.nonce)
    && typeof s.newSid==='string' && sidPattern.test(s.newSid)
    && [s.approvalSha,s.markerSha].every(x=>typeof x==='string'&&sha.test(x));
}
function openExisting(file,readOnly=false){
  if(!lstatSync(file).isFile())throw new Error('R17_JOURNAL_INVALID');
  const db=new DatabaseSync(file,{readOnly});
  db.exec('PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;');
  if(!readOnly)db.exec('PRAGMA synchronous=FULL;');
  return db;
}
function match(row,scope){
  if(!valid(scope)||!row||row.run_id!==scope.runId||row.nonce!==scope.nonce||row.new_sid!==scope.newSid||
    row.approval_sha!==scope.approvalSha||row.marker_sha!==scope.markerSha||row.historical_termination!=='unknown')
    throw new Error('R17_SCOPE_MISMATCH');
}
function transaction(db,fn){
  db.exec('BEGIN IMMEDIATE');
  try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}
}
const select='SELECT * FROM takeover WHERE id=1';
export function initialize(file,scope){
  if(!valid(scope))throw new Error('R17_SCOPE_INVALID');
  // Never recreate an existing journal, including a partially initialized one.
  closeSync(openSync(file,'wx'));
  const db=openExisting(file);
  try{
    db.exec('PRAGMA journal_mode=DELETE;');
    transaction(db,()=>{
      db.exec(`CREATE TABLE takeover (
        id INTEGER PRIMARY KEY CHECK(id=1), run_id TEXT NOT NULL, nonce TEXT NOT NULL,
        new_sid TEXT NOT NULL, approval_sha TEXT NOT NULL, marker_sha TEXT NOT NULL,
        historical_termination TEXT NOT NULL CHECK(historical_termination='unknown'),
        state TEXT NOT NULL CHECK(state IN ('approved','claimed','completed')),
        evidence_sha TEXT, CHECK((state='completed')=(evidence_sha IS NOT NULL))
      ) STRICT`);
      db.prepare("INSERT INTO takeover VALUES(1,?,?,?,?,?,'unknown','approved',NULL)").run(scope.runId,scope.nonce,scope.newSid,scope.approvalSha,scope.markerSha);
    });
  }finally{db.close();}
}
export function claim(file,scope){
  const db=openExisting(file);
  try{return transaction(db,()=>{
    const row=db.prepare(select).get();match(row,scope);
    if(row.state!=='approved')throw new Error('R17_APPROVAL_ALREADY_CONSUMED');
    if(db.prepare("UPDATE takeover SET state='claimed' WHERE id=1 AND state='approved'").run().changes!==1)
      throw new Error('R17_CLAIM_REFUSED');
    return 'claimed';
  });}finally{db.close();}
}
export function inspect(file,scope){
  const db=openExisting(file,true);
  try{
    const row=db.prepare(select).get();match(row,scope);
    if(!['approved','claimed','completed'].includes(row.state)||
      (row.state==='completed'?!sha.test(row.evidence_sha??''):row.evidence_sha!==null))throw new Error('R17_JOURNAL_INVALID');
    return {state:row.state,recovery:row.state==='claimed'?'manual_review_no_redispatch':row.state==='completed'?'closed':'not_dispatched_by_owner',historicalTermination:'unknown',evidenceSha:row.evidence_sha};
  }finally{db.close();}
}
// Called only by the fixture owner after checking native terminal status,
// exact client exit and snapshots. The hash alone is NOT terminal proof.
export function complete(file,scope,evidenceSha){
  if(typeof evidenceSha!=='string'||!sha.test(evidenceSha))throw new Error('R17_EVIDENCE_INVALID');
  const db=openExisting(file);
  try{return transaction(db,()=>{
    const row=db.prepare(select).get();match(row,scope);
    if(row.state!=='claimed')throw new Error('R17_COMPLETION_REFUSED');
    if(db.prepare("UPDATE takeover SET state='completed',evidence_sha=? WHERE id=1 AND state='claimed'").run(evidenceSha).changes!==1)
      throw new Error('R17_COMPLETION_REFUSED');
    return 'completed';
  });}finally{db.close();}
}
