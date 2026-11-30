// Hosted fixture supervisor only. No runtime endpoint.
import {createHash} from 'node:crypto';
import {readFileSync,realpathSync,lstatSync} from 'node:fs';
import path from 'node:path';
import {initialize,claim,inspect,complete} from './takeover-transaction.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const [mode,rootArg]=process.argv.slice(2);
try {
 if(process.platform!=='win32'||process.env.GITHUB_ACTIONS!=='true'||process.env.RUNNER_OS!=='Windows'||
 process.env.LNWJUD_R10_RUNNER_ENVIRONMENT!=='github-hosted'||process.env.GITHUB_REF!=='refs/heads/test/fix09-r19-call-fence-recovery'||
 !['init','claim','inspect','complete','replay-check'].includes(mode))throw new Error('R17_HOSTED_ONLY');
 const root=path.resolve(rootArg), norm=x=>path.normalize(x).toLowerCase();
 if(norm(path.dirname(root))!==norm(process.env.ProgramData)||!/^lnwjud-r10-[a-f0-9]{32}$/.test(path.basename(root)))throw new Error('R17_ROOT_INVALID');
 const owner=path.join(root,'owner-authority'), state=path.join(root,'integration-state');
 for(const p of [root,owner,state])if(!lstatSync(p).isDirectory()||norm(realpathSync(p))!==norm(p))throw new Error('R17_ALIAS_REFUSED');
 const file=path.join(state,'takeover.sqlite');
 const bytes=readFileSync(path.join(owner,'approval.json')), approval=JSON.parse(bytes);
 const scope={runId:approval.runId,nonce:approval.nonce,newSid:approval.newSid,approvalSha:hash(bytes),markerSha:approval.historicalMarkerSha256};
 if(scope.runId!==process.env.GITHUB_RUN_ID||approval.historicalTermination!=='unknown')throw new Error('R17_SCOPE_INVALID');
 if(mode==='init')initialize(file,scope);
 else if(mode==='claim')claim(file,scope);
 else if(mode==='complete'){
   const result=readFileSync(path.join(root,'native-writer-state','recovery-result.json'));
   const r=JSON.parse(result);
   if(r.fixture!==true||r.sid!==scope.newSid||r.nonce!==scope.nonce||
      r.nativeState!=='terminal_verified'||r.exitCode!==0||r.activeProcesses!==0||
      r.reservations!==0||r.activeCalls!==0||r.leaseState!=='unleased'||
      !Number.isSafeInteger(r.previousGeneration)||r.generation!==r.previousGeneration+1||
      r.historicalTermination!=='unknown')throw new Error('R19_COMPLETION_EVIDENCE_INVALID');
   complete(file,scope,hash(result));
 }
 else if(mode==='replay-check'){
   let refused=false;try{claim(file,scope)}catch(e){if(e.message!=='R17_APPROVAL_ALREADY_CONSUMED')throw e;refused=true;}
   if(!refused)throw new Error('R17_REPLAY_ACCEPTED');
 }
 console.log('R17_TRANSACTION_'+mode.toUpperCase().replaceAll('-','_')+' '+JSON.stringify(inspect(file,scope)));
}catch(e){console.error('R17_TRANSACTION_FAILURE '+(e?.message?.match(/^R17_[A-Z_]+$/)?.[0]??'R17_INTERNAL_ERROR'));process.exitCode=1;}
