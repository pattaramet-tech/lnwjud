import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { WindowsNativeAuthority } from '@lnwjud/process';
import type { WindowsContainmentServiceClient, WindowsContainmentRpcRequest } from '../../process/src/windows-native-authority.js';
import { SharedManagedWriterAdmission } from './shared-managed-writer-admission.js';
import { SqliteWorkspaceWriterLease } from './workspace-writer-lease.js';
import { DurableShellTaskIndex } from './durable-shell-task-index.js';

describe('R14 native fixture ordering', () => {
  for (const premature of [true,false]) {
    it(premature ? 'reproduces authenticated pre-dispatch abort by competing lease probe' : 'keeps the dispatched attempt held during a competing lease probe', async () => {
      const root=await mkdtemp(path.join(os.tmpdir(),'lnwjud-r14-order-'));
      try {
        let phase=6, aborts=0;
        const client: WindowsContainmentServiceClient={
          async request<T>(request:WindowsContainmentRpcRequest):Promise<T> {
            if (!('identity' in request)) throw new Error('unexpected RPC');
            switch(request.command) {
              case 'register_managed_writer': phase=6; break;
              case 'prepare': if(phase===6) phase=0; break;
              case 'run': if(phase===0) phase=3; break;
              case 'abort': aborts++; if(phase===6 || phase===0) phase=2; break;
              case 'inspect': break;
              default: throw new Error('unexpected RPC '+request.command);
            }
            return {identity:request.identity,phase,reservationHeld:phase===0||phase===3,
              ...(phase===3?{targetPid:12345}:{}),
              ...(phase===4?{outcome:0,exitCode:0,activeProcesses:0}:{})} as T;
          },
          async startWatcher() { throw new Error('not used'); },
        };
        const authority=new WindowsNativeAuthority({helper:{executable:path.join(root,'helper.exe'),sha256:'a'.repeat(64),buildId:'lnwjud-containment-v2'},pin:{modulePath:path.join(root,'pin.node'),sha256:'a'.repeat(64)},profileDirectory:root},client);
        const tasks=path.join(root,'tasks');
        const admission=new SharedManagedWriterAdmission(tasks,authority,'win32');
        const lease=new SqliteWorkspaceWriterLease(path.join(root,'lease.sqlite'),Date.now,admission);
        const proof=await lease.acquire('workspace','owner','session',180);
        if(!proof.ok) throw new Error(proof.error.message);
        expect((await lease.begin('workspace','owner','session','call',proof.value)).ok).toBe(true);
        const taskId=randomUUID();
        const entered=await admission.enter({actorClientId:'owner',actorSessionId:'session',workspaceId:'workspace',kind:'contained_process',nativeTaskId:taskId,nativeReceiptPath:path.join(root,taskId,'containment.receipt.json')});
        if(!entered.ok || !entered.value.nativeBinding) throw new Error('admission failed');
        const binding=entered.value.nativeBinding;
        const index=new DurableShellTaskIndex(tasks,{maxConcurrentTasks:16,inspectTask:async()=>'missing' as const});
        expect((await index.diagnostics()).unresolved_reservations).toBe(1);
        const compete=()=>lease.acquire('workspace','competitor','other-session',60);
        if(premature) {
          expect((await compete()).ok).toBe(false);
          expect(aborts).toBe(1);
          expect((await index.diagnostics()).unresolved_reservations).toBe(0);
        }
        const submitted=await authority.submitProcess({binding,executable:path.join(root,'fixture.exe'),args:[],cwd:root,timeoutMs:1000,environment:{}});
        if(premature) {
          expect(submitted.observation.state).toBe('launch_not_started');
        } else {
          expect(submitted.observation.state).toBe('running');
          expect((await compete()).ok).toBe(false);
          expect(aborts).toBe(0);
          expect((await index.diagnostics()).unresolved_reservations).toBe(1);
          expect(await submitted.handle.observe()).toMatchObject({state:'running',targetPid:12345});
          phase=4;
          expect(await submitted.handle.observe()).toMatchObject({state:'terminal_verified',exitCode:0,activeProcesses:0});
          await entered.value.releaseAfterVerifiedTermination();
          expect((await index.diagnostics()).unresolved_reservations).toBe(0);
        }
        await lease.end('workspace','call',proof.value.generation);
        expect((await lease.release('workspace','owner','session',proof.value)).ok).toBe(true);
      } finally { await rm(root,{recursive:true,force:true}); }
    });
  }
});
