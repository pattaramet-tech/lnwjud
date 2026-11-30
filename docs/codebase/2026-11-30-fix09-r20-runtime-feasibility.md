# FIX-09 R20 final runtime feasibility and implementation decision

## Qualified baseline

Candidate d03a624adbad42c48261a1c15708ba068ce66f7c.
Hosted run https://github.com/pattaramet-tech/lnwjud/actions/runs/46453175573 completed successfully.
R10–R19 qualified independent non-admin principals, concurrent isolation,
owner-controlled fixture records, real native application dispatch, protected
one-shot journal, runtime-client interruption, exact native reattachment,
native reservation reconciliation, real stale-grace expiry, call-fence recovery
and transaction closure. The synthetic historical reservation stayed held.
Native application regression: 4/4 passed.

## Source review and decision

The qualified candidate is based on upstream v5.9.7. The application production
writer admission and native service sources were not changed to implement a
takeover endpoint. The new takeover implementation is fixture-only.
Earlier FIX-07 changes narrowly classify git worktree list as read-only.

- apps/cli/src/runtime/stdio-mcp-runtime.ts and
  apps/desktop/src/main/desktop-services.ts construct shared writer admission
  over background-tasks under the resolved data path and the same writer
  lease database.
- packages/capabilities/src/durable-shell-task-index.ts reports global
  exclusive_writer_blocked while reservation markers remain.
- packages/capabilities/src/workspace-writer-lease.ts uses native admission
  before abandoned lease recovery; an expired lease does not prove native
  termination or remove an unknown reservation.
- native/windows-containment-helper/ServiceAttemptLedger.cs retains the
  missing-native-evidence refusal.
- docs/codebase/2026-11-11-windows-writer-recovery.md explicitly requires a
  separate host or VM when exact historical evidence is unavailable.

R19 is not proof that a historical same-user or privileged process cannot
write to a new directory on the same machine. Its old writer was a distinct,
non-admin fixture principal and the protected supervisor remained alive.
A new data directory, new Git worktree, new lease generation, or a changed
owner flag cannot establish OS isolation. Neither an ACL-only retrofit nor
an override of the missing-evidence rule is a qualified production solution.

**Decision:** do not install the test fixture or introduce a bypass into
the live service. End incremental fixture expansion for this recovery goal.
Use the ordinary official runtime in a genuinely independent environment.
Do not claim the original reservation is released. If exact authenticated
original evidence is discovered, use the documented native reconciliation
route instead.

## Practical implementation runbook

1. Read-only source-side verification: reconnect the original owning client
   and read task_list, recovery_status, self_heal_plan and
   workspace_writer_lease_status. Record aggregate counts and reason codes,
   not tokens. Check actual app version in the application and preserve
   the original native records. If the original evidence is available,
   use only the supported reconciliation path with owner authorization.
2. If evidence is unavailable, choose a separate Windows host or isolated
   VM. Confirm administrative authority, available resources, independent
   OS and disk, separate native service and application data. Disable shared
   writable host folders, network mounts and linked Git objects. Use separate
   credentials and independent writable external systems; do not grant a
   destination writer access to shared production resources.
3. Preserve a consistent read-only snapshot of the original project,
   including uncommitted/untracked changes, and preserve original lnwjud
   data/native records separately. Review snapshot consistency and secrets.
   Record exact repository HEAD, branch, relevant hashes and dirty status.
   Do not reset, clean or relocate the original project.
4. Install matching official all-users Setup on the independent destination.
   Use an ordinary clone with independent Git storage. Transfer only reviewed
   project files and reconstruct remaining goals from the retained checkpoint.
   Never copy the original lnwjud database, markers, lease or automation
   credentials. Compare source snapshot and destination content.
5. Register the destination project and connect the destination MCP client.
   Check runtime health and new admission counts. Acquire normal writer lease,
   execute a bounded non-production mutation/test in a new scratch workspace,
   verify native terminal evidence and release. Confirm no remaining new
   reservation or active call. Repeat project-specific tests before resuming.
6. Resume authorized project work in the verified independent environment.
   Keep original historical execution unknown and its hold untouched.
   Do not retry an interrupted operation until its side effects are reviewed.

Acceptance: original records preserved; no shared writable resource; matching
destination service; destination native evidence and normal lease lifecycle
verified; new workspace tests pass. Stop on unknown isolation or conflicting
credentials. No merge, deployment, migration of production data or installer
replacement on the original host is implied.

## Limits

R20 is source review and operational design, not production recovery.
The original runtime connection is unavailable during the host review,
so current reservation counts and exact native reason are unverified.
Administrative destination provisioning has not been performed. The actual
application version must be checked in the application rather than inferred
from executable metadata. No production files, installed service, safety
policy, ledger or reservation were changed.
