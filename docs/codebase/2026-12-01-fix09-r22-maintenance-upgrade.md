# FIX-09 R22 qualified maintenance upgrade design

## Baseline and incident

FIX-08 qualification source: 48e3507c0bb2c783587bbb9ce93449a5047c0941.
Upstream v5.9.7 native source (R20 tree): a5206a0cb2b499aa0bc87999cd32ea8651836c49,
based on 85264496cfdbb878d2db5fbb68f3552d7aa2f2e7.
R21B authenticated reconciliation refused: protected attempt and witness missing.
The application marker remains held, generation 9, active calls zero.
The attempted v5.9.7 installation failed; the FIX-08 uninstaller returned
SERVICE_REMOVE_PREFLIGHT_UNVERIFIED / NATIVE_CONTAINMENT_UNRESOLVED.
That generic error was observed while the service was stopped. It does not
identify which removal-safety condition would fail with the service running.
R21B independently confirms the historical evidence deficit.

## Source review and actual compatibility tests

FIX-08 PrepareManualRemoval authenticates the installed service and requires
an elevated caller, unmanaged update state, drained RPCs, verified native
attempts, absent exact Jobs, consistent durable ledger and witness inventory.
RemovalAdmission.Freeze persists a service-owned removal fence. Uninstall
rechecks the preflight, stops and deletes the service, then clears the fence
after confirmed SCM deletion. This is not a read-only diagnostic. Do not
invoke it as a probe. Do not weaken it or clear its fence manually.

FIX-08 ServiceAttemptLedgerPersistence accepts schemas 1, 2 and 3 and uses
separate managed-writer witness files. It can save schema 3 for
AdmissionRegistered or NativeDispatchBootId. Upstream accepts only schemas
1 and 2, rejects unmapped JSON members, and lacks NativeDispatchBootId.
Phase number 6 has different implementation names and must not be assumed
semantically equivalent. The upstream reader does not implement the FIX-08
separate witness contract. Merely rewriting a version number or dropping
a field would lose evidence.

Fixture MaintenanceCompatibility links no installed service: it loads the
actual separately built native test assemblies in separate processes and
invokes their persistence reader against synthetic temp files. It checks
the original held flag and byte hashes after every read or refusal.

Case                         FIX-08       v5.9.7
schema 2                     accepts      accepts
schema 3                     accepts      rejects
schema 3 with boot ID        accepts      rejects
schema 2 with extra boot ID  accepts      rejects
schema 99                    rejects      rejects

Both native test assemblies and fixture build: zero warnings/errors.
13 top-level checks passed (FIX-08 7; upstream 6), including the existing
manual removal fence, missing evidence (7 nested scenarios) and upstream
post-reboot recovery regressions. Exit 0. No full installer test, no live
native store inspection. Schema of the actual installed ledger remains
unverified; the compatibility hazard is demonstrated, not assumed present.

## Proposed design, not a deployed capability

A qualified successor must preserve the FIX-08 authority and evidence
contract while incorporating the v5.9.7 prevention fix. Start with an
explicit compatibility review/merge, not replacement of native store files.
Keep schema-3 reading/writing and witness validation, strict unknown-field
refusal, original binding/boot identity, removal protection and historical
unknown semantics. Reconcile overlapping phase-6 and registration behavior
with positive/negative tests. No new native attempt for a missing historical
binding; no artificial terminal receipt.

Distinguish retirement/uninstall from a separately authenticated maintenance
transition. The existing removal path stays unchanged. A maintenance
transition would require a trusted authority supported by the *installed*
predecessor, exact signed/verified predecessor and successor identities,
exclusive admission, real process/Job quiescence, a durable transition
record and independently verified compatibility. Unknown execution or
unqualified authority must refuse. An application-level approval alone
cannot authorize replacement of the protected service. The installed
FIX-08 has no demonstrated authorized upgrade entry point for this case.
A new installer alone cannot make that entry point exist.

Before any production integration, qualify a supported authority path
in disposable Windows environments. If none exists, keep the original
installation and reservation intact and use the official independent
environment migration procedure. Do not replace service files out of band
or evade the predecessor's removal preflight.

## R23 acceptance and stop conditions

1. Construct a successor compatibility candidate from the exact FIX-08
   baseline and narrowly port upstream registration changes. Review native
   protocol, persistence, witness and updater contracts; no production deploy.
2. Test actual parser/writer round trips on synthetic v1/v2/v3 stores,
   terminal/unknown/import-held and registered attempts, witness mismatch,
   unknown fields, aliases and corrupt/missing stores. Preserve provenance
   and byte-identical original evidence; refuse unsupported conversion.
3. Assess existing authenticated maintenance/update APIs. No implementation
   may introduce a route that bypasses predecessor authority. If none is
   available, stop same-host upgrade development and record the blocker.
4. Only if a supported path exists, exercise an actual old/new installer
   pair, matching service and retained fixture state on a disposable hosted
   Windows runner. Inject failures before/during/after handoff, require
   safe refusal or supported rollback without restoring stale authority,
   verify unchanged historical hold and admission. Never run on the host.
5. Independent review and explicit authorization are required before any
   installed runtime change. Even a successful upgrade does not resolve
   missing historical evidence or permit writing to the held workspace.

R22 decision: design and compatibility qualification PASS; in-place upgrade
NOT QUALIFIED. No actual installer execution, force release, ledger edit,
service reconfiguration, or production state change.
