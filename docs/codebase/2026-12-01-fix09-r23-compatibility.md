# FIX-09 R23 compatibility integration and maintenance disposition

## Baselines
FIX-08 candidate source 48e3507c0bb2c783587bbb9ce93449a5047c0941.
Upstream v5.9.7 85264496cfdbb878d2db5fbb68f3552d7aa2f2e7.
R22 qualification 579b8ce8ffa66eb90cc3114d8b69389711663bcb.
Work is performed only in a fresh independent source clone.

## Integration decision
Both implementations register Windows managed writers in native authority
before publishing an application marker. FIX-08 returns a service-generated
fresh reservation/attempt/digest, persists an independent witness and uses
schema 3 for registration/boot evidence. Upstream uses a client-proposed
managed-writer-v2 binding and exact-binding acknowledgment with schema 1/2.
These are different contracts. Replacing the FIX-08 registration or ledger
with upstream would lose the original compatibility guarantees. Retain
FIX-08's complete native contract, including removal admission and fence.
No native helper, updater, installer or native persistence code changed.

FIX-08 already suppresses reboot recovery on missing native evidence and
owner mismatch, and marks a missing-evidence conflict non-recoverable.
Port the upstream manual_review classification for that specific error and
append the independent-environment guidance; retain all other conflict
semantics. Extend the existing missing-evidence regression to verify the
manual review and guidance together with byte-identical marker preservation,
no abort and no reboot recovery.

## Local evidence
- 85/85 tests across shared admission, admission recovery, workspace lease,
  Windows native attempt and Windows native authority service suites.
- TypeScript project build exit 0.
- Build exact candidate native test assembly and isolated compatibility
  fixture: both zero warnings/errors.
- 10/10 top-level native fixture checks: synthetic schema 1,2,3 and boot
  field compatibility, unknown-schema rejection, actual manual-removal
  fence, managed-writer registration/witness durability, durable ledger
  restart and legacy missing-evidence regression (7 nested scenarios).
  Fixture reads preserve held state and exact bytes; existing native tests
  exercise synthetic stores only. No real service or installed store.
- R22 already demonstrated upstream schema-3/extra-field rejection.
  R23 does not claim upstream native API compatibility by substitution.

## Existing authority assessment
WindowsContainmentServiceInstaller.PrepareManualRemoval requires an
authenticated elevated caller, unmanaged update state, drained RPCs and
verified native ledger/Jobs/witnesses before fencing removal.
The native managed updater is a separate path: WindowsServiceUpdateRuntime
Inspect/Prepare require accepted baseline, eligible authority and transaction
state; Enroll requires a managed launch, authenticated baseline package,
verified evidence and matching installed layout/slot. NativeUpdateEligibility
blocks unresolved history/writers. The legacy worker separately advertises
TRANSACTION_BOOTSTRAP_ONLY. It would be incorrect to conclude from the legacy
worker alone that all managed updater functionality is absent.

No supported transition for the current unresolved FIX-08 installation has
been established. No installed baseline acceptance/authority has been
verified for that transition. The current reservation lacks both protected
attempt and witness (R21B), and no retry/reboot can supply them. A candidate
cannot grant itself authority to replace the installed predecessor.
Therefore stop same-host upgrade implementation and do not build an
installer for attempted in-place replacement. Do not change predecessor
removal checks, forge evidence, or replace service files manually.

## Outcome
Compatibility integration PASS (targeted local qualification).
In-place maintenance upgrade BLOCKED / NOT QUALIFIED.
No installer trial, hosted CI, live installation changes or actual
reservation recovery performed. No claim of complete release readiness.
Recommended operational route: maintain original installation and
historical hold; use the R20 independent environment migration runbook if
continuing with lnwjud, or continue authorized work through a separately
qualified independent environment. Original evidence recovery remains
possible only if authentic original evidence becomes available.
