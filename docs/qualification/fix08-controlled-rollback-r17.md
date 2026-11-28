# FIX-08 controlled rollback qualification — R17

## Approved support boundary (2026-11-28)
Manual rollback to FIX-07 is supported only through the exact qualified
`scripts/controlled-fix07-rollback.ps1` at source commit
`e6fa4f5f132884010b4478726fd5d083075c1288`, with the correct current helper digest and pinned rollback installer.
Direct invocation of the historical FIX-07 setup is **not supported**.
Do not treat a timeout as a successful refusal. This support decision does not
change native evidence requirements, release a reservation, or authorize installation.

## Immutable evidence
- Candidate installer: commit 454400f40999eebdabde55ef754d7cb7b94bf64e;
  build run 46148722637; Setup SHA-256
  f3778dc865940186ee4c157746c565a82e9bd504fcb30084544ffdd921249ca2.
- Full release CI 46148688367: 18/18 executed jobs succeeded.
- Launcher-only change at e6fa4f5f132884010b4478726fd5d083075c1288; CI 46154267480: 9/9 executed jobs succeeded.
- FIX-07 setup SHA-256:
  98cfb7579ab43da72beb31681f2ae9d919d0965d819f07eed078d05ed6d8dac5.
- R14 run 46152751501: settled and terminal actual binary rollback/re-upgrade passed.
- R15 run 46154299404: controlled registered/prepared/active and interrupted
  preflight passed, with preserved service/image/ledger/witness evidence;
  direct registered/prepared/active failed bounded completion (timeout).
  Snapshots at timeout were unchanged; this is not proof of eventual refusal.
- Legacy missing native binding: inspect/abort/recovery refused without
  mutation on the isolated runner. Existing IpeNovel reservation is unresolved.

## Remaining scope
Targeted test-only native fixtures for dispatch, unknown, import hold,
missing witness and foreign job collision. Do not confuse these with
packaged binary tests. No production source changes in this qualification branch.
No installation on Makel, no force release, no actual ledger edits, no merge/release.
Installation approval is separate. Full release and installer evidence is tied to
454400f, not the later launcher-only commit.
