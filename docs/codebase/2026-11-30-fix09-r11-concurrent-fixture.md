# FIX-09 R11 concurrent independent writer fixture

Baseline: 86875ef93c676e11a249283933a1eec5c2b341f5 (R10R1 hosted run 46385086899 PASS).
Branch: test/fix09-r11-concurrent-isolation.

This test-only extension starts two real, distinct non-admin local principals
on a disposable GitHub-hosted Windows runner. Both finish own-tree writes,
publish readiness in separately ACL-protected control folders, and wait at a
parent-controlled barrier. The parent verifies exact live PID/SID reports and
snapshots both trees. After release each child attempts five cross-tree
mutations and an overwrite of a read-only synthetic historical record. Each
then publishes its result atomically and waits at a second barrier. The parent
checks both processes remain alive, both tree snapshots and the synthetic
record hash/DACL are unchanged, and acknowledges exit. Exact child exit/result
and six denials per child are required. Cleanup affects only fixture processes,
accounts and the fixture-created directory. R10's four-argument child mode is
retained.

Local compiler, parser, and invalid-argument check passed. Hosted concurrency
result pending. This does not prove isolation against arbitrary privileged or
same-user legacy writers, external resources, existing handles, or all Git
operations; no real reservation/ledger or production runtime change.
