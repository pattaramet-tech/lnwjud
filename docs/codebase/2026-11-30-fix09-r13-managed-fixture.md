# FIX-09 R13 independent managed writer execution fixture

Base: 76b63576de1637b63d5c5ab4a09a94f01b735274 (R12 hosted run 46387272525 PASS).
Branch: test/fix09-r13-managed-writer.

The test extends the hosted independent-principal fixture. Two non-admin
probe processes remain alive at the R11 exit barrier. The supervisor-only
state directory contains the R12 observation and a synthetic historical
hold in the original admission index. The original probe must be refused.
The new fixture index and SQLite lease use normal acquire, begin, and
uncontained_process admission. A competing lease must be refused while the
reservation is held. The test publishes a nonce-bound request only after
admission; the supervisor launches the fixed compiled executable under
the new non-admin principal, retaining its exact process handle. The child
performs a create-new write and three negative write checks against the
old tree, synthetic historical record, and protected integration state.
The supervisor verifies exact process exit, SID, PID, nonce and output
before publishing a fixture exit observation. The test checks the
reservation is still held before releasing it and then releases the lease
normally. The old marker and record must remain unchanged and blocked.
The parent verifies both probe processes are still alive and snapshots
differ only by the expected new file.

This is a bounded uncontained-process fixture, not production managed-shell
integration. The supervisor is the trusted fixture coordinator, not an
independent production attestation authority. No native containment receipt
is generated; no arbitrary shell, descendants, external resources, live
ledger, installed service, or real reservation recovery are involved.
No production admission policy change. Missing or mismatched exit evidence
fails the test without releasing the new fixture reservation; disposable
runner cleanup is not historical recovery.

Local results: 70 tests passed, 2 hosted-only skipped, TypeScript build PASS,
C# build PASS (0 warnings/errors), PowerShell parser PASS.
Hosted qualification pending.
