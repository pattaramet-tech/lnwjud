# FIX-09 R12 owner takeover integration fixture

Base: 1d8beea9791576deb4c65ec58e2da11f07c3e5be (R11 hosted run 46385966225 PASS).
Branch: test/fix09-r12-takeover-integration.

This is test-only orchestration on a disposable GitHub-hosted Windows runner.
The R11 independent-principal probes remain alive at the exit barrier after
twelve denied writes and unchanged snapshots. The privileged fixture
supervisor verifies both child identities and denial reports, then writes
the observation into an administrator/supervisor-only fixture directory.
The TypeScript test checks the actual supervisor SID using whoami.exe,
rejects mismatched owner or incomplete/distinctness evidence, and checks
the synthetic historical record hash.

The existing DurableShellTaskIndex seeds a synthetic native-bound hold.
Original admission refuses the probe; the historical marker must remain
byte-identical and held. The separate fixture destination index and SQLite
lease use normal acquire/begin/enter/end/release for one synchronous
supervisor write. The start audit records unknown historical termination,
not a reconstructed terminal receipt. The parent verifies both original
workspace snapshots except the one expected new file, the original record
hash and DACL, and both live credentialed children before acknowledging exit.

This does NOT admit or launch a managed child process using the new lease.
The credentialed children are isolation probes; the admitted write is
performed by the supervisor. The observation is fixture-controlled evidence,
not production owner authentication or independently signed attestation.
No production takeover endpoint, security-policy change, live ledger access,
installation, or legacy hold release. A production design still requires a
protected owner authority, end-to-end independent managed writer execution,
and validation of existing handles, external resources and privileged actors.

Local results: 65 regression/authorization tests PASS, 1 hosted-only test
SKIP, TypeScript build PASS. PowerShell parser PASS. Hosted integration
result pending at the time of this report.
