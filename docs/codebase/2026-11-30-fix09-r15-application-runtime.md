# FIX-09 R15 application runtime integration and takeover boundary

Baseline c108c3f7c42f2b93dcf193cecc1b9dfabc66da49; hosted run 46413110028 passed.
R14 proved protected native dispatch under a distinct non-admin SID, readiness,
competing admission refusal, retained running reservation, terminal exit zero,
normal release, and preserved synthetic historical hold.

R15 qualifies the existing production ProcessService/ProcessManager path on a
disposable hosted Windows runner. The fixture supervisor provisions distinct
principals and isolated ACL trees. The destination client acquires the ordinary
SQLite lease and begins a call; ProcessService authorizes a fixed executable,
registers the native attempt, and starts it through ProcessManager. The test
reads the exact reservation identity, refuses access from another session,
checks the child's nonce-bound readiness and exact native PID, refuses a
competing lease while active, and verifies the normal runtime releases its
reservation before reporting successful terminal status. No manual marker
release by the fixture. The supervisor verifies the old synthetic hold and
workspace snapshots as before. Existing native Process/Codex/Git integration
tests also run on the hosted runner after the isolated fixture.

No new production takeover endpoint, no override of the old admission index,
no copying legacy credentials or trusted ledgers. In the installed runtime,
Desktop and CLI share the same background-tasks index and lease database.
An independently provisioned destination must have a different protected
principal, state, repository storage and external write resources. Existing
same-user or privileged legacy processes, open handles, aliases and shared
remote resources remain unqualified. Owner authorization must come from a
protected authenticated control plane; a client boolean, new directory or
generation is not proof. An actual migration cannot be enabled until those
conditions are established. Retain original reservation and original evidence.

Local: 80 tests passed, 4 existing native integration tests failed before
launch (missing local native package manifest). Bundle, argument guard and
PowerShell parser passed. Native qualification moved to disposable hosted
runner; no installed runtime modification. Hosted result pending.
