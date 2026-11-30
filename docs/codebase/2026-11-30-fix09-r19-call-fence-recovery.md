# FIX-09 R19 durable call fence recovery and closure

Baseline: 6e81fb09a9a3abc535df1207073aad1265557866; R18 hosted run 46433835740 PASS.

The R18 disposable hosted scenario stops the exact destination runtime
client and reattaches the same native attempt under the same destination
SID. After native terminal proof and ordinary reservation reconciliation,
the recovery client checks the retained call and lease generation.
It exercises existing assessAbandonment/revokeAbandoned, requiring early
revocation refusal, an unchanged call fence, and the actual 60-second
stale grace elapsed on the real clock. It checks the same native terminal
proof again before revocation. The existing runtime must establish dead
call liveness, rotate the generation exactly once, clear active calls
and return the destination lease to unleased. No direct SQLite writes,
synthetic call end, lease token transfer or modified recovery policy.

The supervisor validates the recovery report and exact recovery-client
exit, unchanged historical marker and owner records, and both workspace
snapshots. Only then does the protected journal record completion and
the recovery report digest. Replay is refused. The report digest is not
itself a native receipt. The trusted fixture client and owner are not
an independently authenticated production attestation chain.

The two owner-probe fixture children have a bounded 150-second exit
barrier to allow the unchanged runtime's real stale grace. Other modes
retain the original 60-second barrier. The recovery-client wait is bounded
at 100 seconds. Ambiguous PID liveness or a changed generation fails closed.

Local: 19 owner/transaction tests and 80 existing regression tests PASS.
C# build, bundle, argument guard, hosted guard, PowerShell parser and
diff check PASS. Hosted R19 end-to-end recovery and closure pending.
No live ledger changes, installed runtime changes or actual legacy
reservation release. Historical termination remains unknown. No
supervisor/service/OS interruption qualification or production endpoint.
