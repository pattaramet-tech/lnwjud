# FIX-09 R18 native interruption recovery fixture

Baseline: b13f31ac2a111c024ff27fbdb4a06290a1471921; R17 hosted run 46423586537 PASS.

The protected supervisor claims the existing one-shot owner transaction,
then launches the existing application runtime under the independently
provisioned non-admin destination principal. The original runtime verifies
the running native attempt, child readiness and exclusive admission,
then publishes a nonce-bound interruption witness and waits. The outer
supervisor checks its exact process handle, child identity witness and
marker hash, and terminates ONLY that fixture runtime client. The service
and its child are not intentionally stopped.

A second client under the same destination SID attaches to the original
native binding, compares the marker hash and verifies the running child PID,
the retained reservation and durable call fence. It refuses a competing
admission probe. Only then does it release the already dispatched fixed
fixture child's test barrier. No second submit or lease acquisition.
After exact native terminal proof (completed, exit 0, zero active processes),
the recovery client exercises the existing admission reconciliation and
verifies the new reservation disappears. It retains the original call
fence, does not copy lease credentials and does not complete the owner
transaction. The supervisor checks the unchanged journal, interruption
witness, owner records, old workspace and synthetic historical hold.
Approval replay remains refused.

This tests interruption of the destination runtime client, NOT interruption
of the protected supervisor, service restart, OS reboot or power failure.
The outer supervisor stays alive. Recovery reattachment under a fresh
logon of the same SID and the full native sequence require hosted proof.
The claimed transaction and lease call are deliberately not automatically
cleared. No production endpoint, actual legacy reservation release, live
ledger mutation, installed service change or security policy relaxation.

Local: 19 owner/transaction tests + 80 existing regression tests PASS;
bundle, argument guard, hosted-only refusal, PowerShell parser and diff
check PASS. Hosted native interruption test pending.
