# FIX-09 R17 protected takeover transaction fixture
Baseline: bce84b2413679bd2eada014b46c05b5f2166f1f7; R16 hosted run 46421880284 PASS.

A one-shot owner SQLite journal lives in the existing owner-only
integration-state directory. The supervisor verifies its actual owner token
and protected ACL owner before each journal invocation. Initialization
uses create-new and never recreates a missing/incomplete journal during
recovery. A single row binds the approval SHA-256, historical marker hash,
destination SID, run and nonce. Historical termination stays unknown.
BEGIN IMMEDIATE and synchronous FULL commit approved -> claimed before
launch. A repeat claim is refused, including after successful completion.
Only the trusted fixture supervisor, after the existing R16 checks of
native result, exact client exit and unchanged snapshots, records completion
and the result digest. This digest is not itself a native receipt.

Reopening claimed state returns manual_review_no_redispatch. It does not
retry work, invent termination, release a marker or perform a rollback.
Recovery of live native attempts after a real supervisor interruption is
not implemented. The child-process test exits immediately after a committed
claim; this is not a power-loss durability qualification. The test also
races two independent Node processes and requires one winner.
The protected supervisor remains the trust boundary. The destination
client's report is not independently authenticated against a malicious
destination; no production endpoint or general authorization/replay service
is exposed. The hosted fixture is disposable, including its journal.
No live ledger, installed service, or real reservation is changed.

Local: 6 transaction + 13 owner contract + 80 existing regression tests
PASS. Bundle, PowerShell parser, hosted-only refusal and diff check PASS.
Hosted integration and actual protected journal execution pending.
