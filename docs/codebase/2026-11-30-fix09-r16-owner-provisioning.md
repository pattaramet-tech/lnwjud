# FIX-09 R16 protected owner provisioning fixture

Baseline: 1932215c067b2ce36c97b868f2d02a8dd251f788, hosted run 46420749114 PASS.
Branch: test/fix09-r16-owner-provisioning.

The existing disposable Windows runner supervisor is the fixture owner.
Publication checks the actual elevated Windows token and the protected
authority-directory ACL owner. The supervisor publishes a create-new plan
record before concurrent probes, and a create-new approval after verifying
the preserved synthetic historical marker and fresh destination state.
Both records bind the run, nonce, independent destination SID and historical
hashes; historical termination remains unknown. The two non-admin probes
can read the plan but must fail overwrite, approval creation, delete and
rename; the old principal also must fail destination-state writes.
The application client validates the record contract and fresh state before
ordinary lease acquisition. The fixed native child must also fail writes to
the owner approval and authority directory. The existing R15 ProcessService
path and native terminal proof remain required. Supervisor verifies snapshots
of the protected owner records, historical hold and workspace contents.

This is a fixture trust boundary, not a production authorization protocol.
The elevated runner owner/SYSTEM/Administrators are trusted; no guarantee
against a privileged or same-owner historical process. The JSON is not a
signature or independently authenticated attestation, and nonce binding
and fresh-state checks are not a general durable replay-prevention service.
No actual legacy ledger changes, no production endpoint, no live principal
migration or installed runtime modification. Real destination provisioning
must independently qualify storage/handles/external resources and authority
before use. No security policy relaxation or force release.

Local: owner-record contract 13/13, existing targeted regression 80/80,
C# build, bundle and argument guard, PowerShell parser and diff check PASS.
Hosted protected ACL and native application qualification pending.
