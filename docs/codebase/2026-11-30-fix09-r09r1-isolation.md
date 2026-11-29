# FIX-09 R09R1: Windows workspace isolation fixture

Base R08: 166e9be3a3759cbc7be23b20fa1d92ae4e6d3b3a.
Test-only fixture, no runtime integration.

R09's managed File.Move raised FileNotFoundException under a restricted
identity. R09R1 tests MoveFileExW and DeleteFileW directly, requires Win32
ERROR_ACCESS_DENIED (5), and compares an owner-context snapshot of names,
file content SHA-256 and access DACLs before and after each denied operation.
No not-found exception is treated as successful isolation.

Results: both restricted impersonation contexts can operate on their own
fixture trees; ten cross-tree mutation cases (overwrite/create/rename/delete/
mkdir in both directions) returned access denied and preserved the snapshot.
The unrestricted same-user negative control still writes the new tree.
Existing R08 and writer/native authority regression: 60/60 PASS.

This is impersonation within one test process, not isolation of arbitrary
legacy processes. New restricted tokens do not change existing tokens or
open handles. The experiment does not establish a security boundary against
the common owner, external resources, child processes, alias paths, or all
Git operations. Original admission and protected ledger remain unchanged.
No live reservation recovery, installation, push or release.
Next: evaluate supported independent environment for actual legacy recovery;
any further same-host research must test a genuine independent principal
and resource boundary in a disposable environment, not treat this fixture
as permission to bypass existing admission.
