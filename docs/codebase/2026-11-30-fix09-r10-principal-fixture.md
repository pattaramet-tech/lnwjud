# R10 independent principal fixture

Test-only hosted Windows qualification. Base: 24df2bd57c48b5eab6dca76d5ff4e87fa29cd929.
The fixture provisions two distinct, non-admin local accounts on a disposable
GitHub-hosted runner, establishes disjoint ACL-protected temporary trees, and
launches each writer as its own process under the respective account.
It checks actual child SID/PID, permitted own-tree operations, rejected
cross-tree operations, and owner snapshots of content, paths and ACLs.
Account passwords are generated in memory and not logged. Only fixture accounts
and the created fixture directory are cleaned up. No installed runtime is
permitted. The script refuses normal developer hosts. No production takeover
endpoint or admission policy change.
The test does not establish isolation against administrator/SYSTEM, existing
handles, external write targets, arbitrary child processes, or a real legacy
writer. No original ledger/reservation recovery is performed.
Local PowerShell parser checks and distinct account-name generation pass.
Local host execution was refused by execution policy; no account created.
Hosted result pending until exact candidate CI evidence is available.
