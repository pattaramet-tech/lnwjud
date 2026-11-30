# FIX-09 R14 native managed writer fixture

Base: 513d2f1435d8ed89462a24ef4d80d324c2a73387 (R13 run 46391737697 PASS).
Branch: test/fix09-r14-native-integration.

The disposable Windows runner builds the matching native containment package,
checks generated helper/pin hashes, and provisions the existing protected
service through the established CI-only script. The fixture starts two
distinct non-admin probe processes, verifies the R11 cross-tree refusals,
and holds both processes at the exit barrier. A supervisor-controlled
synthetic old index remains blocked and its marker and synthetic record
hashes are recorded. The new principal has a separate ACL-protected state
directory. A bundled fixture client runs under that principal and checks
its actual Windows SID. It uses the existing host native authority,
SQLite writer lease, and contained_process admission; the service registers
the exact native attempt before the application reservation is published.
The client submits the fixed fixture executable through the existing
native service. The service uses the authenticated RPC caller token,
not a caller-supplied replacement token. Only terminal_verified with
completed/exit 0/activeProcesses 0 and matching output authorizes normal
release of the new reservation and lease. Unknown native outcome is not
release evidence. The supervisor rechecks the old index, both workspace
snapshots and the historical record while the two probes remain live.

Local: bundle build PASS, invalid-argument refusal PASS, PowerShell parser
PASS, 94 regression tests PASS, 2 hosted-only tests SKIP, TypeScript project
build PASS. Full protected-service test is pending hosted qualification.
The bundled fixture client is not a production runtime entry point, and
the supervisor-controlled observation is not a new production trust root.
This uses the current service contract without changing security policy.
It does not establish independence of the actual historical same-user or
privileged writer, revoke old handles, isolate external targets, or release
the real legacy reservation. No main-host service installation or ledger
modification. No merge or release.
