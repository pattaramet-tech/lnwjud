# FIX-09-R08 bounded owner takeover feasibility

Base: 9efe4b89e716c514f87e2c8654e3972a5b0e21d2.
Branch: feat/fix09-owner-takeover-prototype.
Scope: test-only; no production recovery endpoint or changes to admission policy.

## Implemented prototype
packages/capabilities/src/owner-takeover-fixture.test.ts embeds a disposable
Windows file broker. It opens only a synthetic resource in a temporary fixture
with FileShare.None, writes through the held handle, and exits before the normal
fixture admission is released. Concurrent processes exercise actual Windows
share-mode enforcement. A synthetic owner identity check precedes acquisition;
it is not real owner authentication. A separate synthetic admission index and
SQLite lease exercise the existing normal acquire/begin/enter/end/release path.
A start audit is created exclusively and retains the historical marker hash
and unknown termination state; it is not a protected audit journal or receipt.

## Results on candidate tree
- Six new Windows fixture tests: PASS.
- Existing writer admission, workspace lease, managed writer and Windows
  native authority suites: 54/54 PASS. Total 60/60, no skips.
- The original synthetic native-bound reservation remains blocked, its marker
  bytes unchanged. No original native evidence is fabricated.
- Competing opens receive sharing violation while the broker holds the handle.
  Pre-existing exclusive handle and simultaneous contenders are covered.
- An intentionally interrupted fixture process leaves the start-only audit and
  unchanged resource (interruption BEFORE write). No arbitrary crash-mid-write
  transaction durability claim.
- Negative boundary: another resource remains accessible and the locked file
  is accessible again after the broker exits.

## Limits / integration decision
This is a bounded resource experiment, not workspace-wide isolation. It does
not authenticate a real owner, exclude arbitrary inherited/mapped handles or
privileged actors, protect all Git files, stop external writes, or establish an
independent destination. Separate test indexes are not authorization to bypass
the original admission. The installed service, protected ledger and actual
reservations were not accessed or changed by these tests.
Do not expose this prototype as a production takeover tool.
A general Git/shell writer needs enforceable isolation of all write targets,
not only a file share lock. The supported independent Windows environment
remains the baseline. Native integration research can test an exclusively
brokered, bounded resource contract and authenticated owner/audit mechanisms
in disposable fixtures; no claim of same-host legacy recovery.
STOP before live recovery, installation, or release.
