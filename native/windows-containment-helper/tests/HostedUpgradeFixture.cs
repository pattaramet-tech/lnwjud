using System.Security.Cryptography;
using System.Text.Json;

namespace Lnwjud.Containment;

// This driver is only for a fresh GitHub-hosted Windows qualification VM.
// All native attempts are created by the installed service; no ledger is seeded.
internal static class HostedUpgradeFixture
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private sealed record Fixture(ServiceAttemptIdentity Identity, ServiceImportArguments Arguments, ServiceAttemptObservation Terminal);
    internal static int Run(string[] args)
    {
        if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
            throw new IOException("HOSTED_FIXTURE_ONLY");
        if (args.Length != 4) throw new ArgumentException("Expected action, installed helper, fixture root");
        var root = Path.GetFullPath(args[3]);
        var temp = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP") ?? throw new IOException("RUNNER_TEMP_REQUIRED"));
        if (!root.StartsWith(temp + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new IOException("HOSTED_FIXTURE_PATH_INVALID");
        var helper = Path.GetFullPath(args[2]);
        if (helper != Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"lnwjud\resources\native-containment\lnwjud-containment.exe"))
            throw new IOException("HOSTED_FIXTURE_HELPER_PATH_INVALID");
        var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(helper))).ToLowerInvariant();
        JsonElement Call(object request)
        {
            var bytes = WindowsContainmentServiceClient.SendAsync(sha, JsonSerializer.SerializeToUtf8Bytes(request, Json)).GetAwaiter().GetResult();
            using var reply = JsonDocument.Parse(bytes);
            if (reply.RootElement.GetProperty("protocol").GetInt32() != 3 || !reply.RootElement.GetProperty("ok").GetBoolean())
                throw new IOException("HOSTED_FIXTURE_RPC_REFUSED: " + reply.RootElement);
            return reply.RootElement.GetProperty("result").Clone();
        }
        ServiceAttemptObservation Inspect(ServiceAttemptIdentity identity) =>
            Call(new { protocol = 3, command = "inspect", identity }).Deserialize<ServiceAttemptObservation>(Json)
                ?? throw new IOException("HOSTED_FIXTURE_INSPECT_INVALID");
        var statePath = Path.Combine(root, "state.json");
        if (args[1] == "create")
        {
            if (Directory.Exists(root)) throw new IOException("HOSTED_FIXTURE_ALREADY_EXISTS");
            Directory.CreateDirectory(root);
            var workspace = Path.Combine(root, "workspace");
            var home = Path.Combine(root, "private-home");
            var stage = Path.Combine(root, ".lnwjud-import-stage-" + Guid.NewGuid().ToString("D"));
            Directory.CreateDirectory(workspace);
            Directory.CreateDirectory(home);
            var id = "repository-import-" + Guid.NewGuid().ToString("D");
            var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var op = new ServiceProcessOperation("run_process", Path.Combine(system, @"WindowsPowerShell\v1.0\powershell.exe"),
                new[] { "-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 20; exit 1" },
                root, 60000, false, new Dictionary<string, string> { ["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows) }, 1024);
            var digest = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(op, Json))).ToLowerInvariant();
            var identity = new ServiceAttemptIdentity(id, id, id, 1, digest, "r24-hosted", "r24-hosted", "r24-hosted");
            Call(new { protocol = 3, command = "prepare", identity, operation = op });
            Call(new { protocol = 3, command = "run", identity, operation = op });
            var arguments = new ServiceImportArguments(workspace, "repo", stage, new string('a', 40), home);
            var prepared = Call(new { protocol = 3, command = "control", identity, controlCommand = "prepare_import", controlRequest = arguments })
                .Deserialize<ServiceControlObservation>(Json) ?? throw new IOException("HOSTED_FIXTURE_IMPORT_INVALID");
            if (!prepared.Verified || !Directory.Exists(stage)) throw new IOException("HOSTED_FIXTURE_STAGE_MISSING");
            arguments = arguments with { ExpectedStageIdentity = prepared.Result.NativeIdentity };
            File.WriteAllText(Path.Combine(stage, "stage-sentinel"), "stage-preserved");
            Directory.CreateDirectory(Path.Combine(workspace, "repo"));
            File.WriteAllText(Path.Combine(workspace, "repo", "destination-sentinel"), "destination-preserved");
            ServiceAttemptObservation terminal = Inspect(identity);
            for (var i = 0; i < 70 && terminal.Phase != ServiceAttemptPhase.TerminalVerified; i++)
            { Thread.Sleep(1000); terminal = Inspect(identity); }
            if (terminal.Phase != ServiceAttemptPhase.TerminalVerified || terminal.Outcome != ServiceProcessOutcome.Completed ||
                terminal.ExitCode != 1 || terminal.ActiveProcesses != 0 || !terminal.ReservationHeld ||
                terminal.CancellationRequested || terminal.PublicationCommitted || terminal.Reason is not null)
                throw new IOException("HOSTED_FIXTURE_REAL_TERMINAL_HOLD_UNVERIFIED: " + JsonSerializer.Serialize(terminal, Json));
            File.WriteAllText(statePath, JsonSerializer.Serialize(new Fixture(identity, arguments, terminal), Json));
            Console.WriteLine("HOSTED_REAL_LEGACY_IMPORT_HOLD_VERIFIED");
            return 0;
        }
        var fixture = JsonSerializer.Deserialize<Fixture>(File.ReadAllText(statePath), Json) ?? throw new IOException("HOSTED_FIXTURE_MISSING");
        var observation = Inspect(fixture.Identity);
        var settled = fixture.Terminal with { ReservationHeld = false, CancellationRequested = true };
        if (args[1] == "held")
        {
            if (observation != fixture.Terminal) throw new IOException("HOSTED_UPGRADE_CHANGED_HELD_EVIDENCE");
            Console.WriteLine("HOSTED_UPGRADE_RETAINED_NATIVE_HOLD");
        }
        else if (args[1] == "abort")
        {
            if (observation != fixture.Terminal) throw new IOException("HOSTED_ABORT_PRESTATE_CHANGED");
            var request = new { protocol = 3, command = "control", identity = fixture.Identity, controlCommand = "abort_prepared_import", controlRequest = fixture.Arguments };
            var result = Call(request).Deserialize<ServiceControlObservation>(Json);
            if (result is null || !result.Verified || result.Result.State != "aborted" || result.Result.NativeIdentity != fixture.Arguments.ExpectedStageIdentity ||
                Inspect(fixture.Identity) != settled || Call(request).Deserialize<ServiceControlObservation>(Json) != result)
                throw new IOException("HOSTED_AUTHENTIC_ABORT_UNVERIFIED");
            Console.WriteLine("HOSTED_AUTHENTIC_ABORT_AND_REPLAY_VERIFIED");
        }
        else if (args[1] == "settled")
        {
            if (observation != settled) throw new IOException("HOSTED_ROLLBACK_CHANGED_SETTLED_EVIDENCE");
            Console.WriteLine("HOSTED_ROLLBACK_RETAINED_SETTLED_EVIDENCE");
        }
        else throw new ArgumentException("Unknown fixture action");
        if (File.ReadAllText(Path.Combine(fixture.Arguments.StagePath!, "stage-sentinel")) != "stage-preserved" ||
            File.ReadAllText(Path.Combine(fixture.Arguments.WorkspaceRoot, "repo", "destination-sentinel")) != "destination-preserved")
            throw new IOException("HOSTED_STAGE_OR_DESTINATION_CHANGED");
        return 0;
    }
}
