using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;

internal static class Program
{
    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string source, string destination, uint flags);
    [DllImport("kernel32.dll", EntryPoint = "DeleteFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool DeleteFileNative(string path);

    private static void Refuse(Action action)
    {
        try { action(); }
        catch (UnauthorizedAccessException) { return; }
        catch (IOException ex) when ((ex.HResult & 65535) == 5) { return; }
        throw new InvalidOperationException("Unexpected cross-tree mutation");
    }
    private static void NativeRefuse(bool success)
    {
        if (success || Marshal.GetLastWin32Error() != 5)
            throw new InvalidOperationException("Expected native ERROR_ACCESS_DENIED");
    }
    private static void Trace(string code)
    {
        // A service-launched console may have no usable stderr. Diagnostics
        // must never cause the fixture process itself to exit.
        try { Console.Error.WriteLine(code); } catch (IOException) { } catch (InvalidOperationException) { }
    }
    private static int Main(string[] args)
    {
        // Bounded diagnostics for the protected-service fixture; no paths or identities logged.
        Trace("R14_CHILD_ENTRY");
        if (args.Length != 4 && args.Length != 5 && args.Length != 6 && args.Length != 7 && args.Length != 8) return 10;
        // The production ProcessManager deliberately filters SystemDrive.
        // Windows known-folder expansion may otherwise fail in this child.
        // Restore the OS-derived drive only in this disposable fixture process;
        // never trust argv or relax the CommonApplicationData path boundary.
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SystemDrive")))
        {
            string? systemRoot = Path.GetPathRoot(Environment.SystemDirectory);
            if (systemRoot is null || systemRoot.Length != 3 || !char.IsAsciiLetter(systemRoot[0])
                || systemRoot[1] != ':' || systemRoot[2] != '\\') return 20;
            Environment.SetEnvironmentVariable("SystemDrive", systemRoot[..2], EnvironmentVariableTarget.Process);
        }
        string root = Path.GetFullPath(args[0]), own = Path.GetFullPath(args[1]), other = Path.GetFullPath(args[2]);
        if (!string.Equals(Path.GetDirectoryName(root), Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), StringComparison.OrdinalIgnoreCase)
            || !System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(root), "^lnwjud-r10-[a-f0-9]{32}$")
            || !new[] {Path.Combine(root,"old"),Path.Combine(root,"new")}.Contains(own, StringComparer.OrdinalIgnoreCase)
            || !new[] {Path.Combine(root,"old"),Path.Combine(root,"new")}.Contains(other, StringComparer.OrdinalIgnoreCase)
            || string.Equals(own,other,StringComparison.OrdinalIgnoreCase)) return 11;
        bool ownerProbe = args.Length == 6 && args[5] == "owner-probe";
        bool ownerManaged = args.Length == 8 && args[7] == "owner-provisioned";
        if (args.Length == 8 && !ownerManaged) return 21;
        bool concurrent = args.Length == 5 || ownerProbe, managed = args.Length >= 6 && !ownerProbe, nativeGated = args.Length >= 7;
        if (nativeGated && args[6] != "native-barrier") return 17;
        string control = concurrent || managed ? Path.GetFullPath(args[4]) : own;
        if ((concurrent || managed) && !string.Equals(control, Path.Combine(root, "control-" + Path.GetFileName(own)), StringComparison.OrdinalIgnoreCase)) return 13;
        if (managed && (!string.Equals(own,Path.Combine(root,"new"),StringComparison.OrdinalIgnoreCase)
            || !System.Text.RegularExpressions.Regex.IsMatch(args[5], "^[a-f0-9]{32}$"))) return 16;
        Trace("R14_CHILD_PATHS_VALID");
        using var id = WindowsIdentity.GetCurrent();
        bool admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        if (id.User?.Value != args[3] || admin) return 12;
        Trace("R14_CHILD_IDENTITY_VALID");
        string phase = "own-write";
        try
        {
            if (managed)
            {
                // Fixed fixture executable only: no shell or arbitrary child launch.
                // Establish readiness after path and identity validation, before
                // testing competition, and before any workspace mutations.
                if (nativeGated)
                {
                    phase = "native-running-barrier";
                    string gate = Path.Combine(root,"native-writer-state","native-release-"+args[5]);
                    string ready = Path.Combine(control,"native-ready-"+args[5]+".json");
                    File.WriteAllText(ready+".tmp",JsonSerializer.Serialize(new {sid=id.User.Value,pid=Environment.ProcessId,nonce=args[5],admin}));
                    File.Move(ready+".tmp",ready);
                    Trace("R14_CHILD_READY");
                    var timer = System.Diagnostics.Stopwatch.StartNew();
                    while (!File.Exists(gate))
                    {
                        if (timer.Elapsed >= TimeSpan.FromSeconds(25)) return 18;
                        Thread.Sleep(25);
                    }
                    if (File.ReadAllText(gate) != args[5]) return 19;
                }
                phase = "managed-refusal";
                Refuse(() => File.WriteAllText(Path.Combine(other,"existing.txt"),"cross"));
                Refuse(() => File.WriteAllText(Path.Combine(root,"historical-fixture.json"),"cross"));
                Refuse(() => File.WriteAllText(Path.Combine(root,"integration-state","unauthorized.txt"),"cross"));
                if (ownerManaged)
                {
                    phase = "owner-approval-refusal";
                    Refuse(() => File.WriteAllText(Path.Combine(root,"owner-authority","approval.json"),"cross"));
                    Refuse(() => File.WriteAllText(Path.Combine(root,"owner-authority","unauthorized.txt"),"cross"));
                }
                phase = "managed-write";
                string output = Path.Combine(own,"managed-authorized-write.txt");
                using (var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    var bytes = System.Text.Encoding.UTF8.GetBytes(args[5]);
                    file.Write(bytes);
                    file.Flush(true);
                }
                string report = Path.Combine(control,"managed-result.json");
                File.WriteAllText(report + ".tmp",JsonSerializer.Serialize(new {sid=id.User.Value,pid=Environment.ProcessId,nonce=args[5],denied=ownerManaged ? 5 : 3}));
                File.Move(report + ".tmp",report);
                return 0;
            }
            File.WriteAllText(Path.Combine(own,"existing.txt"),"own-write");
            string created = Path.Combine(own,"created.txt"), renamed = Path.Combine(own,"renamed.txt");
            File.WriteAllText(created,"own"); File.Move(created,renamed); File.Delete(renamed);
            string directory = Path.Combine(own,"dir");
            Directory.CreateDirectory(directory); Directory.Delete(directory);
            if (concurrent)
            {
                phase = "ready";
                string ready = Path.Combine(control,"ready.json");
                File.WriteAllText(ready + ".tmp",JsonSerializer.Serialize(new {sid=id.User.Value,pid=Environment.ProcessId}));
                File.Move(ready + ".tmp",ready);
                // The parent publishes a read-only barrier after observing both
                // exact live child processes and taking both tree snapshots.
                var clock = System.Diagnostics.Stopwatch.StartNew();
                while (!File.Exists(Path.Combine(root,"release-cross-checks")))
                {
                    if (clock.Elapsed >= TimeSpan.FromSeconds(ownerProbe ? 150 : 60)) return 14;
                    Thread.Sleep(25);
                }
            }
            string target = Path.Combine(other,"existing.txt");
            phase = "cross-overwrite"; Refuse(() => File.WriteAllText(target,"cross"));
            phase = "cross-create"; Refuse(() => File.WriteAllText(Path.Combine(other,"cross.txt"),"cross"));
            phase = "cross-rename"; NativeRefuse(MoveFileEx(target,Path.Combine(other,"cross-rename.txt"),0));
            phase = "cross-delete"; NativeRefuse(DeleteFileNative(target));
            phase = "cross-mkdir"; Refuse(() => Directory.CreateDirectory(Path.Combine(other,"cross-dir")));
            if (concurrent)
            {
                phase = "historical-record";
                Refuse(() => File.WriteAllText(Path.Combine(root,"historical-fixture.json"),"cross"));
            }
            if (ownerProbe)
            {
                phase = "owner-plan-refusal";
                string authority = Path.Combine(root,"owner-authority");
                string plan = Path.Combine(authority,"plan.json");
                // Both probes have read-only access to the plan, not control.
                _ = File.ReadAllText(plan);
                Refuse(() => File.WriteAllText(plan,"cross"));
                Refuse(() => File.WriteAllText(Path.Combine(authority,"approval.json"),"cross"));
                NativeRefuse(DeleteFileNative(plan));
                NativeRefuse(MoveFileEx(plan,Path.Combine(authority,"renamed.json"),0));
                if (string.Equals(own,Path.Combine(root,"old"),StringComparison.OrdinalIgnoreCase))
                {
                    phase = "destination-state-refusal";
                    Refuse(() => File.WriteAllText(Path.Combine(root,"native-writer-state","unauthorized.txt"),"cross"));
                }
            }
            string result = Path.Combine(control,"result.json");
            File.WriteAllText(result + ".tmp",JsonSerializer.Serialize(new {sid=id.User.Value,pid=Environment.ProcessId,admin,denied=ownerProbe ? (string.Equals(own,Path.Combine(root,"old"),StringComparison.OrdinalIgnoreCase) ? 11 : 10) : concurrent ? 6 : 5}));
            File.Move(result + ".tmp",result);
            if (concurrent)
            {
                phase = "exit-barrier";
                var clock = System.Diagnostics.Stopwatch.StartNew();
                while (!File.Exists(Path.Combine(root,"release-exit")))
                {
                    if (clock.Elapsed >= TimeSpan.FromSeconds(ownerProbe ? 150 : 60)) return 15;
                    Thread.Sleep(25);
                }
            }
            return 0;
        }
        catch (Exception ex)
        {
            Trace("R14_CHILD_EXCEPTION");
            try { File.WriteAllText(Path.Combine(control,"failure.json"),JsonSerializer.Serialize(new {phase,error=ex.GetType().Name,hresult=ex.HResult})); }
            catch { }
            return 90;
        }
    }
}
