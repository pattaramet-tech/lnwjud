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
    private static int Main(string[] args)
    {
        if (args.Length != 4 && args.Length != 5) return 10;
        string root = Path.GetFullPath(args[0]), own = Path.GetFullPath(args[1]), other = Path.GetFullPath(args[2]);
        if (!string.Equals(Path.GetDirectoryName(root), Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), StringComparison.OrdinalIgnoreCase)
            || !System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(root), "^lnwjud-r10-[a-f0-9]{32}$")
            || !new[] {Path.Combine(root,"old"),Path.Combine(root,"new")}.Contains(own, StringComparer.OrdinalIgnoreCase)
            || !new[] {Path.Combine(root,"old"),Path.Combine(root,"new")}.Contains(other, StringComparer.OrdinalIgnoreCase)
            || string.Equals(own,other,StringComparison.OrdinalIgnoreCase)) return 11;
        bool concurrent = args.Length == 5;
        string control = concurrent ? Path.GetFullPath(args[4]) : own;
        if (concurrent && !string.Equals(control, Path.Combine(root, "control-" + Path.GetFileName(own)), StringComparison.OrdinalIgnoreCase)) return 13;
        using var id = WindowsIdentity.GetCurrent();
        bool admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        if (id.User?.Value != args[3] || admin) return 12;
        string phase = "own-write";
        try
        {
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
                    if (clock.Elapsed >= TimeSpan.FromSeconds(60)) return 14;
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
            string result = Path.Combine(control,"result.json");
            File.WriteAllText(result + ".tmp",JsonSerializer.Serialize(new {sid=id.User.Value,pid=Environment.ProcessId,admin,denied=concurrent ? 6 : 5}));
            File.Move(result + ".tmp",result);
            if (concurrent)
            {
                phase = "exit-barrier";
                var clock = System.Diagnostics.Stopwatch.StartNew();
                while (!File.Exists(Path.Combine(root,"release-exit")))
                {
                    if (clock.Elapsed >= TimeSpan.FromSeconds(60)) return 15;
                    Thread.Sleep(25);
                }
            }
            return 0;
        }
        catch (Exception ex)
        {
            try { File.WriteAllText(Path.Combine(control,"failure.json"),JsonSerializer.Serialize(new {phase,error=ex.GetType().Name,hresult=ex.HResult})); }
            catch { }
            return 90;
        }
    }
}
