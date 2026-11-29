// R09 test-only Windows access-control experiment. No runtime integration.
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

internal static class Program
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes { internal nint Sid; internal uint Attributes; }
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(nint process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateRestrictedToken(SafeAccessTokenHandle existing, uint flags,
        uint disableCount, nint disable, uint deleteCount, nint delete,
        uint restrictCount, ref SidAndAttributes restrict, out SafeAccessTokenHandle token);

    private static SafeAccessTokenHandle Restrict(SafeAccessTokenHandle source, SecurityIdentifier sid)
    {
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var restriction = new SidAndAttributes { Sid = pin.AddrOfPinnedObject() };
            if (!CreateRestrictedToken(source, 1, 0, 0, 0, 0, 1, ref restriction, out var token))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return token;
        }
        finally { pin.Free(); }
    }

    private static void SetFixtureAcl(string folder, SecurityIdentifier owner, SecurityIdentifier restricted)
    {
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        acl.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl,
            inherit, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(restricted, FileSystemRights.Modify,
            inherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(folder).SetAccessControl(acl);
    }
    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string source, string destination, uint flags);
    [DllImport("kernel32.dll", EntryPoint = "DeleteFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool DeleteFileNative(string filename);

    private static int Denied(Action action)
    {
        try { action(); }
        catch (UnauthorizedAccessException) { return 5; }
        catch (IOException e) when ((e.HResult & 65535) == 5) { return 5; }
        throw new Exception("Expected access denied");
    }
    private static int NativeRefusal(bool succeeded)
    {
        if (succeeded) throw new Exception("Unexpected native mutation success");
        var error = Marshal.GetLastWin32Error();
        // A direct Win32 operation is evaluated instead of File.Move's
        // managed source-existence precheck. Do not accept unrelated errors.
        if (error != 5) throw new Win32Exception(error);
        return error;
    }
    private static string Snapshot(string root)
    {
        var entries = Directory.EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories)
            .Prepend(root).OrderBy(x => x, StringComparer.Ordinal);
        return string.Join("\n", entries.Select(entry => Directory.Exists(entry)
            ? "D:" + Path.GetRelativePath(root, entry) + ":" +
                new DirectoryInfo(entry).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access)
            : "F:" + Path.GetRelativePath(root, entry) + ":" +
                Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(entry))) + ":" +
                new FileInfo(entry).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access)));
    }
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
    private static void Exercise(string root)
    {
        var nested = Path.Combine(root, "nested");
        var created = Path.Combine(nested, "created.txt");
        var renamed = Path.Combine(nested, "renamed.txt");
        File.WriteAllText(Path.Combine(nested, "existing.txt"), "own-write");
        File.WriteAllText(created, "create");
        File.Move(created, renamed);
        File.Delete(renamed);
        var dir = Path.Combine(root, "new-dir");
        Directory.CreateDirectory(dir);
        Directory.Delete(dir);
    }
    private static void CrossDenied(SafeAccessTokenHandle token, string root, string label)
    {
        var nested = Path.Combine(root, "nested");
        var existing = Path.Combine(nested, "existing.txt");
        Check(File.Exists(existing), "Owner cannot see fixture source before test");
        var baseline = Snapshot(root);
        var operations = new (string Name, Func<int> Attempt)[]
        {
            ("overwrite", () => Denied(() => File.WriteAllText(existing, "cross-write"))),
            ("create", () => Denied(() => File.WriteAllText(Path.Combine(nested, "cross-create.txt"), "cross"))),
            ("rename", () => NativeRefusal(MoveFileEx(existing, Path.Combine(nested, "cross-rename.txt"), 0))),
            ("delete", () => NativeRefusal(DeleteFileNative(existing))),
            ("mkdir", () => Denied(() => Directory.CreateDirectory(Path.Combine(root, "cross-dir")))),
        };
        foreach (var operation in operations)
        {
            var error = WindowsIdentity.RunImpersonated(token, operation.Attempt);
            Check(error == 5, "Unexpected refusal code");
            Check(File.Exists(existing), "Source disappeared after " + operation.Name);
            Check(Snapshot(root) == baseline, "Owner snapshot changed after " + operation.Name);
            Console.WriteLine("PASS " + label + " " + operation.Name + " ERROR_ACCESS_DENIED=5; owner snapshot unchanged");
        }
    }
    private static int Main()
    {
        if (!OperatingSystem.IsWindows()) return 2;
        var root = Path.Combine(Path.GetTempPath(), "lnwjud-r09-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var owner = identity.User ?? throw new Exception("Missing fixture user");
            // Different restricting SIDs in a disposable fixture; not OS accounts.
            var oldSid = new SecurityIdentifier("S-1-5-21-90281731-73629148-58109263-9101");
            var newSid = new SecurityIdentifier("S-1-5-21-90281731-73629148-58109263-9102");
            if (!OpenProcessToken(new nint(-1), 0x000A, out var original))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using (original)
            using (var oldToken = Restrict(original, oldSid))
            using (var newToken = Restrict(original, newSid))
            {
                var oldRoot = Path.Combine(root, "old");
                var newRoot = Path.Combine(root, "new");
                foreach (var entry in new[] { (oldRoot, oldSid), (newRoot, newSid) })
                {
                    Directory.CreateDirectory(entry.Item1);
                    SetFixtureAcl(entry.Item1, owner, entry.Item2);
                    Directory.CreateDirectory(Path.Combine(entry.Item1, "nested"));
                    File.WriteAllText(Path.Combine(entry.Item1, "nested", "existing.txt"), "initial");
                }
                WindowsIdentity.RunImpersonated(oldToken, () => Exercise(oldRoot));
                Console.WriteLine("PASS old restricted context own workspace");
                WindowsIdentity.RunImpersonated(newToken, () => Exercise(newRoot));
                Console.WriteLine("PASS new restricted context own workspace");
                CrossDenied(oldToken, newRoot, "old-to-new");
                Console.WriteLine("PASS old restricted context cross-workspace writes denied");
                CrossDenied(newToken, oldRoot, "new-to-old");
                Console.WriteLine("PASS new restricted context cross-workspace writes denied");
                foreach (var folder in new[] { oldRoot, newRoot })
                {
                    Check(File.ReadAllText(Path.Combine(folder, "nested", "existing.txt")) == "own-write", "Cross-write changed content");
                    Check(!File.Exists(Path.Combine(folder, "nested", "cross-create.txt")), "Cross-create exists");
                    Check(!Directory.Exists(Path.Combine(folder, "cross-dir")), "Cross-directory exists");
                }
                Console.WriteLine("PASS fixture integrity after denied operations");
                // Negative control: a pre-existing ordinary same-user identity is
                // not retroactively restricted by creating these two tokens.
                File.WriteAllText(Path.Combine(newRoot, "nested", "existing.txt"), "ordinary-owner");
                Check(File.ReadAllText(Path.Combine(newRoot, "nested", "existing.txt")) == "ordinary-owner", "Negative control failed");
                Console.WriteLine("PASS ordinary same-user context remains writable (legacy isolation NOT established)");
            }
            return 0;
        }
        finally { Directory.Delete(root, true); }
    }
}
