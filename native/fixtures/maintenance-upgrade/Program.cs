using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

if (args.Length != 2 || args[0] is not ("fix08" or "upstream")) return 10;
var assembly = Assembly.LoadFrom(Path.GetFullPath(args[1]));
var type = assembly.GetType("Lnwjud.Containment.ServiceAttemptLedgerPersistence", true)!;
var load = type.GetMethod("Load", BindingFlags.NonPublic | BindingFlags.Instance)!;
var root = Path.Combine(Path.GetTempPath(), "lnwjud-r22-fixture-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
int passed = 0;
try
{
    // Completely synthetic records. No installed store, service or installer is opened.
    foreach (var (name, schema, boot, expectedOld, expectedNew) in new[]
    {
        ("legacy-v1", 1, false, true, true),
        ("legacy-v2", 2, false, true, true),
        ("schema-v3", 3, false, true, false),
        ("schema-v3-boot", 3, true, true, false),
        ("schema-v2-unknown-field", 2, true, true, false),
        ("unknown-schema", 99, false, false, false),
    })
    {
        var request = new Dictionary<string, object?> {
            ["identity"] = new { taskId="fixture-task", reservationId="managed-writer-fixture", attemptId="fixture-attempt",
                generation=1, requestDigest=new string('a',64), ownerClientId="fixture-client", ownerSessionId="fixture-session", workspaceId="fixture-workspace" },
            ["authenticatedCallerSid"]="S-1-5-21-1000", ["reservationKey"]="fixture-only", ["operationDigest"]=new string('a',64),
            ["shared"]=true, ["holdForImport"]=false, ["cancellationRequested"]=false, ["publicationCommitted"]=false, ["registryOnly"]=false
        };
        if (boot) request["nativeDispatchBootId"] = Guid.Parse("11111111-1111-1111-1111-111111111111");
        var file = Path.Combine(root, name+".json");
        File.WriteAllBytes(file, JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion=schema, attempts=new[]{new {
            request, phase=5, targetPid=(int?)null, outcome=(int?)null, exitCode=(int?)null, activeProcesses=(int?)null,
            reason="FIXTURE_UNKNOWN", reservationHeld=true
        }}}));
        var before = SHA256.HashData(File.ReadAllBytes(file));
        var instance=Activator.CreateInstance(type, BindingFlags.Instance|BindingFlags.NonPublic, null, new object[]{file}, null)!;
        bool accepted=false;
        try
        {
            var rows=(Array)load.Invoke(instance, args[0]=="fix08"?new object[]{false,false}:Array.Empty<object>())!;
            if(rows.Length!=1 || !(bool)rows.GetValue(0)!.GetType().GetProperty("ReservationHeld")!.GetValue(rows.GetValue(0))!)
                throw new Exception("R22_HOLD_CHANGED");
            accepted=true;
        }
        catch(TargetInvocationException e) when (e.InnerException is IOException io && io.Message=="ATTEMPT_STORE_CORRUPT") { }
        if(accepted!=(args[0]=="fix08"?expectedOld:expectedNew) || !before.AsSpan().SequenceEqual(SHA256.HashData(File.ReadAllBytes(file))))
            throw new Exception("R22_PARSER_EXPECTATION_FAILED: "+name);
        Console.WriteLine($"PASS {args[0]} {name} accepted={accepted} unchanged=true"); passed++;
    }
    var tests=assembly.GetType("Lnwjud.Containment.NativeTests",true)!;
    var method=tests.GetMethod(args[0]=="fix08"?"TestManualRemovalFence":"TestPostRebootRecovery",BindingFlags.NonPublic|BindingFlags.Static)!;
    method.Invoke(null,null);
    Console.WriteLine("PASS "+args[0]+" existing native refusal regression"); passed++;
    if(args[0]=="fix08"){
        // Reuse the real FIX-08 test: fresh service-owned identity, schema 3,
        // independent witness, exact registration and refused old binding.
        tests.GetMethod("TestManagedWriterRegistration",BindingFlags.NonPublic|BindingFlags.Static)!.Invoke(null,null);
        Console.WriteLine("PASS fix08 registration and witness durability"); passed++;
        tests.GetMethod("TestDurableServiceAttemptLedger",BindingFlags.NonPublic|BindingFlags.Static)!.Invoke(null,null);
        Console.WriteLine("PASS fix08 durable ledger restart"); passed++;
        var legacy=Path.Combine(root,"legacy-missing");
        Directory.CreateDirectory(legacy);
        tests.GetMethod("TestLegacyManagedWriterMissingEvidence",BindingFlags.NonPublic|BindingFlags.Static)!.Invoke(null,new object[]{legacy});
        Console.WriteLine("PASS fix08 missing evidence regression"); passed++;
    }
    Console.WriteLine("R22_TESTS_PASS="+passed);
    return 0;
}
finally { Directory.Delete(root,true); }
