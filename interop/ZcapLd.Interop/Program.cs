using System.Text.Json;
using System.Text.Json.Nodes;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Interop;

// Cross-stack interop harness CLI (zcap-dotnet side).
//
//   gen <rootOut> <delegatedOut>
//       write a root and a capability delegated from it
//   gen-multi <rootOut> <l1Out> <l2Out>
//       write a root and a two-level delegation chain
//   gen-invocation <vectorsDir>
//       write a root invocation and a delegated invocation, each with its root
//   gen-profile <directory> <baseTarget> <target>
//       write a root over baseTarget, with a delegation and invocations for target, even when target is not
//       allowed under baseTarget (called by js/profile.mjs)
//   verify <delegatedFile> <rootFile> [allowTargetAttenuation]
//       verify the delegation chain of a capability
//   verify-invocation <securedDocFile> <rootFile> [expectedAction] [expectedTarget] [allowTargetAttenuation]
//       verify a capabilityInvocation proof; the defaults are "read" and the target below
//
// interop/README.md describes the answers and exit codes.
//
// Scope: delegation proofs and Data Integrity invocation proofs, with Ed25519Signature2020 and RDFC-1.0.

const string Target = "https://example.com/api/items";

// Fixed seeds → reproducible did:key identities (distinct from the JS side's 0x01/0x02 on purpose:
// each stack signs with its own keys; the other stack resolves them from the did:key string).
static byte[] Seed(byte b) => Enumerable.Repeat(b, 32).ToArray();

if (args.Length == 0)
{
    Console.Error.WriteLine("Usage: ZcapLd.Interop <gen|gen-multi|gen-invocation|gen-profile|verify|verify-invocation> ...");
    return 2;
}

try
{
    switch (args[0])
    {
        case "gen-profile":
            if (args.Length != 4)
            {
                Console.Error.WriteLine("Usage: ZcapLd.Interop gen-profile <directory> <baseTarget> <target>");
                return 2;
            }
            return await GenerateProfileAsync(args[1], args[2], args[3]);

        case "gen":
            if (args.Length != 3)
            {
                Console.Error.WriteLine("Usage: ZcapLd.Interop gen <rootOut> <delegatedOut>");
                return 2;
            }
            return await GenerateAsync(args[1], args[2]);

        case "gen-multi":
            if (args.Length != 4)
            {
                Console.Error.WriteLine("Usage: ZcapLd.Interop gen-multi <rootOut> <l1Out> <l2Out>");
                return 2;
            }
            return await GenerateMultiAsync(args[1], args[2], args[3]);

        case "verify":
            if (args.Length is < 3 or > 4 || !TryReadFlag(args, 3, out var attenuateDelegation))
            {
                Console.Error.WriteLine("Usage: ZcapLd.Interop verify <delegatedFile> <rootFile> [allowTargetAttenuation]");
                return 2;
            }
            return await VerifyAsync(args[1], args[2], attenuateDelegation);

        case "gen-invocation":
            if (args.Length != 2)
            {
                Console.Error.WriteLine("Usage: ZcapLd.Interop gen-invocation <vectorsDir>");
                return 2;
            }
            return await GenerateInvocationAsync(args[1]);

        case "verify-invocation":
            if (args.Length is < 3 or > 6 || !TryReadFlag(args, 5, out var attenuateInvocation))
            {
                Console.Error.WriteLine("Usage: ZcapLd.Interop verify-invocation <securedDocFile> <rootFile> [expectedAction] [expectedTarget] [allowTargetAttenuation]");
                return 2;
            }
            return await VerifyInvocationAsync(
                args[1], args[2],
                args.Length > 3 ? args[3] : "read",
                args.Length > 4 ? args[4] : Target, attenuateInvocation);

        default:
            Console.Error.WriteLine($"Unknown command: {args[0]}");
            return 2;
    }
}
catch (Exception ex)
{
    Console.WriteLine("ERROR");
    Console.WriteLine($"{ex.GetType().Name}: {ex.Message}");
    return 2;
}

// Reads the optional true/false argument at index, false when it is absent.
static bool TryReadFlag(string[] args, int index, out bool value)
{
    value = false;
    return args.Length <= index || bool.TryParse(args[index], out value);
}

// CouldNotVerify means a fault, not an answer, so it is never reported as a refusal.
static int Report(VerificationResult result)
{
    if (result.IsValid)
    {
        Console.WriteLine("PASS");
        return 0;
    }

    var fault = result.Outcome == VerificationOutcome.CouldNotVerify;
    Console.WriteLine(fault ? "ERROR" : "FAIL");
    Console.WriteLine($"{result.Outcome}: {result.Message}");
    return fault ? 2 : 1;
}

async Task<int> GenerateAsync(string rootOut, string delegatedOut)
{
    var provider = new DeterministicDidProvider();
    var rootDid = provider.RegisterDeterministicDidKey(Seed(0x11));
    var delegateDid = provider.RegisterDeterministicDidKey(Seed(0x22));

    // RDFC-1.0 is the only canonicalization — the cross-stack-interoperable one.
    var signing = new SigningService(provider, provider);
    var caps = new CapabilityService(signing);

    var root = await caps.CreateRootCapabilityAsync(rootDid, Target);
    provider.RegisterRoot(root);

    // Fresh expiry so @digitalbazaar/zcap's expiration check passes when it verifies this vector.
    var delegated = await caps.DelegateCapabilityAsync(
        root, delegateDid, new[] { "read" }, DateTime.UtcNow.AddDays(30));

    WriteJson(rootOut, root);
    WriteJson(delegatedOut, delegated);

    Console.WriteLine("GENERATED");
    Console.WriteLine($"  rootController = {rootDid}");
    Console.WriteLine($"  delegate      = {delegateDid}");
    Console.WriteLine($"  root.id       = {root.Id}");
    Console.WriteLine($"  delegated.id  = {delegated.Id}");
    Console.WriteLine($"  -> {rootOut}");
    Console.WriteLine($"  -> {delegatedOut}");
    return 0;
}

async Task<int> GenerateMultiAsync(string rootOut, string l1Out, string l2Out)
{
    var provider = new DeterministicDidProvider();
    var c0 = provider.RegisterDeterministicDidKey(Seed(0x11)); // root controller
    var c1 = provider.RegisterDeterministicDidKey(Seed(0x22)); // mid (level-1 controller)
    var c2 = provider.RegisterDeterministicDidKey(Seed(0x33)); // leaf (level-2 controller)

    var signing = new SigningService(provider, provider);
    var caps = new CapabilityService(signing);

    var root = await caps.CreateRootCapabilityAsync(c0, Target);
    provider.RegisterRoot(root);

    // level-1 delegation (signed by the root controller c0); chain = [rootId]
    var l1 = await caps.DelegateCapabilityAsync(root, c1, new[] { "read", "write" }, DateTime.UtcNow.AddDays(30));
    // level-2 delegation (signed by c1); chain = [rootId, {l1 embedded}]
    var l2 = await caps.DelegateCapabilityAsync(l1, c2, new[] { "read" }, DateTime.UtcNow.AddDays(20));

    WriteJson(rootOut, root);
    WriteJson(l1Out, l1);
    WriteJson(l2Out, l2);

    Console.WriteLine("GENERATED (multi-level)");
    Console.WriteLine($"  root.id = {root.Id}");
    Console.WriteLine($"  l1.id   = {l1.Id}  (chain depth 1)");
    Console.WriteLine($"  l2.id   = {l2.Id}  (chain depth 2 -> [rootId, {{l1}}])");
    return 0;
}

async Task<int> VerifyAsync(string delegatedFile, string rootFile, bool allowTargetAttenuation = false)
{
    var delegated = ReadJson(delegatedFile);
    var root = ReadJson(rootFile);

    var provider = new DeterministicDidProvider();
    provider.RegisterRoot(root); // verifier dereferences the root the chain references by id

    var verifier = new VerificationService(
        provider,
        new RevocationService(new InMemoryRevocationStore()),
        new InMemoryNonceStore(), policy: new VerificationPolicy { AllowTargetAttenuation = allowTargetAttenuation });

    var result = await verifier.VerifyCapabilityChainDetailedAsync(delegated);

    return Report(result);
}

async Task<int> GenerateInvocationAsync(string vectorsDir)
{
    var provider = new DeterministicDidProvider();
    var rootDid = provider.RegisterDeterministicDidKey(Seed(0x11));
    var delegateDid = provider.RegisterDeterministicDidKey(Seed(0x22));
    var signing = new SigningService(provider, provider);
    var caps = new CapabilityService(signing);

    var root = await caps.CreateRootCapabilityAsync(rootDid, Target);
    provider.RegisterRoot(root);

    // Root invocation: capability = root id string; signed by the ROOT controller.
    var rootInvocation = await signing.SignCapabilityInvocationAsync(
        InvocationCapability.FromId(root.Id), "read", Target, rootDid);

    // Delegated invocation: capability = full embedded delegated zcap; signed by the DELEGATE.
    var delegated = await caps.DelegateCapabilityAsync(root, delegateDid, new[] { "read" }, DateTime.UtcNow.AddDays(30));
    var delegatedInvocation = await signing.SignCapabilityInvocationAsync(
        InvocationCapability.FromCapability(delegated), "read", Target, delegateDid);

    WriteNode(Path.Combine(vectorsDir, "dotnet-invocation-root.json"), rootInvocation);
    WriteJson(Path.Combine(vectorsDir, "dotnet-invocation-root-zcap.json"), root);
    WriteNode(Path.Combine(vectorsDir, "dotnet-invocation-delegated.json"), delegatedInvocation);
    WriteJson(Path.Combine(vectorsDir, "dotnet-invocation-delegated-root.json"), root);

    Console.WriteLine("GENERATED (DI invocations)");
    Console.WriteLine($"  root invocation      -> dotnet-invocation-root.json (+ -root-zcap.json)");
    Console.WriteLine($"  delegated invocation -> dotnet-invocation-delegated.json (+ -delegated-root.json)");
    return 0;
}

async Task<int> VerifyInvocationAsync(string securedDocFile, string rootFile, string expectedAction, string expectedTarget, bool allowTargetAttenuation = false)
{
    var secured = ReadNode(securedDocFile);
    var root = ReadJson(rootFile);

    var provider = new DeterministicDidProvider();
    provider.RegisterRoot(root); // verifier dereferences the chain's root by id

    var verifier = new VerificationService(
        provider,
        new RevocationService(new InMemoryRevocationStore()),
        new InMemoryNonceStore(), policy: new VerificationPolicy { AllowTargetAttenuation = allowTargetAttenuation });

    // The relying party declares what it authorizes (expected action/target/root) — required, so a
    // valid invocation over a different capability can't be replayed here. Pass the root explicitly so
    // both a root invocation (capability = root id) and a delegated invocation (chain[0] = root id) resolve.
    var result = await verifier.VerifyCapabilityInvocationDetailedAsync(
        secured, expectedAction, new[] { expectedTarget },
        expectedRootCapabilityIds: new[] { root.Id }, rootCapability: root);

    return Report(result);
}

// Generate independently signed adversarial targets below the creation-time attenuation gate.
async Task<int> GenerateProfileAsync(string directory, string baseTarget, string target)
{
    Directory.CreateDirectory(directory);
    var provider = new DeterministicDidProvider();
    var owner = provider.RegisterDeterministicDidKey(Seed(0x11));
    var holder = provider.RegisterDeterministicDidKey(Seed(0x22));
    var signing = new SigningService(provider, provider);
    var caps = new CapabilityService(signing);
    var root = await caps.CreateRootCapabilityAsync(owner, baseTarget);
    provider.RegisterRoot(root);
    var delegated = await caps.DelegateCapabilityAsync(root, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1));
    WriteJson(Path.Combine(directory, "root.json"), root);
    WriteNode(Path.Combine(directory, "root-invocation.json"), await signing.SignCapabilityInvocationAsync(
        InvocationCapability.FromId(root.Id), "read", target, owner));
    WriteNode(Path.Combine(directory, "delegated-invocation.json"), await signing.SignCapabilityInvocationAsync(
        InvocationCapability.FromCapability(delegated), "read", target, holder));
    delegated.InvocationTarget = target;
    delegated.Proof = await signing.SignCapabilityAsync(delegated, owner, "capabilityDelegation", new object[] { root.Id });
    WriteJson(Path.Combine(directory, "delegated.json"), delegated);
    return 0;
}

static void WriteJson(string path, Capability capability)
{
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
    var json = JsonSerializer.Serialize(capability, ZcapJsonOptions.Default);
    File.WriteAllText(path, json);
}

static void WriteNode(string path, JsonObject node)
{
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
    File.WriteAllText(path, node.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
}

static Capability ReadJson(string path)
{
    var json = File.ReadAllText(path);
    return JsonSerializer.Deserialize<Capability>(json, ZcapJsonOptions.Default)
        ?? throw new InvalidOperationException($"Could not deserialize capability from {path}");
}

static JsonObject ReadNode(string path)
{
    var json = File.ReadAllText(path);
    return JsonNode.Parse(json)?.AsObject()
        ?? throw new InvalidOperationException($"Could not parse a JSON object from {path}");
}
