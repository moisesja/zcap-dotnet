using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using FluentAssertions;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Caveats;

/// <summary>
/// Issue #186 — while a caveat is written or compared, <see cref="CaveatJsonEncoder"/> refuses or records ill-formed text.
/// A getter of that caveat may use the library, and the caveat and handler code this runs must not be affected. These
/// tests log every hook that the library calls, and each hook also writes ill-formed text to show whether it is affected.
/// </summary>
public class CaveatCodeScopeTests
{
    private static readonly AsyncLocal<List<string>?> Log = new();

    private static void Called(string hook)
    {
        if (Log.Value is not { } log)
            return;
        try
        {
            using var writer = new Utf8JsonWriter(Stream.Null, new JsonWriterOptions { Encoder = CaveatJsonEncoder.Instance });
            writer.WriteStringValue("\ud800");
        }
        catch (IllFormedTextException)
        {
            hook += " (refused)";
        }

        lock (log)
            log.Add(hook);
    }

    // The getters and converter writes of a caveat belong to the serialization that an operation is for, so they are only
    // logged.
    private static void Serialized(string hook)
    {
        if (Log.Value is { } log)
            lock (log)
                log.Add(hook);
    }

    [JsonConverter(typeof(LevelConverter))]
    public enum Level
    {
        Low,
        High,
    }

    public sealed class LevelConverter : JsonConverter<Level>
    {
        public LevelConverter() => Called("Level converter");

        public override Level Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            Called("Level read");
            return (Level)reader.GetInt32();
        }

        public override void Write(Utf8JsonWriter writer, Level value, JsonSerializerOptions options)
        {
            // Registration writes the first member to see that it becomes a number. The caveats here use the other one.
            if (value == Level.Low)
                Called("Level write, sample");
            else
                Serialized("Level write");
            writer.WriteNumberValue((int)value);
        }
    }

    public sealed class Traced : Caveat
    {
        private readonly Level _level;

        public override string Type
        {
            get
            {
                Called("Type");
                return "Traced";
            }
        }

        [JsonPropertyName("level")]
        public Level Level
        {
            get
            {
                Serialized("getter");
                return _level;
            }
            init
            {
                Called("setter");
                _level = value;
            }
        }

        public override void Validate() => Called("Validate");

        public override bool IsAttenuationOf(Caveat parent)
        {
            Called("IsAttenuationOf");
            return base.IsAttenuationOf(parent);
        }
    }

    private sealed class TracedHandler(string caveatType, bool satisfied) : ICaveatHandler
    {
        public string CaveatType
        {
            get
            {
                Called("handler type");
                return caveatType;
            }
        }

        public async Task<CaveatDecision> EnforceAsync(CaveatEnforcementContext context)
        {
            Called("enforce");
            await Task.Yield();
            Called("enforce, continued");
            return satisfied ? CaveatDecision.Satisfied : CaveatDecision.Deny("no");
        }

        public Task ReleaseAsync(CaveatEnforcementContext context)
        {
            Called("release");
            return Task.CompletedTask;
        }
    }

    /// <summary>Sorts after <see cref="Traced"/>, so its denial releases the first handler.</summary>
    public sealed class Zero : Caveat
    {
        public override string Type => "Zero";
        [JsonPropertyName("n")] public int N { get; init; }
    }

    private static List<string> Run(Func<Task> scenario)
    {
        var log = new List<string>();
        Log.Value = log;
        try
        {
            scenario().GetAwaiter().GetResult();
        }
        finally
        {
            Log.Value = null;
        }

        return log;
    }

    [Fact(DisplayName = "Caveat and handler code that the library runs is not affected by an operation around it")]
    public async Task LibraryRunsCaveatCodeOutsideOfAnyOperation()
    {
        var keys = new InMemoryDidProvider();
        var registry = new CaveatTypeRegistry().Register<Traced>("Traced").Register<Zero>("Zero");
        var signing = new SigningService(keys, keys, registry);
        var capabilities = new CapabilityService(signing, registry);
        var holder = keys.GenerateDidKey();
        var root = await TestRoots.CreateAndRegisterRootAsync(capabilities, keys, keys.GenerateDidKey(), $"https://scope.example/{Guid.NewGuid()}");
        Task<Capability> DelegateAsync(Capability parent, params Caveat[] caveats)
            => capabilities.DelegateCapabilityAsync(parent, holder, new[] { "read" },
                parent.ExpiresAt?.AddMinutes(-1) ?? DateTime.UtcNow.AddHours(1), caveats: caveats);
        var parent = await DelegateAsync(root, new Traced { Level = Level.High }, new Zero());
        var child = await DelegateAsync(parent, new Traced { Level = Level.High });
        var wire = CaveatTestBed.RoundTrip(child);
        var envelope = capabilities.CreateInvocation(child, "read");
        envelope.Proof = await signing.SignInvocationAsync(envelope, holder);
        var document = await signing.SignCapabilityInvocationAsync(InvocationCapability.FromCapability(child), "read", child.InvocationTarget, holder);
        var restated = new Traced { Level = Level.High };
        VerificationService Verifier() => new(keys, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore(),
            relationshipResolver: keys, rootResolver: keys, caveats: registry,
            caveatHandlers: new ICaveatHandler[] { new TracedHandler("Traced", satisfied: true), new TracedHandler("Zero", satisfied: false) });

        var scenarios = new Dictionary<string, Func<Task>>
        {
            ["register"] = () => Task.FromResult(new CaveatTypeRegistry().Register<Traced>("Traced")),
            ["delegate"] = () => DelegateAsync(parent, restated),
            ["read"] = () => Task.FromResult(wire.GetCaveats(registry)),
            ["chain"] = () => Verifier().VerifyCapabilityChainDetailedAsync(wire),
            ["proof"] = () => Verifier().VerifyCapabilityProofDetailedAsync(wire),
            ["envelope"] = () => Verifier().VerifyInvocationDetailedAsync(CaveatTestBed.RoundTrip(envelope), wire),
            ["document"] = () => Verifier().VerifyCapabilityInvocationDetailedAsync(
                JsonNode.Parse(document.ToJsonString(ZcapJsonOptions.Default))!.AsObject(), "read", child.InvocationTarget),
        };

        var hooks = new HashSet<string>();
        foreach (var (name, scenario) in scenarios)
        {
            var alone = Run(scenario);
            hooks.UnionWith(alone);
            alone.Should().NotBeEmpty(name).And.NotContain(hook => hook.EndsWith("(refused)"), name);

            CaveatJsonEncoder.Refusing(() => Run(scenario)).Should().Equal(alone, "{0}, while a caveat is written", name);

            List<string>? log = null;
            CaveatJsonEncoder.Recording(() =>
            {
                log = Run(scenario);
                return [];
            }, out var operation);
            log.Should().Equal(alone, "{0}, while caveats are compared", name);
            operation.SawIllFormedText.Should().BeFalse("{0} is not part of what is compared", name);
            operation.Replaced.Should().BeEmpty("{0} is not part of what is compared", name);
        }

        hooks.Should().BeEquivalentTo("Level converter", "Level read", "Level write, sample", "Level write", "Type", "getter",
            "setter", "Validate", "IsAttenuationOf", "handler type", "enforce", "enforce, continued", "release");
        // As before #186: one Type read per value, before Validate.
        Run(scenarios["read"]).Should().Equal("Level read", "setter", "Type", "Validate");
    }
}
