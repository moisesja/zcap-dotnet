using FluentAssertions;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Cryptography;

/// <summary>
/// <see cref="CanonicalIri"/> caches its answers for strings that come from requests: the cache must change no
/// answer, keep no long string and stay bounded.
/// </summary>
public class CanonicalIriTests
{
    // Shorter than the longest string kept as it is, and longer: those are kept by hash.
    private static readonly string[] Paths =
        ["", "short/", new string('a', CanonicalIri.MaxCachedKeyLength) + "/", new string('a', 20_000) + "/"];

    [Fact]
    public void Answers_AreTheSame_FirstAndFromTheCache_ForShortAndLongIris()
    {
        foreach (var path in Paths)
        {
            var unique = $"{path}{Guid.NewGuid():N}";
            for (var pass = 0; pass < 2; pass++)
            {
                Check($"https://example.com/{unique}", canonical: true, target: true);
                Check($"urn:example:{unique}", canonical: true, target: true);
                // The signature would cover another spelling, so neither is accepted.
                Check($"https://EXAMPLE.com/{unique}", canonical: false, target: false);
                Check($"https://example.com:443/{unique}", canonical: false, target: false);
                Check($"https://example.com/{unique}/../x", canonical: false, target: false);
                Check($"https://example.com/{unique}[1]", canonical: false, target: false);
                Check(unique, canonical: false, target: false);
            }
        }

        static void Check(string iri, bool canonical, bool target)
        {
            CanonicalIri.IsCanonical(iri).Should().Be(canonical, iri[..Math.Min(60, iri.Length)]);
            CanonicalIri.IsSignedTarget(iri).Should().Be(target, iri[..Math.Min(60, iri.Length)]);
        }
    }

    [Fact]
    public void LongIris_ThatDifferInOneCharacter_HaveTheirOwnAnswers()
    {
        var path = $"{new string('a', 5_000)}{Guid.NewGuid():N}";

        CanonicalIri.IsSignedTarget($"https://example.com/{path}/%2D").Should().BeFalse("%2D is signed as a hyphen");
        CanonicalIri.IsSignedTarget($"https://example.com/{path}/%2F").Should().BeTrue();
        CanonicalIri.IsSignedTarget($"https://example.com/{path}/%2D").Should().BeFalse();
    }

    [Fact]
    public void Cache_KeepsNoLongString_AndStaysBounded()
    {
        var prefix = $"urn:example:{Guid.NewGuid():N}:";
        for (var i = 0; i < CanonicalIri.MaxCachedAnswers + 100; i++)
            CanonicalIri.IsCanonical(prefix + i).Should().BeTrue();
        foreach (var length in new[] { 100, 1_000, 50_000 })
            CanonicalIri.IsCanonical(prefix + new string('a', length)).Should().BeTrue();

        var keys = CanonicalIri.CachedKeys;
        keys.Should().Contain(key => key.StartsWith(prefix), "control: short strings are cached");
        keys.Should().OnlyContain(key => key.Length <= 128);
        // Other tests add answers at the same time, so allow each thread one entry over the limit.
        keys.Count.Should().BeLessThanOrEqualTo(CanonicalIri.MaxCachedAnswers + 64);
    }

    [Theory]
    [InlineData(100, true)]
    [InlineData(1_000, false)]
    public async Task IdsInACapabilityChain_AreCheckedOnlyWithinTheBudget(int count, bool isChecked)
    {
        // Checking an id canonicalizes it, and its cached answer shows that this happened.
        const string target = "https://api.example.com/res";
        var did = new InMemoryDidProvider();
        var owner = did.GenerateDidKey();
        var root = new Capability { Id = $"urn:zcap:root:{Uri.EscapeDataString(target)}", Controller = owner, InvocationTarget = target };
        var capability = new Capability
        {
            Context = new object[] { ZcapSuiteCatalog.ZcapContextUrl, "https://w3id.org/security/suites/ed25519-2020/v1" },
            Id = $"urn:uuid:{Guid.NewGuid()}",
            ParentCapability = root.Id,
            Controller = owner,
            InvocationTarget = target,
            Expires = ZcapTimestamps.Format(DateTime.UtcNow.AddDays(1)),
        };
        var prefix = $"urn:listed:{Guid.NewGuid():N}:";
        capability.Proof = await RawProofSigner.SignCapabilityAsync(
            did, capability, owner, [root.Id, .. Enumerable.Range(1, count - 1).Select(i => prefix + i)]);
        var verifier = new VerificationService(did, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore());

        var result = await verifier.VerifyCapabilityProofDetailedAsync(CapabilityJson.Parse(CapabilityJson.Serialize(capability)), root);

        result.IsValid.Should().BeFalse();
        (result.Message == CanonicalizationBudget.LimitMessage).Should().Be(!isChecked);
        CanonicalIri.CachedKeys.Any(key => key.StartsWith(prefix)).Should().Be(isChecked);
    }
}
