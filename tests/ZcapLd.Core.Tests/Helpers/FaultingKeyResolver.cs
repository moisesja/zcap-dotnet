using System.Net;
using NetDid.Core.Model;
using NetDid.Core.Resolution;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;

namespace ZcapLd.Core.Tests.Helpers;

/// <summary>
/// Wraps an honest resolver and makes the key lookup of chosen DIDs fail, as a method adapter does during an
/// outage (#179). Relationship checks are forwarded, so only the key-resolution step can fail. Clearing
/// <see cref="Failures"/> is the outage ending.
/// </summary>
internal sealed class FaultingKeyResolver<T>(T inner) : IDidResolver, IVerificationRelationshipResolver
    where T : IDidResolver, IVerificationRelationshipResolver
{
    /// <summary>What to do instead of resolving a key, by DID.</summary>
    public Dictionary<string, Func<Task<ResolvedKey>>> Failures { get; } = new(StringComparer.Ordinal);

    public List<string> KeyLookups { get; } = [];

    public void Fail(string did, Exception exception) => Failures[did] = () => Task.FromException<ResolvedKey>(exception);

    /// <summary>A real <see cref="HttpClient.Timeout"/>, which raises <see cref="TaskCanceledException"/>.</summary>
    public void TimeOut(string did) => Failures[did] = async () =>
    {
        using var http = new HttpClient(new NeverAnswers()) { Timeout = TimeSpan.FromMilliseconds(20) };
        using var response = await http.GetAsync("https://down.example/.well-known/did.json");
        throw new InvalidOperationException("The handler never answers within the timeout.");
    };

    public Task<ResolvedKey> ResolvePublicKeyAsync(string didOrVerificationMethod)
    {
        KeyLookups.Add(didOrVerificationMethod);
        return Failures.TryGetValue(didOrVerificationMethod.Split('#')[0], out var failure)
            ? failure()
            : inner.ResolvePublicKeyAsync(didOrVerificationMethod);
    }

    public Task<string> GetVerificationMethodAsync(string did) => inner.GetVerificationMethodAsync(did);

    public Task<VerificationRelationshipAuthorizationResult> IsAuthorizedForRelationshipAsync(
        string controllerDid, string verificationMethodDidUrl, VerificationRelationship relationship, CancellationToken ct = default)
        => inner.IsAuthorizedForRelationshipAsync(controllerDid, verificationMethodDidUrl, relationship, ct);

    private sealed class NeverAnswers : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }
}
