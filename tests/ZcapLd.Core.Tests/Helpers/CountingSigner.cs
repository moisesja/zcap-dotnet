using ZcapLd.Core.Models;
using ZcapLd.Core.Services;

namespace ZcapLd.Core.Tests.Helpers;

/// <summary>Counts the uses of the signing key, which in production may be a remote and audited service.</summary>
internal sealed class CountingSigner(IDidSigner inner) : IDidSigner
{
    public int Calls { get; private set; }

    public Task<SignatureResult> SignAsync(string did, byte[] data)
    {
        Calls++;
        return inner.SignAsync(did, data);
    }
}
