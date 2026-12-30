using FluentAssertions;
using Xunit;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

public class InMemoryNonceStoreTests
{
    [Fact]
    public async Task TryMarkAsUsed_FreshNonce_ReturnsFalse()
    {
        var store = new InMemoryNonceStore();

        var result = await store.TryMarkAsUsedAsync("nonce-1");

        result.Should().BeFalse("a fresh nonce should not be flagged as a replay");
    }

    [Fact]
    public async Task TryMarkAsUsed_SameNonceTwice_ReturnsTrueOnSecond()
    {
        var store = new InMemoryNonceStore();

        await store.TryMarkAsUsedAsync("nonce-1");
        var result = await store.TryMarkAsUsedAsync("nonce-1");

        result.Should().BeTrue("a previously seen nonce is a replay");
    }

    [Fact]
    public async Task TryMarkAsUsed_DifferentNonces_BothReturnFalse()
    {
        var store = new InMemoryNonceStore();

        var r1 = await store.TryMarkAsUsedAsync("nonce-1");
        var r2 = await store.TryMarkAsUsedAsync("nonce-2");

        r1.Should().BeFalse();
        r2.Should().BeFalse();
    }

    [Fact]
    public async Task TryMarkAsUsed_ExpiredNonce_ReturnsFalseAndAllowsReuse()
    {
        var fakeTime = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var store = new InMemoryNonceStore(fakeTime);

        // Record nonce with 1-minute TTL
        var expiry = fakeTime.GetUtcNow().UtcDateTime.AddMinutes(1);
        var first = await store.TryMarkAsUsedAsync("nonce-1", expiry);
        first.Should().BeFalse();

        // Advance time past expiry
        fakeTime.Advance(TimeSpan.FromMinutes(2));

        // Same nonce should be allowed again
        var second = await store.TryMarkAsUsedAsync("nonce-1", expiry);
        second.Should().BeFalse("expired nonce should be evicted and reusable");
    }

    [Fact]
    public async Task TryMarkAsUsed_NotYetExpiredNonce_ReturnsTrueAsReplay()
    {
        var fakeTime = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var store = new InMemoryNonceStore(fakeTime);

        var expiry = fakeTime.GetUtcNow().UtcDateTime.AddMinutes(5);
        await store.TryMarkAsUsedAsync("nonce-1", expiry);

        // Advance time but not past expiry
        fakeTime.Advance(TimeSpan.FromMinutes(3));

        var result = await store.TryMarkAsUsedAsync("nonce-1", expiry);
        result.Should().BeTrue("nonce has not expired yet");
    }

    [Fact]
    public async Task TryMarkAsUsed_NullNonce_ShouldThrow()
    {
        var store = new InMemoryNonceStore();

        var act = () => store.TryMarkAsUsedAsync(null!);

        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task TryMarkAsUsed_EmptyNonce_ShouldThrow()
    {
        var store = new InMemoryNonceStore();

        var act = () => store.TryMarkAsUsedAsync("");

        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task TryMarkAsUsed_ConcurrentAccess_OnlyOneSucceeds()
    {
        var store = new InMemoryNonceStore();
        var nonce = "concurrent-nonce";
        var results = new bool[10];

        var tasks = Enumerable.Range(0, 10).Select(async i =>
        {
            results[i] = await store.TryMarkAsUsedAsync(nonce);
        });

        await Task.WhenAll(tasks);

        // Exactly one should be false (first to claim), rest should be true (replays)
        results.Count(r => r == false).Should().Be(1, "only one concurrent caller should succeed");
        results.Count(r => r == true).Should().Be(9, "all others should be flagged as replays");
    }

    [Theory(DisplayName = "An ended entry can be used again by exactly one caller, also while a purge removes ended entries")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TryMarkAsUsed_ConcurrentReuseOfEndedNonce_ExactlyOneSucceeds(bool purge)
    {
        // Every caller reads the same ended entries. One replaces each of them, and neither the others nor a
        // purge may remove the replacement. A round of 100 writes starts one purge. With an offset of 50 it
        // starts halfway through the round, when it still meets ended entries.
        const int callers = 4;
        var perRound = purge ? 100 : 1;
        var rounds = purge ? 10_000 : 20_000;
        var clock = new AdjustableTimeProvider();
        var store = new InMemoryNonceStore(clock);
        for (var i = 0; purge && i < 50; i++)
            await store.TryMarkAsUsedAsync($"offset-{i}");
        var ids = Enumerable.Range(0, perRound).Select(i => $"nonce-{i}").ToArray();
        var fresh = new int[perRound];
        var (completed, usedTwice, refusedToAll) = (0, 0, 0);
        var now = DateTime.UtcNow;
        using var barrier = new Barrier(callers, phases =>
        {
            // After each round: count, then let every entry end. The first phase ends before the first round.
            if (phases.CurrentPhaseNumber > 0)
            {
                completed++;
                usedTwice += fresh.Count(count => count > 1);
                refusedToAll += fresh.Count(count => count == 0);
            }

            Array.Clear(fresh);
            now = now.AddMinutes(1);
            clock.Fixed = now;
        });
        var threads = Enumerable.Range(0, callers).Select(_ => new Thread(() =>
        {
            for (var round = 0; round < rounds; round++)
            {
                barrier.SignalAndWait();
                for (var i = 0; i < ids.Length; i++)
                {
                    if (!store.TryMarkAsUsedAsync(ids[i], now.AddSeconds(30)).GetAwaiter().GetResult())
                        Interlocked.Increment(ref fresh[i]);
                }
            }

            barrier.SignalAndWait();
        })).ToArray();
        foreach (var thread in threads)
            thread.Start();
        foreach (var thread in threads)
            thread.Join();

        completed.Should().Be(rounds, "every round must be counted, the last one too");
        usedTwice.Should().Be(0, "two callers must never both be told that a nonce is fresh");
        refusedToAll.Should().Be(0, "an ended entry must not refuse every caller");
    }

    /// <summary>
    /// Simple fake TimeProvider for testing time-dependent behavior.
    /// </summary>
    private sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _now;

        public FakeTimeProvider(DateTimeOffset startTime)
        {
            _now = startTime;
        }

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan duration) => _now = _now.Add(duration);
    }
}
