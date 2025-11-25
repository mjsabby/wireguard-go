using System;
using System.Collections.Concurrent;
using System.Net;
using System.Threading;
using WireGuardSharp.Core;

namespace WireGuardSharp.Security;

/// <summary>
/// Token bucket rate limiter for DoS protection
/// Limits handshake initiation attempts per IP address
/// </summary>
public class RateLimiter
{
    private class Bucket
    {
        public int Tokens;
        public long LastRefill;
    }

    private readonly ConcurrentDictionary<IPAddress, Bucket> _buckets = new();
    private readonly int _maxTokens;
    private readonly int _tokensPerSecond;
    private readonly long _refillIntervalTicks;
    private readonly Timer _cleanupTimer;

    public RateLimiter(int packetsPerSecond = Constants.PacketsPerSecond, int burstable = Constants.PacketsBurstable)
    {
        _maxTokens = burstable;
        _tokensPerSecond = packetsPerSecond;
        _refillIntervalTicks = TimeSpan.FromSeconds(1.0 / packetsPerSecond).Ticks;

        // Cleanup old buckets every minute
        _cleanupTimer = new Timer(CleanupOldBuckets, null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }

    /// <summary>
    /// Check if an IP address is allowed to send a packet
    /// </summary>
    public bool Allow(IPAddress address)
    {
        if (address == null)
            return false;

        var now = DateTime.UtcNow.Ticks;
        var bucket = _buckets.GetOrAdd(address, _ => new Bucket
        {
            Tokens = _maxTokens,
            LastRefill = now
        });

        lock (bucket)
        {
            // Refill tokens based on elapsed time
            var elapsed = now - bucket.LastRefill;
            var tokensToAdd = (int)(elapsed / _refillIntervalTicks);

            if (tokensToAdd > 0)
            {
                bucket.Tokens = Math.Min(_maxTokens, bucket.Tokens + tokensToAdd);
                bucket.LastRefill = now;
            }

            // Try to consume a token
            if (bucket.Tokens > 0)
            {
                bucket.Tokens--;
                return true;
            }

            return false;
        }
    }

    /// <summary>
    /// Remove buckets that haven't been used in a while
    /// </summary>
    private void CleanupOldBuckets(object? state)
    {
        var cutoff = DateTime.UtcNow.Ticks - TimeSpan.FromMinutes(5).Ticks;

        foreach (var kvp in _buckets)
        {
            if (kvp.Value.LastRefill < cutoff)
            {
                _buckets.TryRemove(kvp.Key, out _);
            }
        }
    }

    public void Dispose()
    {
        _cleanupTimer?.Dispose();
    }
}
