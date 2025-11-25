using System;
using System.Buffers.Binary;

namespace WireGuardSharp.Utilities;

/// <summary>
/// TAI64N timestamp implementation for WireGuard
/// 12 bytes: 8 bytes seconds + 4 bytes nanoseconds
/// </summary>
public static class TAI64N
{
    private const long UnixEpochTAI64 = (1L << 62) + 37;

    /// <summary>
    /// Get current TAI64N timestamp
    /// </summary>
    public static void Now(Span<byte> output)
    {
        if (output.Length < 12)
            throw new ArgumentException("Output must be at least 12 bytes");

        var now = DateTimeOffset.UtcNow;
        var seconds = now.ToUnixTimeSeconds() + UnixEpochTAI64;
        var nanoseconds = (uint)(now.Millisecond * 1_000_000);

        BinaryPrimitives.WriteInt64BigEndian(output, seconds);
        BinaryPrimitives.WriteUInt32BigEndian(output[8..], nanoseconds);
    }

    /// <summary>
    /// Check if timestamp is after another timestamp
    /// </summary>
    public static bool IsAfter(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length < 12 || b.Length < 12)
            return false;

        var aSeconds = BinaryPrimitives.ReadInt64BigEndian(a);
        var bSeconds = BinaryPrimitives.ReadInt64BigEndian(b);

        if (aSeconds > bSeconds)
            return true;
        if (aSeconds < bSeconds)
            return false;

        var aNanos = BinaryPrimitives.ReadUInt32BigEndian(a[8..]);
        var bNanos = BinaryPrimitives.ReadUInt32BigEndian(b[8..]);

        return aNanos > bNanos;
    }

    /// <summary>
    /// Parse TAI64N timestamp to DateTimeOffset
    /// </summary>
    public static DateTimeOffset Parse(ReadOnlySpan<byte> timestamp)
    {
        if (timestamp.Length < 12)
            throw new ArgumentException("Timestamp must be at least 12 bytes");

        var seconds = BinaryPrimitives.ReadInt64BigEndian(timestamp);
        var nanoseconds = BinaryPrimitives.ReadUInt32BigEndian(timestamp[8..]);

        var unixSeconds = seconds - UnixEpochTAI64;
        var milliseconds = nanoseconds / 1_000_000;

        return DateTimeOffset.FromUnixTimeSeconds(unixSeconds).AddMilliseconds(milliseconds);
    }
}
