using System;
using System.Runtime.InteropServices;
using WireGuardSharp.Core;

namespace WireGuardSharp.Crypto;

/// <summary>
/// Noise public key (32 bytes - Curve25519 point)
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public struct NoisePublicKey : IEquatable<NoisePublicKey>
{
    private unsafe fixed byte _data[Constants.NoisePublicKeySize];

    public unsafe Span<byte> AsSpan()
    {
        fixed (byte* ptr = _data)
        {
            return new Span<byte>(ptr, Constants.NoisePublicKeySize);
        }
    }

    public unsafe ReadOnlySpan<byte> AsReadOnlySpan()
    {
        fixed (byte* ptr = _data)
        {
            return new ReadOnlySpan<byte>(ptr, Constants.NoisePublicKeySize);
        }
    }

    public unsafe void CopyFrom(ReadOnlySpan<byte> source)
    {
        if (source.Length != Constants.NoisePublicKeySize)
            throw new ArgumentException($"Source must be {Constants.NoisePublicKeySize} bytes");

        source.CopyTo(AsSpan());
    }

    public bool Equals(NoisePublicKey other)
    {
        return AsReadOnlySpan().SequenceEqual(other.AsReadOnlySpan());
    }

    public override bool Equals(object? obj)
    {
        return obj is NoisePublicKey other && Equals(other);
    }

    public override int GetHashCode()
    {
        var span = AsReadOnlySpan();
        return BitConverter.ToInt32(span);
    }

    public static bool operator ==(NoisePublicKey left, NoisePublicKey right) => left.Equals(right);
    public static bool operator !=(NoisePublicKey left, NoisePublicKey right) => !left.Equals(right);
}

/// <summary>
/// Noise private key (32 bytes - Curve25519 scalar)
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public struct NoisePrivateKey
{
    private unsafe fixed byte _data[Constants.NoisePrivateKeySize];

    public unsafe Span<byte> AsSpan()
    {
        fixed (byte* ptr = _data)
        {
            return new Span<byte>(ptr, Constants.NoisePrivateKeySize);
        }
    }

    public unsafe ReadOnlySpan<byte> AsReadOnlySpan()
    {
        fixed (byte* ptr = _data)
        {
            return new ReadOnlySpan<byte>(ptr, Constants.NoisePrivateKeySize);
        }
    }

    public unsafe void CopyFrom(ReadOnlySpan<byte> source)
    {
        if (source.Length != Constants.NoisePrivateKeySize)
            throw new ArgumentException($"Source must be {Constants.NoisePrivateKeySize} bytes");

        source.CopyTo(AsSpan());
    }

    public unsafe void Clear()
    {
        AsSpan().Clear();
    }
}

/// <summary>
/// Noise symmetric key (32 bytes - ChaCha20-Poly1305 key)
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public struct NoiseSymmetricKey
{
    private unsafe fixed byte _data[Constants.NoiseSymmetricKeySize];

    public unsafe Span<byte> AsSpan()
    {
        fixed (byte* ptr = _data)
        {
            return new Span<byte>(ptr, Constants.NoiseSymmetricKeySize);
        }
    }

    public unsafe ReadOnlySpan<byte> AsReadOnlySpan()
    {
        fixed (byte* ptr = _data)
        {
            return new ReadOnlySpan<byte>(ptr, Constants.NoiseSymmetricKeySize);
        }
    }

    public unsafe void CopyFrom(ReadOnlySpan<byte> source)
    {
        if (source.Length != Constants.NoiseSymmetricKeySize)
            throw new ArgumentException($"Source must be {Constants.NoiseSymmetricKeySize} bytes");

        source.CopyTo(AsSpan());
    }
}

/// <summary>
/// Message Initiation (Type 1, 148 bytes)
/// </summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct MessageInitiation
{
    public byte Type; // = 1
    public byte Reserved1;
    public byte Reserved2;
    public byte Reserved3;
    public uint SenderIndex;
    public NoisePublicKey Ephemeral; // 32 bytes
    private unsafe fixed byte _encryptedStatic[Constants.NoisePublicKeySize + Constants.NoiseAEADTagSize]; // 48 bytes
    private unsafe fixed byte _encryptedTimestamp[Constants.NoiseTimestampSize + Constants.NoiseAEADTagSize]; // 28 bytes
    private unsafe fixed byte _mac1[Constants.NoiseMacSize]; // 16 bytes
    private unsafe fixed byte _mac2[Constants.NoiseMacSize]; // 16 bytes

    public unsafe Span<byte> EncryptedStatic
    {
        get
        {
            fixed (byte* ptr = _encryptedStatic)
                return new Span<byte>(ptr, Constants.NoisePublicKeySize + Constants.NoiseAEADTagSize);
        }
    }

    public unsafe Span<byte> EncryptedTimestamp
    {
        get
        {
            fixed (byte* ptr = _encryptedTimestamp)
                return new Span<byte>(ptr, Constants.NoiseTimestampSize + Constants.NoiseAEADTagSize);
        }
    }

    public unsafe Span<byte> Mac1
    {
        get
        {
            fixed (byte* ptr = _mac1)
                return new Span<byte>(ptr, Constants.NoiseMacSize);
        }
    }

    public unsafe Span<byte> Mac2
    {
        get
        {
            fixed (byte* ptr = _mac2)
                return new Span<byte>(ptr, Constants.NoiseMacSize);
        }
    }
}

/// <summary>
/// Message Response (Type 2, 92 bytes)
/// </summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct MessageResponse
{
    public byte Type; // = 2
    public byte Reserved1;
    public byte Reserved2;
    public byte Reserved3;
    public uint SenderIndex;
    public uint ReceiverIndex;
    public NoisePublicKey Ephemeral; // 32 bytes
    private unsafe fixed byte _encryptedNothing[Constants.NoiseAEADTagSize]; // 16 bytes (empty encrypted payload)
    private unsafe fixed byte _mac1[Constants.NoiseMacSize]; // 16 bytes
    private unsafe fixed byte _mac2[Constants.NoiseMacSize]; // 16 bytes

    public unsafe Span<byte> EncryptedNothing
    {
        get
        {
            fixed (byte* ptr = _encryptedNothing)
                return new Span<byte>(ptr, Constants.NoiseAEADTagSize);
        }
    }

    public unsafe Span<byte> Mac1
    {
        get
        {
            fixed (byte* ptr = _mac1)
                return new Span<byte>(ptr, Constants.NoiseMacSize);
        }
    }

    public unsafe Span<byte> Mac2
    {
        get
        {
            fixed (byte* ptr = _mac2)
                return new Span<byte>(ptr, Constants.NoiseMacSize);
        }
    }
}

/// <summary>
/// Message Cookie Reply (Type 3, 64 bytes)
/// </summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct MessageCookieReply
{
    public byte Type; // = 3
    public byte Reserved1;
    public byte Reserved2;
    public byte Reserved3;
    public uint ReceiverIndex;
    private unsafe fixed byte _nonce[24]; // 24 bytes
    private unsafe fixed byte _encryptedCookie[16 + Constants.NoiseAEADTagSize]; // 32 bytes

    public unsafe Span<byte> Nonce
    {
        get
        {
            fixed (byte* ptr = _nonce)
                return new Span<byte>(ptr, 24);
        }
    }

    public unsafe Span<byte> EncryptedCookie
    {
        get
        {
            fixed (byte* ptr = _encryptedCookie)
                return new Span<byte>(ptr, 16 + Constants.NoiseAEADTagSize);
        }
    }
}

/// <summary>
/// Message Transport Data (Type 4, variable size)
/// </summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct MessageTransport
{
    public byte Type; // = 4
    public byte Reserved1;
    public byte Reserved2;
    public byte Reserved3;
    public uint ReceiverIndex;
    public ulong Counter; // Nonce for AEAD
    // Followed by encrypted data and 16-byte auth tag
}
