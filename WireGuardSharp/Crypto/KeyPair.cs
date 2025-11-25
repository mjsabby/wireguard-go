using System;
using System.Security.Cryptography;
using System.Threading;
using WireGuardSharp.Core;
using WireGuardSharp.Security;

namespace WireGuardSharp.Crypto;

/// <summary>
/// Represents a WireGuard keypair with send/receive ciphers and replay protection
/// </summary>
public class KeyPair : IDisposable
{
    private long _sendNonce;
    private readonly ChaCha20Poly1305 _sendCipher;
    private readonly ChaCha20Poly1305 _receiveCipher;
    private readonly ReplayFilter _replayFilter;

    public uint LocalIndex { get; }
    public uint RemoteIndex { get; }
    public bool IsInitiator { get; }
    public DateTime Created { get; }
    private int _disposed;

    public KeyPair(ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> receiveKey, uint localIndex, uint remoteIndex, bool isInitiator)
    {
        if (sendKey.Length != 32 || receiveKey.Length != 32)
            throw new ArgumentException("Keys must be 32 bytes");

        LocalIndex = localIndex;
        RemoteIndex = remoteIndex;
        IsInitiator = isInitiator;
        Created = DateTime.UtcNow;

        _sendCipher = new ChaCha20Poly1305(sendKey);
        _receiveCipher = new ChaCha20Poly1305(receiveKey);
        _replayFilter = new ReplayFilter();
    }

    /// <summary>
    /// Get next send nonce (thread-safe)
    /// </summary>
    public ulong NextSendNonce()
    {
        return (ulong)Interlocked.Increment(ref _sendNonce);
    }

    /// <summary>
    /// Get current send nonce without incrementing
    /// </summary>
    public ulong CurrentSendNonce()
    {
        return (ulong)Interlocked.Read(ref _sendNonce);
    }

    /// <summary>
    /// Encrypt data with this keypair
    /// </summary>
    public bool Encrypt(Span<byte> ciphertext, ReadOnlySpan<byte> plaintext, ulong counter, ReadOnlySpan<byte> additionalData = default)
    {
        if (Interlocked.CompareExchange(ref _disposed, 0, 0) != 0)
            return false;

        try
        {
            Span<byte> nonce = stackalloc byte[12];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], counter);

            _sendCipher.Encrypt(nonce, plaintext, ciphertext[..^16], ciphertext[^16..], additionalData);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Decrypt data with this keypair and validate replay
    /// </summary>
    public bool Decrypt(Span<byte> plaintext, ReadOnlySpan<byte> ciphertext, ulong counter, ReadOnlySpan<byte> additionalData = default)
    {
        if (Interlocked.CompareExchange(ref _disposed, 0, 0) != 0)
            return false;

        // Check replay filter first
        if (!_replayFilter.ValidateCounter(counter))
            return false;

        try
        {
            Span<byte> nonce = stackalloc byte[12];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], counter);

            _receiveCipher.Decrypt(nonce, ciphertext[..^16], ciphertext[^16..], plaintext, additionalData);

            // Mark counter as seen only after successful decryption
            _replayFilter.MarkSeen(counter);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Check if keypair should be rejected due to age
    /// </summary>
    public bool IsExpired()
    {
        return (DateTime.UtcNow - Created).TotalMilliseconds > Constants.RejectAfterTime;
    }

    /// <summary>
    /// Check if we should initiate a rekey
    /// </summary>
    public bool ShouldRekey()
    {
        var age = (DateTime.UtcNow - Created).TotalMilliseconds;
        var nonce = CurrentSendNonce();

        return age > Constants.RekeyAfterTime || nonce > Constants.RekeyAfterMessages;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _sendCipher?.Dispose();
            _receiveCipher?.Dispose();
        }
    }
}

/// <summary>
/// Manages current, previous, and next keypairs for a peer
/// </summary>
public class KeyPairs
{
    private readonly object _lock = new();
    private KeyPair? _current;
    private KeyPair? _previous;
    private KeyPair? _next;

    /// <summary>
    /// Get current keypair for sending
    /// </summary>
    public KeyPair? Current
    {
        get
        {
            lock (_lock)
            {
                return _current;
            }
        }
    }

    /// <summary>
    /// Get previous keypair
    /// </summary>
    public KeyPair? Previous
    {
        get
        {
            lock (_lock)
            {
                return _previous;
            }
        }
    }

    /// <summary>
    /// Get next keypair being negotiated
    /// </summary>
    public KeyPair? Next
    {
        get
        {
            lock (_lock)
            {
                return _next;
            }
        }
    }

    /// <summary>
    /// Load keypair by local index
    /// </summary>
    public KeyPair? LoadByLocalIndex(uint index)
    {
        lock (_lock)
        {
            if (_current?.LocalIndex == index) return _current;
            if (_previous?.LocalIndex == index) return _previous;
            if (_next?.LocalIndex == index) return _next;
            return null;
        }
    }

    /// <summary>
    /// Store new current keypair (promotes current to previous)
    /// </summary>
    public void StoreCurrent(KeyPair keypair)
    {
        lock (_lock)
        {
            _previous?.Dispose();
            _previous = _current;
            _current = keypair;
        }
    }

    /// <summary>
    /// Store next keypair
    /// </summary>
    public void StoreNext(KeyPair keypair)
    {
        lock (_lock)
        {
            _next?.Dispose();
            _next = keypair;
        }
    }

    /// <summary>
    /// Promote next to current
    /// </summary>
    public void PromoteNext()
    {
        lock (_lock)
        {
            if (_next != null)
            {
                _previous?.Dispose();
                _previous = _current;
                _current = _next;
                _next = null;
            }
        }
    }

    /// <summary>
    /// Clear all keypairs
    /// </summary>
    public void Clear()
    {
        lock (_lock)
        {
            _current?.Dispose();
            _previous?.Dispose();
            _next?.Dispose();
            _current = _previous = _next = null;
        }
    }
}
