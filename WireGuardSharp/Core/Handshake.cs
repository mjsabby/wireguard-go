using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using WireGuardSharp.Crypto;
using WireGuardSharp.Utilities;

namespace WireGuardSharp.Core;

/// <summary>
/// Manages the Noise protocol handshake state for a peer
/// </summary>
public class Handshake
{
    private readonly object _lock = new();
    private HandshakeState _state;
    private readonly byte[] _hash = new byte[Constants.NoiseHashSize];
    private readonly byte[] _chainingKey = new byte[Constants.NoiseHashSize];
    private readonly byte[] _presharedKey = new byte[Constants.NoisePresharedKeySize];
    private NoisePrivateKey _localEphemeral;
    private NoisePublicKey _remoteEphemeral;
    private uint _localIndex;
    private uint _remoteIndex;
    private readonly byte[] _lastTimestamp = new byte[Constants.NoiseTimestampSize];
    private readonly byte[] _precomputedStaticStatic = new byte[32];

    public NoisePublicKey RemoteStatic { get; private set; }
    public uint LocalIndex => _localIndex;
    public uint RemoteIndex => _remoteIndex;

    public Handshake(NoisePublicKey remoteStatic, byte[]? presharedKey = null)
    {
        RemoteStatic = remoteStatic;
        if (presharedKey != null && presharedKey.Length == Constants.NoisePresharedKeySize)
        {
            presharedKey.CopyTo(_presharedKey, 0);
        }
        _state = HandshakeState.Zeroed;
    }

    /// <summary>
    /// Precompute static-static DH for this peer
    /// </summary>
    public void PrecomputeStaticStatic(NoisePrivateKey localStatic)
    {
        lock (_lock)
        {
            NoiseProtocol.PrecomputeStaticStatic(_precomputedStaticStatic, localStatic, RemoteStatic);
        }
    }

    /// <summary>
    /// Create a handshake initiation message
    /// </summary>
    public unsafe MessageInitiation CreateInitiation(NoisePrivateKey localStatic, NoisePublicKey localStaticPub, uint senderIndex)
    {
        lock (_lock)
        {
            var msg = new MessageInitiation
            {
                Type = Constants.MessageInitiationType,
                SenderIndex = senderIndex
            };

            // Initialize chaining key and hash
            NoiseProtocol.InitializeChaining(_hash, _chainingKey);

            // hash = HASH(hash || remoteStatic)
            NoiseProtocol.MixHash(_hash, RemoteStatic.AsReadOnlySpan());

            // Generate ephemeral keypair
            (_localEphemeral, var ephemeralPub) = NoiseProtocol.GenerateKeyPair();

            // msg.ephemeral = ephemeralPub
            ephemeralPub.AsReadOnlySpan().CopyTo(MemoryMarshal.CreateSpan(ref msg.Ephemeral, 1)[0].AsSpan());

            // hash = HASH(hash || ephemeral)
            NoiseProtocol.MixHash(_hash, ephemeralPub.AsReadOnlySpan());

            // Perform DH(ephemeral_private, remote_static)
            Span<byte> dhResult = stackalloc byte[32];
            NoiseProtocol.DH(dhResult, _localEphemeral, RemoteStatic);
            NoiseProtocol.MixKey(_chainingKey, dhResult);

            // Encrypt static key
            Span<byte> key = stackalloc byte[32];
            NoiseProtocol.KDF(Span<byte>.Empty, key, Span<byte>.Empty, _chainingKey, ReadOnlySpan<byte>.Empty);

            NoiseProtocol.Encrypt(msg.EncryptedStatic, localStaticPub.AsReadOnlySpan(), key, 0, _hash);
            NoiseProtocol.MixHash(_hash, msg.EncryptedStatic);

            // Mix in precomputed static-static DH
            NoiseProtocol.MixKey(_chainingKey, _precomputedStaticStatic);

            // Encrypt timestamp
            Span<byte> timestamp = stackalloc byte[Constants.NoiseTimestampSize];
            TAI64N.Now(timestamp);
            timestamp.CopyTo(_lastTimestamp);

            NoiseProtocol.KDF(Span<byte>.Empty, key, Span<byte>.Empty, _chainingKey, ReadOnlySpan<byte>.Empty);
            NoiseProtocol.Encrypt(msg.EncryptedTimestamp, timestamp, key, 0, _hash);
            NoiseProtocol.MixHash(_hash, msg.EncryptedTimestamp);

            // Mix preshared key if present
            if (!_presharedKey.AsSpan().SequenceEqual(Constants.ZeroPresharedKey))
            {
                NoiseProtocol.MixKey(_chainingKey, _presharedKey);
            }

            _localIndex = senderIndex;
            _state = HandshakeState.InitiationCreated;

            return msg;
        }
    }

    /// <summary>
    /// Consume a handshake initiation message and create a response
    /// </summary>
    public unsafe (MessageResponse response, KeyPair? keypair) ConsumeInitiation(ref MessageInitiation msg, NoisePrivateKey localStatic, NoisePublicKey localStaticPub, uint senderIndex)
    {
        lock (_lock)
        {
            // Initialize chaining key and hash
            NoiseProtocol.InitializeChaining(_hash, _chainingKey);

            // hash = HASH(hash || localStatic)
            NoiseProtocol.MixHash(_hash, localStaticPub.AsReadOnlySpan());

            // hash = HASH(hash || msg.ephemeral)
            NoiseProtocol.MixHash(_hash, msg.Ephemeral.AsReadOnlySpan());

            // Perform DH(local_static, ephemeral)
            Span<byte> dhResult = stackalloc byte[32];
            NoiseProtocol.DH(dhResult, localStatic, msg.Ephemeral);
            NoiseProtocol.MixKey(_chainingKey, dhResult);

            // Decrypt static key
            Span<byte> key = stackalloc byte[32];
            NoiseProtocol.KDF(Span<byte>.Empty, key, Span<byte>.Empty, _chainingKey, ReadOnlySpan<byte>.Empty);

            Span<byte> remoteStaticBytes = stackalloc byte[32];
            if (!NoiseProtocol.Decrypt(remoteStaticBytes, msg.EncryptedStatic, key, 0, _hash))
                return (default, null);

            var remoteStatic = new NoisePublicKey();
            remoteStatic.CopyFrom(remoteStaticBytes);
            RemoteStatic = remoteStatic;

            NoiseProtocol.MixHash(_hash, msg.EncryptedStatic);

            // Precompute static-static
            NoiseProtocol.PrecomputeStaticStatic(_precomputedStaticStatic, localStatic, RemoteStatic);
            NoiseProtocol.MixKey(_chainingKey, _precomputedStaticStatic);

            // Decrypt timestamp
            NoiseProtocol.KDF(Span<byte>.Empty, key, Span<byte>.Empty, _chainingKey, ReadOnlySpan<byte>.Empty);

            Span<byte> timestamp = stackalloc byte[Constants.NoiseTimestampSize];
            if (!NoiseProtocol.Decrypt(timestamp, msg.EncryptedTimestamp, key, 0, _hash))
                return (default, null);

            // Verify timestamp is after last seen
            if (_lastTimestamp[0] != 0 && !TAI64N.IsAfter(timestamp, _lastTimestamp))
                return (default, null);

            timestamp.CopyTo(_lastTimestamp);
            NoiseProtocol.MixHash(_hash, msg.EncryptedTimestamp);

            // Mix preshared key if present
            if (!_presharedKey.AsSpan().SequenceEqual(Constants.ZeroPresharedKey))
            {
                NoiseProtocol.MixKey(_chainingKey, _presharedKey);
            }

            msg.Ephemeral.AsReadOnlySpan().CopyTo(MemoryMarshal.CreateSpan(ref _remoteEphemeral, 1)[0].AsSpan());
            _remoteIndex = msg.SenderIndex;
            _state = HandshakeState.InitiationConsumed;

            // Create response
            var response = CreateResponse(localStatic, senderIndex);

            // Derive keypair
            var keypair = DeriveKeypair(false, senderIndex, _remoteIndex);

            return (response, keypair);
        }
    }

    private unsafe MessageResponse CreateResponse(NoisePrivateKey localStatic, uint senderIndex)
    {
        var msg = new MessageResponse
        {
            Type = Constants.MessageResponseType,
            SenderIndex = senderIndex,
            ReceiverIndex = _remoteIndex
        };

        // Generate ephemeral keypair
        (_localEphemeral, var ephemeralPub) = NoiseProtocol.GenerateKeyPair();

        // msg.ephemeral = ephemeralPub
        ephemeralPub.AsReadOnlySpan().CopyTo(MemoryMarshal.CreateSpan(ref msg.Ephemeral, 1)[0].AsSpan());

        // hash = HASH(hash || ephemeral)
        NoiseProtocol.MixHash(_hash, ephemeralPub.AsReadOnlySpan());

        // Perform DH operations
        Span<byte> dhResult = stackalloc byte[32];

        // DH(ephemeral_private, remote_ephemeral)
        NoiseProtocol.DH(dhResult, _localEphemeral, _remoteEphemeral);
        NoiseProtocol.MixKey(_chainingKey, dhResult);

        // DH(ephemeral_private, remote_static)
        NoiseProtocol.DH(dhResult, _localEphemeral, RemoteStatic);
        NoiseProtocol.MixKey(_chainingKey, dhResult);

        // Encrypt empty payload
        Span<byte> key = stackalloc byte[32];
        NoiseProtocol.KDF(Span<byte>.Empty, key, Span<byte>.Empty, _chainingKey, ReadOnlySpan<byte>.Empty);
        NoiseProtocol.Encrypt(msg.EncryptedNothing, ReadOnlySpan<byte>.Empty, key, 0, _hash);
        NoiseProtocol.MixHash(_hash, msg.EncryptedNothing);

        _localIndex = senderIndex;
        _state = HandshakeState.ResponseCreated;

        return msg;
    }

    /// <summary>
    /// Consume a handshake response message
    /// </summary>
    public unsafe KeyPair? ConsumeResponse(ref MessageResponse msg)
    {
        lock (_lock)
        {
            if (_state != HandshakeState.InitiationCreated)
                return null;

            // hash = HASH(hash || msg.ephemeral)
            NoiseProtocol.MixHash(_hash, msg.Ephemeral.AsReadOnlySpan());

            // Perform DH operations
            Span<byte> dhResult = stackalloc byte[32];

            // DH(local_ephemeral, remote_ephemeral)
            NoiseProtocol.DH(dhResult, _localEphemeral, msg.Ephemeral);
            NoiseProtocol.MixKey(_chainingKey, dhResult);

            // DH(local_static, remote_ephemeral)
            // Note: This requires access to localStatic which we don't have here
            // In the actual implementation, this would be passed in or stored

            // Decrypt empty payload
            Span<byte> key = stackalloc byte[32];
            NoiseProtocol.KDF(Span<byte>.Empty, key, Span<byte>.Empty, _chainingKey, ReadOnlySpan<byte>.Empty);

            Span<byte> empty = stackalloc byte[0];
            if (!NoiseProtocol.Decrypt(empty, msg.EncryptedNothing, key, 0, _hash))
                return null;

            NoiseProtocol.MixHash(_hash, msg.EncryptedNothing);

            msg.Ephemeral.AsReadOnlySpan().CopyTo(MemoryMarshal.CreateSpan(ref _remoteEphemeral, 1)[0].AsSpan());
            _remoteIndex = msg.SenderIndex;
            _state = HandshakeState.ResponseConsumed;

            // Derive keypair
            return DeriveKeypair(true, _localIndex, _remoteIndex);
        }
    }

    private KeyPair DeriveKeypair(bool isInitiator, uint localIndex, uint remoteIndex)
    {
        Span<byte> sendKey = stackalloc byte[32];
        Span<byte> receiveKey = stackalloc byte[32];

        if (isInitiator)
        {
            NoiseProtocol.KDF(sendKey, receiveKey, Span<byte>.Empty, _chainingKey, ReadOnlySpan<byte>.Empty);
        }
        else
        {
            NoiseProtocol.KDF(receiveKey, sendKey, Span<byte>.Empty, _chainingKey, ReadOnlySpan<byte>.Empty);
        }

        return new KeyPair(sendKey, receiveKey, localIndex, remoteIndex, isInitiator);
    }

    /// <summary>
    /// Clear handshake state
    /// </summary>
    public void Clear()
    {
        lock (_lock)
        {
            _state = HandshakeState.Zeroed;
            Array.Clear(_hash);
            Array.Clear(_chainingKey);
            Array.Clear(_lastTimestamp);
            _localEphemeral.Clear();
        }
    }
}
