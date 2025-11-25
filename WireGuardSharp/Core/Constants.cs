using System;

namespace WireGuardSharp.Core;

/// <summary>
/// WireGuard protocol constants based on the specification
/// </summary>
public static class Constants
{
    // Protocol constants
    public const int NoisePublicKeySize = 32;
    public const int NoisePrivateKeySize = 32;
    public const int NoisePresharedKeySize = 32;
    public const int NoiseHashSize = 32;
    public const int NoiseSymmetricKeySize = 32;
    public const int NoiseTimestampSize = 12; // TAI64N
    public const int NoiseMacSize = 16;
    public const int NoiseAEADTagSize = 16;

    // Message types
    public const byte MessageInitiationType = 1;
    public const byte MessageResponseType = 2;
    public const byte MessageCookieReplyType = 3;
    public const byte MessageTransportType = 4;

    // Message sizes
    public const int MessageInitiationSize = 148;
    public const int MessageResponseSize = 92;
    public const int MessageCookieReplySize = 64;
    public const int MessageTransportHeaderSize = 16;
    public const int MessageKeepaliveSize = MessageTransportHeaderSize + NoiseAEADTagSize;

    // Packet handling
    public const int MinMessageSize = MessageKeepaliveSize;
    public const int MaxMessageSize = 65535;
    public const int MaxContentSize = MaxMessageSize - MessageTransportHeaderSize - NoiseAEADTagSize;

    // Timers (in milliseconds unless specified)
    public const int RekeyAfterMessages = 1 << 60;
    public const long RekeyAfterTime = 120_000; // 120 seconds
    public const long RekeyAttemptTime = 90_000; // 90 seconds
    public const long RekeyTimeout = 5_000; // 5 seconds
    public const long RejectAfterTime = 180_000; // 180 seconds
    public const long RejectAfterMessages = ulong.MaxValue - (1 << 13);
    public const long KeepaliveTimeout = 10_000; // 10 seconds
    public const long CookieRefreshTime = 120_000; // 120 seconds
    public const int MaxTimerHandshakes = 90; // 90 / RekeyTimeout = ~7.5 minutes

    // Network defaults
    public const int DefaultMTU = 1420;
    public const int DefaultBatchSize = 128;
    public const int MaxQueuedPackets = 1024;

    // Rate limiting
    public const int PacketsPerSecond = 20;
    public const int PacketsBurstable = 5;

    // Replay protection
    public const int ReplayWindowSize = 2048;

    // Queues
    public const int QueueOutboundSize = 1024;
    public const int QueueInboundSize = 1024;
    public const int QueueHandshakeSize = 1024;
    public const int MaxQueuedIncomingHandshakes = 4096;

    // Noise protocol constants
    public const string NoiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
    public const string NoiseIdentifier = "WireGuard v1 zx2c4 Jason@zx2c4.com";
    public const string NoiseLabel_Mac1 = "mac1----";
    public const string NoiseLabel_Cookie = "cookie--";

    // Index hashtable
    public const int IndexHashtableSize = 1 << 13;
    public const int IndexHashtableMask = IndexHashtableSize - 1;

    // Pre-shared key
    public static readonly byte[] ZeroPresharedKey = new byte[NoisePresharedKeySize];
}

/// <summary>
/// Device states
/// </summary>
public enum DeviceState
{
    Down = 0,
    Up = 1,
    Closed = 2
}

/// <summary>
/// Handshake states
/// </summary>
public enum HandshakeState
{
    Zeroed = 0,
    InitiationCreated = 1,
    InitiationConsumed = 2,
    ResponseCreated = 3,
    ResponseConsumed = 4
}
