using System;
using System.Collections.Concurrent;
using System.Net;
using System.Threading;
using System.Threading.Channels;
using WireGuardSharp.Crypto;
using WireGuardSharp.Network;

namespace WireGuardSharp.Core;

/// <summary>
/// Represents a WireGuard peer
/// </summary>
public class Peer : IDisposable
{
    private readonly Device _device;
    private int _isRunning;
    private int _disposed;

    // Identity
    public NoisePublicKey PublicKey { get; }

    // Cryptography
    public KeyPairs KeyPairs { get; }
    public Handshake Handshake { get; }

    // Endpoint
    private readonly object _endpointLock = new();
    private IEndpoint? _endpoint;
    private bool _disableRoaming;

    // Timers
    private System.Timers.Timer? _retransmitHandshakeTimer;
    private System.Timers.Timer? _sendKeepaliveTimer;
    private System.Timers.Timer? _newHandshakeTimer;
    private System.Timers.Timer? _zeroKeyMaterialTimer;
    private System.Timers.Timer? _persistentKeepaliveTimer;
    private int _handshakeAttempts;
    private DateTime _lastHandshakeStarted;
    private DateTime _lastPacketReceived;
    private DateTime _lastPacketSent;

    // Queues
    private readonly Channel<QueuedPacket> _stagedPackets;
    private readonly Channel<QueuedPacket> _outboundQueue;

    // Statistics
    public long TxBytes { get; private set; }
    public long RxBytes { get; private set; }
    public DateTime? LastHandshakeTime { get; internal set; }

    // Configuration
    public int PersistentKeepaliveInterval { get; set; } // in seconds, 0 = disabled

    public Peer(Device device, NoisePublicKey publicKey, byte[]? presharedKey = null)
    {
        _device = device ?? throw new ArgumentNullException(nameof(device));
        PublicKey = publicKey;

        KeyPairs = new KeyPairs();
        Handshake = new Handshake(publicKey, presharedKey);
        Handshake.PrecomputeStaticStatic(device.PrivateKey);

        _stagedPackets = Channel.CreateBounded<QueuedPacket>(new BoundedChannelOptions(Constants.MaxQueuedPackets)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });

        _outboundQueue = Channel.CreateBounded<QueuedPacket>(new BoundedChannelOptions(Constants.QueueOutboundSize)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });

        InitializeTimers();
    }

    /// <summary>
    /// Get or set the endpoint for this peer
    /// </summary>
    public IEndpoint? Endpoint
    {
        get
        {
            lock (_endpointLock)
            {
                return _endpoint;
            }
        }
        set
        {
            lock (_endpointLock)
            {
                _endpoint = value;
            }
        }
    }

    /// <summary>
    /// Update endpoint from received packet (roaming)
    /// </summary>
    public void UpdateEndpoint(IEndpoint newEndpoint)
    {
        lock (_endpointLock)
        {
            if (!_disableRoaming)
            {
                _endpoint = newEndpoint;
            }
        }
    }

    /// <summary>
    /// Start the peer
    /// </summary>
    public void Start()
    {
        if (Interlocked.CompareExchange(ref _isRunning, 1, 0) == 0)
        {
            // Start processing queues
            _ = ProcessStagedPacketsAsync();
        }
    }

    /// <summary>
    /// Stop the peer
    /// </summary>
    public void Stop()
    {
        if (Interlocked.CompareExchange(ref _isRunning, 0, 1) == 1)
        {
            StopAllTimers();
            _stagedPackets.Writer.TryComplete();
            _outboundQueue.Writer.TryComplete();
        }
    }

    /// <summary>
    /// Send a packet to this peer
    /// </summary>
    public bool SendPacket(Memory<byte> packet)
    {
        if (Interlocked.CompareExchange(ref _disposed, 0, 0) != 0)
            return false;

        var queued = new QueuedPacket
        {
            Data = packet,
            EnqueuedAt = DateTime.UtcNow
        };

        // Try to write to staged queue
        return _stagedPackets.Writer.TryWrite(queued);
    }

    private async Task ProcessStagedPacketsAsync()
    {
        await foreach (var packet in _stagedPackets.Reader.ReadAllAsync())
        {
            if (Interlocked.CompareExchange(ref _isRunning, 1, 1) != 1)
                break;

            var keypair = KeyPairs.Current;

            // If no keypair, initiate handshake
            if (keypair == null || keypair.IsExpired())
            {
                InitiateHandshake();

                // Re-queue packet (up to a limit)
                if ((DateTime.UtcNow - packet.EnqueuedAt).TotalSeconds < 5)
                {
                    await Task.Delay(100); // Wait a bit for handshake
                    _stagedPackets.Writer.TryWrite(packet);
                }
                continue;
            }

            // Check if we should rekey
            if (keypair.ShouldRekey())
            {
                InitiateHandshake();
            }

            // Encrypt and send
            await EncryptAndSendAsync(packet, keypair);
        }
    }

    private async Task EncryptAndSendAsync(QueuedPacket packet, KeyPair keypair)
    {
        try
        {
            var nonce = keypair.NextSendNonce();

            // Allocate buffer for encrypted packet
            var encryptedSize = Constants.MessageTransportHeaderSize + packet.Data.Length + Constants.NoiseAEADTagSize;
            var encryptedBuffer = new byte[encryptedSize];

            // Build transport message header
            encryptedBuffer[0] = Constants.MessageTransportType;
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(encryptedBuffer.AsSpan(4), keypair.RemoteIndex);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(encryptedBuffer.AsSpan(8), nonce);

            // Encrypt the packet
            var header = encryptedBuffer.AsSpan(0, Constants.MessageTransportHeaderSize);
            var ciphertext = encryptedBuffer.AsSpan(Constants.MessageTransportHeaderSize);

            if (keypair.Encrypt(ciphertext, packet.Data.Span, nonce, header))
            {
                // Send to network
                var endpoint = Endpoint;
                if (endpoint != null)
                {
                    _device.SendToNetwork(new[] { (ReadOnlyMemory<byte>)encryptedBuffer }, endpoint);
                    Interlocked.Add(ref TxBytes, encryptedBuffer.Length);
                    _lastPacketSent = DateTime.UtcNow;
                }
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Failed to encrypt and send packet: {ex.Message}");
        }
    }

    /// <summary>
    /// Initiate a handshake with this peer
    /// </summary>
    public void InitiateHandshake()
    {
        if (Endpoint == null)
            return;

        try
        {
            var senderIndex = _device.AllocateIndex(this);
            var msg = Handshake.CreateInitiation(_device.PrivateKey, _device.PublicKey, senderIndex);

            // Calculate MAC1
            unsafe
            {
                var msgBytes = new Span<byte>(&msg, Constants.MessageInitiationSize);
                var msgWithoutMacs = msgBytes[..(Constants.MessageInitiationSize - 32)]; // Exclude MAC1 and MAC2
                NoiseProtocol.CalculateMac1(msg.Mac1, msgWithoutMacs, PublicKey);
            }

            // Send initiation
            unsafe
            {
                var msgBytes = new ReadOnlySpan<byte>(&msg, Constants.MessageInitiationSize);
                _device.SendToNetwork(new[] { msgBytes.ToArray().AsMemory() }, Endpoint);
            }

            _lastHandshakeStarted = DateTime.UtcNow;
            _handshakeAttempts++;

            StartRetransmitHandshakeTimer();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Failed to initiate handshake: {ex.Message}");
        }
    }

    /// <summary>
    /// Receive and decrypt a transport data packet
    /// </summary>
    public Memory<byte>? ReceivePacket(ReadOnlySpan<byte> data, IEndpoint sourceEndpoint)
    {
        if (data.Length < Constants.MessageTransportHeaderSize + Constants.NoiseAEADTagSize)
            return null;

        // Parse header
        var receiverIndex = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);
        var counter = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(data[8..]);

        // Find keypair
        var keypair = KeyPairs.LoadByLocalIndex(receiverIndex);
        if (keypair == null || keypair.IsExpired())
            return null;

        // Decrypt
        var header = data[..Constants.MessageTransportHeaderSize];
        var ciphertext = data[Constants.MessageTransportHeaderSize..];
        var plaintext = new byte[ciphertext.Length - Constants.NoiseAEADTagSize];

        if (keypair.Decrypt(plaintext, ciphertext, counter, header))
        {
            // Update endpoint (roaming)
            UpdateEndpoint(sourceEndpoint);

            Interlocked.Add(ref RxBytes, data.Length);
            _lastPacketReceived = DateTime.UtcNow;

            // Start/reset keepalive timer
            StartSendKeepaliveTimer();

            return plaintext;
        }

        return null;
    }

    #region Timers

    private void InitializeTimers()
    {
        _retransmitHandshakeTimer = new System.Timers.Timer();
        _retransmitHandshakeTimer.Elapsed += (s, e) => OnRetransmitHandshake();
        _retransmitHandshakeTimer.AutoReset = false;

        _sendKeepaliveTimer = new System.Timers.Timer();
        _sendKeepaliveTimer.Elapsed += (s, e) => SendKeepalive();
        _sendKeepaliveTimer.AutoReset = false;

        _newHandshakeTimer = new System.Timers.Timer();
        _newHandshakeTimer.Elapsed += (s, e) => OnNewHandshakeTimer();
        _newHandshakeTimer.AutoReset = false;

        _zeroKeyMaterialTimer = new System.Timers.Timer();
        _zeroKeyMaterialTimer.Elapsed += (s, e) => OnZeroKeyMaterial();
        _zeroKeyMaterialTimer.AutoReset = false;

        if (PersistentKeepaliveInterval > 0)
        {
            _persistentKeepaliveTimer = new System.Timers.Timer(PersistentKeepaliveInterval * 1000);
            _persistentKeepaliveTimer.Elapsed += (s, e) => SendKeepalive();
            _persistentKeepaliveTimer.AutoReset = true;
            _persistentKeepaliveTimer.Start();
        }
    }

    private void StartRetransmitHandshakeTimer()
    {
        _retransmitHandshakeTimer?.Stop();
        _retransmitHandshakeTimer!.Interval = Constants.RekeyTimeout;
        _retransmitHandshakeTimer.Start();
    }

    private void StartSendKeepaliveTimer()
    {
        _sendKeepaliveTimer?.Stop();
        _sendKeepaliveTimer!.Interval = Constants.KeepaliveTimeout;
        _sendKeepaliveTimer.Start();
    }

    private void OnRetransmitHandshake()
    {
        if (_handshakeAttempts < Constants.MaxTimerHandshakes)
        {
            InitiateHandshake();
        }
        else
        {
            // Give up
            _handshakeAttempts = 0;
        }
    }

    private void OnNewHandshakeTimer()
    {
        var keypair = KeyPairs.Current;
        if (keypair != null && keypair.ShouldRekey())
        {
            InitiateHandshake();
        }
    }

    private void OnZeroKeyMaterial()
    {
        KeyPairs.Clear();
    }

    private void SendKeepalive()
    {
        var keypair = KeyPairs.Current;
        if (keypair != null && Endpoint != null)
        {
            // Send empty encrypted packet (keepalive)
            var packet = new QueuedPacket
            {
                Data = Memory<byte>.Empty,
                EnqueuedAt = DateTime.UtcNow
            };

            _ = EncryptAndSendAsync(packet, keypair);
        }
    }

    private void StopAllTimers()
    {
        _retransmitHandshakeTimer?.Stop();
        _sendKeepaliveTimer?.Stop();
        _newHandshakeTimer?.Stop();
        _zeroKeyMaterialTimer?.Stop();
        _persistentKeepaliveTimer?.Stop();
    }

    #endregion

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Stop();

            _retransmitHandshakeTimer?.Dispose();
            _sendKeepaliveTimer?.Dispose();
            _newHandshakeTimer?.Dispose();
            _zeroKeyMaterialTimer?.Dispose();
            _persistentKeepaliveTimer?.Dispose();

            KeyPairs.Clear();
            Handshake.Clear();
        }
    }
}

internal struct QueuedPacket
{
    public Memory<byte> Data;
    public DateTime EnqueuedAt;
}
