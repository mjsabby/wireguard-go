using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using WireGuardSharp.Crypto;
using WireGuardSharp.Network;
using WireGuardSharp.Routing;
using WireGuardSharp.Security;
using WireGuardSharp.TUN;

namespace WireGuardSharp.Core;

/// <summary>
/// Main WireGuard device implementation
/// </summary>
public class Device : IDisposable
{
    private readonly object _stateLock = new();
    private DeviceState _state = DeviceState.Down;
    private int _disposed;

    // Identity
    private NoisePrivateKey _privateKey;
    private NoisePublicKey _publicKey;

    // Network
    private readonly IBind _bind;
    private ushort _port;
    private uint _fwmark;

    // TUN device
    private readonly ITunDevice _tun;
    private int _mtu;

    // Peers
    private readonly ConcurrentDictionary<NoisePublicKey, Peer> _peers = new();
    private readonly AllowedIPs<Peer> _allowedIPs = new();

    // Index table for looking up peers by receiver index
    private readonly ConcurrentDictionary<uint, Peer> _indexTable = new();
    private uint _nextIndex = 1;

    // Security
    private readonly RateLimiter _rateLimiter = new();

    // Processing
    private CancellationTokenSource? _processingCts;
    private readonly List<Task> _processingTasks = new();
    private readonly Channel<EncryptJob> _encryptionQueue;
    private readonly Channel<DecryptJob> _decryptionQueue;

    // Statistics
    public long TotalTxBytes { get; private set; }
    public long TotalRxBytes { get; private set; }

    public Device(ITunDevice tun, IBind bind)
    {
        _tun = tun ?? throw new ArgumentNullException(nameof(tun));
        _bind = bind ?? throw new ArgumentNullException(nameof(bind));
        _mtu = tun.MTU;

        _encryptionQueue = Channel.CreateBounded<EncryptJob>(new BoundedChannelOptions(Constants.QueueOutboundSize)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });

        _decryptionQueue = Channel.CreateBounded<DecryptJob>(new BoundedChannelOptions(Constants.QueueInboundSize)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });

        // Generate initial keypair
        (_privateKey, _publicKey) = NoiseProtocol.GenerateKeyPair();
    }

    #region Properties

    public DeviceState State
    {
        get
        {
            lock (_stateLock)
            {
                return _state;
            }
        }
    }

    public NoisePrivateKey PrivateKey => _privateKey;
    public NoisePublicKey PublicKey => _publicKey;
    public ushort ListenPort => _port;
    public int MTU => _mtu;
    public string TunName => _tun.Name;

    #endregion

    #region Lifecycle

    /// <summary>
    /// Start the device
    /// </summary>
    public void Up()
    {
        lock (_stateLock)
        {
            if (_state != DeviceState.Down)
                return;

            _processingCts = new CancellationTokenSource();

            // Open network binding
            var (actualPort, receiveFuncs) = _bind.Open(_port);
            _port = actualPort;

            // Start processing tasks
            _processingTasks.Add(Task.Run(() => TunReadLoop(_processingCts.Token)));
            _processingTasks.Add(Task.Run(() => TunWriteLoop(_processingCts.Token)));

            // Start encryption/decryption workers
            for (int i = 0; i < Environment.ProcessorCount; i++)
            {
                _processingTasks.Add(Task.Run(() => EncryptionWorker(_processingCts.Token)));
                _processingTasks.Add(Task.Run(() => DecryptionWorker(_processingCts.Token)));
            }

            // Start all peers
            foreach (var peer in _peers.Values)
            {
                peer.Start();
            }

            _state = DeviceState.Up;
        }
    }

    /// <summary>
    /// Stop the device
    /// </summary>
    public void Down()
    {
        lock (_stateLock)
        {
            if (_state != DeviceState.Up)
                return;

            _processingCts?.Cancel();

            try
            {
                Task.WaitAll(_processingTasks.ToArray(), TimeSpan.FromSeconds(2));
            }
            catch { }

            _processingTasks.Clear();

            // Stop all peers
            foreach (var peer in _peers.Values)
            {
                peer.Stop();
            }

            _bind.Close();

            _state = DeviceState.Down;
        }
    }

    #endregion

    #region Peer Management

    /// <summary>
    /// Add or update a peer
    /// </summary>
    public Peer AddPeer(NoisePublicKey publicKey, byte[]? presharedKey = null)
    {
        if (publicKey.Equals(_publicKey))
            throw new ArgumentException("Cannot add self as peer");

        var peer = _peers.GetOrAdd(publicKey, _ =>
        {
            var newPeer = new Peer(this, publicKey, presharedKey);
            if (_state == DeviceState.Up)
                newPeer.Start();
            return newPeer;
        });

        return peer;
    }

    /// <summary>
    /// Remove a peer
    /// </summary>
    public bool RemovePeer(NoisePublicKey publicKey)
    {
        if (_peers.TryRemove(publicKey, out var peer))
        {
            peer.Stop();
            _allowedIPs.RemoveByPeer(peer);

            // Remove from index table
            foreach (var kvp in _indexTable.Where(x => x.Value == peer).ToList())
            {
                _indexTable.TryRemove(kvp.Key, out _);
            }

            peer.Dispose();
            return true;
        }

        return false;
    }

    /// <summary>
    /// Get a peer by public key
    /// </summary>
    public Peer? GetPeer(NoisePublicKey publicKey)
    {
        _peers.TryGetValue(publicKey, out var peer);
        return peer;
    }

    /// <summary>
    /// Get all peers
    /// </summary>
    public IEnumerable<Peer> GetAllPeers()
    {
        return _peers.Values;
    }

    /// <summary>
    /// Set allowed IPs for a peer
    /// </summary>
    public void SetPeerAllowedIPs(Peer peer, IEnumerable<(IPAddress address, int cidr)> allowedIPs)
    {
        // Remove existing routes for this peer
        _allowedIPs.RemoveByPeer(peer);

        // Add new routes
        foreach (var (address, cidr) in allowedIPs)
        {
            _allowedIPs.Insert(address, cidr, peer);
        }
    }

    /// <summary>
    /// Allocate a new index for a peer
    /// </summary>
    internal uint AllocateIndex(Peer peer)
    {
        uint index;
        do
        {
            index = Interlocked.Increment(ref _nextIndex);
        }
        while (!_indexTable.TryAdd(index, peer));

        return index;
    }

    /// <summary>
    /// Look up peer by receiver index
    /// </summary>
    internal Peer? LookupByIndex(uint index)
    {
        _indexTable.TryGetValue(index, out var peer);
        return peer;
    }

    #endregion

    #region Network I/O

    /// <summary>
    /// Send data to the network
    /// </summary>
    internal void SendToNetwork(ReadOnlyMemory<byte>[] buffers, IEndpoint endpoint)
    {
        try
        {
            var sent = _bind.Send(buffers, endpoint);
            Interlocked.Add(ref TotalTxBytes, buffers.Sum(b => b.Length));
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Failed to send to network: {ex.Message}");
        }
    }

    /// <summary>
    /// Handle incoming packets from network
    /// </summary>
    private void HandleIncomingPackets(Memory<byte>[] buffers, int[] sizes, IEndpoint[] endpoints, int count)
    {
        for (int i = 0; i < count; i++)
        {
            var packet = buffers[i][..sizes[i]];
            var endpoint = endpoints[i];

            if (packet.Length < 1)
                continue;

            var msgType = packet.Span[0];

            switch (msgType)
            {
                case Constants.MessageInitiationType:
                    HandleInitiation(packet, endpoint);
                    break;

                case Constants.MessageResponseType:
                    HandleResponse(packet, endpoint);
                    break;

                case Constants.MessageCookieReplyType:
                    // Not implemented in this basic version
                    break;

                case Constants.MessageTransportType:
                    HandleTransport(packet, endpoint);
                    break;
            }
        }
    }

    private unsafe void HandleInitiation(Memory<byte> data, IEndpoint endpoint)
    {
        if (data.Length != Constants.MessageInitiationSize)
            return;

        // Rate limiting
        if (!_rateLimiter.Allow(endpoint.DstIP))
            return;

        fixed (byte* ptr = data.Span)
        {
            ref var msg = ref System.Runtime.CompilerServices.Unsafe.AsRef<MessageInitiation>(ptr);

            // Verify MAC1
            var msgBytes = data.Span[..(Constants.MessageInitiationSize - 32)];
            if (!NoiseProtocol.VerifyMac1(msg.Mac1, msgBytes, _publicKey))
                return;

            // Find or create peer based on the handshake
            // For now, we'll need to try all peers (in production, optimize this)
            foreach (var peer in _peers.Values)
            {
                var senderIndex = AllocateIndex(peer);
                var (response, keypair) = peer.Handshake.ConsumeInitiation(ref msg, _privateKey, _publicKey, senderIndex);

                if (keypair != null)
                {
                    // Handshake successful
                    peer.KeyPairs.StoreCurrent(keypair);
                    peer.UpdateEndpoint(endpoint);
                    peer.LastHandshakeTime = DateTime.UtcNow;

                    // Send response
                    var responseBytes = new Span<byte>(&response, Constants.MessageResponseSize);
                    var responseCopy = responseBytes.ToArray();

                    // Calculate MAC1
                    NoiseProtocol.CalculateMac1(response.Mac1, responseBytes[..(Constants.MessageResponseSize - 32)], peer.PublicKey);

                    SendToNetwork(new[] { (ReadOnlyMemory<byte>)responseCopy }, endpoint);
                    break;
                }
            }
        }
    }

    private unsafe void HandleResponse(Memory<byte> data, IEndpoint endpoint)
    {
        if (data.Length != Constants.MessageResponseSize)
            return;

        fixed (byte* ptr = data.Span)
        {
            ref var msg = ref System.Runtime.CompilerServices.Unsafe.AsRef<MessageResponse>(ptr);

            var peer = LookupByIndex(msg.ReceiverIndex);
            if (peer == null)
                return;

            // Verify MAC1
            var msgBytes = data.Span[..(Constants.MessageResponseSize - 32)];
            if (!NoiseProtocol.VerifyMac1(msg.Mac1, msgBytes, _publicKey))
                return;

            var keypair = peer.Handshake.ConsumeResponse(ref msg);
            if (keypair != null)
            {
                peer.KeyPairs.StoreCurrent(keypair);
                peer.UpdateEndpoint(endpoint);
                peer.LastHandshakeTime = DateTime.UtcNow;
            }
        }
    }

    private void HandleTransport(Memory<byte> data, IEndpoint endpoint)
    {
        if (data.Length < Constants.MessageTransportHeaderSize + Constants.NoiseAEADTagSize)
            return;

        // Extract receiver index
        var receiverIndex = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(data.Span[4..]);
        var peer = LookupByIndex(receiverIndex);

        if (peer == null)
            return;

        // Queue for decryption
        var job = new DecryptJob
        {
            Peer = peer,
            Data = data,
            Endpoint = endpoint
        };

        _decryptionQueue.Writer.TryWrite(job);
    }

    #endregion

    #region TUN I/O

    private async Task TunReadLoop(CancellationToken cancellationToken)
    {
        var buffers = new Memory<byte>[_tun.BatchSize];
        var sizes = new int[_tun.BatchSize];

        for (int i = 0; i < buffers.Length; i++)
        {
            buffers[i] = new byte[_mtu + Constants.MessageTransportHeaderSize];
        }

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var count = await _tun.ReadAsync(buffers, sizes, Constants.MessageTransportHeaderSize, cancellationToken);

                for (int i = 0; i < count; i++)
                {
                    var packet = buffers[i].Slice(Constants.MessageTransportHeaderSize, sizes[i]);

                    // Route packet to appropriate peer based on destination IP
                    var peer = RoutePacket(packet.Span);
                    if (peer != null)
                    {
                        peer.SendPacket(packet);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"TUN read error: {ex.Message}");
            }
        }
    }

    private async Task TunWriteLoop(CancellationToken cancellationToken)
    {
        // This would process decrypted packets and write them to TUN
        // For now, decrypted packets are written directly in DecryptionWorker
        await Task.Delay(Timeout.Infinite, cancellationToken);
    }

    private Peer? RoutePacket(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20) // Minimum IP header
            return null;

        // Check IP version
        var version = (packet[0] >> 4) & 0xF;

        IPAddress? dstIP = null;

        if (version == 4 && packet.Length >= 20)
        {
            // IPv4: bytes 16-19 are destination address
            dstIP = new IPAddress(packet.Slice(16, 4));
        }
        else if (version == 6 && packet.Length >= 40)
        {
            // IPv6: bytes 24-39 are destination address
            dstIP = new IPAddress(packet.Slice(24, 16));
        }

        if (dstIP != null)
        {
            return _allowedIPs.Lookup(dstIP);
        }

        return null;
    }

    #endregion

    #region Encryption/Decryption Workers

    private async Task EncryptionWorker(CancellationToken cancellationToken)
    {
        await foreach (var job in _encryptionQueue.Reader.ReadAllAsync(cancellationToken))
        {
            // Encryption is now handled in Peer.EncryptAndSendAsync
            // This is kept for potential batch processing
        }
    }

    private async Task DecryptionWorker(CancellationToken cancellationToken)
    {
        var writeBuffers = new ReadOnlyMemory<byte>[_tun.BatchSize];
        int writeCount = 0;

        await foreach (var job in _decryptionQueue.Reader.ReadAllAsync(cancellationToken))
        {
            var plaintext = job.Peer.ReceivePacket(job.Data.Span, job.Endpoint);

            if (plaintext.HasValue)
            {
                // Write to TUN
                try
                {
                    await _tun.WriteAsync(new[] { plaintext.Value }, 0, cancellationToken);
                    Interlocked.Add(ref TotalRxBytes, job.Data.Length);
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Failed to write to TUN: {ex.Message}");
                }
            }
        }
    }

    #endregion

    #region Configuration

    /// <summary>
    /// Set the private key
    /// </summary>
    public void SetPrivateKey(NoisePrivateKey privateKey)
    {
        _privateKey = privateKey;
        _publicKey = NoiseProtocol.DerivePublicKey(privateKey);

        // Update all peer handshakes
        foreach (var peer in _peers.Values)
        {
            peer.Handshake.PrecomputeStaticStatic(_privateKey);
        }
    }

    /// <summary>
    /// Set the listen port
    /// </summary>
    public void SetListenPort(ushort port)
    {
        _port = port;

        if (_state == DeviceState.Up)
        {
            // Restart network binding
            Down();
            Up();
        }
    }

    /// <summary>
    /// Set the fwmark
    /// </summary>
    public void SetFwMark(uint mark)
    {
        _fwmark = mark;
        _bind.SetMark(mark);
    }

    #endregion

    #region Utilities

    /// <summary>
    /// Parse an endpoint from a string
    /// </summary>
    public IEndpoint ParseEndpoint(string address)
    {
        return _bind.ParseEndpoint(address);
    }

    #endregion

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Down();

            foreach (var peer in _peers.Values)
            {
                peer.Dispose();
            }

            _peers.Clear();
            _indexTable.Clear();
            _allowedIPs.Clear();

            _rateLimiter.Dispose();
            _bind.Dispose();

            _state = DeviceState.Closed;
        }
    }
}

internal struct EncryptJob
{
    public Peer Peer;
    public Memory<byte> Data;
}

internal struct DecryptJob
{
    public Peer Peer;
    public Memory<byte> Data;
    public IEndpoint Endpoint;
}
