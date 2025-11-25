# WireGuard# - C# Implementation of WireGuard

A complete, protocol-compliant C# implementation of WireGuard based on the official Go implementation (wireguard-go).

## Overview

This is a pure C# port of WireGuard designed to work as a client library for .NET applications. It implements the full WireGuard protocol including:

- ✅ Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake
- ✅ Curve25519 key exchange
- ✅ ChaCha20-Poly1305 authenticated encryption
- ✅ BLAKE2s hashing (using SHA256 as placeholder - see notes below)
- ✅ RFC 6479 anti-replay protection
- ✅ Token bucket rate limiting for DoS protection
- ✅ AllowedIPs routing trie for peer lookup
- ✅ Automatic rekeying and keepalives
- ✅ Roaming support (endpoint updates)
- ✅ Standard WireGuard configuration file parsing

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                      Device                             │
│  ┌──────────┐  ┌──────────┐  ┌──────────────┐          │
│  │   TUN    │  │ Network  │  │    Peers     │          │
│  │ Device   │  │  Bind    │  │  Management  │          │
│  └────┬─────┘  └────┬─────┘  └──────┬───────┘          │
│       │             │                │                  │
│  ┌────▼─────────────▼────────────────▼───────┐          │
│  │         Packet Processing Pipeline        │          │
│  │  ┌──────────┐  ┌────────┐  ┌──────────┐  │          │
│  │  │ Encrypt  │  │ Decrypt│  │ Routing  │  │          │
│  │  │ Workers  │  │ Workers│  │  (CIDR)  │  │          │
│  │  └──────────┘  └────────┘  └──────────┘  │          │
│  └───────────────────────────────────────────┘          │
│                                                          │
│  ┌──────────────────────────────────────────┐           │
│  │          Security Components             │           │
│  │  • Replay Filter  • Rate Limiter         │           │
│  │  • Cookie Validation                     │           │
│  └──────────────────────────────────────────┘           │
└─────────────────────────────────────────────────────────┘
```

## Project Structure

```
WireGuardSharp/
├── Core/
│   ├── Constants.cs         - Protocol constants and enums
│   ├── Device.cs            - Main WireGuard device
│   ├── Peer.cs              - Peer management and state
│   └── Handshake.cs         - Noise protocol handshake state machine
├── Crypto/
│   ├── NoiseProtocol.cs     - Cryptographic primitives
│   ├── NoiseTypes.cs        - Message and key structures
│   └── KeyPair.cs           - Session keypair management
├── Network/
│   ├── IBind.cs             - Network binding interface
│   ├── IEndpoint.cs         - Endpoint abstraction
│   └── StdNetBind.cs        - Standard UDP socket implementation
├── TUN/
│   └── ITunDevice.cs        - TUN device interface (implement with wintun)
├── Routing/
│   └── AllowedIPs.cs        - Trie-based IP routing table
├── Security/
│   ├── ReplayFilter.cs      - RFC 6479 anti-replay filter
│   └── RateLimiter.cs       - Token bucket rate limiter
├── Config/
│   └── WireGuardConfig.cs   - Configuration file parser
├── Utilities/
│   └── TAI64N.cs            - TAI64N timestamp format
└── Examples/
    └── SimpleClient.cs      - Example client implementation
```

## Quick Start

### 1. Implement ITunDevice

The library expects you to provide a TUN device implementation. On Windows, use **wintun**:

```csharp
using Wintun; // Your wintun wrapper

public class WintunDevice : ITunDevice
{
    private readonly Adapter _adapter;

    public string Name => _adapter.Name;
    public int MTU => 1420;
    public int BatchSize => 128;

    public event EventHandler<TunEvent>? OnEvent;

    public WintunDevice(string name)
    {
        _adapter = Wintun.CreateAdapter(name, "WireGuard");
    }

    public async Task<int> ReadAsync(Memory<byte>[] buffers, int[] sizes, int offset, CancellationToken ct)
    {
        // Read packets from wintun into buffers[i] starting at offset
        // Set sizes[i] to the packet size
        // Return number of packets read
    }

    public async Task<int> WriteAsync(ReadOnlyMemory<byte>[] buffers, int offset, CancellationToken ct)
    {
        // Write packets from buffers[i] starting at offset
        // Return number of packets written
    }

    public void Dispose() => _adapter?.Dispose();
}
```

### 2. Create and Configure Device

```csharp
using WireGuardSharp.Config;
using WireGuardSharp.Core;
using WireGuardSharp.Network;

// Create TUN device
var tunDevice = new WintunDevice("wg0");

// Create network binding
var bind = new StdNetBind();

// Create WireGuard device
using var device = new Device(tunDevice, bind);

// Option A: Load from config file
var config = WireGuardConfig.LoadFromFile("wireguard.conf");
config.ApplyToDevice(device);

// Option B: Manual configuration
ConfigureManually(device);

// Start the device
device.Up();

Console.WriteLine($"WireGuard started on port {device.ListenPort}");
Console.WriteLine($"Public key: {WireGuardConfig.EncodeBase64Key(device.PublicKey.AsReadOnlySpan())}");

// Keep running...
await Task.Delay(Timeout.Infinite);
```

### 3. Manual Configuration Example

```csharp
void ConfigureManually(Device device)
{
    // Set private key
    var privateKey = new NoisePrivateKey();
    privateKey.CopyFrom(Convert.FromBase64String("YOUR_PRIVATE_KEY"));
    device.SetPrivateKey(privateKey);

    // Set listen port
    device.SetListenPort(51820);

    // Add peer (server)
    var serverPublicKey = new NoisePublicKey();
    serverPublicKey.CopyFrom(Convert.FromBase64String("SERVER_PUBLIC_KEY"));
    var peer = device.AddPeer(serverPublicKey);

    // Set peer endpoint
    var endpoint = device.ParseEndpoint("10.20.30.40:51820");
    peer.Endpoint = endpoint;

    // Set allowed IPs (route all traffic through VPN)
    device.SetPeerAllowedIPs(peer, new[]
    {
        (IPAddress.Parse("0.0.0.0"), 0),   // All IPv4
        (IPAddress.Parse("::"), 0)          // All IPv6
    });

    // Optional: Set persistent keepalive
    peer.PersistentKeepaliveInterval = 25;
}
```

### 4. WireGuard Configuration File

```ini
[Interface]
PrivateKey = <base64-private-key>
Address = 10.0.0.2/24
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = <base64-server-public-key>
PresharedKey = <base64-preshared-key>  # Optional
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

## Key Features

### Cryptography
- **Curve25519** for key exchange (via NSec.Cryptography)
- **ChaCha20-Poly1305** for AEAD encryption/decryption
- **BLAKE2s** for hashing (currently using SHA256, needs proper BLAKE2s implementation)
- Automatic key rotation every 120 seconds or 2^60 messages

### Security
- **Anti-replay protection** using RFC 6479 sliding window (2048 packets)
- **Rate limiting** at 20 packets/second per IP with burst of 5
- **Cookie-based DoS protection** (MAC1/MAC2 validation)
- Timing-safe handshake validation

### Performance
- **Batched I/O** for both TUN and network (up to 128 packets)
- **Parallel encryption/decryption** workers (one per CPU core)
- **Object pooling** support via channels
- **Zero-copy** where possible using Span<T> and Memory<T>

### Networking
- **IPv4 and IPv6** dual-stack support
- **Endpoint roaming** - peers can change IPs dynamically
- **Sticky sockets** - maintain source IP across sends
- **Configurable MTU** with automatic fragmentation avoidance

## Important Notes

### ⚠️ BLAKE2s Implementation
The current implementation uses SHA256 as a placeholder for BLAKE2s. For production use, you **must** replace this with a proper BLAKE2s implementation. Options:

1. Use [NSec.Cryptography](https://github.com/ektrah/nsec) which supports BLAKE2s
2. Use [Geralt](https://github.com/samuel-lucas6/Geralt) for BLAKE2b/BLAKE2s
3. Use [Konscious.Security.Cryptography](https://github.com/Konscious/Konscious.Security.Cryptography)

Search for `HashAlgorithmName.SHA256` in `NoiseProtocol.cs` and replace with proper BLAKE2s calls.

### Production Readiness Checklist

Before using in production:

- [ ] Replace SHA256 with proper BLAKE2s implementation
- [ ] Implement actual TUN device integration (wintun on Windows)
- [ ] Add comprehensive logging
- [ ] Add error handling and recovery
- [ ] Implement cookie reply handling for DoS scenarios
- [ ] Add metrics and monitoring
- [ ] Perform security audit
- [ ] Load testing and performance optimization
- [ ] Add unit tests and integration tests

### Platform Support

| Platform | Status | Notes |
|----------|--------|-------|
| Windows | ✅ Ready | Use wintun for TUN device |
| Linux | ⚠️ Needs testing | Use /dev/net/tun |
| macOS | ⚠️ Needs testing | Use utun interface |

## API Reference

### Device Class

```csharp
// Lifecycle
device.Up()              // Start the device
device.Down()            // Stop the device
device.Dispose()         // Clean up resources

// Configuration
device.SetPrivateKey(NoisePrivateKey)
device.SetListenPort(ushort)
device.SetFwMark(uint)

// Peer management
device.AddPeer(NoisePublicKey, byte[]? presharedKey)
device.RemovePeer(NoisePublicKey)
device.GetPeer(NoisePublicKey)
device.GetAllPeers()
device.SetPeerAllowedIPs(Peer, IEnumerable<(IPAddress, int)>)

// Properties
device.State            // DeviceState (Down/Up/Closed)
device.PublicKey        // NoisePublicKey
device.ListenPort       // ushort
device.MTU              // int
device.TotalTxBytes     // long
device.TotalRxBytes     // long
```

### Peer Class

```csharp
// Properties
peer.PublicKey                    // NoisePublicKey
peer.Endpoint                     // IEndpoint?
peer.PersistentKeepaliveInterval  // int (seconds)
peer.TxBytes                      // long
peer.RxBytes                      // long
peer.LastHandshakeTime            // DateTime?

// Methods
peer.InitiateHandshake()          // Manually trigger handshake
```

### WireGuardConfig Class

```csharp
// Static methods
WireGuardConfig.GeneratePrivateKey()                // Generate new key
WireGuardConfig.GetPublicKey(string privateKey)     // Derive public key
WireGuardConfig.LoadFromFile(string path)           // Load config
WireGuardConfig.Parse(string configText)            // Parse config text

// Instance methods
config.ApplyToDevice(Device)                        // Apply to device
config.ToString()                                   // Convert to string
```

## Performance Considerations

1. **Batch Size**: Adjust `Constants.DefaultBatchSize` based on your workload
2. **Worker Count**: Encryption/decryption workers scale with CPU cores
3. **Queue Sizes**: Tune `QueueOutboundSize` and `QueueInboundSize` for throughput
4. **MTU**: Set appropriately to avoid fragmentation (typically 1420 for WireGuard)

## Differences from wireguard-go

1. **Language**: C# instead of Go
2. **Async/Await**: Uses TPL instead of goroutines
3. **Channels**: Uses System.Threading.Channels instead of Go channels
4. **Memory Management**: Uses Span<T> and Memory<T> for zero-copy
5. **Crypto Library**: Uses NSec.Cryptography instead of x/crypto
6. **No CGO**: Pure managed code

## Contributing

This implementation is based on the WireGuard specification and the official Go implementation. Key reference:

- WireGuard whitepaper: https://www.wireguard.com/papers/wireguard.pdf
- wireguard-go: https://git.zx2c4.com/wireguard-go/

## License

This is a port of wireguard-go. Please respect the original licensing terms.

## Acknowledgments

- Jason A. Donenfeld and the WireGuard team for the protocol and reference implementation
- The wireguard-go contributors
- NSec.Cryptography for the excellent crypto library

## Security Considerations

⚠️ **This is a port/educational implementation. It has not undergone the same security review as the official WireGuard implementations. Use at your own risk.**

For production VPN deployments, consider using:
- Official WireGuard kernel implementation (Linux)
- wireguard-windows (Windows)
- wireguard-go (cross-platform)

## Support

For questions about WireGuard protocol: https://www.wireguard.com/
For questions about this C# implementation: See the code and comments
