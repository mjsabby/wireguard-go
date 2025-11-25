using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using WireGuardSharp.Config;
using WireGuardSharp.Core;
using WireGuardSharp.Network;
using WireGuardSharp.TUN;

namespace WireGuardSharp.Examples;

/// <summary>
/// Simple WireGuard client example
/// This demonstrates how to set up and use the WireGuard C# client
/// </summary>
public class SimpleClient
{
    public static async Task Main(string[] args)
    {
        Console.WriteLine("WireGuard C# Client Example");
        Console.WriteLine("===========================");

        // In a real application, you would implement ITunDevice using wintun on Windows
        // or a platform-specific TUN interface
        var tunDevice = new MockTunDevice("wg0", 1420);

        // Create network binding (UDP socket)
        var bind = new StdNetBind();

        // Create the WireGuard device
        using var device = new Device(tunDevice, bind);

        // Option 1: Manual configuration
        ConfigureManually(device);

        // Option 2: Load from config file (uncomment to use)
        // ConfigureFromFile(device, "wireguard.conf");

        // Start the device
        Console.WriteLine("Starting WireGuard device...");
        device.Up();

        Console.WriteLine($"Device started on port {device.ListenPort}");
        Console.WriteLine($"Public key: {WireGuardConfig.EncodeBase64Key(device.PublicKey.AsReadOnlySpan())}");

        // Print peer information
        Console.WriteLine("\nConfigured peers:");
        foreach (var peer in device.GetAllPeers())
        {
            Console.WriteLine($"  Peer: {WireGuardConfig.EncodeBase64Key(peer.PublicKey.AsReadOnlySpan())}");
            Console.WriteLine($"    Endpoint: {peer.Endpoint?.DstToString() ?? "none"}");
            Console.WriteLine($"    Last handshake: {peer.LastHandshakeTime?.ToString() ?? "never"}");
        }

        // Keep running until Ctrl+C
        Console.WriteLine("\nPress Ctrl+C to stop...");
        var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (s, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        // Monitor statistics
        _ = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                await Task.Delay(5000, cts.Token);

                Console.WriteLine($"\nStatistics:");
                Console.WriteLine($"  Total TX: {device.TotalTxBytes} bytes");
                Console.WriteLine($"  Total RX: {device.TotalRxBytes} bytes");

                foreach (var peer in device.GetAllPeers())
                {
                    Console.WriteLine($"  Peer {WireGuardConfig.EncodeBase64Key(peer.PublicKey.AsReadOnlySpan())[..16]}...");
                    Console.WriteLine($"    TX: {peer.TxBytes} bytes");
                    Console.WriteLine($"    RX: {peer.RxBytes} bytes");
                    Console.WriteLine($"    Last handshake: {peer.LastHandshakeTime?.ToString() ?? "never"}");
                }
            }
        });

        try
        {
            await Task.Delay(Timeout.Infinite, cts.Token);
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("\nShutting down...");
        }

        // Stop the device
        device.Down();
        Console.WriteLine("Device stopped.");
    }

    private static void ConfigureManually(Device device)
    {
        Console.WriteLine("\nConfiguring device manually...");

        // Generate or set your private key
        var privateKeyBase64 = WireGuardConfig.GeneratePrivateKey();
        Console.WriteLine($"Generated private key: {privateKeyBase64}");

        var privateKeyBytes = Convert.FromBase64String(privateKeyBase64);
        var privateKey = new Crypto.NoisePrivateKey();
        privateKey.CopyFrom(privateKeyBytes);
        device.SetPrivateKey(privateKey);

        // Set listen port
        device.SetListenPort(51820);

        // Add a peer (server)
        var serverPublicKeyBase64 = "YOUR_SERVER_PUBLIC_KEY_HERE"; // Replace with actual server public key
        var serverPublicKeyBytes = Convert.FromBase64String(serverPublicKeyBase64);
        var serverPublicKey = new Crypto.NoisePublicKey();
        serverPublicKey.CopyFrom(serverPublicKeyBytes);

        var peer = device.AddPeer(serverPublicKey);

        // Set peer endpoint (server address)
        var serverEndpoint = new Endpoint(new IPEndPoint(IPAddress.Parse("SERVER_IP_HERE"), 51820));
        peer.Endpoint = serverEndpoint;

        // Set allowed IPs (routes through this peer)
        device.SetPeerAllowedIPs(peer, new[]
        {
            (IPAddress.Parse("0.0.0.0"), 0),      // Route all IPv4 through VPN
            (IPAddress.Parse("::"), 0)             // Route all IPv6 through VPN
        });

        // Set persistent keepalive (optional, in seconds)
        peer.PersistentKeepaliveInterval = 25;
    }

    private static void ConfigureFromFile(Device device, string configPath)
    {
        Console.WriteLine($"\nLoading configuration from {configPath}...");

        var config = WireGuardConfig.LoadFromFile(configPath);
        config.ApplyToDevice(device);

        Console.WriteLine("Configuration loaded successfully.");
    }
}

/// <summary>
/// Mock TUN device for demonstration purposes
/// In a real application, replace this with an actual TUN device implementation (e.g., wintun)
/// </summary>
internal class MockTunDevice : ITunDevice
{
    public string Name { get; }
    public int MTU { get; }
    public int BatchSize => 128;

    public event EventHandler<TunEvent>? OnEvent;

    public MockTunDevice(string name, int mtu)
    {
        Name = name;
        MTU = mtu;
    }

    public async Task<int> ReadAsync(Memory<byte>[] buffers, int[] sizes, int offset, CancellationToken cancellationToken)
    {
        // In a real implementation, this would read packets from the TUN device
        // For now, we just wait indefinitely
        await Task.Delay(Timeout.Infinite, cancellationToken);
        return 0;
    }

    public async Task<int> WriteAsync(ReadOnlyMemory<byte>[] buffers, int offset, CancellationToken cancellationToken)
    {
        // In a real implementation, this would write packets to the TUN device
        // For now, we just pretend we wrote them
        int count = 0;
        foreach (var buffer in buffers)
        {
            if (buffer.Length == 0)
                break;

            // Log packet (in real app, write to TUN)
            Console.WriteLine($"[TUN] Would write {buffer.Length} bytes to {Name}");
            count++;
        }

        return count;
    }

    public void Dispose()
    {
        // Cleanup
    }
}
