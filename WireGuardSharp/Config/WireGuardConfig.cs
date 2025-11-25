using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using WireGuardSharp.Core;
using WireGuardSharp.Crypto;

namespace WireGuardSharp.Config;

/// <summary>
/// WireGuard configuration parser and builder
/// Supports standard WireGuard INI-style configuration files
/// </summary>
public class WireGuardConfig
{
    public class InterfaceConfig
    {
        public string? PrivateKey { get; set; }
        public ushort ListenPort { get; set; }
        public List<string> Addresses { get; set; } = new();
        public List<string> DNS { get; set; } = new();
        public int? MTU { get; set; }
    }

    public class PeerConfig
    {
        public string? PublicKey { get; set; }
        public string? PresharedKey { get; set; }
        public string? Endpoint { get; set; }
        public List<string> AllowedIPs { get; set; } = new();
        public int PersistentKeepalive { get; set; }
    }

    public InterfaceConfig Interface { get; set; } = new();
    public List<PeerConfig> Peers { get; set; } = new();

    /// <summary>
    /// Parse a WireGuard configuration from a string
    /// </summary>
    public static WireGuardConfig Parse(string configText)
    {
        var config = new WireGuardConfig();
        PeerConfig? currentPeer = null;
        string? currentSection = null;

        using var reader = new StringReader(configText);
        string? line;

        while ((line = reader.ReadLine()) != null)
        {
            line = line.Trim();

            // Skip empty lines and comments
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
                continue;

            // Check for section headers
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                currentSection = line[1..^1].Trim();

                if (currentSection.Equals("Peer", StringComparison.OrdinalIgnoreCase))
                {
                    currentPeer = new PeerConfig();
                    config.Peers.Add(currentPeer);
                }

                continue;
            }

            // Parse key-value pairs
            var parts = line.Split('=', 2);
            if (parts.Length != 2)
                continue;

            var key = parts[0].Trim();
            var value = parts[1].Trim();

            if (currentSection?.Equals("Interface", StringComparison.OrdinalIgnoreCase) == true)
            {
                ParseInterfaceProperty(config.Interface, key, value);
            }
            else if (currentSection?.Equals("Peer", StringComparison.OrdinalIgnoreCase) == true && currentPeer != null)
            {
                ParsePeerProperty(currentPeer, key, value);
            }
        }

        return config;
    }

    private static void ParseInterfaceProperty(InterfaceConfig iface, string key, string value)
    {
        switch (key.ToLowerInvariant())
        {
            case "privatekey":
                iface.PrivateKey = value;
                break;
            case "listenport":
                if (ushort.TryParse(value, out var port))
                    iface.ListenPort = port;
                break;
            case "address":
                iface.Addresses.AddRange(value.Split(',').Select(a => a.Trim()));
                break;
            case "dns":
                iface.DNS.AddRange(value.Split(',').Select(d => d.Trim()));
                break;
            case "mtu":
                if (int.TryParse(value, out var mtu))
                    iface.MTU = mtu;
                break;
        }
    }

    private static void ParsePeerProperty(PeerConfig peer, string key, string value)
    {
        switch (key.ToLowerInvariant())
        {
            case "publickey":
                peer.PublicKey = value;
                break;
            case "presharedkey":
                peer.PresharedKey = value;
                break;
            case "endpoint":
                peer.Endpoint = value;
                break;
            case "allowedips":
                peer.AllowedIPs.AddRange(value.Split(',').Select(a => a.Trim()));
                break;
            case "persistentkeepalive":
                if (int.TryParse(value, out var keepalive))
                    peer.PersistentKeepalive = keepalive;
                break;
        }
    }

    /// <summary>
    /// Load configuration from a file
    /// </summary>
    public static WireGuardConfig LoadFromFile(string path)
    {
        var text = File.ReadAllText(path);
        return Parse(text);
    }

    /// <summary>
    /// Apply this configuration to a Device
    /// </summary>
    public void ApplyToDevice(Device device)
    {
        // Set private key
        if (!string.IsNullOrEmpty(Interface.PrivateKey))
        {
            var privateKeyBytes = DecodeBase64Key(Interface.PrivateKey);
            var privateKey = new NoisePrivateKey();
            privateKey.CopyFrom(privateKeyBytes);
            device.SetPrivateKey(privateKey);
        }

        // Set listen port
        if (Interface.ListenPort > 0)
        {
            device.SetListenPort(Interface.ListenPort);
        }

        // Add peers
        foreach (var peerConfig in Peers)
        {
            if (string.IsNullOrEmpty(peerConfig.PublicKey))
                continue;

            var publicKeyBytes = DecodeBase64Key(peerConfig.PublicKey);
            var publicKey = new NoisePublicKey();
            publicKey.CopyFrom(publicKeyBytes);

            byte[]? presharedKey = null;
            if (!string.IsNullOrEmpty(peerConfig.PresharedKey))
            {
                presharedKey = DecodeBase64Key(peerConfig.PresharedKey);
            }

            var peer = device.AddPeer(publicKey, presharedKey);

            // Set endpoint
            if (!string.IsNullOrEmpty(peerConfig.Endpoint))
            {
                var endpoint = device.ParseEndpoint(peerConfig.Endpoint);
                peer.Endpoint = endpoint;
            }

            // Set allowed IPs
            if (peerConfig.AllowedIPs.Any())
            {
                var allowedIPs = peerConfig.AllowedIPs.Select(ParseCIDR).ToList();
                device.SetPeerAllowedIPs(peer, allowedIPs);
            }

            // Set persistent keepalive
            if (peerConfig.PersistentKeepalive > 0)
            {
                peer.PersistentKeepaliveInterval = peerConfig.PersistentKeepalive;
            }
        }
    }

    /// <summary>
    /// Parse an endpoint string (IP:port)
    /// </summary>
    private IEndpoint ParseEndpoint(string endpoint)
    {
        var parts = endpoint.Split(':');
        if (parts.Length != 2)
            throw new ArgumentException("Invalid endpoint format");

        var ip = IPAddress.Parse(parts[0]);
        var port = ushort.Parse(parts[1]);

        return new Network.Endpoint(new IPEndPoint(ip, port));
    }

    /// <summary>
    /// Parse a CIDR notation (e.g., "10.0.0.0/24")
    /// </summary>
    private static (IPAddress address, int cidr) ParseCIDR(string cidr)
    {
        var parts = cidr.Split('/');
        if (parts.Length != 2)
            throw new ArgumentException($"Invalid CIDR notation: {cidr}");

        var address = IPAddress.Parse(parts[0]);
        var prefix = int.Parse(parts[1]);

        return (address, prefix);
    }

    /// <summary>
    /// Decode a base64-encoded WireGuard key
    /// </summary>
    private static byte[] DecodeBase64Key(string key)
    {
        return Convert.FromBase64String(key);
    }

    /// <summary>
    /// Encode a key as base64
    /// </summary>
    public static string EncodeBase64Key(ReadOnlySpan<byte> key)
    {
        return Convert.ToBase64String(key);
    }

    /// <summary>
    /// Generate a new private key
    /// </summary>
    public static string GeneratePrivateKey()
    {
        var (privateKey, _) = NoiseProtocol.GenerateKeyPair();
        return EncodeBase64Key(privateKey.AsReadOnlySpan());
    }

    /// <summary>
    /// Derive public key from private key
    /// </summary>
    public static string GetPublicKey(string privateKeyBase64)
    {
        var privateKeyBytes = DecodeBase64Key(privateKeyBase64);
        var privateKey = new NoisePrivateKey();
        privateKey.CopyFrom(privateKeyBytes);

        var publicKey = NoiseProtocol.DerivePublicKey(privateKey);
        return EncodeBase64Key(publicKey.AsReadOnlySpan());
    }

    /// <summary>
    /// Convert configuration to string format
    /// </summary>
    public override string ToString()
    {
        var sb = new StringBuilder();

        sb.AppendLine("[Interface]");
        if (!string.IsNullOrEmpty(Interface.PrivateKey))
            sb.AppendLine($"PrivateKey = {Interface.PrivateKey}");
        if (Interface.ListenPort > 0)
            sb.AppendLine($"ListenPort = {Interface.ListenPort}");
        if (Interface.Addresses.Any())
            sb.AppendLine($"Address = {string.Join(", ", Interface.Addresses)}");
        if (Interface.DNS.Any())
            sb.AppendLine($"DNS = {string.Join(", ", Interface.DNS)}");
        if (Interface.MTU.HasValue)
            sb.AppendLine($"MTU = {Interface.MTU}");

        foreach (var peer in Peers)
        {
            sb.AppendLine();
            sb.AppendLine("[Peer]");
            if (!string.IsNullOrEmpty(peer.PublicKey))
                sb.AppendLine($"PublicKey = {peer.PublicKey}");
            if (!string.IsNullOrEmpty(peer.PresharedKey))
                sb.AppendLine($"PresharedKey = {peer.PresharedKey}");
            if (!string.IsNullOrEmpty(peer.Endpoint))
                sb.AppendLine($"Endpoint = {peer.Endpoint}");
            if (peer.AllowedIPs.Any())
                sb.AppendLine($"AllowedIPs = {string.Join(", ", peer.AllowedIPs)}");
            if (peer.PersistentKeepalive > 0)
                sb.AppendLine($"PersistentKeepalive = {peer.PersistentKeepalive}");
        }

        return sb.ToString();
    }
}
