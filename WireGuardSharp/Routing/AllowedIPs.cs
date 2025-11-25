using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace WireGuardSharp.Routing;

/// <summary>
/// Trie-based routing table for AllowedIPs
/// Maps IP prefixes to peers for efficient packet routing
/// </summary>
public class AllowedIPs<TPeer> where TPeer : class
{
    private class TrieNode
    {
        public TPeer? Peer { get; set; }
        public int Cidr { get; set; }
        public TrieNode? Left { get; set; }  // 0 bit
        public TrieNode? Right { get; set; } // 1 bit
    }

    private readonly object _lock = new();
    private TrieNode? _ipv4Root;
    private TrieNode? _ipv6Root;

    /// <summary>
    /// Insert an IP/CIDR prefix into the routing table
    /// </summary>
    public void Insert(IPAddress address, int cidr, TPeer peer)
    {
        if (peer == null)
            throw new ArgumentNullException(nameof(peer));

        if (cidr < 0 || (address.AddressFamily == AddressFamily.InterNetwork && cidr > 32) ||
            (address.AddressFamily == AddressFamily.InterNetworkV6 && cidr > 128))
        {
            throw new ArgumentException("Invalid CIDR value");
        }

        lock (_lock)
        {
            var bytes = address.GetAddressBytes();
            var root = address.AddressFamily == AddressFamily.InterNetwork ? _ipv4Root : _ipv6Root;

            if (root == null)
            {
                root = new TrieNode();
                if (address.AddressFamily == AddressFamily.InterNetwork)
                    _ipv4Root = root;
                else
                    _ipv6Root = root;
            }

            InsertNode(root, bytes, 0, cidr, peer);
        }
    }

    private void InsertNode(TrieNode node, byte[] address, int bit, int cidr, TPeer peer)
    {
        if (bit >= cidr)
        {
            // We've reached the end of the prefix
            node.Peer = peer;
            node.Cidr = cidr;
            return;
        }

        var byteIndex = bit / 8;
        var bitIndex = 7 - (bit % 8);
        var isOne = (address[byteIndex] & (1 << bitIndex)) != 0;

        if (isOne)
        {
            if (node.Right == null)
                node.Right = new TrieNode();
            InsertNode(node.Right, address, bit + 1, cidr, peer);
        }
        else
        {
            if (node.Left == null)
                node.Left = new TrieNode();
            InsertNode(node.Left, address, bit + 1, cidr, peer);
        }
    }

    /// <summary>
    /// Look up a peer by destination IP address
    /// Returns the peer with the most specific matching prefix
    /// </summary>
    public TPeer? Lookup(IPAddress address)
    {
        if (address == null)
            return null;

        lock (_lock)
        {
            var root = address.AddressFamily == AddressFamily.InterNetwork ? _ipv4Root : _ipv6Root;
            if (root == null)
                return null;

            var bytes = address.GetAddressBytes();
            return LookupNode(root, bytes, 0);
        }
    }

    private TPeer? LookupNode(TrieNode node, byte[] address, int bit)
    {
        TPeer? bestMatch = node.Peer;

        if (bit >= address.Length * 8)
            return bestMatch;

        var byteIndex = bit / 8;
        var bitIndex = 7 - (bit % 8);
        var isOne = (address[byteIndex] & (1 << bitIndex)) != 0;

        var nextNode = isOne ? node.Right : node.Left;
        if (nextNode != null)
        {
            var result = LookupNode(nextNode, address, bit + 1);
            if (result != null)
                bestMatch = result;
        }

        return bestMatch;
    }

    /// <summary>
    /// Remove a specific IP/CIDR prefix from the routing table
    /// </summary>
    public bool Remove(IPAddress address, int cidr, TPeer peer)
    {
        if (peer == null)
            return false;

        lock (_lock)
        {
            var root = address.AddressFamily == AddressFamily.InterNetwork ? _ipv4Root : _ipv6Root;
            if (root == null)
                return false;

            var bytes = address.GetAddressBytes();
            return RemoveNode(root, bytes, 0, cidr, peer);
        }
    }

    private bool RemoveNode(TrieNode node, byte[] address, int bit, int cidr, TPeer peer)
    {
        if (bit >= cidr)
        {
            if (node.Peer == peer)
            {
                node.Peer = null;
                return true;
            }
            return false;
        }

        var byteIndex = bit / 8;
        var bitIndex = 7 - (bit % 8);
        var isOne = (address[byteIndex] & (1 << bitIndex)) != 0;

        var nextNode = isOne ? node.Right : node.Left;
        if (nextNode != null)
        {
            return RemoveNode(nextNode, address, bit + 1, cidr, peer);
        }

        return false;
    }

    /// <summary>
    /// Remove all routes for a specific peer
    /// </summary>
    public void RemoveByPeer(TPeer peer)
    {
        if (peer == null)
            return;

        lock (_lock)
        {
            if (_ipv4Root != null)
                RemoveByPeerRecursive(_ipv4Root, peer);
            if (_ipv6Root != null)
                RemoveByPeerRecursive(_ipv6Root, peer);
        }
    }

    private void RemoveByPeerRecursive(TrieNode node, TPeer peer)
    {
        if (node.Peer == peer)
            node.Peer = null;

        if (node.Left != null)
            RemoveByPeerRecursive(node.Left, peer);
        if (node.Right != null)
            RemoveByPeerRecursive(node.Right, peer);
    }

    /// <summary>
    /// Clear all routes
    /// </summary>
    public void Clear()
    {
        lock (_lock)
        {
            _ipv4Root = null;
            _ipv6Root = null;
        }
    }

    /// <summary>
    /// Get all IP prefixes for a specific peer
    /// </summary>
    public List<(IPAddress address, int cidr)> GetPeerRoutes(TPeer peer)
    {
        var routes = new List<(IPAddress, int)>();

        lock (_lock)
        {
            if (_ipv4Root != null)
            {
                var ipv4Bytes = new byte[4];
                CollectRoutes(_ipv4Root, peer, ipv4Bytes, 0, routes, AddressFamily.InterNetwork);
            }

            if (_ipv6Root != null)
            {
                var ipv6Bytes = new byte[16];
                CollectRoutes(_ipv6Root, peer, ipv6Bytes, 0, routes, AddressFamily.InterNetworkV6);
            }
        }

        return routes;
    }

    private void CollectRoutes(TrieNode node, TPeer peer, byte[] addressBytes, int bit, List<(IPAddress, int)> routes, AddressFamily family)
    {
        if (node.Peer == peer)
        {
            var address = new IPAddress(addressBytes);
            routes.Add((address, node.Cidr));
        }

        if (node.Left != null)
        {
            CollectRoutes(node.Left, peer, addressBytes, bit + 1, routes, family);
        }

        if (node.Right != null)
        {
            var byteIndex = bit / 8;
            var bitIndex = 7 - (bit % 8);
            addressBytes[byteIndex] |= (byte)(1 << bitIndex);
            CollectRoutes(node.Right, peer, addressBytes, bit + 1, routes, family);
            addressBytes[byteIndex] &= (byte)~(1 << bitIndex);
        }
    }
}
