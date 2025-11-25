using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace WireGuardSharp.Network;

/// <summary>
/// Delegate for receiving packets from the network
/// </summary>
public delegate void ReceiveFunc(Memory<byte>[] buffers, int[] sizes, IEndpoint[] endpoints, int count);

/// <summary>
/// Network binding interface for sending/receiving UDP packets
/// </summary>
public interface IBind : IDisposable
{
    /// <summary>
    /// Open the network binding on a specific port
    /// </summary>
    /// <param name="port">Port to bind to (0 for any available port)</param>
    /// <returns>Actual port bound and array of receive functions (typically one per address family)</returns>
    (ushort actualPort, ReceiveFunc[] receiveFuncs) Open(ushort port);

    /// <summary>
    /// Close the network binding
    /// </summary>
    void Close();

    /// <summary>
    /// Send packets to an endpoint
    /// </summary>
    /// <param name="buffers">Array of packet buffers</param>
    /// <param name="endpoint">Destination endpoint</param>
    /// <returns>Number of packets sent</returns>
    int Send(ReadOnlyMemory<byte>[] buffers, IEndpoint endpoint);

    /// <summary>
    /// Parse an endpoint from a string (e.g., "192.168.1.1:51820")
    /// </summary>
    IEndpoint ParseEndpoint(string address);

    /// <summary>
    /// Get the batch size for sending/receiving
    /// </summary>
    int BatchSize { get; }

    /// <summary>
    /// Set the socket mark (SO_MARK on Linux) for routing
    /// </summary>
    void SetMark(uint mark);
}
