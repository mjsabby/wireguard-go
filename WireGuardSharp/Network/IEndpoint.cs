using System;
using System.Net;

namespace WireGuardSharp.Network;

/// <summary>
/// Represents a network endpoint (IP address and port)
/// </summary>
public interface IEndpoint
{
    /// <summary>
    /// Get the destination IP address
    /// </summary>
    IPAddress DstIP { get; }

    /// <summary>
    /// Get the source IP address (if known)
    /// </summary>
    IPAddress? SrcIP { get; }

    /// <summary>
    /// Get destination as string (IP:port)
    /// </summary>
    string DstToString();

    /// <summary>
    /// Get source as string (IP:port)
    /// </summary>
    string SrcToString();

    /// <summary>
    /// Clear the source address
    /// </summary>
    void ClearSrc();
}

/// <summary>
/// Standard endpoint implementation
/// </summary>
public class Endpoint : IEndpoint
{
    public IPEndPoint Destination { get; set; }
    public IPEndPoint? Source { get; set; }

    public IPAddress DstIP => Destination.Address;
    public IPAddress? SrcIP => Source?.Address;

    public Endpoint(IPEndPoint destination, IPEndPoint? source = null)
    {
        Destination = destination;
        Source = source;
    }

    public string DstToString() => Destination.ToString();
    public string SrcToString() => Source?.ToString() ?? "";

    public void ClearSrc()
    {
        Source = null;
    }

    public override string ToString() => DstToString();
}
