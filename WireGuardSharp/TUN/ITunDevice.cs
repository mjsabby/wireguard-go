using System;
using System.Threading;
using System.Threading.Tasks;

namespace WireGuardSharp.TUN;

/// <summary>
/// Interface for TUN device operations
/// Users should implement this interface using their platform-specific TUN device (e.g., wintun on Windows)
/// </summary>
public interface ITunDevice : IDisposable
{
    /// <summary>
    /// Name of the TUN device
    /// </summary>
    string Name { get; }

    /// <summary>
    /// Current MTU of the device
    /// </summary>
    int MTU { get; }

    /// <summary>
    /// Batch size for read/write operations
    /// </summary>
    int BatchSize { get; }

    /// <summary>
    /// Read packets from the TUN device
    /// </summary>
    /// <param name="buffers">Array of buffers to read into</param>
    /// <param name="sizes">Array to store packet sizes</param>
    /// <param name="offset">Offset in each buffer to start reading</param>
    /// <param name="cancellationToken">Cancellation token</param>
    /// <returns>Number of packets read</returns>
    Task<int> ReadAsync(Memory<byte>[] buffers, int[] sizes, int offset, CancellationToken cancellationToken);

    /// <summary>
    /// Write packets to the TUN device
    /// </summary>
    /// <param name="buffers">Array of buffers containing packets</param>
    /// <param name="offset">Offset in each buffer where packet data starts</param>
    /// <param name="cancellationToken">Cancellation token</param>
    /// <returns>Number of packets written</returns>
    Task<int> WriteAsync(ReadOnlyMemory<byte>[] buffers, int offset, CancellationToken cancellationToken);

    /// <summary>
    /// Event channel for TUN device events (MTU changes, up/down, etc.)
    /// </summary>
    event EventHandler<TunEvent>? OnEvent;
}

/// <summary>
/// TUN device events
/// </summary>
public enum TunEventType
{
    Up,
    Down,
    MTUUpdate
}

/// <summary>
/// TUN device event data
/// </summary>
public class TunEvent : EventArgs
{
    public TunEventType Type { get; set; }
    public int? NewMTU { get; set; }

    public TunEvent(TunEventType type, int? newMTU = null)
    {
        Type = type;
        NewMTU = newMTU;
    }
}
