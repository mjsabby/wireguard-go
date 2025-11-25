using System;
using System.Buffers;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using WireGuardSharp.Core;

namespace WireGuardSharp.Network;

/// <summary>
/// Standard network binding using UDP sockets
/// </summary>
public class StdNetBind : IBind
{
    private UdpClient? _ipv4Socket;
    private UdpClient? _ipv6Socket;
    private CancellationTokenSource? _receiveCts;
    private readonly List<Task> _receiveTasks = new();
    private uint _mark;
    private int _disposed;

    public int BatchSize => Constants.DefaultBatchSize;

    public (ushort actualPort, ReceiveFunc[] receiveFuncs) Open(ushort port)
    {
        Close();

        _receiveCts = new CancellationTokenSource();
        var receiveFuncs = new List<ReceiveFunc>();

        try
        {
            // Try to bind IPv4
            _ipv4Socket = new UdpClient(new IPEndPoint(IPAddress.Any, port));
            if (port == 0)
                port = (ushort)((IPEndPoint)_ipv4Socket.Client.LocalEndPoint!).Port;

            var ipv4ReceiveFunc = CreateReceiveFunc(_ipv4Socket, _receiveCts.Token);
            receiveFuncs.Add(ipv4ReceiveFunc);

            // Start IPv4 receive loop
            _receiveTasks.Add(Task.Run(() => ReceiveLoop(_ipv4Socket, ipv4ReceiveFunc, _receiveCts.Token)));
        }
        catch
        {
            // IPv4 not available
        }

        try
        {
            // Try to bind IPv6 on the same port
            _ipv6Socket = new UdpClient(new IPEndPoint(IPAddress.IPv6Any, port));
            _ipv6Socket.Client.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);

            var ipv6ReceiveFunc = CreateReceiveFunc(_ipv6Socket, _receiveCts.Token);
            receiveFuncs.Add(ipv6ReceiveFunc);

            // Start IPv6 receive loop
            _receiveTasks.Add(Task.Run(() => ReceiveLoop(_ipv6Socket, ipv6ReceiveFunc, _receiveCts.Token)));
        }
        catch
        {
            // IPv6 not available
        }

        if (receiveFuncs.Count == 0)
            throw new InvalidOperationException("Failed to bind to any address family");

        return (port, receiveFuncs.ToArray());
    }

    private ReceiveFunc CreateReceiveFunc(UdpClient socket, CancellationToken cancellationToken)
    {
        return (buffers, sizes, endpoints, count) =>
        {
            // This is called by the receive loop to notify about received packets
            // The actual implementation is in ReceiveLoop
        };
    }

    private async Task ReceiveLoop(UdpClient socket, ReceiveFunc receiveFunc, CancellationToken cancellationToken)
    {
        var buffers = new Memory<byte>[BatchSize];
        var sizes = new int[BatchSize];
        var endpoints = new IEndpoint[BatchSize];

        // Allocate buffers
        for (int i = 0; i < BatchSize; i++)
        {
            buffers[i] = new byte[Constants.MaxMessageSize];
        }

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                // For simplicity, we receive one packet at a time
                // In a production implementation, you could use ReceiveMessageFromAsync for batching
                var result = await socket.ReceiveAsync(cancellationToken);

                if (result.Buffer.Length > 0)
                {
                    result.Buffer.CopyTo(buffers[0]);
                    sizes[0] = result.Buffer.Length;
                    endpoints[0] = new Endpoint(result.RemoteEndPoint);

                    // Notify the device about the received packet
                    receiveFunc(buffers, sizes, endpoints, 1);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                // Log error but continue
                Console.Error.WriteLine($"Receive error: {ex.Message}");
            }
        }
    }

    public int Send(ReadOnlyMemory<byte>[] buffers, IEndpoint endpoint)
    {
        if (Interlocked.CompareExchange(ref _disposed, 0, 0) != 0)
            return 0;

        var ep = endpoint as Endpoint ?? throw new ArgumentException("Invalid endpoint type");
        var socket = ep.DstIP.AddressFamily == AddressFamily.InterNetwork ? _ipv4Socket : _ipv6Socket;

        if (socket == null)
            return 0;

        int sent = 0;
        try
        {
            foreach (var buffer in buffers)
            {
                if (buffer.Length == 0)
                    break;

                socket.Send(buffer.Span, ep.Destination);
                sent++;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Send error: {ex.Message}");
        }

        return sent;
    }

    public IEndpoint ParseEndpoint(string address)
    {
        if (string.IsNullOrEmpty(address))
            throw new ArgumentException("Address cannot be null or empty");

        // Parse "IP:port" format
        var parts = address.Split(':');
        if (parts.Length != 2)
            throw new ArgumentException("Invalid address format. Expected IP:port");

        if (!IPAddress.TryParse(parts[0], out var ip))
            throw new ArgumentException("Invalid IP address");

        if (!ushort.TryParse(parts[1], out var port))
            throw new ArgumentException("Invalid port number");

        return new Endpoint(new IPEndPoint(ip, port));
    }

    public void SetMark(uint mark)
    {
        _mark = mark;
        // On Windows, SO_MARK is not supported
        // On Linux, you would use setsockopt with SO_MARK
    }

    public void Close()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _receiveCts?.Cancel();

            try
            {
                Task.WaitAll(_receiveTasks.ToArray(), TimeSpan.FromSeconds(1));
            }
            catch { }

            _receiveTasks.Clear();

            _ipv4Socket?.Close();
            _ipv4Socket?.Dispose();
            _ipv4Socket = null;

            _ipv6Socket?.Close();
            _ipv6Socket?.Dispose();
            _ipv6Socket = null;

            _receiveCts?.Dispose();
            _receiveCts = null;
        }
    }

    public void Dispose()
    {
        Close();
    }
}
