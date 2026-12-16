using System.IO.Pipes;
using System.Text;

namespace FlowLink.Core;

/// <summary>
/// How a second FlowLink.exe hands its arguments to the running one. A message is UTF-8 lines:
/// a file path, "--show", or "--send-to|peerId|fullPath" ('|' cannot occur in a Windows path).
/// </summary>
public static class InstancePipe
{
    const string SendTo = "--send-to";

    public static string SendLine(string peerId, string path) => $"{SendTo}|{peerId}|{path}";

    public static bool TryParseSendLine(string line, out string peerId, out string path)
    {
        var p = line.Split('|', 3);
        bool ok = p.Length == 3 && p[0] == SendTo && ExplorerMenu.IsSafeId(p[1]) && p[2].Length > 0;
        peerId = ok ? p[1] : "";
        path = ok ? p[2] : "";
        return ok;
    }

    /// <summary>Blocks until the other instance has read the message. Throws if it could not be delivered.</summary>
    public static void Send(string pipeName, IEnumerable<string> lines, int timeoutMs = 30000)
    {
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.Out);
        pipe.Connect(timeoutMs); // generous: Explorer starts one process per selected item, all at once
        pipe.Write(Encoding.UTF8.GetBytes(string.Concat(lines.Select(l => l + "\n"))));
        pipe.WaitForPipeDrain();
    }

    /// <summary>Accepts any number of senders at once until cancelled.</summary>
    public static async Task ServeAsync(string pipeName, Action<IReadOnlyList<string>> onMessage, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = new NamedPipeServerStream(pipeName, PipeDirection.In, NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                _ = ReadAsync(pipe, onMessage, ct); // reads on the side so the next sender can connect right away
            }
            catch (OperationCanceledException) { pipe?.Dispose(); return; }
            catch
            {
                pipe?.Dispose();
                await Task.Delay(100).ConfigureAwait(false);
            }
        }
    }

    static async Task ReadAsync(NamedPipeServerStream pipe, Action<IReadOnlyList<string>> onMessage, CancellationToken ct)
    {
        await using var _ = pipe;
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(30));
            using var r = new StreamReader(pipe, Encoding.UTF8);
            var lines = new List<string>();
            while (await r.ReadLineAsync(limit.Token).ConfigureAwait(false) is { } line)
                if (line.Length > 0) lines.Add(line);
            if (lines.Count > 0) onMessage(lines);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException) { } // the sender went away
    }
}

/// <summary>
/// Collects paths for the same device that arrive close together into one batch, and sends the batches
/// for a device one after another.
/// </summary>
public sealed class SendQueue
{
    readonly Func<string, IReadOnlyList<string>, Task> _send;
    readonly TimeSpan _quiet;
    readonly object _lock = new();
    readonly Dictionary<string, List<string>> _collecting = new();
    readonly Dictionary<string, Task> _last = new();

    public SendQueue(Func<string, IReadOnlyList<string>, Task> send, TimeSpan? quiet = null)
    {
        _send = send;
        _quiet = quiet ?? TimeSpan.FromSeconds(1);
    }

    public void Add(string peerId, string path)
    {
        lock (_lock)
        {
            if (_collecting.TryGetValue(peerId, out var batch)) { batch.Add(path); return; }
            batch = _collecting[peerId] = new List<string> { path };
            var previous = _last.GetValueOrDefault(peerId, Task.CompletedTask);
            _last[peerId] = Task.Run(() => RunAsync(peerId, batch, previous));
        }
    }

    async Task RunAsync(string peerId, List<string> batch, Task previous)
    {
        await previous.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        int seen;
        lock (_lock) seen = batch.Count;
        while (true)
        {
            await Task.Delay(_quiet).ConfigureAwait(false);
            lock (_lock)
            {
                if (batch.Count == seen) { _collecting.Remove(peerId); break; }
                seen = batch.Count;
            }
        }
        await _send(peerId, batch).ConfigureAwait(false);
    }
}
