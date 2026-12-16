using FlowLink.Core;
using FlowLink.UI;

namespace FlowLink;

static class Program
{
    public static string PipeName => "FlowLink-" + Environment.UserName;

    [STAThread]
    static void Main(string[] args)
    {
        // "--send-to <peerId> <path>" comes from Explorer's right-click menu, one process per selected item.
        (string PeerId, string Path)? send = null;
        string[] files;
        if (args.Length > 0 && args[0] == "--send-to")
        {
            if (args.Length != 3 || !ExplorerMenu.IsSafeId(args[1]) || args[2].Length == 0)
            {
                Error("Usage: FlowLink.exe --send-to <device id> <file or folder>");
                return;
            }
            send = (args[1], Path.GetFullPath(args[2]));
            files = Array.Empty<string>();
        }
        else files = args.Where(a => a.Length > 0 && !a.StartsWith("--")).Select(Path.GetFullPath).ToArray();

        var mutex = new Mutex(true, @"Local\FlowLink-SingleInstance", out bool first);
        if (!first)
        {
            mutex.Dispose(); // or waiting senders would keep it alive after the real instance has gone
            // Already running: hand our arguments to it.
            var lines = send is { } s ? new[] { InstancePipe.SendLine(s.PeerId, s.Path) }
                : files.Length > 0 ? files : new[] { "--show" };
            try { InstancePipe.Send(PipeName, lines); }
            catch (Exception ex)
            {
                // Nothing to report when only asking a closing instance to show itself.
                if (send != null || files.Length > 0)
                    Error($"Not sent: {send?.Path ?? string.Join(", ", files)}\n\nThe running FlowLink did not answer. {ex.Message}");
            }
            return;
        }
        using var _ = mutex;

        ApplicationConfiguration.Initialize();
        var settings = Settings.Load();
        using var engine = new Engine(settings);
        try
        {
            engine.Start();
        }
        catch (System.Net.Sockets.SocketException ex)
        {
            MessageBox.Show("FlowLink could not open its network ports (47820/47821). Is another copy running?\n\n" + ex.Message,
                "FlowLink", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }
        Application.Run(new MainForm(engine, startHidden: send != null || args.Contains("--minimized"),
            initialFiles: files, initialSend: send));
    }

    static void Error(string text) => MessageBox.Show(text, "FlowLink", MessageBoxButtons.OK, MessageBoxIcon.Error);
}
