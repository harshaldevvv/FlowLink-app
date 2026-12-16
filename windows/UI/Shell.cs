using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace FlowLink.UI;

/// <summary>Windows integration: clipboard listener, autostart, Explorer "Send to", firewall.</summary>
static class Shell
{
    public static string ExePath => Environment.ProcessPath!;

    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public static bool StartWithWindows
    {
        get
        {
            using var k = Registry.CurrentUser.OpenSubKey(RunKey);
            return k?.GetValue("FlowLink") is string s && s.Contains(ExePath, StringComparison.OrdinalIgnoreCase);
        }
        set
        {
            using var k = Registry.CurrentUser.CreateSubKey(RunKey);
            if (value) k.SetValue("FlowLink", $"\"{ExePath}\" --minimized");
            else k.DeleteValue("FlowLink", false);
        }
    }

    static string SendToLink => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.SendTo), "FlowLink (send to device).lnk");

    public static bool SendToMenu
    {
        get => File.Exists(SendToLink);
        set
        {
            if (!value) { try { File.Delete(SendToLink); } catch { } return; }
            var t = Type.GetTypeFromProgID("WScript.Shell")!;
            dynamic sh = Activator.CreateInstance(t)!;
            dynamic lnk = sh.CreateShortcut(SendToLink);
            lnk.TargetPath = ExePath;
            lnk.IconLocation = ExePath + ",0";
            lnk.Description = "Send to another device with FlowLink";
            lnk.Save();
            Marshal.FinalReleaseComObject(lnk);
            Marshal.FinalReleaseComObject(sh);
        }
    }

    /// <summary>Allows FlowLink on every network profile (Wi-Fi is often wrongly marked "Public").</summary>
    public static bool FixFirewall()
    {
        var exe = ExePath;
        var cmd = "netsh advfirewall firewall delete rule name=\"FlowLink\" >nul & " +
                  $"netsh advfirewall firewall add rule name=\"FlowLink\" dir=in action=allow program=\"{exe}\" enable=yes profile=any >nul";
        try
        {
            var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c " + cmd)
            {
                Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden,
            });
            p?.WaitForExit(15000);
            return p?.ExitCode == 0;
        }
        catch { return false; } // user pressed "No" on the UAC prompt
    }

    public static void Reveal(string path)
    {
        if (File.Exists(path)) Process.Start("explorer.exe", $"/select,\"{path}\"");
        else if (Directory.Exists(path)) Process.Start("explorer.exe", $"\"{path}\"");
    }
}

sealed class ClipboardWatcher : NativeWindow, IDisposable
{
    const int WM_CLIPBOARDUPDATE = 0x031D;
    [DllImport("user32.dll", SetLastError = true)] static extern bool AddClipboardFormatListener(IntPtr hwnd);
    [DllImport("user32.dll", SetLastError = true)] static extern bool RemoveClipboardFormatListener(IntPtr hwnd);

    public event Action? Changed;

    public ClipboardWatcher()
    {
        CreateHandle(new CreateParams { Parent = new IntPtr(-3) }); // HWND_MESSAGE
        AddClipboardFormatListener(Handle);
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == WM_CLIPBOARDUPDATE) Changed?.Invoke();
        base.WndProc(ref m);
    }

    public void Dispose()
    {
        RemoveClipboardFormatListener(Handle);
        DestroyHandle();
    }
}
