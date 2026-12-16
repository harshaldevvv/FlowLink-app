using System.Drawing.Imaging;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using FlowLink.Core;

namespace FlowLink.UI;

sealed class MainForm : Form
{
    static readonly Color Accent = Color.FromArgb(56, 92, 236);
    static readonly Color Muted = Color.FromArgb(110, 110, 120);

    readonly Engine _engine;
    readonly Settings _s;
    readonly NotifyIcon _tray;
    readonly ClipboardWatcher _clip = new();
    readonly System.Windows.Forms.Timer _debounce = new() { Interval = 300 };
    readonly CancellationTokenSource _cts = new();
    readonly string[] _initialFiles;
    readonly (string PeerId, string Path)? _initialSend;
    readonly SendQueue _sendQueue;
    string? _menuState;
    bool _allowVisible, _exiting;

    // clipboard loop prevention
    string _lastClipHash = "";
    DateTime _suppressUntil = DateTime.MinValue;
    string? _lastReceivedPath;

    readonly ListView _devices = new();
    readonly ListBox _log = new();
    readonly Label _status = new();
    readonly Label _keyLabel = new();
    readonly ToolStripStatusLabel _progressLabel = new() { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
    readonly ToolStripProgressBar _progress = new() { Visible = false, Width = 160 };
    readonly ToolStripMenuItem _pauseItem = new("Pause clipboard sync") { CheckOnClick = true };

    public MainForm(Engine engine, bool startHidden, string[] initialFiles, (string PeerId, string Path)? initialSend)
    {
        _engine = engine;
        _s = engine.Settings;
        _allowVisible = !startHidden;
        _initialFiles = initialFiles;
        _initialSend = initialSend;
        _sendQueue = new SendQueue((id, paths) => _engine.SendToAsync(id, paths, TimeSpan.FromSeconds(15),
            (title, text, isError) => Ui(() => Notify(title, text, isError))));

        Text = "FlowLink";
        Icon = LoadIcon(32);
        Font = new Font("Segoe UI", 9.75f);
        ClientSize = new Size(780, 620);
        MinimumSize = new Size(640, 520);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.White;
        AllowDrop = true;

        BuildUi();

        _tray = new NotifyIcon { Icon = LoadIcon(16), Text = "FlowLink", Visible = true, ContextMenuStrip = BuildTrayMenu() };
        _tray.DoubleClick += (_, _) => ShowWindow();
        _tray.BalloonTipClicked += (_, _) => { if (_lastReceivedPath != null) Shell.Reveal(_lastReceivedPath); };

        _clip.Changed += () => { _debounce.Stop(); _debounce.Start(); };
        _debounce.Tick += async (_, _) => { _debounce.Stop(); await OnLocalClipboardChanged(); };

        _engine.PeersChanged += () => Ui(RefreshDevices);
        _engine.Log += msg => Ui(() => AddLog(msg));
        _engine.ClipReceived += c => Ui(() => OnClipReceived(c));
        _engine.FileReceived += f => Ui(() => OnFileReceived(f));
        _engine.Progress += p => Ui(() => OnProgress(p));
    }

    static Icon LoadIcon(int size)
    {
        using var s = typeof(MainForm).Assembly.GetManifestResourceStream("FlowLink.ico")!;
        return new Icon(s, new Size(size, size));
    }

    void Ui(Action a)
    {
        if (IsDisposed || _exiting) return;
        try { BeginInvoke(a); } catch (InvalidOperationException) { }
    }

    // ------------------------------------------------------------------ layout

    void BuildUi()
    {
        var header = new Panel { Dock = DockStyle.Top, Height = 92, BackColor = Accent, Padding = new Padding(20, 14, 20, 10) };
        var title = new Label
        {
            Text = "FlowLink", ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 17f),
            AutoSize = true, Location = new Point(18, 10),
        };
        _status.ForeColor = Color.FromArgb(225, 230, 255);
        _status.AutoSize = true;
        _status.Location = new Point(21, 52);
        header.Controls.Add(title);
        header.Controls.Add(_status);

        var tabs = new TabControl { Dock = DockStyle.Fill, Padding = new Point(14, 6) };
        tabs.TabPages.Add(BuildDevicesTab());
        tabs.TabPages.Add(BuildSettingsTab());

        var strip = new StatusStrip { SizingGrip = false, BackColor = Color.FromArgb(246, 246, 248) };
        strip.Items.Add(_progressLabel);
        strip.Items.Add(_progress);

        Controls.Add(tabs);
        Controls.Add(header);
        Controls.Add(strip);

        DragEnter += OnDragEnter;
        DragDrop += (_, e) => DropFiles(e, null);
    }

    TabPage BuildDevicesTab()
    {
        var page = new TabPage("Devices") { BackColor = Color.White, Padding = new Padding(14) };

        _devices.Dock = DockStyle.Fill;
        _devices.View = View.Details;
        _devices.FullRowSelect = true;
        _devices.HeaderStyle = ColumnHeaderStyle.Nonclickable;
        _devices.BorderStyle = BorderStyle.FixedSingle;
        _devices.MultiSelect = false;
        _devices.AllowDrop = true;
        _devices.Columns.Add("Device", 220);
        _devices.Columns.Add("Type", 90);
        _devices.Columns.Add("Address", 140);
        _devices.Columns.Add("Status", 120);
        _devices.DragEnter += OnDragEnter;
        _devices.DragOver += (_, e) =>
        {
            var pt = _devices.PointToClient(new Point(e.X, e.Y));
            var item = _devices.GetItemAt(pt.X, pt.Y);
            if (item != null) item.Selected = true;
        };
        _devices.DragDrop += (_, e) =>
        {
            var pt = _devices.PointToClient(new Point(e.X, e.Y));
            DropFiles(e, _devices.GetItemAt(pt.X, pt.Y)?.Tag as Peer);
        };
        _devices.DoubleClick += async (_, _) => { if (SelectedPeer is { } p) await PickAndSendFiles(p); };

        var menu = new ContextMenuStrip();
        menu.Items.Add("Send files…", null, async (_, _) => { if (SelectedPeer is { } p) await PickAndSendFiles(p); });
        menu.Items.Add("Send clipboard", null, async (_, _) => { if (SelectedPeer is { } p) await SendClipboardNow(new[] { p }); });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Forget this device", null, (_, _) => { if (SelectedPeer is { } p) _engine.Forget(p); });
        _devices.ContextMenuStrip = menu;

        var hint = new Label
        {
            Dock = DockStyle.Top, Height = 30, ForeColor = Muted,
            Text = "Devices with the same sync key appear here automatically. Drag files onto a device to send them.",
        };

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 48, Padding = new Padding(0, 8, 0, 0) };
        buttons.Controls.Add(MakeButton("Send files…", async () => await PickAndSendFiles(null), primary: true));
        buttons.Controls.Add(MakeButton("Send clipboard", async () => await SendClipboardNow(null)));
        buttons.Controls.Add(MakeButton("Add device by IP…", async () => await AddByIp()));
        buttons.Controls.Add(MakeButton("Open received files", () => { Directory.CreateDirectory(_s.DownloadFolder); Shell.Reveal(_s.DownloadFolder); return Task.CompletedTask; }));

        _log.Dock = DockStyle.Bottom;
        _log.Height = 150;
        _log.BorderStyle = BorderStyle.FixedSingle;
        _log.HorizontalScrollbar = true;
        _log.DoubleClick += (_, _) =>
        {
            if (_log.SelectedItem is LogEntry { Clip: { } c }) ApplyClip(c);
        };
        var logTitle = new Label { Text = "Activity", Dock = DockStyle.Bottom, Height = 26, ForeColor = Muted, TextAlign = ContentAlignment.BottomLeft };

        page.Controls.Add(_devices);
        page.Controls.Add(hint);
        page.Controls.Add(buttons);
        page.Controls.Add(logTitle);
        page.Controls.Add(_log);
        return page;
    }

    TabPage BuildSettingsTab()
    {
        var page = new TabPage("Settings") { BackColor = Color.White, Padding = new Padding(18), AutoScroll = true };
        var col = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true,
        };

        col.Controls.Add(SectionLabel("Sync key"));
        col.Controls.Add(new Label
        {
            AutoSize = true, MaximumSize = new Size(640, 0), ForeColor = Muted,
            Text = "Every device must use this same key. It encrypts everything sent between your devices.",
        });
        _keyLabel.AutoSize = true;
        _keyLabel.Font = new Font("Consolas", 15f, FontStyle.Bold);
        _keyLabel.Margin = new Padding(3, 8, 3, 4);
        col.Controls.Add(_keyLabel);
        var keyRow = new FlowLayoutPanel { AutoSize = true };
        keyRow.Controls.Add(MakeButton("Copy key", () => { if (_s.SyncKey.Length > 0) Clipboard.SetText(_s.SyncKey); return Task.CompletedTask; }));
        keyRow.Controls.Add(MakeButton("Change key…", () => { AskForKey(force: true); return Task.CompletedTask; }));
        col.Controls.Add(keyRow);

        col.Controls.Add(SectionLabel("This device"));
        var nameRow = new FlowLayoutPanel { AutoSize = true };
        nameRow.Controls.Add(new Label { Text = "Name:", AutoSize = true, Margin = new Padding(3, 8, 3, 3) });
        var name = new TextBox { Text = _s.DeviceName, Width = 260 };
        name.Leave += (_, _) =>
        {
            var n = name.Text.Trim();
            if (n.Length > 0 && n != _s.DeviceName) { _s.DeviceName = n; _s.Save(); _ = _engine.SayHelloAsync(); }
        };
        nameRow.Controls.Add(name);
        col.Controls.Add(nameRow);

        col.Controls.Add(SectionLabel("Clipboard"));
        col.Controls.Add(Check("Send what I copy to my online devices automatically", _s.AutoSendClipboard, v => _s.AutoSendClipboard = v));
        col.Controls.Add(Check("Put clipboard from other devices on this PC's clipboard", _s.AutoReceiveClipboard, v => _s.AutoReceiveClipboard = v));
        col.Controls.Add(Check("Include images (screenshots etc.)", _s.SyncImages, v => _s.SyncImages = v));

        col.Controls.Add(SectionLabel("Windows"));
        col.Controls.Add(Check("Start FlowLink when I sign in", Shell.StartWithWindows, v => Shell.StartWithWindows = v, save: false));
        col.Controls.Add(Check("Show \"FlowLink\" in Explorer's right-click → Send to menu", Shell.SendToMenu, v => Shell.SendToMenu = v, save: false));
        col.Controls.Add(Check("Show \"Send with FlowLink\" (one entry per device) when right-clicking files and folders",
            _s.ExplorerMenu, v => { _s.ExplorerMenu = v; SyncExplorerMenu(); }));

        var folderRow = new FlowLayoutPanel { AutoSize = true };
        var folder = new Label { Text = "Received files go to: " + _s.DownloadFolder, AutoSize = true, Margin = new Padding(3, 8, 3, 3) };
        folderRow.Controls.Add(folder);
        folderRow.Controls.Add(MakeButton("Change…", () =>
        {
            using var dlg = new FolderBrowserDialog { SelectedPath = _s.DownloadFolder };
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                _s.DownloadFolder = dlg.SelectedPath;
                _s.Save();
                folder.Text = "Received files go to: " + _s.DownloadFolder;
            }
            return Task.CompletedTask;
        }));
        col.Controls.Add(folderRow);

        col.Controls.Add(SectionLabel("Connection problems?"));
        col.Controls.Add(new Label
        {
            AutoSize = true, MaximumSize = new Size(640, 0), ForeColor = Muted,
            Text = "If devices never show up, Windows Firewall is usually blocking FlowLink (common when Wi-Fi is marked as a " +
                   "\"Public\" network). This adds an allow rule for FlowLink on all networks. Also check that your router's " +
                   "\"AP / client isolation\" is off, or add devices by IP.",
        });
        col.Controls.Add(MakeButton("Allow FlowLink through the firewall", () =>
        {
            AddLog(Shell.FixFirewall() ? "Firewall rule added." : "Firewall rule was not added.");
            return Task.CompletedTask;
        }));

        page.Controls.Add(col);
        return page;
    }

    static Label SectionLabel(string text) => new()
    {
        Text = text, AutoSize = true, Font = new Font("Segoe UI Semibold", 11f), ForeColor = Color.FromArgb(30, 30, 40),
        Margin = new Padding(0, 16, 0, 4),
    };

    CheckBox Check(string text, bool value, Action<bool> set, bool save = true)
    {
        var c = new CheckBox { Text = text, Checked = value, AutoSize = true, Margin = new Padding(3, 4, 3, 2) };
        c.CheckedChanged += (_, _) =>
        {
            try { set(c.Checked); if (save) _s.Save(); }
            catch (Exception ex) { AddLog("Could not change setting: " + ex.Message); }
        };
        return c;
    }

    static Button MakeButton(string text, Func<Task> onClick, bool primary = false)
    {
        var b = new Button
        {
            Text = text, AutoSize = true, Height = 32, Padding = new Padding(10, 2, 10, 2), FlatStyle = FlatStyle.Flat,
            BackColor = primary ? Accent : Color.FromArgb(240, 241, 245), ForeColor = primary ? Color.White : Color.Black,
            Margin = new Padding(0, 0, 8, 0), Cursor = Cursors.Hand,
        };
        b.FlatAppearance.BorderSize = 0;
        b.Click += async (_, _) => await onClick();
        return b;
    }

    ContextMenuStrip BuildTrayMenu()
    {
        var m = new ContextMenuStrip();
        m.Items.Add("Open FlowLink", null, (_, _) => ShowWindow());
        m.Items.Add("Send files…", null, async (_, _) => await PickAndSendFiles(null));
        m.Items.Add("Send clipboard now", null, async (_, _) => await SendClipboardNow(null));
        m.Items.Add("Open received files", null, (_, _) => { Directory.CreateDirectory(_s.DownloadFolder); Shell.Reveal(_s.DownloadFolder); });
        m.Items.Add(new ToolStripSeparator());
        m.Items.Add(_pauseItem);
        m.Items.Add(new ToolStripSeparator());
        m.Items.Add("Exit", null, (_, _) => ExitApp());
        return m;
    }

    // ------------------------------------------------------------------ lifecycle

    protected override void SetVisibleCore(bool value)
    {
        if (!_allowVisible)
        {
            value = false;
            if (!IsHandleCreated) CreateHandle();
        }
        base.SetVisibleCore(value);
    }

    bool _started;

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        if (_started) return;
        _started = true;
        BeginInvoke(FirstRun);
        // Only now that messages can be posted to this window: an earlier one would be lost.
        _ = Task.Run(() => InstancePipe.ServeAsync(Program.PipeName, lines => Ui(() => OnPipeMessage(lines)), _cts.Token));
    }

    void FirstRun()
    {
        RefreshDevices();
        if (_s.SyncKey.Length == 0)
        {
            ShowWindow();
            AskForKey(force: false);
        }
        if (!_s.FirstRunDone)
        {
            _s.FirstRunDone = true;
            _s.Save();
            try { Shell.StartWithWindows = true; Shell.SendToMenu = true; } catch { }
            var r = MessageBox.Show(this,
                "Let FlowLink through Windows Firewall on all networks?\n\nThis is the most common reason devices can't see each other. " +
                "Windows will ask for administrator permission.", "FlowLink", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (r == DialogResult.Yes) AddLog(Shell.FixFirewall() ? "Firewall rule added." : "Firewall rule was not added.");
        }
        UpdateKeyLabel();
        if (_initialFiles.Length > 0) _ = SendPaths(_initialFiles, null);
        if (_initialSend is { } send) _sendQueue.Add(send.PeerId, send.Path);
        _ = _engine.SayHelloAsync();
    }

    void ShowWindow()
    {
        _allowVisible = true;
        Show();
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        Activate();
    }

    bool _hintShown;

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_exiting && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            if (!_hintShown)
            {
                _hintShown = true;
                _tray.ShowBalloonTip(3000, "FlowLink is still running", "It keeps syncing in the background. Right-click the tray icon to exit.", ToolTipIcon.Info);
            }
            return;
        }
        base.OnFormClosing(e);
    }

    void ExitApp()
    {
        _exiting = true;
        _cts.Cancel();
        _tray.Visible = false;
        _clip.Dispose();
        Application.Exit();
    }

    void OnPipeMessage(IReadOnlyList<string> lines)
    {
        var files = new List<string>();
        foreach (var line in lines)
        {
            if (InstancePipe.TryParseSendLine(line, out var peerId, out var path)) _sendQueue.Add(peerId, path);
            else if (line == "--show") ShowWindow();
            else if (!line.StartsWith("--")) files.Add(line);
        }
        if (files.Count > 0) _ = SendPaths(files, null);
    }

    void Notify(string title, string text, bool isError)
    {
        _lastReceivedPath = null; // clicking this notification must not open an old received file
        _tray.ShowBalloonTip(4000, title, text, isError ? ToolTipIcon.Error : ToolTipIcon.Info);
    }

    /// <summary>Keeps Explorer's right-click entries in step with the paired devices.</summary>
    void SyncExplorerMenu()
    {
        var peers = _engine.Peers;
        var state = $"{_s.ExplorerMenu}|" + string.Join("|", peers.Select(p => p.Id + p.Name).Order());
        if (state == _menuState) return; // device status changes every few seconds; the menu rarely does
        _menuState = state;
        try { ExplorerMenu.Sync(_s.ExplorerMenu, peers, Shell.ExePath); }
        catch (Exception ex) { AddLog("Could not update the right-click menu: " + ex.Message); }
    }

    // ------------------------------------------------------------------ key

    void AskForKey(bool force)
    {
        using var dlg = new KeyDialog(_s.SyncKey.Length > 0 ? _s.SyncKey : KeyMaterial.Generate(), first: _s.SyncKey.Length == 0);
        if (dlg.ShowDialog(this) == DialogResult.OK && KeyMaterial.Normalize(dlg.Key).Length >= 8)
        {
            Cursor = Cursors.WaitCursor;
            _engine.SetKey(dlg.Key.Trim().ToUpperInvariant());
            Cursor = Cursors.Default;
            AddLog("Sync key set. Enter the same key on your other devices.");
        }
        else if (!force && _s.SyncKey.Length == 0)
        {
            _engine.SetKey(dlg.Key.Length >= 8 ? dlg.Key : KeyMaterial.Generate());
        }
        UpdateKeyLabel();
        RefreshDevices();
    }

    void UpdateKeyLabel() => _keyLabel.Text = _s.SyncKey.Length > 0 ? _s.SyncKey : "(not set)";

    // ------------------------------------------------------------------ devices

    Peer? SelectedPeer => _devices.SelectedItems.Count > 0 ? _devices.SelectedItems[0].Tag as Peer : null;

    void RefreshDevices()
    {
        var selected = SelectedPeer?.Id;
        var peers = _engine.Peers.OrderByDescending(p => p.Online).ThenBy(p => p.Name).ToList();
        _devices.BeginUpdate();
        _devices.Items.Clear();
        foreach (var p in peers)
        {
            var item = new ListViewItem(new[]
            {
                p.Name, p.Platform == "android" ? "Phone" : "PC", p.Ip,
                p.Online ? "● Online" : LastSeenText(p),
            }) { Tag = p, ForeColor = p.Online ? Color.Black : Muted };
            if (p.Id == selected) item.Selected = true;
            _devices.Items.Add(item);
        }
        _devices.EndUpdate();

        int online = peers.Count(p => p.Online);
        _status.Text = $"This PC: {_s.DeviceName}  ({string.Join(", ", LocalIps())})    ·    " +
                       $"{online} of {peers.Count} device{(peers.Count == 1 ? "" : "s")} online";
        _tray.Text = $"FlowLink – {online} device{(online == 1 ? "" : "s")} online";
        SyncExplorerMenu(); // runs at startup and whenever a device is added, renamed or forgotten
    }

    static IEnumerable<string> LocalIps() =>
        System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up &&
                        n.GetIPProperties().GatewayAddresses.Count > 0)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Where(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            .Select(a => a.Address.ToString())
            .DefaultIfEmpty("no network");

    static string LastSeenText(Peer p) => p.LastSeen == DateTime.MinValue ? "Offline" :
        $"Seen {(DateTime.UtcNow - p.LastSeen).TotalMinutes:0} min ago";

    async Task AddByIp()
    {
        var text = Prompt.Show(this, "Add device by IP",
            "Enter the IP address shown in FlowLink on the other device (e.g. 192.168.1.23 or a Tailscale 100.x address):");
        if (string.IsNullOrWhiteSpace(text)) return;
        if (!IPAddress.TryParse(text.Trim(), out var ip))
        {
            MessageBox.Show(this, "That is not a valid IP address.", "FlowLink");
            return;
        }
        AddLog($"Looking for FlowLink at {ip}…");
        bool ok = await _engine.ProbeAsync(ip);
        AddLog(ok ? $"Connected to the device at {ip}." :
            $"No answer from {ip}. Make sure FlowLink is open there, uses the same key, and the firewall allows it.");
    }

    // ------------------------------------------------------------------ files

    void OnDragEnter(object? sender, DragEventArgs e)
    {
        if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true) e.Effect = DragDropEffects.Copy;
    }

    void DropFiles(DragEventArgs e, Peer? target)
    {
        if (e.Data?.GetData(DataFormats.FileDrop) is string[] paths) _ = SendPaths(paths, target);
    }

    async Task PickAndSendFiles(Peer? target)
    {
        using var dlg = new OpenFileDialog { Multiselect = true, Title = "Choose files to send" };
        if (dlg.ShowDialog(this) == DialogResult.OK) await SendPaths(dlg.FileNames, target);
    }

    async Task SendPaths(IReadOnlyList<string> paths, Peer? target)
    {
        target ??= ChoosePeer("Send " + (paths.Count == 1 ? Path.GetFileName(paths[0]) : $"{paths.Count} items") + " to…");
        if (target == null) return;
        await _engine.SendFilesAsync(paths, target);
    }

    Peer? ChoosePeer(string title)
    {
        var online = _engine.OnlinePeers;
        if (online.Count == 1) return online[0];
        var all = _engine.Peers;
        if (all.Count == 0)
        {
            ShowWindow();
            MessageBox.Show(this, "No devices yet. Install FlowLink on another device and enter the same sync key.", "FlowLink");
            return null;
        }
        if (!Visible) ShowWindow();
        using var picker = new PickerForm(title, all);
        return picker.ShowDialog(this) == DialogResult.OK ? picker.Selected : null;
    }

    void OnFileReceived(ReceivedFile f)
    {
        _lastReceivedPath = f.Path;
        _tray.ShowBalloonTip(4000, $"From {f.From.Name}", $"{Path.GetFileName(f.Path)} – click to show", ToolTipIcon.None);
    }

    void OnProgress(TransferProgress p)
    {
        if (p.Finished)
        {
            _progress.Visible = false;
            _progressLabel.Text = "";
            return;
        }
        _progress.Visible = true;
        _progress.Value = p.Total == 0 ? 100 : (int)(100 * p.Done / p.Total);
        _progressLabel.Text = $"{p.Label}  –  {Engine.Fmt(p.Done)} / {Engine.Fmt(p.Total)}";
    }

    // ------------------------------------------------------------------ clipboard

    async Task OnLocalClipboardChanged()
    {
        if (!_s.AutoSendClipboard || _pauseItem.Checked || _engine.Keys == null) return;
        if (DateTime.UtcNow < _suppressUntil) return;
        var online = _engine.OnlinePeers;
        if (online.Count == 0) return;
        var content = ReadClipboard(out var hash);
        if (content == null || hash == _lastClipHash) return;
        _lastClipHash = hash;
        int n = await _engine.SendClipAsync(content.Value.Mime, content.Value.Data, online);
        if (n > 0) _progressLabel.Text = $"Clipboard sent to {n} device{(n == 1 ? "" : "s")}  ·  {DateTime.Now:t}";
    }

    async Task SendClipboardNow(IEnumerable<Peer>? targets)
    {
        var list = (targets ?? _engine.OnlinePeers).ToList();
        if (list.Count == 0) { AddLog("No devices online."); return; }
        var content = ReadClipboard(out var hash);
        if (content == null) { AddLog("The clipboard is empty (or holds something FlowLink can't send)."); return; }
        _lastClipHash = hash;
        int n = await _engine.SendClipAsync(content.Value.Mime, content.Value.Data, list);
        AddLog($"Clipboard sent to {n} device{(n == 1 ? "" : "s")}.");
    }

    (string Mime, byte[] Data)? ReadClipboard(out string hash)
    {
        hash = "";
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                var data = Clipboard.GetDataObject();
                if (data == null) return null;
                // Password managers mark secrets with this format; never sync those.
                if (data.GetDataPresent("ExcludeClipboardContentFromMonitorProcessing")) return null;
                if (data.GetDataPresent(DataFormats.UnicodeText))
                {
                    var text = data.GetData(DataFormats.UnicodeText) as string;
                    if (string.IsNullOrEmpty(text)) return null;
                    var bytes = Encoding.UTF8.GetBytes(text);
                    hash = Hash(bytes);
                    return ("text/plain", bytes);
                }
                if (_s.SyncImages && Clipboard.ContainsImage() && Clipboard.GetImage() is Bitmap bmp)
                {
                    using (bmp)
                    {
                        hash = PixelHash(bmp);
                        using var ms = new MemoryStream();
                        bmp.Save(ms, ImageFormat.Png);
                        return ms.Length > Protocol.MaxClip ? null : ("image/png", ms.ToArray());
                    }
                }
                return null;
            }
            catch (ExternalException) { Thread.Sleep(60); } // clipboard is locked by another app
        }
        return null;
    }

    void OnClipReceived(ReceivedClip c)
    {
        if (!_s.AutoReceiveClipboard || _pauseItem.Checked)
        {
            AddLog(new LogEntry($"Clipboard from {c.From.Name} – double-click here to copy it", c));
            return;
        }
        ApplyClip(c);
    }

    void ApplyClip(ReceivedClip c)
    {
        _suppressUntil = DateTime.UtcNow.AddMilliseconds(800);
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                if (c.Mime.StartsWith("image/"))
                {
                    using var ms = new MemoryStream(c.Data);
                    using var img = new Bitmap(ms);
                    _lastClipHash = PixelHash(img);
                    var obj = new DataObject();
                    obj.SetImage(img);
                    obj.SetData("PNG", false, new MemoryStream(c.Data));
                    Clipboard.SetDataObject(obj, true);
                }
                else
                {
                    var text = Encoding.UTF8.GetString(c.Data).ReplaceLineEndings("\r\n");
                    _lastClipHash = Hash(Encoding.UTF8.GetBytes(text));
                    Clipboard.SetText(text);
                }
                _progressLabel.Text = $"Clipboard from {c.From.Name}  ·  {DateTime.Now:t}";
                return;
            }
            catch (ExternalException) { Thread.Sleep(60); }
            catch (ArgumentException) { AddLog($"Got an unreadable image from {c.From.Name}."); return; }
        }
        AddLog("Could not write the clipboard (another app has it locked).");
    }

    static string Hash(byte[] b) => Convert.ToHexString(SHA256.HashData(b));

    static string PixelHash(Bitmap bmp)
    {
        var rect = new Rectangle(0, 0, bmp.Width, bmp.Height);
        var data = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            var bytes = new byte[data.Stride * data.Height];
            Marshal.Copy(data.Scan0, bytes, 0, bytes.Length);
            return "img" + Hash(bytes);
        }
        finally { bmp.UnlockBits(data); }
    }

    // ------------------------------------------------------------------ log

    sealed record LogEntry(string Text, ReceivedClip? Clip = null)
    {
        public readonly DateTime Time = DateTime.Now;
        public override string ToString() => $"{Time:HH:mm}   {Text}";
    }

    void AddLog(string msg) => AddLog(new LogEntry(msg));

    void AddLog(LogEntry e)
    {
        _log.Items.Insert(0, e);
        while (_log.Items.Count > 300) _log.Items.RemoveAt(_log.Items.Count - 1);
    }
}
