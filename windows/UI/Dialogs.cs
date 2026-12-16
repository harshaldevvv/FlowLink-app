using FlowLink.Core;

namespace FlowLink.UI;

sealed class KeyDialog : Form
{
    readonly TextBox _box;
    public string Key => _box.Text.Trim();

    public KeyDialog(string initial, bool first)
    {
        Text = first ? "Set up FlowLink" : "Change sync key";
        Font = new Font("Segoe UI", 9.75f);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(500, 250);
        BackColor = Color.White;

        var info = new Label
        {
            Location = new Point(20, 18), Size = new Size(460, 100),
            Text = first
                ? "Your devices find each other using a shared sync key.\n\n" +
                  "• First device? Keep the key below and type it into FlowLink on your other devices.\n" +
                  "• Already set up another device? Replace it with the key shown there."
                : "All your devices must use the same key. Changing it here means you must change it on every device.",
        };
        _box = new TextBox
        {
            Location = new Point(20, 128), Width = 460, Text = initial, Font = new Font("Consolas", 16f, FontStyle.Bold),
            CharacterCasing = CharacterCasing.Upper, TextAlign = HorizontalAlignment.Center,
        };
        var gen = new Button { Text = "New random key", Location = new Point(20, 196), AutoSize = true };
        gen.Click += (_, _) => _box.Text = KeyMaterial.Generate();
        var ok = new Button { Text = "Save", DialogResult = DialogResult.OK, Location = new Point(300, 196), Width = 85, Height = 32 };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Location = new Point(395, 196), Width = 85, Height = 32 };
        ok.Click += (_, e) =>
        {
            if (KeyMaterial.Normalize(Key).Length < 8)
            {
                MessageBox.Show(this, "Use at least 8 letters or digits.", "FlowLink");
                DialogResult = DialogResult.None;
            }
        };
        AcceptButton = ok;
        CancelButton = cancel;
        Controls.AddRange(new Control[] { info, _box, gen, ok, cancel });
    }
}

sealed class PickerForm : Form
{
    readonly ListBox _list = new() { Dock = DockStyle.Fill, IntegralHeight = false, ItemHeight = 28, DrawMode = DrawMode.OwnerDrawFixed };
    public Peer? Selected => _list.SelectedItem as Peer;

    public PickerForm(string title, IEnumerable<Peer> peers)
    {
        Text = title;
        Font = new Font("Segoe UI", 10f);
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(380, 300);
        MinimizeBox = MaximizeBox = false;
        ShowInTaskbar = false;
        TopMost = true;
        Padding = new Padding(10);

        foreach (var p in peers.OrderByDescending(p => p.Online).ThenBy(p => p.Name)) _list.Items.Add(p);
        if (_list.Items.Count > 0) _list.SelectedIndex = 0;
        _list.DrawItem += (_, e) =>
        {
            if (e.Index < 0) return;
            var p = (Peer)_list.Items[e.Index];
            e.DrawBackground();
            var color = (e.State & DrawItemState.Selected) != 0 ? SystemColors.HighlightText : p.Online ? Color.Black : Color.Gray;
            TextRenderer.DrawText(e.Graphics, $"{(p.Online ? "●" : "○")}  {p.Name}   ({(p.Platform == "android" ? "phone" : "PC")}{(p.Online ? "" : ", offline")})",
                Font, e.Bounds, color, TextFormatFlags.VerticalCenter | TextFormatFlags.Left);
        };
        _list.DoubleClick += (_, _) => { if (Selected != null) DialogResult = DialogResult.OK; };

        var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(0, 8, 0, 0) };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90, Height = 30 };
        var ok = new Button { Text = "Send", DialogResult = DialogResult.OK, Width = 90, Height = 30 };
        bar.Controls.Add(cancel);
        bar.Controls.Add(ok);
        AcceptButton = ok;
        CancelButton = cancel;
        Controls.Add(_list);
        Controls.Add(bar);
    }
}

static class Prompt
{
    public static string? Show(IWin32Window owner, string title, string text)
    {
        using var f = new Form
        {
            Text = title, Font = new Font("Segoe UI", 9.75f), FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(440, 150), MinimizeBox = false, MaximizeBox = false,
        };
        var label = new Label { Text = text, Location = new Point(16, 14), Size = new Size(410, 48) };
        var box = new TextBox { Location = new Point(16, 66), Width = 408 };
        var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Location = new Point(250, 104), Width = 82, Height = 30 };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Location = new Point(342, 104), Width = 82, Height = 30 };
        f.Controls.AddRange(new Control[] { label, box, ok, cancel });
        f.AcceptButton = ok;
        f.CancelButton = cancel;
        return f.ShowDialog(owner) == DialogResult.OK ? box.Text : null;
    }
}
