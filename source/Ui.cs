using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: AssemblyTitle("DecoyGuard")]
[assembly: AssemblyDescription("Local honeypot, browser credential monitor, and endpoint security utility")]
[assembly: AssemblyCompany("DecoyGuard")]
[assembly: AssemblyProduct("DecoyGuard")]
[assembly: AssemblyCopyright("Copyright (c) DecoyGuard")]
[assembly: AssemblyVersion("3.4.2.0")]
[assembly: AssemblyFileVersion("3.4.2.0")]

namespace DecoyGuard {
static class T {
    public static float S = 1f;
    public static int P(int x) { return (int)Math.Round(x * S); }

    public static readonly Color Bg = Color.FromArgb(0x14, 0x18, 0x1D);
    public static readonly Color Side = Color.FromArgb(0x10, 0x13, 0x17);
    public static readonly Color Card = Color.FromArgb(0x1D, 0x23, 0x2A);
    public static readonly Color Raised = Color.FromArgb(0x2B, 0x34, 0x3E);
    public static readonly Color Line = Color.FromArgb(0x2C, 0x34, 0x3D);
    public static readonly Color Text = Color.FromArgb(0xE8, 0xEC, 0xEF);
    public static readonly Color Muted = Color.FromArgb(0x9D, 0xA9, 0xB4);
    public static readonly Color Good = Color.FromArgb(0x45, 0xBE, 0x92);
    public static readonly Color Warn = Color.FromArgb(0xE5, 0xAC, 0x44);
    public static readonly Color Bad = Color.FromArgb(0xEC, 0x6A, 0x5E);

    static readonly Dictionary<string, Font> fontCache = new Dictionary<string, Font>();
    public static Font F(int px, bool bold = false) {
        string key = px + ":" + (bold ? "B" : "R") + ":" + S.ToString("0.00");
        Font f;
        if (!fontCache.TryGetValue(key, out f)) {
            f = new Font("Segoe UI", px * S, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Pixel);
            fontCache[key] = f;
        }
        return f;
    }

    public static Font Mono(int px) {
        string key = "M:" + px + ":" + S.ToString("0.00");
        Font f;
        if (!fontCache.TryGetValue(key, out f)) {
            f = new Font("Consolas", px * S, FontStyle.Regular, GraphicsUnit.Pixel);
            fontCache[key] = f;
        }
        return f;
    }

    public static Label Lbl(string t, int px, Color c, bool bold = false) {
        return new Label {
            Text = t,
            Font = F(px, bold),
            ForeColor = c,
            AutoSize = false,
            UseMnemonic = false,
            BackColor = Color.Transparent,
            AutoEllipsis = true
        };
    }

    public static void Shield(Graphics g, RectangleF r, Color c, bool ok) {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        float x = r.X, y = r.Y, w = r.Width, h = r.Height;
        using (var p = new GraphicsPath())
        using (var b = new SolidBrush(c))
        using (var pen = new Pen(Card, Math.Max(1.5f, w * .1f)) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round }) {
            p.AddLine(x + w / 2, y, x + w, y + h * .16f);
            p.AddBezier(x + w, y + h * .16f, x + w, y + h * .62f, x + w * .84f, y + h * .84f, x + w / 2, y + h);
            p.AddBezier(x + w / 2, y + h, x + w * .16f, y + h * .84f, x, y + h * .62f, x, y + h * .16f);
            p.CloseFigure();
            g.FillPath(b, p);
            if (ok) {
                g.DrawLines(pen, new[] {
                    new PointF(x + w * .28f, y + h * .5f),
                    new PointF(x + w * .45f, y + h * .66f),
                    new PointF(x + w * .74f, y + h * .34f)
                });
            } else {
                g.DrawLine(pen, x + w / 2, y + h * .26f, x + w / 2, y + h * .54f);
                g.DrawLine(pen, x + w / 2, y + h * .72f, x + w / 2, y + h * .73f);
            }
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    static extern bool DestroyIcon(IntPtr hIcon);

    public static Icon CreateTrayIcon(Color c, bool ok, out IntPtr rawHandle) {
        using (var bmp = new Bitmap(32, 32))
        using (var g = Graphics.FromImage(bmp)) {
            g.Clear(Color.Transparent);
            Shield(g, new RectangleF(3, 1, 26, 30), c, ok);
            rawHandle = bmp.GetHicon();
            return Icon.FromHandle(rawHandle);
        }
    }

    public static void FreeIconHandle(IntPtr rawHandle) {
        if (rawHandle != IntPtr.Zero) DestroyIcon(rawHandle);
    }
}

class DarkMenuColors : ProfessionalColorTable {
    public override Color ToolStripDropDownBackground { get { return T.Card; } }
    public override Color MenuBorder { get { return T.Line; } }
    public override Color MenuItemBorder { get { return T.Raised; } }
    public override Color MenuItemSelected { get { return T.Raised; } }
    public override Color MenuItemSelectedGradientBegin { get { return T.Raised; } }
    public override Color MenuItemSelectedGradientEnd { get { return T.Raised; } }
    public override Color ImageMarginGradientBegin { get { return T.Card; } }
    public override Color ImageMarginGradientMiddle { get { return T.Card; } }
    public override Color ImageMarginGradientEnd { get { return T.Card; } }
    public override Color SeparatorDark { get { return T.Line; } }
    public override Color SeparatorLight { get { return T.Line; } }
}

class DarkMenuRenderer : ToolStripProfessionalRenderer {
    public DarkMenuRenderer() : base(new DarkMenuColors()) { }
    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e) {
        e.TextColor = e.Item.Enabled ? T.Text : T.Muted;
        base.OnRenderItemText(e);
    }
}

static class DarkDialog {
    public static ContextMenuStrip NewMenu() {
        var m = new ContextMenuStrip();
        m.Renderer = new DarkMenuRenderer();
        m.BackColor = T.Card;
        m.ForeColor = T.Text;
        m.ShowImageMargin = false;
        m.Font = T.F(13);
        return m;
    }

    static Form BaseForm(string title, int width, int height) {
        var f = new Form();
        f.Text = title;
        f.BackColor = T.Bg;
        f.ForeColor = T.Text;
        f.Font = T.F(13);
        f.FormBorderStyle = FormBorderStyle.FixedDialog;
        f.MaximizeBox = false;
        f.MinimizeBox = false;
        f.ShowInTaskbar = false;
        f.StartPosition = FormStartPosition.CenterParent;
        f.ClientSize = new Size(T.P(width), T.P(height));
        f.HandleCreated += (s, e) => Win.DarkTitle(f.Handle);
        return f;
    }

    public static bool Ask(IWin32Window owner, string title, string message, string yesLabel = "Yes", string noLabel = "Cancel", bool danger = false) {
        using (var f = BaseForm(title, 500, 230)) {
            var lbl = new TextBox {
                Text = message.Replace("\r\n", "\n").Replace("\n", Environment.NewLine),
                ReadOnly = true,
                Multiline = true,
                BorderStyle = BorderStyle.None,
                BackColor = T.Bg,
                ForeColor = T.Text,
                Font = T.F(13),
                ScrollBars = ScrollBars.Vertical,
                TabStop = false
            };
            lbl.SetBounds(T.P(22), T.P(18), T.P(456), T.P(144));

            var bar = new Panel { Dock = DockStyle.Bottom, Height = T.P(58), BackColor = T.Side };
            var btnNo = new Btn(noLabel, () => { f.DialogResult = DialogResult.No; f.Close(); });
            var btnYes = new Btn(yesLabel, () => { f.DialogResult = DialogResult.Yes; f.Close(); }, danger ? T.Bad : T.Good);
            btnYes.Location = new Point(T.P(478) - btnYes.Width, T.P(12));
            btnNo.Location = new Point(btnYes.Left - btnNo.Width - T.P(8), T.P(12));
            bar.Controls.Add(btnNo);
            bar.Controls.Add(btnYes);

            f.Controls.Add(lbl);
            f.Controls.Add(bar);
            f.CancelButton = btnNo;
            f.StartPosition = owner == null ? FormStartPosition.CenterScreen : FormStartPosition.CenterParent;
            return (owner == null ? f.ShowDialog() : f.ShowDialog(owner)) == DialogResult.Yes;
        }
    }

    // Not modal, so it also works while another window is open. Closing the window closes the program: the safe choice.
    public static void AskIntruder(AskRequest r, Action<AskAnswer> answer) {
        if (r.Done) return;
        var f = BaseForm("DecoyGuard paused a program", 560, 330);
        string name = Path.GetFileName(r.Program), file = Path.GetFileName(r.File);
        var lbl = new TextBox {
            Text = string.Join(Environment.NewLine, new[] {
                name + " opened '" + file + "'. It is paused and can do nothing until you choose.", "",
                r.Changed ? "WARNING: you trusted this app before, but its file has changed since. Allow it only if you just updated it."
                    : "It has a valid signature, so this may be normal: a search, a backup, or a browser importing passwords. If you do not know the signer below, or did not start anything like that, close it.", "",
                "Signed by: " + (r.Publisher == "" ? "nobody" : r.Publisher),
                "Program: " + r.Program,
                "File: " + r.File,
                "Started by: " + (r.ParentPath == "" ? "unknown" : r.ParentPath),
                "Command: " + r.CommandLine, "",
                "Without an answer within 2 minutes it is closed. 'Always allow' also lets it open your saved browser passwords."
            }),
            ReadOnly = true, Multiline = true, BorderStyle = BorderStyle.None, BackColor = T.Bg, ForeColor = T.Text, Font = T.F(13), ScrollBars = ScrollBars.Vertical
        };
        lbl.SetBounds(T.P(22), T.P(18), T.P(516), T.P(244));
        lbl.Select(0, 0);
        var bar = new Panel { Dock = DockStyle.Bottom, Height = T.P(58), BackColor = T.Side };
        bool picked = false;
        Action<AskAnswer> pick = a => { if (picked) return; picked = true; answer(a); f.Close(); };
        var close = new Btn("Close it", () => pick(AskAnswer.Close), T.Good);
        var once = new Btn("Allow this time", () => pick(AskAnswer.AllowOnce));
        var always = new Btn("Always allow", () => pick(AskAnswer.AlwaysAllow), T.Bad);
        close.Location = new Point(T.P(538) - close.Width, T.P(12));
        once.Location = new Point(close.Left - once.Width - T.P(8), T.P(12));
        always.Location = new Point(once.Left - always.Width - T.P(8), T.P(12));
        bar.Controls.AddRange(new Control[] { close, once, always });
        f.Controls.Add(lbl); // first, so that a key pressed by accident does not press a button
        f.Controls.Add(bar);
        f.StartPosition = FormStartPosition.CenterScreen;
        f.TopMost = true;
        f.ShowInTaskbar = true;
        f.FormClosed += (s, e) => { pick(AskAnswer.Close); f.Dispose(); };
        r.Finished += () => { try { if (f.IsHandleCreated && !f.IsDisposed) f.BeginInvoke(new Action(f.Close)); } catch (InvalidOperationException) { } };
        f.Show();
        if (r.Done) f.Close();
    }

    public static void ShowInfo(IWin32Window owner, string title, string message) {
        using (var f = BaseForm(title, 500, 210)) {
            var lbl = new TextBox {
                Text = message.Replace("\r\n", "\n").Replace("\n", Environment.NewLine),
                ReadOnly = true,
                Multiline = true,
                BorderStyle = BorderStyle.None,
                BackColor = T.Bg,
                ForeColor = T.Text,
                Font = T.F(13),
                ScrollBars = ScrollBars.Vertical,
                TabStop = false
            };
            lbl.SetBounds(T.P(22), T.P(18), T.P(456), T.P(124));

            var bar = new Panel { Dock = DockStyle.Bottom, Height = T.P(58), BackColor = T.Side };
            var btnOk = new Btn("OK", () => f.Close(), T.Good);
            btnOk.Location = new Point(T.P(478) - btnOk.Width, T.P(12));
            bar.Controls.Add(btnOk);

            f.Controls.Add(lbl);
            f.Controls.Add(bar);
            f.AcceptButton = btnOk;
            f.CancelButton = btnOk;
            f.StartPosition = owner == null ? FormStartPosition.CenterScreen : FormStartPosition.CenterParent;
            if (owner == null) f.ShowDialog(); else f.ShowDialog(owner);
        }
    }

    public static void ShowDetails(IWin32Window owner, string title, string body, string sha256 = "", Action onQuarantine = null) {
        using (var f = BaseForm(title, 640, 420)) {
            f.FormBorderStyle = FormBorderStyle.Sizable;
            f.MinimumSize = new Size(T.P(500), T.P(300));
            var txt = new TextBox {
                Text = body,
                ReadOnly = true,
                Multiline = true,
                BorderStyle = BorderStyle.None,
                BackColor = T.Card,
                ForeColor = T.Text,
                Font = T.Mono(12),
                ScrollBars = ScrollBars.Both,
                WordWrap = true,
                Dock = DockStyle.Fill
            };
            var pad = new Panel { Dock = DockStyle.Fill, Padding = new Padding(T.P(16)), BackColor = T.Bg };
            var card = new Panel { Dock = DockStyle.Fill, Padding = new Padding(T.P(12)), BackColor = T.Card };
            card.Controls.Add(txt);
            pad.Controls.Add(card);

            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = T.P(54), BackColor = T.Side, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(T.P(12), T.P(10), T.P(12), 0) };
            bar.Controls.Add(new Btn("Close", () => f.Close(), T.Good));
            bar.Controls.Add(new Btn("Copy all", () => { try { Clipboard.SetText(body); } catch { } }));
            if (onQuarantine != null) {
                bar.Controls.Add(new Btn("Quarantine file", () => { f.Close(); onQuarantine(); }, T.Bad));
            }
            if (!string.IsNullOrEmpty(sha256)) {
                bar.Controls.Add(new Btn("VirusTotal", () => Win.OpenUrlSafe("https://www.virustotal.com/gui/file/" + sha256)));
                bar.Controls.Add(new Btn("Copy SHA-256", () => { try { Clipboard.SetText(sha256); } catch { } }));
            }

            f.Controls.Add(pad);
            f.Controls.Add(bar);
            f.ShowDialog(owner);
        }
    }

    public static bool PromptSecret(IWin32Window owner, string title, string message, string currentVal, string helpUrl, string helpLabel, out string result) {
        result = currentVal ?? "";
        using (var f = BaseForm(title, 540, 260)) {
            var lbl = T.Lbl(message, 13, T.Muted);
            lbl.SetBounds(T.P(22), T.P(16), T.P(496), T.P(58));

            var txt = new TextBox {
                Text = currentVal ?? "",
                UseSystemPasswordChar = true,
                BackColor = T.Card,
                ForeColor = T.Text,
                BorderStyle = BorderStyle.FixedSingle,
                Font = T.Mono(13)
            };
            txt.SetBounds(T.P(22), T.P(84), T.P(496), T.P(28));

            var chkShow = new CheckBox {
                Text = "Show key",
                ForeColor = T.Muted,
                BackColor = T.Bg,
                Font = T.F(12),
                AutoSize = true
            };
            chkShow.Location = new Point(T.P(22), T.P(122));
            chkShow.CheckedChanged += (s, e) => { txt.UseSystemPasswordChar = !chkShow.Checked; };

            var btnHelp = new Btn(helpLabel, () => { try { Win.OpenUrlSafe(helpUrl); } catch { } });
            btnHelp.Location = new Point(T.P(518) - btnHelp.Width, T.P(118));

            var bar = new Panel { Dock = DockStyle.Bottom, Height = T.P(58), BackColor = T.Side };
            bool saved = false;
            string captured = currentVal ?? "";
            var btnSave = new Btn("Save", () => { captured = txt.Text.Trim(); saved = true; f.Close(); }, T.Good);
            var btnCancel = new Btn("Cancel", () => f.Close());
            var btnClear = new Btn("Clear key", () => { captured = ""; saved = true; f.Close(); }, T.Bad);
            btnSave.Location = new Point(T.P(518) - btnSave.Width, T.P(12));
            btnCancel.Location = new Point(btnSave.Left - btnCancel.Width - T.P(8), T.P(12));
            btnClear.Location = new Point(T.P(22), T.P(12));
            bar.Controls.Add(btnClear);
            bar.Controls.Add(btnCancel);
            bar.Controls.Add(btnSave);

            f.Controls.Add(lbl);
            f.Controls.Add(txt);
            f.Controls.Add(chkShow);
            f.Controls.Add(btnHelp);
            f.Controls.Add(bar);
            f.AcceptButton = btnSave;
            f.CancelButton = btnCancel;
            f.ShowDialog(owner);
            result = captured;
            return saved;
        }
    }

    public static void ShowLogViewer(IWin32Window owner, string logPath) {
        string text = "Log file does not exist yet.";
        try {
            if (File.Exists(logPath)) {
                var lines = File.ReadAllLines(logPath);
                if (lines.Length > 1000) lines = lines.Skip(lines.Length - 1000).ToArray();
                text = string.Join(Environment.NewLine, lines);
            }
        } catch (Exception x) {
            text = "Could not read log file: " + x.Message;
        }
        ShowDetails(owner, "DecoyGuard Activity Log (" + Path.GetFileName(logPath) + ")", text);
    }
}

class Btn : Button {
    public Btn(string text, Action click, Color? back = null) {
        Text = text;
        Font = T.F(13);
        ForeColor = back.HasValue ? T.Side : T.Text;
        BackColor = back ?? T.Raised;
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        UseMnemonic = false;
        Height = T.P(34);
        Width = TextRenderer.MeasureText(text, Font).Width + T.P(26);
        Margin = new Padding(0, 0, T.P(8), T.P(6));
        Cursor = Cursors.Hand;
        if (click != null) Click += (s, e) => click();
    }
    protected override void OnPaint(PaintEventArgs e) {
        base.OnPaint(e);
        if (Focused) using (var p = new Pen(T.Text)) e.Graphics.DrawRectangle(p, 1, 1, Width - 3, Height - 3);
    }
}

class Toggle : CheckBox {
    public Action<bool> Flipped;
    public Toggle(string name) {
        AccessibleName = name;
        AutoCheck = false;
        Size = new Size(T.P(46), T.P(24));
        Cursor = Cursors.Hand;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
    }
    protected override void OnClick(EventArgs e) { base.OnClick(e); if (Flipped != null) Flipped(!Checked); }
    protected override void OnPaint(PaintEventArgs e) {
        var g = e.Graphics;
        g.Clear(T.Card);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        float h = Height - 3, w = Width - 3;
        using (var p = new GraphicsPath())
        using (var b = new SolidBrush(!Enabled ? T.Line : Checked ? T.Good : T.Raised))
        using (var k = new SolidBrush(Checked ? T.Side : T.Muted)) {
            p.AddArc(1, 1, h, h, 90, 180);
            p.AddArc(1 + w - h, 1, h, h, 270, 180);
            p.CloseFigure();
            g.FillPath(b, p);
            if (Focused) using (var pen = new Pen(T.Text, T.S * 1.4f)) g.DrawPath(pen, p);
            float d = h - T.P(6);
            g.FillEllipse(k, Checked ? 1 + w - d - T.P(3) : 1 + T.P(3), 1 + T.P(3), d, d);
        }
    }
}

class Grid : DataGridView {
    public Grid(params object[] cols) {
        Dock = DockStyle.Fill;
        ReadOnly = true;
        AllowUserToAddRows = AllowUserToDeleteRows = AllowUserToResizeRows = false;
        RowHeadersVisible = false;
        MultiSelect = false;
        SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        BackgroundColor = T.Card;
        BorderStyle = BorderStyle.None;
        GridColor = T.Line;
        CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        EnableHeadersVisualStyles = false;
        ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
        ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        ColumnHeadersHeight = T.P(34);
        ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle {
            BackColor = T.Card, ForeColor = T.Muted, SelectionBackColor = T.Card, SelectionForeColor = T.Muted,
            Font = T.F(12, true), Padding = new Padding(T.P(6), 0, 0, 0)
        };
        DefaultCellStyle = new DataGridViewCellStyle {
            BackColor = T.Card, ForeColor = T.Text, SelectionBackColor = T.Raised, SelectionForeColor = T.Text,
            Font = T.F(13), Padding = new Padding(T.P(6), 0, 0, 0)
        };
        RowTemplate.Height = T.P(32);
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        DoubleBuffered = true;
        ScrollBars = ScrollBars.Vertical;
        for (int i = 0; i < cols.Length; i += 2) {
            Columns.Add(new DataGridViewTextBoxColumn {
                HeaderText = (string)cols[i],
                FillWeight = (int)cols[i + 1],
                SortMode = DataGridViewColumnSortMode.Automatic
            });
        }
        MouseDown += (s, e) => {
            if (e.Button == MouseButtons.Right) {
                var hit = HitTest(e.X, e.Y);
                if (hit.RowIndex >= 0 && hit.RowIndex < Rows.Count) {
                    ClearSelection();
                    Rows[hit.RowIndex].Selected = true;
                }
            }
        };
    }

    protected override void OnHandleCreated(EventArgs e) {
        base.OnHandleCreated(e);
        foreach (Control c in Controls) {
            var x = c;
            if (x.IsHandleCreated) Win.DarkScroll(x.Handle);
            else x.HandleCreated += (s, a) => Win.DarkScroll(x.Handle);
        }
    }

    public object Picked { get { return SelectedRows.Count > 0 ? SelectedRows[0].Tag : null; } }

    public void Fill<R>(IEnumerable<R> items, Func<R, string[]> cells, Func<R, string> key, Func<R, Color> color) {
        string sel = Picked is R ? key((R)Picked) : null;
        int top = FirstDisplayedScrollingRowIndex;
        int sortCol = SortedColumn != null ? SortedColumn.Index : -1;
        SortOrder sortDir = SortOrder;

        SuspendLayout();
        Rows.Clear();
        foreach (R i in items) {
            int n = Rows.Add(cells(i).Cast<object>().ToArray());
            Rows[n].Tag = i;
            Color c = color(i);
            Rows[n].DefaultCellStyle.ForeColor = c;
            Rows[n].DefaultCellStyle.SelectionForeColor = c;
            foreach (DataGridViewCell cell in Rows[n].Cells) cell.ToolTipText = Convert.ToString(cell.Value);
        }

        if (sortCol >= 0 && sortCol < Columns.Count && sortDir != SortOrder.None) {
            Sort(Columns[sortCol], sortDir == SortOrder.Descending ? ListSortDirection.Descending : ListSortDirection.Ascending);
        }

        ClearSelection();
        if (sel != null) {
            foreach (DataGridViewRow r in Rows) {
                if (r.Tag is R && key((R)r.Tag) == sel) { r.Selected = true; break; }
            }
        }
        if (top > 0 && top < Rows.Count) FirstDisplayedScrollingRowIndex = top;
        ResumeLayout();
    }
}

class SwitchRow : Panel {
    public readonly Toggle Sw;
    readonly Label title, desc;
    public SwitchRow(string t, string d, Action<bool> flip) {
        Height = T.P(62);
        Dock = DockStyle.Top;
        BackColor = T.Card;
        title = T.Lbl(t, 14, T.Text, true);
        desc = T.Lbl(d, 13, T.Muted);
        Sw = new Toggle(t) { Flipped = flip };
        Controls.AddRange(new Control[] { title, desc, Sw });
    }
    public string Desc { set { if (desc.Text != value) desc.Text = value; } }
    protected override void OnLayout(LayoutEventArgs e) {
        base.OnLayout(e);
        if (Sw == null) return;
        int w = Width - T.P(100);
        title.SetBounds(T.P(16), T.P(10), w, T.P(21));
        desc.SetBounds(T.P(16), T.P(31), w, T.P(21));
        Sw.Location = new Point(Width - Sw.Width - T.P(16), (Height - Sw.Height) / 2);
    }
    protected override void OnPaint(PaintEventArgs e) {
        using (var p = new Pen(T.Line)) e.Graphics.DrawLine(p, T.P(16), Height - 1, Width - T.P(16), Height - 1);
    }
}

class Tile : Panel {
    public string Title = "", Value = "";
    public Color Dot = T.Muted;
    public Tile() { BackColor = T.Card; DoubleBuffered = true; ResizeRedraw = true; Dock = DockStyle.Fill; }
    public void Set(string v, Color c) {
        if (v == Value && c == Dot) return;
        Value = v; Dot = c; AccessibleName = Title + ": " + v; Invalidate();
    }
    protected override void OnPaint(PaintEventArgs e) {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var b = new SolidBrush(Dot)) g.FillEllipse(b, T.P(16), T.P(19), T.P(9), T.P(9));
        TextRenderer.DrawText(g, Title, T.F(13), new Point(T.P(30), T.P(14)), T.Muted);
        TextRenderer.DrawText(g, Value, T.F(15, true), new Rectangle(T.P(13), T.P(38), Width - T.P(20), T.P(24)), T.Text, TextFormatFlags.EndEllipsis | TextFormatFlags.Left);
    }
}

class SearchBox : TextBox {
    public SearchBox(int width) {
        Width = T.P(width);
        Height = T.P(30);
        BackColor = T.Card;
        ForeColor = T.Text;
        BorderStyle = BorderStyle.FixedSingle;
        Font = T.F(13);
        Margin = new Padding(0, T.P(3), T.P(8), T.P(6));
    }
}

class Main : Form {
    readonly Engine en;
    readonly bool startHidden;
    bool exiting, shownOnce, toldTray, logDirty;
    readonly Panel body = new Panel { Dock = DockStyle.Fill };
    readonly Label foot;
    readonly Dictionary<string, Panel> pages = new Dictionary<string, Panel>();
    readonly Dictionary<string, Button> nav = new Dictionary<string, Button>();
    readonly NotifyIcon tray = new NotifyIcon();
    IntPtr trayIconHandle = IntPtr.Zero;
    readonly System.Windows.Forms.Timer netTimer = new System.Windows.Forms.Timer { Interval = 4000 };
    readonly System.Windows.Forms.Timer logFlushTimer = new System.Windows.Forms.Timer { Interval = 250 };
    string page = "";

    // Home
    Panel banner, updateBar;
    Label bTitle, bSub, updTitle;
    Btn bFix, bCut, bUpdateNow, bUpdateNotes, sideUpdateBtn;
    Tile tAv, tFw, tPorts;
    SwitchRow sGuard, sStop, sKeep, sIn, sAuto, sUpdates, sThreatWatch;
    Color shield = T.Muted;
    bool shieldOk, updating;

    // Decoys & Rules
    string rulesTab = "decoys";
    Btn segDecoy, segBrowser, segTrust, segBlocked, segVault;
    Label rulesNote;
    Grid gRules;
    FlowLayoutPanel rulesActions;
    Btn bRuleAdd, bRuleRemove, bRuleRepair, bRuleOpen;

    // Network
    class NetItem { public NetRow R; public SigInfo Sig; public string Check; public bool Odd; public string Domain = ""; public DateTime LastSeen; }
    List<NetItem> netCache = new List<NetItem>();
    Grid gNet;
    Btn segNet, segPort, segHist, btnClearHist;
    SearchBox netSearch;
    string netMode = "conn";
    bool netBusy;
    Label netNote;

    // Security Audit (on-demand — zero background cost)
    string auditTab = "ext";
    Btn segExt, segExcl, segHosts, segThreats, bAuditAction, bAuditTrust, bAuditStop, bAuditBlock, bAuditOpen, bAuditRefresh;
    Label auditNote;
    Grid gAudit;
    ToolStripMenuItem trayCutItem;

    // Startup
    class StartRow { public StartupItem I; public SigInfo Sig; public string Check; public bool Odd; public string StatusText; }
    List<StartRow> startCache = new List<StartRow>();
    Grid gStart;
    SearchBox startSearch;
    ComboBox startFilter;
    Btn bStartToggle, bStartStop, bStartRun;

    // Scan
    Grid gThreat;
    Label scanNote;
    TextBox scanOutput;
    Btn btnCancelScan, btnVtKey;
    bool scanning;
    CancellationTokenSource scanCts;

    // Activity
    Grid gLog;
    SearchBox logSearch;
    ComboBox logFilter;
    readonly List<LogRow> log = new List<LogRow>();

    public Main(Engine e, bool hidden) {
        en = e;
        startHidden = hidden;
        Text = "DecoyGuard";
        BackColor = T.Bg;
        ForeColor = T.Text;
        Font = T.F(13);
        AutoScaleMode = AutoScaleMode.None;
        ClientSize = new Size(T.P(1120), T.P(720));
        MinimumSize = new Size(T.P(960), T.P(660));
        StartPosition = FormStartPosition.CenterScreen;
        try { Icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location); } catch { }

        foot = T.Lbl("", 13, T.Muted);
        foot.Dock = DockStyle.Bottom;
        foot.Height = T.P(34);
        foot.TextAlign = ContentAlignment.MiddleLeft;
        foot.Padding = new Padding(T.P(24), 0, 0, 0);

        var side = new Panel { Dock = DockStyle.Left, Width = T.P(198), BackColor = T.Side };
        Controls.Add(body);
        Controls.Add(foot);
        Controls.Add(side);

        pages["Home"] = BuildHome();
        pages["Decoys & Rules"] = BuildRules();
        pages["Network"] = BuildNetwork();
        pages["CPU and GPU"] = BuildUse();
        pages["Startup apps"] = BuildStartup();
        pages["Security Audit"] = BuildAudit();
        pages["Scan"] = BuildScan();
        pages["Activity"] = BuildActivity();

        foreach (string k in pages.Keys.Reverse()) {
            string name = k;
            var b = new Button {
                Text = name,
                Dock = DockStyle.Top,
                Height = T.P(44),
                FlatStyle = FlatStyle.Flat,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = T.F(14),
                Padding = new Padding(T.P(18), 0, 0, 0),
                Cursor = Cursors.Hand
            };
            b.FlatAppearance.BorderSize = 0;
            b.Click += (s, a) => Go(name);
            nav[name] = b;
            side.Controls.Add(b);
        }

        var brand = new Panel { Dock = DockStyle.Top, Height = T.P(74) };
        brand.Paint += (s, a) => {
            T.Shield(a.Graphics, new RectangleF(T.P(20), T.P(23), T.P(22), T.P(26)), T.Good, true);
            TextRenderer.DrawText(a.Graphics, "DecoyGuard", T.F(16, true), new Point(T.P(48), T.P(25)), T.Text);
        };
        side.Controls.Add(brand);

        var ver = T.Lbl("Version " + Assembly.GetExecutingAssembly().GetName().Version.ToString(2) + " (Local)", 12, T.Muted);
        ver.Dock = DockStyle.Bottom;
        ver.Height = T.P(30);
        ver.Padding = new Padding(T.P(20), 0, 0, 0);

        var updWrap = new Panel { Dock = DockStyle.Bottom, Height = T.P(42), Padding = new Padding(T.P(14), T.P(4), T.P(14), T.P(4)) };
        sideUpdateBtn = new Btn("Check updates", CheckUpdatesClick);
        sideUpdateBtn.Dock = DockStyle.Fill;
        sideUpdateBtn.Margin = Padding.Empty;
        updWrap.Controls.Add(sideUpdateBtn);

        side.Controls.Add(ver);
        side.Controls.Add(updWrap);

        foreach (Panel p in pages.Values) { p.Visible = false; body.Controls.Add(p); }

        tray.Text = "DecoyGuard - starting...";
        tray.Visible = true;
        tray.DoubleClick += (s, a) => Reveal();
        tray.ContextMenuStrip = DarkDialog.NewMenu();
        tray.ContextMenuStrip.Items.Add("Open DecoyGuard", null, (s, a) => Reveal());
        tray.ContextMenuStrip.Items.Add("Check for updates", null, (s, a) => { Reveal(); CheckUpdatesClick(); });
        tray.ContextMenuStrip.Items.Add("Run safe test", null, (s, a) => Work("Starting self-test...", en.Test));
        trayCutItem = new ToolStripMenuItem("Cut internet", null, (s, a) => CutOrReconnect());
        tray.ContextMenuStrip.Items.Add(trayCutItem);
        tray.ContextMenuStrip.Items.Add(new ToolStripSeparator());
        tray.ContextMenuStrip.Items.Add("Exit", null, (s, a) => ExitApp());
        UpdateTrayIcon(T.Muted, true, "DecoyGuard - checking...");

        netTimer.Tick += (s, a) => { if (Visible && page == "Network") LoadNet(); if (Visible && page == "CPU and GPU") LoadUse(); };
        netTimer.Start();

        logFlushTimer.Tick += (s, a) => {
            if (logDirty) {
                logDirty = false;
                if (page == "Activity") FillLog();
            }
        };
        logFlushTimer.Start();

        var h = Handle; // ensure handle exists while hidden in tray
        en.Logged += r => Post(() => OnLog(r));
        en.Asking += r => Post(() => DarkDialog.AskIntruder(r, a => Task.Run(() => en.Answer(r, a))));
        en.Changed += () => Post(ShowState);

        ReadOldLog();
        Win.CleanupOldUpdateFiles(en.StateDir, null);
        Go("Home");
        ShowState();
        en.Start();
    }

    void UpdateTrayIcon(Color c, bool ok, string tip) {
        IntPtr old = trayIconHandle;
        IntPtr next;
        Icon ic = T.CreateTrayIcon(c, ok, out next);
        tray.Icon = ic;
        trayIconHandle = next;
        if (old != IntPtr.Zero) T.FreeIconHandle(old);
        string safe = (tip ?? "DecoyGuard");
        if (safe.Length > 63) safe = safe.Substring(0, 63);
        tray.Text = safe;
    }

    void Post(Action a) {
        try {
            if (!IsDisposed && IsHandleCreated) BeginInvoke(a);
        } catch (InvalidOperationException) { }
    }

    protected override void OnHandleCreated(EventArgs e) { base.OnHandleCreated(e); Win.DarkTitle(Handle); }
    protected override void SetVisibleCore(bool v) { if (startHidden && !shownOnce) { shownOnce = true; v = false; } base.SetVisibleCore(v); }
    public void Reveal() { shownOnce = true; Show(); if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal; Activate(); }

    void ExitApp() {
        if (Ask("Exit DecoyGuard?\n\nWhile closed, decoy and browser files are not actively monitored and nothing will automatically restore Defender or Firewall.")) {
            exiting = true;
            Close();
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e) {
        if (!exiting && e.CloseReason == CloseReason.UserClosing) {
            e.Cancel = true;
            Hide();
            if (!toldTray) {
                toldTray = true;
                tray.ShowBalloonTip(4500, "DecoyGuard is still running", "Find it next to the clock. Right-click it to exit.", ToolTipIcon.Info);
            }
            return;
        }
        if (scanCts != null) scanCts.Cancel();
        netTimer.Stop();
        logFlushTimer.Stop();
        en.Stop();
        tray.Visible = false;
        tray.Dispose();
        if (trayIconHandle != IntPtr.Zero) { T.FreeIconHandle(trayIconHandle); trayIconHandle = IntPtr.Zero; }
        base.OnFormClosing(e);
    }

    // ---- Helpers ----
    bool Ask(string t, string yes = "Yes", string no = "Cancel", bool danger = false) {
        return DarkDialog.Ask(this, "DecoyGuard", t, yes, no, danger);
    }
    void Say(string t, Color c) { foot.Text = t; foot.ForeColor = c; }
    void Work(string doing, Action a, Action after = null) {
        Say(doing, T.Muted);
        Task.Run(() => {
            Exception err = null;
            try { a(); } catch (Exception x) { err = x.InnerException ?? x; }
            Post(() => {
                if (err != null) { Say(err.Message, T.Bad); en.Log("Error", "", err.Message); }
                else if (foot.Text == doing) Say("", T.Muted);
                if (after != null) after();
                ShowState();
            });
        });
    }

    Panel Page(string title, string sub) {
        var p = new Panel { Dock = DockStyle.Fill, Padding = new Padding(T.P(24), T.P(20), T.P(24), 0) };
        var s = T.Lbl(sub, 13, T.Muted); s.Dock = DockStyle.Top; s.Height = T.P(28);
        var t = T.Lbl(title, 21, T.Text, true); t.Dock = DockStyle.Top; t.Height = T.P(34);
        p.Controls.Add(s); p.Controls.Add(t);
        return p;
    }

    static void Stack(Panel p, params Control[] below) {
        foreach (Control c in below) { p.Controls.Add(c); p.Controls.SetChildIndex(c, 0); }
    }

    static FlowLayoutPanel Bar(params Control[] c) {
        var f = new FlowLayoutPanel { Dock = DockStyle.Top, Height = T.P(46), Padding = new Padding(0, T.P(4), 0, 0), WrapContents = true };
        f.Controls.AddRange(c);
        return f;
    }

    void Go(string name) {
        page = name;
        foreach (string k in pages.Keys) {
            bool on = k == name;
            pages[k].Visible = on;
            nav[k].BackColor = on ? T.Card : T.Side;
            nav[k].ForeColor = on ? T.Text : T.Muted;
            nav[k].FlatAppearance.MouseOverBackColor = T.Card;
        }
        Say("", T.Muted);
        if (name == "Decoys & Rules") LoadRules();
        if (name == "Network") LoadNet();
        if (name == "CPU and GPU") LoadUse();
        if (name == "Startup apps") LoadStartup();
        if (name == "Security Audit") LoadAudit();
        if (name == "Scan") LoadThreats();
        if (name == "Activity") FillLog();
    }

    void ShowFile(string path) {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) Say("File path is unavailable or no longer exists.", T.Warn);
        else {
            try { Win.OpenExplorerSelect(path); }
            catch (Exception x) { Say(x.Message, T.Bad); }
        }
    }

    void CopySha256(string path) {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) { Say("File not found.", T.Warn); return; }
        Work("Computing SHA-256...", () => {
            string hash = Win.Sha256(path);
            if (string.IsNullOrEmpty(hash)) throw new Exception("Could not read file to compute hash.");
            Post(() => {
                try { Clipboard.SetText(hash); Say("SHA-256 copied: " + hash.Substring(0, 16) + "...", T.Good); }
                catch (Exception x) { Say("Clipboard error: " + x.Message, T.Bad); }
            });
        });
    }

    void OpenVirusTotal(string path) {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) { Say("File not found.", T.Warn); return; }
        Work("Computing SHA-256...", () => {
            string hash = Win.Sha256(path);
            if (string.IsNullOrEmpty(hash)) throw new Exception("Could not read file to compute hash.");
            Win.OpenUrlSafe("https://www.virustotal.com/gui/file/" + hash);
        });
    }

    // ---- Home ----
    Panel BuildHome() {
        var p = new Panel { Dock = DockStyle.Fill, Padding = new Padding(T.P(24), T.P(24), T.P(24), 0), AutoScroll = true };
        banner = new Panel { Dock = DockStyle.Top, Height = T.P(108), BackColor = T.Card };
        bTitle = T.Lbl("Checking this PC...", 21, T.Text, true);
        bSub = T.Lbl("", 13, T.Muted);
        bFix = new Btn("Turn on protection", TurnOnRecommended, T.Good);
        bCut = new Btn("Cut internet", CutOrReconnect);
        banner.Controls.AddRange(new Control[] { bTitle, bSub, bFix, bCut });
        banner.Paint += (s, e) => T.Shield(e.Graphics, new RectangleF(T.P(22), T.P(24), T.P(50), T.P(60)), shield, shieldOk);
        banner.Layout += (s, e) => LayoutBanner();

        tAv = new Tile { Title = "Antivirus" };
        tFw = new Tile { Title = "Firewall" };
        tPorts = new Tile { Title = "Open to the network" };
        var tiles = new TableLayoutPanel { Dock = DockStyle.Top, Height = T.P(98), ColumnCount = 3, RowCount = 1 };
        int i = 0;
        foreach (Tile t in new[] { tAv, tFw, tPorts }) {
            tiles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.33f));
            t.Margin = new Padding(i == 0 ? 0 : T.P(6), T.P(12), i == 2 ? 0 : T.P(6), 0);
            tiles.Controls.Add(t, i++, 0);
        }

        sGuard = new SwitchRow("Decoy guard", "", on => {
            if (on || Ask("Turn off Decoy guard?\n\nAudit rules will be removed from decoy and browser files, and Windows file auditing will be restored."))
                Work(on ? "Setting up decoys and auditing..." : "Removing audit rules...", () => en.SetGuard(on));
        });
        sStop = new SwitchRow("Stop intruders", "", on => {
            if (!on) { if (Ask("Switch to alert only?")) en.SetStopMode(false); }
            else if (Ask("Unknown apps that open your decoy files or browser passwords will be closed, blocked from the internet, and quarantined. Signed apps are paused while DecoyGuard asks you.\n\nDecoyGuard reacts right after an app touches a watched file — it stops intruders fast, though a very quick app could grab a little data first.\n\nUse Alert Only for a day or two first so you can trust your backup or sync apps.", "Enable", "Cancel", true))
                en.SetStopMode(true);
            ShowState();
        });
        sKeep = new SwitchRow("Keep protection on", "If something switches off Windows Firewall or Defender, switch it back on (respects Tamper Protection)", on => {
            if (on || Ask("Stop keeping Firewall and Defender on?")) { en.SetKeepOn(on); ShowState(); }
        });
        sIn = new SwitchRow("Block all incoming connections", "Blocks unsolicited inbound traffic (stops file sharing, casting, RDP, and local servers on this PC)", on => {
            if (on || Ask("Allow incoming connections again?")) Work("Changing firewall...", () => en.SetBlockInbound(on));
        });
        sAuto = new SwitchRow("Start with Windows", "Runs quietly in the notification area when you sign in", on => {
            if (on || Ask("Stop starting with Windows?\n\nDecoyGuard will not run until you launch it manually.")) Work("Changing startup...", () => en.SetAutoStart(on));
        });
        sUpdates = new SwitchRow("Check for updates on GitHub", "Checks GitHub for new versions. Only releases signed with your release key install automatically", on => {
            en.SetAutoCheckUpdates(on);
            ShowState();
        });
        sThreatWatch = new SwitchRow("Miner & hacker watch", "Alerts on CPU/GPU miners, remote-control apps, RDP turning on, and hidden attack scripts", on => {
            en.SetThreatWatch(on);
            ShowState();
        });

        updateBar = new Panel { Dock = DockStyle.Top, Height = T.P(52), BackColor = Color.FromArgb(0x1B, 0x2E, 0x27), Visible = false };
        updTitle = T.Lbl("Update available", 14, T.Good, true);
        bUpdateNow = new Btn("Update now", StartUpdate, T.Good);
        bUpdateNotes = new Btn("Release notes", ShowUpdateNotes);
        updateBar.Controls.AddRange(new Control[] { updTitle, bUpdateNow, bUpdateNotes });
        updateBar.Layout += (s, e) => LayoutUpdateBar();

        Stack(p, banner, new Panel { Dock = DockStyle.Top, Height = T.P(8) }, updateBar, tiles, new Panel { Dock = DockStyle.Top, Height = T.P(12) }, sGuard, sStop, sKeep, sIn, sThreatWatch, sAuto, sUpdates);
        return p;
    }

    void LayoutUpdateBar() {
        if (bUpdateNow == null || bUpdateNotes == null || updTitle == null) return;
        int right = updateBar.Width - T.P(16);
        bUpdateNow.Location = new Point(right - bUpdateNow.Width, (updateBar.Height - bUpdateNow.Height) / 2);
        bUpdateNotes.Location = new Point(bUpdateNow.Left - bUpdateNotes.Width - T.P(8), (updateBar.Height - bUpdateNotes.Height) / 2);
        updTitle.SetBounds(T.P(16), T.P(15), Math.Max(80, bUpdateNotes.Left - T.P(26)), T.P(24));
    }

    void CheckUpdatesClick() {
        if (en.AvailableUpdate != null && en.AvailableUpdate.IsNewer) {
            StartUpdate();
            return;
        }
        Work("Checking GitHub for updates...", () => {
            ReleaseInfo rel = en.CheckForUpdates(true);
            Post(() => {
                if (rel != null && rel.IsNewer) {
                    Say("Update available: DecoyGuard " + rel.Tag, T.Good);
                    if (Ask("DecoyGuard " + rel.Tag + " is available on GitHub (current v" + Win.VersionOf(Win.Me) + ").\n\nDownload and install it now?", "Update now", "Later")) {
                        StartUpdate();
                    }
                } else {
                    Say("You are running the latest version (v" + Win.VersionOf(Win.Me) + ").", T.Good);
                }
            });
        });
    }

    void ShowUpdateNotes() {
        ReleaseInfo rel = en.AvailableUpdate;
        if (rel == null) return;
        string body = "Version:   " + rel.Tag + " (current: v" + Win.VersionOf(Win.Me) + ")"
            + "\r\nRelease:   " + rel.HtmlUrl
            + "\r\nSHA-256:   " + (string.IsNullOrEmpty(rel.ExpectedSha256) ? "Not listed" : rel.ExpectedSha256)
            + "\r\n\r\n" + (rel.Notes ?? "");
        DarkDialog.ShowDetails(this, "DecoyGuard " + rel.Tag + " Release Notes", body, rel.ExpectedSha256);
    }

    void StartUpdate() {
        if (updating) return;
        ReleaseInfo rel = en.AvailableUpdate;
        if (rel == null || !rel.IsNewer) { CheckUpdatesClick(); return; }
        if (!Win.CanInstallUpdate(rel)) {
            if (Ask("DecoyGuard " + rel.Tag + " is available, but it does not have a verified release signature, so DecoyGuard won't auto-install it for safety.\n\nOpen the GitHub release page to download it yourself?", "Open page", "Cancel")) Win.OpenUrlSafe(Win.ReleasePage);
            return;
        }
        string hashNote = "The release signature and download checksum will be verified automatically.";
        if (!Ask("Update DecoyGuard from v" + Win.VersionOf(Win.Me) + " to " + rel.Tag + "?\n\n" + hashNote + "\n\nDecoyGuard will restart automatically once complete.", "Download & Update", "Cancel"))
            return;

        updating = true;
        bUpdateNow.Enabled = false;
        sideUpdateBtn.Enabled = false;
        Say("Downloading DecoyGuard " + rel.Tag + "...", T.Muted);

        Task.Run(() => {
            string oldPath = null;
            Exception err = null;
            try {
                oldPath = en.ApplyAvailableUpdate(pct => Post(() => Say("Downloading DecoyGuard " + rel.Tag + "... " + pct + "%", T.Muted)));
            } catch (Exception x) {
                err = x.InnerException ?? x;
            }
            Post(() => {
                updating = false;
                bUpdateNow.Enabled = true;
                sideUpdateBtn.Enabled = true;
                if (err != null) {
                    Say("Update failed: " + err.Message, T.Bad);
                    DarkDialog.ShowInfo(this, "DecoyGuard Update Failed", err.Message);
                    return;
                }
                try {
                    Process.Start(new ProcessStartInfo(Win.Me, "--after-update \"" + oldPath + "\"") { UseShellExecute = false });
                } catch (Exception x) {
                    DarkDialog.ShowInfo(this, "DecoyGuard Updated", "Update installed! Please reopen DecoyGuard manually.\n\n" + x.Message);
                }
                exiting = true;
                Close();
            });
        });
    }

    void LayoutBanner() {
        if (bCut == null) return;
        int right = banner.Width - T.P(16);
        bCut.Location = new Point(right - bCut.Width, T.P(37));
        int edge = bCut.Left;
        if (bFix.Visible) { bFix.Location = new Point(edge - bFix.Width - T.P(8), T.P(37)); edge = bFix.Left; }
        int x = T.P(92), w = Math.Max(100, edge - x - T.P(10));
        bTitle.SetBounds(x, T.P(24), w, T.P(32));
        bSub.SetBounds(x, T.P(56), w, T.P(36));
    }

    void TurnOnRecommended() {
        if (!Ask("This will:\n\n- Place 4 hidden decoy files in Documents, Desktop, Downloads, and Pictures\n- Watch Chromium (Chrome, Edge, Brave, Opera, Vivaldi) and Firefox credential files\n- Keep Windows Firewall and Defender enabled\n- Start DecoyGuard automatically at sign-in\n\nStarts in Alert Only mode until you enable Rapid Response.", "Turn on", "Cancel"))
            return;
        Work("Turning on protection...", () => {
            if (!en.KeepOn) en.SetKeepOn(true);
            if (!en.Watching) en.SetGuard(true);
            if (!en.AutoStart) en.SetAutoStart(true);
        });
    }

    void CutOrReconnect() {
        if (en.GetCutAdapters().Count > 0) Work("Reconnecting...", en.Reconnect);
        else if (Ask("Disconnect this PC from the network?\n\nDisables active network adapters (including Wi-Fi, Ethernet, and active VPNs). Click Reconnect to restore them.", "Cut internet", "Cancel", true))
            Work("Disconnecting...", en.Cut);
    }

    void ShowState() {
        DefenderInfo av = en.Av;
        var bad = new List<string>();
        bool cut = en.GetCutAdapters().Count > 0;

        if (en.Ready) {
            if (av.On) tAv.Set(av.SignatureAge > 3 ? "Defender on (" + av.SignatureAge + "d old)" : "Defender is on", av.SignatureAge > 3 ? T.Warn : T.Good);
            else if (!string.IsNullOrEmpty(av.OtherAv)) tAv.Set(av.OtherAv + " is on", T.Good);
            else if (av.Known) {
                tAv.Set(av.Tamper ? "Defender OFF (Tamper locked)" : "Defender is OFF", T.Bad);
                bad.Add(av.Tamper ? "Defender is off (Tamper Protection on)" : "Defender is off");
            } else {
                tAv.Set("Could not be checked", T.Warn);
                bad.Add("antivirus could not be checked");
            }

            tFw.Set(en.FirewallOn ? "Windows Firewall is on" : "Windows Firewall is OFF", en.FirewallOn ? T.Good : T.Bad);
            if (!en.FirewallOn) bad.Add("firewall is off");

            tPorts.Set(en.BlockInbound ? "All incoming blocked" : en.OpenPorts == 0 ? "Nothing unknown" : en.OpenPorts + " unknown, check Network", en.BlockInbound || en.OpenPorts == 0 ? T.Good : T.Warn);

            if (!en.Watching) bad.Add("Decoy guard is off");
            else if (!en.AuditHealthy) bad.Add("decoy guard needs repair");

            shieldOk = bad.Count == 0 && !cut;
            if (cut || bad.Any(b => b.Contains("Defender is off") || b.Contains("firewall is off"))) shield = T.Bad;
            else if (bad.Count > 0) shield = T.Warn;
            else shield = T.Good;

            bTitle.Text = cut ? "Network is disconnected" : shieldOk ? "Protection is on" : bad.Count == 1 ? "1 thing needs attention" : bad.Count + " things need attention";
            bSub.Text = cut ? "Click Reconnect to restore your network adapters." : shieldOk
                ? (en.StopMode ? "Unknown apps touching watched files are stopped. Signed apps are paused until you choose" : "Alert only: notifies you on access, nothing is killed")
                : char.ToUpper(bad[0][0]) + string.Join(", ", bad.ToArray()).Substring(1);

            UpdateTrayIcon(shield, shieldOk, cut ? "DecoyGuard - Network CUT" : shieldOk ? (en.StopMode ? "DecoyGuard - Active (Stop mode)" : "DecoyGuard - Active (Alert only)") : "DecoyGuard - " + bad.Count + " issue(s)");
        }

        sGuard.Sw.Checked = en.Watching;
        sGuard.Desc = en.Watching
            ? "Watching " + en.DecoyCount + " decoy file(s) and " + en.BrowserFileCount + " browser credential file(s)" + (en.AuditHealthy ? "" : " (repair needed)")
            : "Watches hidden fake files and your browser passwords and cookies";
        sStop.Sw.Checked = en.StopMode;
        sStop.Desc = en.StopMode
            ? "On: stops unknown apps that open watched files, and asks you about signed ones"
            : "Off: alerts only (recommended while verifying your trusted apps)";
        sKeep.Sw.Checked = en.KeepOn;
        sIn.Sw.Checked = en.BlockInbound;
        sAuto.Sw.Checked = en.AutoStart;
        sUpdates.Sw.Checked = en.AutoCheckUpdates;
        sThreatWatch.Sw.Checked = en.ThreatWatch;

        ReleaseInfo upd = en.AvailableUpdate;
        bool hasUpd = upd != null && upd.IsNewer;
        updateBar.Visible = hasUpd;
        if (hasUpd) {
            updTitle.Text = "Update available: DecoyGuard " + upd.Tag + " (current v" + Win.VersionOf(Win.Me) + ")";
            sideUpdateBtn.Text = "Update: " + upd.Tag;
            sideUpdateBtn.BackColor = T.Good;
            sideUpdateBtn.ForeColor = T.Side;
            LayoutUpdateBar();
        } else {
            sideUpdateBtn.Text = "Check updates";
            sideUpdateBtn.BackColor = T.Raised;
            sideUpdateBtn.ForeColor = T.Text;
        }

        bFix.Visible = en.Ready && !(en.Watching && en.KeepOn && en.AutoStart);
        string ft = shieldOk ? "Finish setup" : "Turn on protection";
        if (bFix.Text != ft) { bFix.Text = ft; bFix.Width = TextRenderer.MeasureText(ft, bFix.Font).Width + T.P(26); }

        string ct = cut ? "Reconnect" : "Cut internet";
        if (bCut.Text != ct) { bCut.Text = ct; bCut.Width = TextRenderer.MeasureText(ct, bCut.Font).Width + T.P(26); }
        if (trayCutItem != null && trayCutItem.Text != ct) trayCutItem.Text = ct;

        LayoutBanner();
        banner.Invalidate();
    }

    // ---- Decoys & Rules ----
    class TrustRow { public string Key = ""; public bool Full; }
    Panel BuildRules() {
        var p = Page("Decoys & Rules", "Manage decoy files, watched browser stores, trusted apps, and firewall blocks.");
        segDecoy = new Btn("Decoy files", () => { rulesTab = "decoys"; LoadRules(); });
        segBrowser = new Btn("Browser files", () => { rulesTab = "browsers"; LoadRules(); });
        segTrust = new Btn("Trusted apps", () => { rulesTab = "trusted"; LoadRules(); });
        segBlocked = new Btn("Blocked apps", () => { rulesTab = "blocked"; LoadRules(); });
        segVault = new Btn("Quarantine", () => { rulesTab = "quarantine"; LoadRules(); });
        rulesNote = T.Lbl("", 13, T.Muted);
        rulesNote.Dock = DockStyle.Top;
        rulesNote.Height = T.P(26);

        gRules = new Grid("Status / Family", 22, "Item / Path", 78);
        bRuleAdd = new Btn("Add...", RuleAdd);
        bRuleRemove = new Btn("Remove", RuleRemove);
        bRuleRepair = new Btn("Repair / Rescan", RuleRepairOrRestore);
        bRuleOpen = new Btn("Show file", () => {
            if (rulesTab == "quarantine") {
                var q = gRules.Picked as QuarantineItem;
                if (q == null) { Say("Select a quarantined file first.", T.Warn); return; }
                string body = "Original Path: " + q.OriginalPath
                    + "\r\nQuarantined:   " + q.Time.ToString("yyyy-MM-dd HH:mm:ss")
                    + "\r\nReason:        " + q.Reason
                    + "\r\nSize:          " + q.Size.ToString("N0") + " bytes"
                    + "\r\nSHA-256:       " + q.Sha256
                    + "\r\nVault File:    " + q.VaultFile;
                DarkDialog.ShowDetails(this, "Quarantine Item Details", body, q.Sha256);
                return;
            }
            string path = SelectedRulePath();
            if (string.IsNullOrEmpty(path)) Say("Select a row first.", T.Warn);
            else ShowFile(path);
        });

        rulesActions = Bar(bRuleAdd, bRuleRemove, bRuleRepair, bRuleOpen);
        rulesActions.Dock = DockStyle.Bottom;
        rulesActions.Padding = new Padding(0, T.P(10), 0, 0);
        rulesActions.Height = T.P(54);

        Stack(p, Bar(segDecoy, segBrowser, segTrust, segBlocked, segVault), rulesNote, rulesActions, gRules);
        return p;
    }

    void RuleRepairOrRestore() {
        if (rulesTab == "blocked") {
            if (Ask("Remove ALL DecoyGuard firewall blocks?", "Unblock all", "Cancel", true))
                Work("Unblocking all...", en.UnblockAll, LoadRules);
            return;
        }
        if (rulesTab == "quarantine") {
            var q = gRules.Picked as QuarantineItem;
            if (q == null) { Say("Select a quarantined file first.", T.Warn); return; }
            if (Ask("Restore this file back to its original folder?\n\n" + q.OriginalPath + "\n\nOnly restore files you trust!", "Restore", "Cancel", true))
                Work("Restoring file...", () => en.RestoreQuarantined(q), LoadRules);
            return;
        }
        Work("Checking and repairing audit rules...", en.RepairGuard, LoadRules);
    }

    string SelectedRulePath() {
        object pick = gRules.Picked;
        if (pick is DecoyStatus) return ((DecoyStatus)pick).Path;
        if (pick is BrowserWatch) return ((BrowserWatch)pick).Path;
        if (pick is TrustRow) return ((TrustRow)pick).Key;
        return pick as string;
    }

    void StyleSeg(Btn b, bool on) {
        b.BackColor = on ? T.Text : T.Raised;
        b.ForeColor = on ? T.Side : T.Text;
    }

    void LoadRules() {
        StyleSeg(segDecoy, rulesTab == "decoys");
        StyleSeg(segBrowser, rulesTab == "browsers");
        StyleSeg(segTrust, rulesTab == "trusted");
        StyleSeg(segBlocked, rulesTab == "blocked");
        StyleSeg(segVault, rulesTab == "quarantine");

        bRuleAdd.Visible = (rulesTab == "decoys" || rulesTab == "trusted");
        bRuleAdd.Text = rulesTab == "decoys" ? "Add decoy file" : "Trust an app";
        bRuleAdd.Width = TextRenderer.MeasureText(bRuleAdd.Text, bRuleAdd.Font).Width + T.P(26);
        bRuleRemove.Visible = (rulesTab != "browsers");
        bRuleRemove.Text = rulesTab == "blocked" ? "Unblock selected" : rulesTab == "trusted" ? "Remove trust" : rulesTab == "quarantine" ? "Delete forever" : "Remove decoy";
        bRuleRemove.Width = TextRenderer.MeasureText(bRuleRemove.Text, bRuleRemove.Font).Width + T.P(26);
        bRuleRepair.Text = rulesTab == "blocked" ? "Unblock all" : rulesTab == "quarantine" ? "Restore file" : "Repair / Rescan";
        bRuleRepair.Width = TextRenderer.MeasureText(bRuleRepair.Text, bRuleRepair.Font).Width + T.P(26);
        bRuleOpen.Text = rulesTab == "quarantine" ? "Details" : "Show file";
        bRuleOpen.Width = TextRenderer.MeasureText(bRuleOpen.Text, bRuleOpen.Font).Width + T.P(26);

        if (rulesTab == "quarantine") {
            var list = new List<QuarantineItem>();
            Work("Reading Quarantine Vault...", () => { list = en.GetQuarantined(); }, () => {
                rulesNote.Text = list.Count == 0
                    ? "Quarantine Vault is empty."
                    : (list.Count + " file(s) locked in Quarantine. They cannot run while locked — restore only if you trust them.");
                gRules.Fill(list, q => new[] { q.Time.ToString("d MMM, HH:mm"), q.OriginalPath + " — " + q.Reason }, q => q.Id, q => T.Bad);
            });
        } else if (rulesTab == "decoys") {
            var list = new List<DecoyStatus>();
            Work("Checking decoy files...", () => { list = en.GetDecoyStatuses(); }, () => {
                rulesNote.Text = list.Count + " decoy file(s) configured. Custom files are never deleted automatically on uninstall.";
                gRules.Fill(list, d => new[] { d.State + (d.IsCustom ? " (custom)" : ""), d.Path }, d => d.Path,
                    d => !d.Exists ? T.Bad : !d.Audited ? T.Warn : T.Good);
            });
        } else if (rulesTab == "browsers") {
            List<BrowserWatch> list = en.GetBrowserFiles();
            if (list.Count == 0) list = en.FindBrowserFiles();
            rulesNote.Text = list.Count + " credential store(s) discovered across Chromium (Chrome/Edge/Brave/Opera/Vivaldi) and Firefox.";
            gRules.Fill(list, b => new[] { b.Family.ToUpperInvariant(), b.Path }, b => b.Path, b => T.Text);
        } else if (rulesTab == "trusted") {
            var list = en.GetTrusted().Select(x => new TrustRow { Key = x, Full = true }).Concat(en.GetQuiet().Select(x => new TrustRow { Key = x })).ToList();
            int full = list.Count(x => x.Full);
            rulesNote.Text = full + " program(s) may open watched files, including browser passwords. " + (list.Count - full) + " only have alerts turned off.";
            gRules.Fill(list, x => new[] { x.Full ? "Can open files" : "Alerts off", x.Key }, x => x.Full + x.Key, x => x.Full ? T.Warn : T.Text);
        } else {
            var list = new List<string>();
            Work("Reading firewall blocks...", () => { list = Win.Blocked(); }, () => {
                rulesNote.Text = list.Count + " executable(s) currently blocked by DecoyGuard firewall rules.";
                gRules.Fill(list, x => new[] { "Blocked", x }, x => x, x => T.Bad);
            });
        }
    }

    void RuleAdd() {
        using (var d = new OpenFileDialog()) {
            d.Title = rulesTab == "decoys" ? "Select a file to watch as a decoy" : "Select an executable to trust";
            if (rulesTab == "trusted") d.Filter = "Programs (*.exe)|*.exe|All files (*.*)|*.*";
            if (d.ShowDialog(this) != DialogResult.OK) return;
            string path = d.FileName;
            if (rulesTab == "decoys") Work("Adding decoy...", () => en.AddCustomDecoy(path), LoadRules);
            else Work("Saving trusted app...", () => en.Trust(path), LoadRules);
        }
    }

    void RuleRemove() {
        if (rulesTab == "decoys") {
            var d = gRules.Picked as DecoyStatus;
            if (d == null) { Say("Select a decoy first.", T.Warn); return; }
            bool del = !d.IsCustom && Ask("Also delete this generated decoy file from disk?\n\n" + d.Path, "Delete file", "Keep file", true);
            Work("Removing decoy...", () => en.RemoveDecoy(d.Path, del), LoadRules);
        } else if (rulesTab == "trusted") {
            var p = gRules.Picked as TrustRow;
            if (p == null) { Say("Select a trusted app first.", T.Warn); return; }
            Work("Removing...", () => { if (p.Full) en.Untrust(p.Key); else en.Unquiet(p.Key); }, LoadRules);
        } else if (rulesTab == "blocked") {
            string p = gRules.Picked as string;
            if (p == null) { Say("Select a blocked app first.", T.Warn); return; }
            Work("Unblocking...", () => en.Unblock(p), LoadRules);
        } else if (rulesTab == "quarantine") {
            var q = gRules.Picked as QuarantineItem;
            if (q == null) { Say("Select a quarantined file first.", T.Warn); return; }
            if (Ask("Permanently delete this quarantined file?\n\n" + q.OriginalPath, "Delete forever", "Cancel", true))
                Work("Deleting...", () => en.DeleteQuarantined(q), LoadRules);
        }
    }

    void ConfirmQuarantine(string path, string reason, int pidToKill, Action after = null) {
        if (string.IsNullOrEmpty(path)) { Say("No file path available.", T.Warn); return; }
        if (!Logic.CanQuarantine(path, Win.CheckSignature(path), en.F, Win.Me, false)) {
            Say("Protected Windows or DecoyGuard file cannot be quarantined.", T.Warn);
            return;
        }
        if (!Ask("Move this file into the locked Quarantine Vault?\n\n" + path + "\n\nIt will be neutralized so Windows cannot run it. You can restore or delete it later in Decoys & Rules > Quarantine.", "Quarantine", "Cancel", true)) return;
        Work("Quarantining file...", () => {
            en.Quarantine(path, reason, pidToKill);
            Post(() => Say("Moved to Quarantine Vault.", T.Good));
        }, after);
    }

    // ---- CPU and GPU ----
    class UseItem { public UseRow R; public string Check; public bool Odd; }
    Grid gUse;
    Label useNote;
    bool useBusy;
    readonly UsageMeter meter = new UsageMeter();

    Panel BuildUse() {
        var p = Page("CPU and GPU", "What is using this PC right now. Heavy use is normal while you edit, render or play.");
        useNote = T.Lbl("Measuring...", 13, T.Muted);
        useNote.Dock = DockStyle.Top;
        useNote.Height = T.P(28);
        gUse = new Grid("Program", 22, "Check", 28, "CPU", 9, "GPU", 9, "File", 50);
        Func<UseItem> pick = () => { var u = gUse.Picked as UseItem; if (u == null) Say("Select a program first.", T.Warn); return u; };
        var act = Bar(
            new Btn("Close program", () => {
                UseItem u = pick();
                if (u == null) return;
                if (u.R.Path == "" || Logic.IsCritical(u.R.Path, en.F) || Logic.Same(u.R.Path, Win.Me)) { Say("Windows needs this program, so it cannot be closed here.", T.Warn); return; }
                if (Ask("Close this program? Unsaved work in it is lost.\n\n" + u.R.Path, "Close program", "Cancel", true)) Work("Closing...", () => en.KillProgram(u.R.Pid, u.R.Path), LoadUse);
            }),
            new Btn("Stop alerts", () => { UseItem u = pick(); if (u != null && Ask("Stop miner alerts for this program?\n\n" + u.R.Key + "\n\nIt still cannot open your watched files.")) Work("Saving...", () => en.Quiet(u.R.Key)); }),
            new Btn("Show file", () => { UseItem u = pick(); if (u != null) ShowFile(u.R.Path); }));
        act.Dock = DockStyle.Bottom;
        act.Padding = new Padding(0, T.P(10), 0, 0);
        act.Height = T.P(54);
        Stack(p, useNote, act, gUse);
        return p;
    }

    void LoadUse() {
        if (useBusy) return;
        useBusy = true;
        Task.Run(() => {
            List<UseItem> items = null;
            string err = null;
            try {
                List<UseRow> rows = meter.Sample(true);
                if (rows != null) items = rows.Where(r => r.Cpu >= .5 || r.Gpu >= .5).OrderByDescending(r => Math.Max(r.Cpu, r.Gpu)).Take(40).Select(r => {
                    bool odd;
                    string c = Logic.Describe(r.Path, Win.CheckSignature(r.Path), en.F, out odd);
                    if (Logic.IsKnownMinerName(r.Name)) { c = "Known miner"; odd = true; }
                    return new UseItem { R = r, Check = c, Odd = odd };
                }).ToList();
            } catch (Exception x) { err = x.Message; }
            Post(() => {
                useBusy = false;
                if (err != null) { Say(err, T.Bad); return; }
                if (items == null) return;
                useNote.Text = meter.GpuError != null ? "GPU use could not be read on this PC. Showing the CPU only." : "Updates every 4 seconds. To test for a miner, close your editing apps and games first.";
                gUse.Fill(items, x => new[] { x.R.Name, x.Check, x.R.Cpu.ToString("0") + "%", x.R.Gpu.ToString("0") + "%", x.R.Path }, x => x.R.Key, x => x.Odd ? T.Warn : T.Text);
            });
        });
    }

    // ---- Network ----
    Panel BuildNetwork() {
        var p = Page("Network", "See which apps are using the internet, which ports are open, and recent connections.");
        segNet = new Btn("Connections", () => { netMode = "conn"; LoadNet(); });
        segPort = new Btn("Open ports", () => { netMode = "ports"; LoadNet(); });
        segHist = new Btn("Recent history", () => { netMode = "hist"; LoadNet(); });
        netSearch = new SearchBox(180);
        netSearch.TextChanged += (s, e) => RenderNet();
        var searchLbl = T.Lbl("Filter:", 13, T.Muted);
        searchLbl.Width = T.P(40);
        searchLbl.Height = T.P(30);
        searchLbl.TextAlign = ContentAlignment.MiddleRight;

        netNote = T.Lbl("", 13, T.Muted);
        netNote.Dock = DockStyle.Top;
        netNote.Height = T.P(26);

        gNet = new Grid("Proto", 8, "Program", 16, "Signature / Seen", 23, "State", 11, "Domain / Address", 24, "File", 28);
        gNet.DoubleClick += (s, e) => InspectNet();
        var menu = DarkDialog.NewMenu();
        menu.Items.Add("Inspect details", null, (s, e) => InspectNet());
        menu.Items.Add("Show file", null, (s, e) => { var n = gNet.Picked as NetItem; if (n != null) ShowFile(n.R.Path); });
        menu.Items.Add("Copy SHA-256", null, (s, e) => { var n = gNet.Picked as NetItem; if (n != null) CopySha256(n.R.Path); });
        menu.Items.Add("Check on VirusTotal", null, (s, e) => { var n = gNet.Picked as NetItem; if (n != null) OpenVirusTotal(n.R.Path); });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Block internet", null, (s, e) => NetAct("Block this program from the internet?", n => en.Block(n.R.Path)));
        menu.Items.Add("Unblock", null, (s, e) => NetAct(null, n => en.Unblock(n.R.Path)));
        menu.Items.Add("Close program", null, (s, e) => NetAct("Close this program? Unsaved work in it is lost.", n => en.KillProgram(n.R.Pid, n.R.Path)));
        menu.Items.Add("Quarantine file", null, (s, e) => { var n = gNet.Picked as NetItem; if (n != null) ConfirmQuarantine(n.R.Path, "Quarantined from Network tab", n.R.Pid, LoadNet); });
        gNet.ContextMenuStrip = menu;

        btnClearHist = new Btn("Clear history", () => { en.ClearRecentConnections(); LoadNet(); });
        btnClearHist.Visible = false;

        var act = Bar(
            new Btn("Details", InspectNet),
            new Btn("Close program", () => NetAct("Close this program? Unsaved work in it is lost.", n => en.KillProgram(n.R.Pid, n.R.Path))),
            new Btn("Block internet", () => NetAct("Block this program from the internet?", n => en.Block(n.R.Path))),
            new Btn("Unblock", () => NetAct(null, n => en.Unblock(n.R.Path))),
            new Btn("Show file", () => { var n = gNet.Picked as NetItem; if (n == null) Say("Select a row first.", T.Warn); else ShowFile(n.R.Path); }),
            btnClearHist
        );
        act.Dock = DockStyle.Bottom;
        act.Padding = new Padding(0, T.P(10), 0, 0);
        act.Height = T.P(54);

        Stack(p, Bar(segNet, segPort, segHist, searchLbl, netSearch), netNote, act, gNet);
        return p;
    }

    void InspectNet() {
        var n = gNet.Picked as NetItem;
        if (n == null) { Say("Select a row first.", T.Warn); return; }
        Work("Gathering details...", () => {
            ProcInfo pi = n.R.Pid > 4 ? Win.GetProcInfo(n.R.Pid) : new ProcInfo();
            string sha = File.Exists(n.R.Path) ? Win.Sha256(n.R.Path) : "";
            string body = "Program:   " + n.R.Name + (n.R.Pid > 0 ? " (PID " + n.R.Pid + ")" : "")
                + "\r\nPath:      " + n.R.Path
                + "\r\nSignature: " + n.Check
                + "\r\nSHA-256:   " + (sha == "" ? "Unavailable" : sha)
                + "\r\nProtocol:  " + n.R.Proto + " (" + n.R.State + ")"
                + (string.IsNullOrEmpty(n.R.Local) ? "" : "\r\nLocal:     " + n.R.Local + ":" + n.R.LocalPort)
                + (n.R.Remote == "" ? "" : "\r\nRemote:    " + n.R.Remote + ":" + n.R.RemotePort)
                + (string.IsNullOrEmpty(n.Domain) ? "" : "\r\nDomain:    " + n.Domain + " (from local Windows DNS cache)")
                + "\r\nParent:    " + (string.IsNullOrEmpty(pi.ParentPath) ? ("PID " + pi.ParentPid) : pi.ParentPath)
                + "\r\nCommand:   " + (string.IsNullOrEmpty(pi.CommandLine) ? "Unavailable" : pi.CommandLine);
            Post(() => DarkDialog.ShowDetails(this, "Connection Details", body, sha));
        });
    }

    void NetAct(string ask, Action<NetItem> a) {
        var n = gNet.Picked as NetItem;
        if (n == null) { Say("Select a program first.", T.Warn); return; }
        if (string.IsNullOrEmpty(n.R.Path) || Logic.IsCritical(n.R.Path, en.F) || n.R.Pid == Process.GetCurrentProcess().Id) {
            Say("Windows needs this process, so it cannot be changed here.", T.Warn);
            return;
        }
        if (ask == null || Ask(ask + "\n\n" + n.R.Path, "Confirm", "Cancel", true)) Work("Working...", () => a(n), LoadNet);
    }

    void LoadNet() {
        StyleSeg(segNet, netMode == "conn");
        StyleSeg(segPort, netMode == "ports");
        StyleSeg(segHist, netMode == "hist");
        btnClearHist.Visible = (netMode == "hist");
        if (netBusy) return;
        netBusy = true;
        string mode = netMode;
        Task.Run(() => {
            var items = new List<NetItem>();
            string err = null;
            try {
                if (mode == "hist") {
                    Dictionary<string, string> dns = Win.GetLocalDnsMap();
                    foreach (ConnRecord c in en.GetRecentConnections()) {
                        string dom = c.Domain;
                        if (string.IsNullOrEmpty(dom) && !string.IsNullOrEmpty(c.Remote)) {
                            if (!dns.TryGetValue(c.Remote, out dom)) dom = en.GetCachedDnsDomain(c.Remote);
                        }
                        SigInfo sig = File.Exists(c.Path) ? Win.CheckSignature(c.Path) : new SigInfo { Status = SigStatus.Unsigned };
                        bool odd;
                        Logic.Describe(c.Path, sig, en.F, out odd);
                        items.Add(new NetItem {
                            R = new NetRow { Proto = c.Proto, State = "Recent", Remote = c.Remote, RemotePort = c.RemotePort, Path = c.Path, Name = c.Program, Pid = c.Pid },
                            Sig = sig,
                            Check = "Seen " + c.LastSeen.ToString("HH:mm:ss"),
                            Odd = odd,
                            Domain = dom ?? "",
                            LastSeen = c.LastSeen
                        });
                    }
                } else {
                    bool ports = (mode == "ports");
                    Dictionary<string, string> dns = ports ? new Dictionary<string, string>() : Win.GetLocalDnsMap();
                    foreach (var g in Win.Network()
                        .Where(r => ports ? Logic.IsOpenPort(r) : Logic.IsOutside(r))
                        .GroupBy(r => r.Pid + "|" + r.Proto + "|" + (ports ? "" + r.LocalPort : r.Remote + "|" + r.RemotePort))) {
                        NetRow r = g.First();
                        SigInfo sig = Win.CheckSignature(r.Path);
                        bool odd;
                        string c = Logic.Describe(r.Path, sig, en.F, out odd);
                        string dom = "";
                        if (!ports && !string.IsNullOrEmpty(r.Remote)) {
                            if (!dns.TryGetValue(r.Remote, out dom)) dom = en.GetCachedDnsDomain(r.Remote);
                        }
                        items.Add(new NetItem { R = r, Sig = sig, Check = c, Odd = odd, Domain = dom ?? "" });
                    }
                }
            } catch (Exception x) { err = x.Message; }
            Post(() => {
                netBusy = false;
                if (mode != netMode) { LoadNet(); return; }
                if (err != null) { Say(err, T.Bad); return; }
                netCache = items;
                RenderNet();
            });
        });
    }

    void RenderNet() {
        string q = (netSearch.Text ?? "").Trim().ToLowerInvariant();
        var filtered = netCache.Where(x => q == ""
            || (x.R.Name ?? "").ToLowerInvariant().Contains(q)
            || (x.Check ?? "").ToLowerInvariant().Contains(q)
            || (x.R.Path ?? "").ToLowerInvariant().Contains(q)
            || (x.R.Remote ?? "").ToLowerInvariant().Contains(q)
            || (x.Domain ?? "").ToLowerInvariant().Contains(q)
            || x.R.LocalPort.ToString().Contains(q)
            || (x.R.Proto ?? "").ToLowerInvariant().Contains(q));

        var list = (netMode == "hist")
            ? filtered.OrderByDescending(x => x.LastSeen).ToList()
            : filtered.OrderByDescending(x => x.Odd).ThenBy(x => x.R.Name, StringComparer.OrdinalIgnoreCase).ToList();

        int odd = list.Count(x => x.Odd);
        if (netMode == "ports") {
            netNote.Text = "Open ports are normal. You only need to look at orange rows, and only if you do not know the program.";
            netNote.ForeColor = T.Muted;
        } else if (netMode == "hist") {
            netNote.Text = list.Count + " recent connection(s) saved (up to 200). Website names come from your PC's own cache.";
            netNote.ForeColor = odd > 0 ? T.Warn : T.Muted;
        } else {
            netNote.Text = odd == 0
                ? "No unsigned, revoked, or suspicious programs connected right now (" + list.Count + " total)."
                : odd + " suspicious/unsigned connection(s) out of " + list.Count + ".";
            netNote.ForeColor = odd > 0 ? T.Warn : T.Muted;
        }

        gNet.Fill(list,
            x => new[] {
                x.R.Proto,
                x.R.Name,
                x.Check,
                x.R.State,
                netMode == "ports" ? ("Port " + x.R.LocalPort) : (string.IsNullOrEmpty(x.Domain) ? (x.R.Remote + ":" + x.R.RemotePort) : (x.Domain + " (" + x.R.Remote + ":" + x.R.RemotePort + ")")),
                x.R.Path
            },
            x => x.R.Pid + "|" + x.R.Proto + "|" + x.R.LocalPort + "|" + x.R.Remote + "|" + x.R.RemotePort,
            x => (x.Sig != null && (x.Sig.Status == SigStatus.Revoked || x.Sig.Status == SigStatus.Invalid)) ? T.Bad : (x.Odd ? T.Warn : T.Text));
    }

    // ---- Startup ----
    Panel BuildStartup() {
        var p = Page("Startup apps", "Apps, services, and tasks that start with Windows. Turn them off at startup, or stop and start them here.");
        startSearch = new SearchBox(170);
        startSearch.TextChanged += (s, e) => RenderStartup();

        startFilter = new ComboBox {
            Width = T.P(105),
            DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = T.Card,
            ForeColor = T.Text,
            FlatStyle = FlatStyle.Flat,
            Font = T.F(13),
            Margin = new Padding(0, T.P(3), T.P(8), T.P(6))
        };
        startFilter.Items.AddRange(new object[] { "All", "Enabled", "Disabled", "Running", "Suspicious" });
        startFilter.SelectedIndex = 0;
        startFilter.SelectedIndexChanged += (s, e) => RenderStartup();

        gStart = new Grid("Name", 20, "Status", 15, "Check", 22, "Source", 17, "Command", 36);
        gStart.SelectionChanged += (s, e) => UpdateStartupButtons();
        gStart.DoubleClick += (s, e) => InspectStart();

        var menu = DarkDialog.NewMenu();
        menu.Items.Add("Enable / Disable at startup", null, (s, e) => ToggleSelectedStartup());
        menu.Items.Add("Stop running app", null, (s, e) => StopSelectedStartup());
        menu.Items.Add("Start app now", null, (s, e) => StartSelectedStartup());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Inspect details", null, (s, e) => InspectStart());
        menu.Items.Add("Show file", null, (s, e) => { var r = gStart.Picked as StartRow; if (r != null) ShowFile(r.I.TargetPath != "" ? r.I.TargetPath : r.I.Path); });
        menu.Items.Add("Copy SHA-256", null, (s, e) => { var r = gStart.Picked as StartRow; if (r != null) CopySha256(r.I.TargetPath != "" ? r.I.TargetPath : r.I.Path); });
        gStart.ContextMenuStrip = menu;

        bStartToggle = new Btn("Disable startup", ToggleSelectedStartup);
        bStartStop = new Btn("Stop app", StopSelectedStartup, T.Bad);
        bStartRun = new Btn("Start app", StartSelectedStartup, T.Good);

        var topBar = Bar(startFilter, startSearch, new Btn("Refresh", LoadStartup), new Btn("Startup Settings", () => Process.Start("ms-settings:startupapps")));
        var actBar = Bar(bStartToggle, bStartStop, bStartRun, new Btn("Details", InspectStart),
            new Btn("Show file", () => { var s = gStart.Picked as StartRow; if (s == null) Say("Select an item first.", T.Warn); else ShowFile(s.I.TargetPath != "" ? s.I.TargetPath : s.I.Path); }));
        actBar.Dock = DockStyle.Bottom;
        actBar.Padding = new Padding(0, T.P(10), 0, 0);
        actBar.Height = T.P(54);

        Stack(p, topBar, actBar, gStart);
        UpdateStartupButtons();
        return p;
    }

    void UpdateStartupButtons() {
        var r = gStart.Picked as StartRow;
        if (r == null) {
            bStartToggle.Enabled = false;
            bStartToggle.Text = "Disable startup";
            bStartToggle.Width = TextRenderer.MeasureText(bStartToggle.Text, bStartToggle.Font).Width + T.P(26);
            bStartStop.Enabled = false;
            bStartRun.Enabled = false;
            return;
        }
        bStartToggle.Enabled = r.I.CanToggle;
        bStartToggle.Text = r.I.Enabled ? "Disable startup" : "Enable startup";
        bStartToggle.Width = TextRenderer.MeasureText(bStartToggle.Text, bStartToggle.Font).Width + T.P(26);
        bStartStop.Enabled = r.I.Running;
        bStartRun.Enabled = r.I.Kind != "Winlogon" && r.I.Kind != "Service" && r.I.Kind != "WMI";
    }

    void ToggleSelectedStartup() {
        var r = gStart.Picked as StartRow;
        if (r == null) { Say("Select an item first.", T.Warn); return; }
        if (!r.I.CanToggle) { Say("This entry is part of Windows or your protection, so it cannot be changed here.", T.Warn); return; }
        bool target = !r.I.Enabled;
        string warn = r.I.Kind == "Service" ? "This is a background service. Its app, driver or device may stop working until you enable it again." : r.I.Kind == "ScheduledTask" ? "Many apps use tasks for security updates." : "";
        if (!target && warn != "" && !Ask("Stop this from starting by itself?\n\n" + r.I.Name + "\n" + r.I.Command + "\n\n" + warn, "Disable", "Cancel", true)) return;
        if (target && r.Odd && !Ask("This one is marked to check. Let it start by itself again?\n\n" + r.I.Name + "\n" + r.I.Command, "Enable", "Cancel", true)) return;
        Work((target ? "Enabling '" : "Disabling '") + r.I.Name + "'...", () => en.SetStartupEnabled(r.I, target), LoadStartup);
    }

    void StopSelectedStartup() {
        var r = gStart.Picked as StartRow;
        if (r == null) { Say("Select an item first.", T.Warn); return; }
        if (!r.I.Running) { Say("'" + r.I.Name + "' is not currently running.", T.Warn); return; }
        if (!Ask("Stop all running processes for '" + r.I.Name + "'?\n\nUnsaved work in this app may be lost.", "Stop app", "Cancel", true)) return;
        Work("Stopping '" + r.I.Name + "'...", () => {
            int n = en.StopStartupApp(r.I);
            Post(() => Say(n > 0 ? ("Stopped " + n + " process(es) for '" + r.I.Name + "'.") : ("No running process found for '" + r.I.Name + "'."), n > 0 ? T.Good : T.Warn));
        }, LoadStartup);
    }

    void StartSelectedStartup() {
        var r = gStart.Picked as StartRow;
        if (r == null) { Say("Select an item first.", T.Warn); return; }
        Work("Starting '" + r.I.Name + "'...", () => en.StartStartupApp(r.I), LoadStartup);
    }

    void InspectStart() {
        var s = gStart.Picked as StartRow;
        if (s == null) { Say("Select an item first.", T.Warn); return; }
        string target = string.IsNullOrEmpty(s.I.TargetPath) ? s.I.Path : s.I.TargetPath;
        Work("Gathering details...", () => {
            string sha = File.Exists(target) ? Win.Sha256(target) : "";
            string body = "Name:      " + s.I.Name
                + "\r\nStatus:    " + s.StatusText + (s.I.RunningPid > 0 ? " (PID " + s.I.RunningPid + ")" : "")
                + "\r\nType:      " + s.I.Kind
                + "\r\nSource:    " + s.I.Where
                + "\r\nHive:      " + s.I.Hive
                + "\r\nCheck:     " + s.Check
                + "\r\nPath:      " + target
                + "\r\nCommand:   " + s.I.Command
                + "\r\nSHA-256:   " + (sha == "" ? "Unavailable" : sha);
            Post(() => DarkDialog.ShowDetails(this, "Startup Item Details", body, sha));
        });
    }

    void LoadStartup() {
        var rows = new List<StartRow>();
        Work("Reading startup & persistence entries...", () => {
            foreach (StartupItem i in Win.Startup()) {
                string target = Environment.ExpandEnvironmentVariables(string.IsNullOrEmpty(i.TargetPath) ? i.Path : i.TargetPath);
                SigInfo sig = File.Exists(target) ? Win.CheckSignature(target) : new SigInfo { Status = SigStatus.Unsigned };
                bool odd;
                string c;
                if (i.Kind == "StoreApp" && !string.IsNullOrEmpty(i.PackageRoot)
                    && sig.Status != SigStatus.Revoked && sig.Status != SigStatus.Invalid
                    && sig.Status == SigStatus.Unsigned) {
                    odd = false;
                    c = "Microsoft Store app";
                } else {
                    c = Logic.Describe(target, sig, en.F, out odd);
                }
                if (i.Kind == "WMI") {
                    odd = true;
                    c = "SUSPICIOUS: Hidden WMI event";
                } else if (Logic.IsSuspiciousCommand(i.Command) || i.Name.Contains("(modified)")) {
                    odd = true;
                    c = "SUSPICIOUS: " + c;
                }
                string statusText = (i.Enabled ? "Enabled" : "Disabled") + (i.Running ? " · Running" : "");
                rows.Add(new StartRow { I = i, Sig = sig, Check = c, Odd = odd, StatusText = statusText });
            }
        }, () => { startCache = rows; RenderStartup(); });
    }

    void RenderStartup() {
        string q = (startSearch.Text ?? "").Trim().ToLowerInvariant();
        string filt = startFilter.SelectedItem as string ?? "All";
        var filtered = startCache.Where(r =>
            (filt == "All"
                || (filt == "Enabled" && r.I.Enabled)
                || (filt == "Disabled" && !r.I.Enabled)
                || (filt == "Running" && r.I.Running)
                || (filt == "Suspicious" && r.Odd))
            && (q == ""
                || (r.I.Name ?? "").ToLowerInvariant().Contains(q)
                || (r.StatusText ?? "").ToLowerInvariant().Contains(q)
                || (r.Check ?? "").ToLowerInvariant().Contains(q)
                || (r.I.Where ?? "").ToLowerInvariant().Contains(q)
                || (r.I.Command ?? "").ToLowerInvariant().Contains(q)))
            .OrderByDescending(r => r.Odd && r.I.Enabled)
            .ThenByDescending(r => r.I.Running)
            .ThenByDescending(r => r.I.Enabled)
            .ThenBy(r => r.I.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        gStart.Fill(filtered,
            r => new[] { r.I.Name, r.StatusText, r.Check, r.I.Where, r.I.Command },
            r => r.I.Key,
            r => (r.Check.StartsWith("SUSPICIOUS") || (r.Sig != null && r.Sig.Status == SigStatus.Revoked)) ? T.Bad
                : (r.Odd && r.I.Enabled) ? T.Warn
                : (r.I.Running && r.I.Enabled) ? T.Good
                : (!r.I.Enabled) ? T.Muted
                : T.Text);
        UpdateStartupButtons();
    }

    // ---- Security Audit (on-demand only — zero idle CPU cost) ----
    Panel BuildAudit() {
        var p = Page("Security Audit", "On-demand checks for browser extensions, miners, remote-control tools, Defender exclusions, and hosts.");
        segExt = new Btn("Browser extensions", () => { auditTab = "ext"; LoadAudit(); });
        segThreats = new Btn("Miners & Remote", () => { auditTab = "threats"; LoadAudit(); });
        segExcl = new Btn("Defender exclusions", () => { auditTab = "excl"; LoadAudit(); });
        segHosts = new Btn("hosts file", () => { auditTab = "hosts"; LoadAudit(); });

        auditNote = T.Lbl("", 13, T.Muted);
        auditNote.Dock = DockStyle.Top;
        auditNote.Height = T.P(26);

        gAudit = new Grid("Risk / Type", 14, "Browser / IP", 16, "Item / Host", 28, "Details / Note", 42);
        gAudit.DoubleClick += (s, e) => AuditInspect();
        gAudit.SelectionChanged += (s, e) => UpdateAuditButtons();

        bAuditAction = new Btn("Details", AuditInspect);
        bAuditTrust = new Btn("Mark as known", AuditToggleKnown, T.Good);
        bAuditStop = new Btn("Stop process", AuditStopThreat, T.Bad);
        bAuditBlock = new Btn("Quarantine", AuditQuarantineThreat);
        bAuditOpen = new Btn("Open folder", AuditOpen);
        bAuditRefresh = new Btn("Rescan", LoadAudit);

        var act = Bar(bAuditAction, bAuditTrust, bAuditStop, bAuditBlock, bAuditOpen, bAuditRefresh);
        act.Dock = DockStyle.Bottom;
        act.Padding = new Padding(0, T.P(10), 0, 0);
        act.Height = T.P(54);

        Stack(p, Bar(segExt, segThreats, segExcl, segHosts), auditNote, act, gAudit);
        UpdateAuditButtons();
        return p;
    }

    void UpdateAuditButtons() {
        bool isExtTab = (auditTab == "ext");
        bool isThreatTab = (auditTab == "threats");
        bAuditTrust.Visible = isExtTab || isThreatTab;
        bAuditStop.Visible = isThreatTab;
        bAuditBlock.Visible = isThreatTab;

        if (isExtTab) {
            var ext = gAudit.Picked as BrowserExtension;
            if (ext == null) {
                bAuditTrust.Enabled = false;
                bAuditTrust.Text = "Mark as known";
            } else {
                bool known = en.IsKnownExtension(ext.Key);
                bAuditTrust.Enabled = true;
                bAuditTrust.Text = known ? "Unmark known" : "Mark as known";
                bAuditTrust.BackColor = known ? T.Raised : T.Good;
                bAuditTrust.ForeColor = known ? T.Text : T.Side;
            }
            bAuditTrust.Width = TextRenderer.MeasureText(bAuditTrust.Text, bAuditTrust.Font).Width + T.P(26);
        } else if (isThreatTab) {
            var th = gAudit.Picked as LiveThreat;
            bool hasProc = (th != null && th.Pid > 4 && !string.IsNullOrEmpty(th.Path));
            bAuditTrust.Enabled = hasProc;
            bAuditTrust.Text = "Stop alerts";
            bAuditTrust.BackColor = T.Good;
            bAuditTrust.ForeColor = T.Side;
            bAuditTrust.Width = TextRenderer.MeasureText(bAuditTrust.Text, bAuditTrust.Font).Width + T.P(26);
            bAuditStop.Enabled = hasProc;
            bAuditBlock.Enabled = hasProc;
        }
    }

    void AuditToggleKnown() {
        if (auditTab == "threats") {
            var th = gAudit.Picked as LiveThreat;
            if (th == null || string.IsNullOrEmpty(th.Path)) { Say("Select a running process first.", T.Warn); return; }
            bool shell = th.Category == "Shell";
            if (Ask(shell ? "Stop alerts for this exact command?\n\n" + th.CommandLine : "Stop miner and remote-tool alerts for this program?\n\n" + th.Path + "\n\nIt still cannot open your watched files."))
                Work("Saving...", () => en.Quiet(shell ? Logic.ShellQuietKey(th.CommandLine) : th.Path), LoadAudit);
            return;
        }
        var ext = gAudit.Picked as BrowserExtension;
        if (ext == null) { Say("Select an extension first.", T.Warn); return; }
        bool next = !en.IsKnownExtension(ext.Key);
        Work(next ? "Saving..." : "Removing...", () => en.MarkExtensionKnown(ext.Key, ext.Name, next), LoadAudit);
    }

    void AuditStopThreat() {
        var th = gAudit.Picked as LiveThreat;
        if (th == null || th.Pid <= 4) { Say("Select a running process first.", T.Warn); return; }
        if (!string.IsNullOrEmpty(th.Path) && Logic.IsCritical(th.Path, en.F)) { Say("Windows needs this process.", T.Warn); return; }
        if (Ask("Stop '" + th.Name + "' (PID " + th.Pid + ")?\n\nUnsaved work in it is lost.", "Stop process", "Cancel", true))
            Work("Stopping process...", () => en.KillProgram(th.Pid, th.Path), LoadAudit);
    }

    void AuditQuarantineThreat() {
        var th = gAudit.Picked as LiveThreat;
        if (th == null || string.IsNullOrEmpty(th.Path)) { Say("Select a running process first.", T.Warn); return; }
        ConfirmQuarantine(th.Path, "Quarantined from Miners & Remote (" + th.Category + ")", th.Pid, LoadAudit);
    }

    void AuditBlockThreat() {
        var th = gAudit.Picked as LiveThreat;
        if (th == null || string.IsNullOrEmpty(th.Path)) { Say("Select a running process first.", T.Warn); return; }
        if (Logic.IsCritical(th.Path, en.F) || Logic.IsWindowsSystemBin(th.Path, en.F)) { Say("Cannot block a Windows system binary here.", T.Warn); return; }
        if (Ask("Block '" + th.Name + "' from the internet?\n\n" + th.Path, "Block", "Cancel", true))
            Work("Blocking...", () => en.Block(th.Path), LoadAudit);
    }

    void AuditInspect() {
        object pick = gAudit.Picked;
        if (pick is LiveThreat) {
            var th = (LiveThreat)pick;
            string sha = (!string.IsNullOrEmpty(th.Path) && File.Exists(th.Path)) ? Win.Sha256(th.Path) : "";
            string body = "Category:  " + th.Category
                + "\r\nSeverity:  " + th.Severity
                + "\r\nName:      " + th.Name + (th.Pid > 0 ? " (PID " + th.Pid + ")" : "")
                + (th.CpuPct > 0 ? "\r\nCPU:       " + th.CpuPct + "%" : "")
                + "\r\nDetail:    " + th.Detail
                + (th.Path != "" ? "\r\nPath:      " + th.Path : "")
                + (th.CommandLine != "" ? "\r\nCommand:   " + th.CommandLine : "")
                + (sha != "" ? "\r\nSHA-256:   " + sha : "");
            DarkDialog.ShowDetails(this, "Live Threat Details", body, sha);
        } else if (pick is BrowserExtension) {
            var e = (BrowserExtension)pick;
            string body = "Extension:  " + e.Name
                + "\r\nID:         " + e.Id
                + "\r\nVersion:    " + e.Version
                + "\r\nBrowser:    " + e.Browser + " (" + e.Profile + ")"
                + "\r\nRisk:       " + e.Risk + (e.Sideloaded ? " (sideloaded / unverified)" : "")
                + "\r\nReasons:    " + e.Reasons
                + "\r\nFolder:     " + e.FolderPath;
            DarkDialog.ShowDetails(this, "Browser Extension Details", body);
        } else if (pick is ExclusionItem) {
            var ex = (ExclusionItem)pick;
            string body = "Type:   " + ex.Kind
                + "\r\nTarget: " + ex.Value
                + "\r\nRisk:   " + (ex.Broad ? "BROAD / HIGH RISK (review immediately in Windows Security)" : "Standard");
            DarkDialog.ShowDetails(this, "Defender Exclusion Details", body);
        } else if (pick is HostEntry) {
            var h = (HostEntry)pick;
            string body = "IP:     " + h.Ip
                + "\r\nHost:   " + h.Host
                + "\r\nStatus: " + (h.Suspicious ? ("Suspicious — " + h.Reason) : "Standard");
            DarkDialog.ShowDetails(this, "hosts Entry Details", body);
        } else {
            Say("Select a row first.", T.Warn);
        }
    }

    void AuditOpen() {
        if (auditTab == "ext") {
            var e = gAudit.Picked as BrowserExtension;
            if (e != null && Directory.Exists(e.FolderPath)) Win.OpenExplorerSelect(Path.Combine(e.FolderPath, "manifest.json"));
            else Say("Select an extension first.", T.Warn);
        } else if (auditTab == "threats") {
            var th = gAudit.Picked as LiveThreat;
            if (th != null && th.Category == "RDP") Process.Start("ms-settings:remotedesktop");
            else if (th != null && !string.IsNullOrEmpty(th.Path)) ShowFile(th.Path);
            else Say("Select an item first.", T.Warn);
        } else if (auditTab == "excl") {
            Process.Start("windowsdefender://exclusions/");
        } else {
            ShowFile(Win.HostsFilePath);
        }
    }

    void LoadAudit() {
        StyleSeg(segExt, auditTab == "ext");
        StyleSeg(segThreats, auditTab == "threats");
        StyleSeg(segExcl, auditTab == "excl");
        StyleSeg(segHosts, auditTab == "hosts");

        bAuditOpen.Text = auditTab == "ext" ? "Open folder" : auditTab == "threats" ? "Show file" : auditTab == "excl" ? "Windows Security" : "Show hosts file";
        bAuditOpen.Width = TextRenderer.MeasureText(bAuditOpen.Text, bAuditOpen.Font).Width + T.P(26);

        if (auditTab == "threats") {
            var list = new List<LiveThreat>();
            Work("Checking miners, remote tools, and shells...", () => {
                var dns = Win.GetLocalDnsMap();
                var trust = en.GetAlertsOff();
                list = Win.ScanLiveThreats(dns, trust);
                var seenKeys = new HashSet<string>(list.Select(x => x.Key), StringComparer.OrdinalIgnoreCase);
                foreach (LiveThreat hc in en.GetActiveHighCpuSuspects()) {
                    if (!string.IsNullOrEmpty(hc.Path) && trust.Contains(hc.Path, StringComparer.OrdinalIgnoreCase)) continue;
                    if (seenKeys.Add(hc.Key)) list.Add(hc);
                }
            }, () => {
                int hi = list.Count(x => x.Severity == "High");
                if (list.Count == 0) {
                    auditNote.Text = "No crypto miners, remote-control tools, or suspicious shells found right now.";
                    auditNote.ForeColor = T.Good;
                } else {
                    auditNote.Text = list.Count + " item(s) found (" + hi + " high). Click Stop alerts for legit tools like AnyDesk or Parsec.";
                    auditNote.ForeColor = hi > 0 ? T.Bad : T.Warn;
                }
                gAudit.Fill(list,
                    x => new[] { x.Severity, x.Category, x.Name + (x.Pid > 0 ? " (PID " + x.Pid + ")" : ""), x.Detail },
                    x => x.Key,
                    x => x.Severity == "High" ? T.Bad : T.Warn);
                UpdateAuditButtons();
            });
            return;
        }

        if (auditTab == "ext") {
            var list = new List<BrowserExtension>();
            Work("Scanning browser extensions...", () => { list = Win.ScanBrowserExtensions(); }, () => {
                var knownSet = new HashSet<string>(en.GetKnownExtensions(), StringComparer.OrdinalIgnoreCase);
                int hi = list.Count(x => x.Risk == "High" && !knownSet.Contains(x.Key));
                auditNote.Text = list.Count + " extension(s) found (" + hi + " high-permission). High permission means wide access, not proof of malware — mark trusted ones as Known.";
                auditNote.ForeColor = hi > 0 ? T.Warn : T.Muted;
                var ordered = list
                    .OrderBy(x => knownSet.Contains(x.Key) ? 4
                        : x.Risk == "High" ? 0
                        : x.Risk == "Medium" ? 1
                        : x.Risk == "Low" ? 2
                        : 3)
                    .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                gAudit.Fill(ordered,
                    x => new[] { knownSet.Contains(x.Key) ? "Known" : x.Risk, x.Browser + " (" + x.Profile + ")", x.Name + (x.Version != "" ? " v" + x.Version : ""), x.Reasons },
                    x => x.Key,
                    x => knownSet.Contains(x.Key) ? T.Good
                        : x.Risk == "High" ? T.Bad
                        : x.Risk == "Medium" ? T.Warn
                        : x.Risk == "Built-in" ? T.Muted
                        : T.Text);
                UpdateAuditButtons();
            });
        } else if (auditTab == "excl") {
            UpdateAuditButtons();
            var list = new List<ExclusionItem>();
            Work("Reading Defender exclusions...", () => { list = Win.GetDefenderExclusions(); }, () => {
                int broad = list.Count(x => x.Broad);
                auditNote.Text = list.Count == 0
                    ? "No Microsoft Defender exclusions configured (good)."
                    : (list.Count + " exclusion(s) found (" + broad + " broad/dangerous). Malware often adds C:\\ or .exe exclusions here.");
                auditNote.ForeColor = broad > 0 ? T.Bad : T.Muted;
                gAudit.Fill(list,
                    x => new[] { x.Broad ? "HIGH" : "Normal", x.Kind, x.Value, x.Broad ? "Broad exclusion — hides threats from Defender" : "Scoped exclusion" },
                    x => x.Key,
                    x => x.Broad ? T.Bad : T.Text);
            });
        } else {
            UpdateAuditButtons();
            var list = new List<HostEntry>();
            Work("Reading Windows hosts file...", () => { list = Win.ReadHostsEntries(); }, () => {
                int bad = list.Count(x => x.Suspicious);
                auditNote.Text = list.Count == 0
                    ? "No custom entries in Windows hosts file (clean)."
                    : (list.Count + " custom entry/entries in hosts (" + bad + " suspicious).");
                auditNote.ForeColor = bad > 0 ? T.Bad : T.Muted;
                gAudit.Fill(list,
                    x => new[] { x.Suspicious ? "Suspicious" : "Custom", x.Ip, x.Host, x.Suspicious ? x.Reason : "Local / sinkhole override" },
                    x => x.Ip + "|" + x.Host,
                    x => x.Suspicious ? T.Bad : T.Text);
            });
        }
    }

    // ---- Scan ----
    Panel BuildScan() {
        var p = Page("Scan", "Check any download before opening it, or run a Microsoft Defender scan.");
        p.AllowDrop = true;
        p.DragEnter += (s, e) => {
            if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy;
        };
        p.DragDrop += (s, e) => {
            string[] files = e.Data.GetData(DataFormats.FileDrop) as string[];
            if (files != null && files.Length > 0 && File.Exists(files[0])) CheckSingleFile(files[0]);
        };

        scanNote = T.Lbl("Ready to scan. Drag & drop a file here or click Check a file.", 14, T.Text);
        scanNote.Dock = DockStyle.Top;
        scanNote.Height = T.P(30);

        scanOutput = new TextBox {
            Dock = DockStyle.Bottom,
            Height = T.P(140),
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = T.Side,
            ForeColor = T.Muted,
            Font = T.Mono(12),
            BorderStyle = BorderStyle.FixedSingle
        };

        gThreat = new Grid("Threat found by Defender", 35, "Status", 12, "Where", 58);

        btnCancelScan = new Btn("Cancel scan", () => { if (scanCts != null) scanCts.Cancel(); }, T.Bad);
        btnCancelScan.Enabled = false;

        btnVtKey = new Btn(en.HasVtKey ? "VT key: Set" : "VirusTotal key", ConfigureVtKey);

        var bar = Bar(
            new Btn("Check a file", () => {
                using (var d = new OpenFileDialog { Title = "Choose a downloaded file to check before opening" }) {
                    if (d.ShowDialog(this) == DialogResult.OK) CheckSingleFile(d.FileName);
                }
            }, T.Good),
            new Btn("Quick scan", () => Scan("Quick scan", "-Scan -ScanType 1")),
            new Btn("Full scan", () => Scan("Full scan", "-Scan -ScanType 2")),
            new Btn("Scan folder", () => {
                using (var d = new FolderBrowserDialog { Description = "Choose a folder to scan" }) {
                    if (d.ShowDialog(this) == DialogResult.OK) {
                        string dir = d.SelectedPath.TrimEnd('\\');
                        Scan("Folder scan", "-Scan -ScanType 3 -File \"" + dir + (dir.EndsWith(":") ? "\\\\" : "") + "\"");
                    }
                }
            }),
            new Btn("Update Defender", () => Scan("Update", "-SignatureUpdate")),
            btnVtKey,
            new Btn("Offline scan", () => {
                if (Ask("An offline scan restarts this PC immediately and takes ~15 minutes.\n\nSave your work first.", "Restart & scan", "Cancel", true)) {
                    Work("Starting offline scan...", () => { if (Win.OfflineScan() != 0) throw new Exception("Windows refused to start the offline scan."); });
                }
            }),
            new Btn("Windows Security", () => Process.Start("windowsdefender:")),
            btnCancelScan
        );
        bar.Height = T.P(84);

        Stack(p, bar, scanNote, scanOutput, new Panel { Dock = DockStyle.Bottom, Height = T.P(10) }, gThreat);
        return p;
    }

    void ConfigureVtKey() {
        string next;
        string msg = "Paste your free VirusTotal key to see live scores right inside DecoyGuard (like 0/72 Clean or 14/72 MALICIOUS).\n\nDecoyGuard only sends the file's fingerprint — it NEVER uploads your actual files.";
        if (DarkDialog.PromptSecret(this, "VirusTotal API Key (Optional)", msg, en.GetVtApiKey(), "https://www.virustotal.com/gui/my-apikey", "Get free API key", out next)) {
            Work("Saving setting...", () => en.SetVtApiKey(next), () => {
                btnVtKey.Text = en.HasVtKey ? "VT key: Set" : "VirusTotal key";
                btnVtKey.Width = TextRenderer.MeasureText(btnVtKey.Text, btnVtKey.Font).Width + T.P(26);
                Say(en.HasVtKey ? "VirusTotal API key saved." : "VirusTotal API key cleared.", T.Good);
            });
        }
    }

    void CheckSingleFile(string path) {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) { Say("File not found.", T.Warn); return; }
        Work("Checking " + Path.GetFileName(path) + "...", () => {
            var fi = new FileInfo(path);
            SigInfo sig = Win.CheckSignature(path);
            bool odd;
            string sigText = Logic.Describe(path, sig, en.F, out odd);
            string sha = Win.Sha256(path);

            string defText = "Unavailable";
            bool defThreat = false;
            try {
                int code = Win.Scan("-Scan -ScanType 3 -File \"" + path + "\"");
                if (code == 0) defText = "Clean (no threat found)";
                else if (code == 2) { defText = "THREAT FOUND!"; defThreat = true; }
                else defText = "Exited with code " + code;
            } catch (Exception x) {
                defText = "Could not run (" + x.Message + ")";
            }

            string vtText;
            bool vtThreat = false;
            if (en.HasVtKey && Logic.IsValidSha256(sha)) {
                try {
                    VtResult vt = Win.LookupVirusTotal(sha, en.GetVtApiKey());
                    vtText = vt.Summary;
                    vtThreat = vt.Malicious > 0;
                } catch (Exception x) {
                    vtText = "Lookup failed: " + x.Message;
                }
            } else {
                vtText = "No API key set (click VirusTotal below to view in browser)";
            }

            bool badSig = (sig.Status == SigStatus.Revoked || sig.Status == SigStatus.Invalid);
            string verdict = (defThreat || vtThreat || badSig)
                ? "DANGEROUS — do NOT run this file!"
                : odd ? "CAUTION — unsigned file, check VirusTotal before opening."
                : "No threat detected by these checks.";

            string body = "Verdict:    " + verdict
                + "\r\nFile:       " + path
                + "\r\nSize:       " + fi.Length.ToString("N0") + " bytes"
                + "\r\nSignature:  " + sigText
                + "\r\nDefender:   " + defText
                + "\r\nVirusTotal: " + vtText
                + "\r\nSHA-256:    " + (sha == "" ? "Unavailable" : sha);

            en.Log((defThreat || vtThreat || badSig) ? "Alert" : "Info", path,
                "Checked file: " + (defThreat ? "Defender THREAT" : "Defender OK") + " | VT: " + vtText);

            Action qAction = null;
            if (Logic.CanQuarantine(path, sig, en.F, Win.Me, false)) {
                qAction = () => ConfirmQuarantine(path, (defThreat || vtThreat) ? "Flagged by File Checker" : "Quarantined from File Checker", 0);
            }
            Post(() => DarkDialog.ShowDetails(this, "File Check: " + Path.GetFileName(path), body, sha, qAction));
        });
    }

    void AppendScanLine(string line) {
        if (scanOutput.TextLength > 20000) scanOutput.Clear();
        scanOutput.AppendText(line + Environment.NewLine);
    }

    void Scan(string name, string args) {
        if (scanning) { Say("A scan is already running.", T.Warn); return; }
        scanning = true;
        scanCts = new CancellationTokenSource();
        CancellationToken ct = scanCts.Token;
        btnCancelScan.Enabled = true;
        scanOutput.Clear();
        scanNote.ForeColor = T.Text;
        scanNote.Text = name + " started at " + DateTime.Now.ToString("HH:mm:ss") + "...";

        int code = -1;
        string err = null;
        Task.Run(() => {
            try {
                code = Win.ScanWithOutput(args, line => Post(() => AppendScanLine(line)), ct);
            } catch (Exception x) { err = x.Message; }
            Post(() => {
                scanning = false;
                btnCancelScan.Enabled = false;
                bool cancelled = (code == -2);
                bool foundThreat = (code == 2);
                bool ok = (err == null && code == 0);
                bool upd = (name == "Update");

                if (cancelled) {
                    scanNote.Text = name + " was cancelled.";
                    scanNote.ForeColor = T.Warn;
                } else if (err != null) {
                    scanNote.Text = err;
                    scanNote.ForeColor = T.Bad;
                } else if (upd) {
                    scanNote.Text = ok ? "Defender signatures are up to date." : "Signature update failed (exit " + code + "). Check Windows Security.";
                    scanNote.ForeColor = ok ? T.Good : T.Warn;
                } else if (foundThreat) {
                    scanNote.Text = name + " detected a threat! Open Windows Security immediately.";
                    scanNote.ForeColor = T.Bad;
                } else if (ok) {
                    scanNote.Text = name + " finished cleanly. No active threats found.";
                    scanNote.ForeColor = T.Good;
                } else {
                    scanNote.Text = name + " exited with code " + code + ". Check output below or Windows Security.";
                    scanNote.ForeColor = T.Warn;
                }
                en.Log(foundThreat ? "Alert" : (ok ? "Info" : "Alert"), "", scanNote.Text);
                LoadThreats();
            });
        });
    }

    void LoadThreats() {
        var l = new List<string[]>();
        Work("Reading Defender history...", () => { l = Win.Threats(); },
            () => gThreat.Fill(l.OrderBy(x => x[1] == "ACTIVE" ? 0 : 1), x => x, x => x[0] + x[2], x => x[1] == "ACTIVE" ? T.Bad : T.Text));
    }

    // ---- Activity ----
    Panel BuildActivity() {
        var p = Page("Activity", "Events, alerts, forensic details, and actions taken by DecoyGuard.");
        logSearch = new SearchBox(180);
        logSearch.TextChanged += (s, e) => FillLog();

        logFilter = new ComboBox {
            Width = T.P(110),
            DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = T.Card,
            ForeColor = T.Text,
            FlatStyle = FlatStyle.Flat,
            Font = T.F(13),
            Margin = new Padding(0, T.P(3), T.P(8), T.P(6))
        };
        logFilter.Items.AddRange(new object[] { "All", "Stopped", "Alert", "Fixed", "Error", "Info" });
        logFilter.SelectedIndex = 0;
        logFilter.SelectedIndexChanged += (s, e) => FillLog();

        gLog = new Grid("Time", 15, "Result", 9, "What happened", 44, "Program", 38);
        gLog.DoubleClick += (s, e) => InspectLog();

        Func<string> prog = () => {
            var r = gLog.Picked as LogRow;
            if (r != null && !string.IsNullOrEmpty(r.Program)) return r.Program;
            Say("Select a row that shows a program first.", T.Warn);
            return null;
        };

        var menu = DarkDialog.NewMenu();
        menu.Items.Add("Inspect details", null, (s, e) => InspectLog());
        menu.Items.Add("Show file", null, (s, e) => { string x = prog(); if (x != null) ShowFile(x); });
        menu.Items.Add("Copy SHA-256", null, (s, e) => {
            var r = gLog.Picked as LogRow;
            if (r != null && !string.IsNullOrEmpty(r.Sha256)) { try { Clipboard.SetText(r.Sha256); Say("SHA-256 copied.", T.Good); } catch { } }
            else if (r != null && !string.IsNullOrEmpty(r.Program)) CopySha256(r.Program);
        });
        menu.Items.Add("Check on VirusTotal", null, (s, e) => {
            var r = gLog.Picked as LogRow;
            if (r != null && !string.IsNullOrEmpty(r.Sha256)) Win.OpenUrlSafe("https://www.virustotal.com/gui/file/" + r.Sha256);
            else if (r != null && !string.IsNullOrEmpty(r.Program)) OpenVirusTotal(r.Program);
        });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Trust program / stop alerts", null, (s, e) => TrustPicked());
        menu.Items.Add("Unblock program", null, (s, e) => { string x = prog(); if (x != null) Work("Unblocking...", () => en.Unblock(x)); });
        menu.Items.Add("Quarantine file", null, (s, e) => { string x = prog(); if (x != null) ConfirmQuarantine(x, "Quarantined from Activity tab", 0); });
        gLog.ContextMenuStrip = menu;

        Stack(p, Bar(
            new Btn("Run safe test", () => Work("Starting self-test...", en.Test)),
            new Btn("Details", InspectLog),
            new Btn("Trust", TrustPicked),
            new Btn("Unblock", () => { string x = prog(); if (x != null) Work("Unblocking...", () => en.Unblock(x)); }),
            new Btn("View log", () => DarkDialog.ShowLogViewer(this, en.LogFile)),
            new Btn("Uninstall", () => Process.Start(Assembly.GetExecutingAssembly().Location, "--uninstall")),
            logFilter,
            logSearch
        ), gLog);
        return p;
    }

    // Only a watched-file alert may lead to access. Every other alert is just switched off.
    void TrustPicked() {
        var r = gLog.Picked as LogRow;
        if (r == null || string.IsNullOrEmpty(r.Program)) { Say("Select a row that shows a program first.", T.Warn); return; }
        if (r.File != "") {
            if (Ask("Let this program open your decoys and BROWSER PASSWORD files from now on?\n\n" + r.Program + "\n\nOnly do this for backup or sync apps you know.", "Allow access", "Cancel", true)) Work("Saving...", () => en.Trust(r.Program));
        } else if (r.CommandLine != "") {
            if (Ask("Stop alerts for this exact command?\n\n" + r.CommandLine)) Work("Saving...", () => en.Quiet(Logic.ShellQuietKey(r.CommandLine)));
        } else if (Ask("Stop miner and remote-tool alerts for this program?\n\n" + r.Program + "\n\nIt still cannot open your watched files.")) Work("Saving...", () => en.Quiet(r.Program));
    }

    void InspectLog() {
        var r = gLog.Picked as LogRow;
        if (r == null) { Say("Select an event row first.", T.Warn); return; }
        string body = "Time:      " + r.Time.ToString("yyyy-MM-dd HH:mm:ss")
            + "\r\nResult:    " + r.Kind
            + "\r\nSummary:   " + r.Text
            + "\r\nProgram:   " + (r.Program == "" ? "-" : r.Program)
            + (r.Pid > 0 ? " (PID " + r.Pid + ")" : "")
            + (r.File != "" ? "\r\nFile:      " + r.File : "")
            + (r.Access != "" ? "\r\nAccess:    " + r.Access : "")
            + (r.User != "" ? "\r\nUser:      " + r.User : "")
            + (r.Publisher != "" ? "\r\nSignature: " + r.Publisher : "")
            + (r.ParentPath != "" ? "\r\nParent:    " + r.ParentPath : "")
            + (r.CommandLine != "" ? "\r\nCommand:   " + r.CommandLine : "")
            + (r.Sha256 != "" ? "\r\nSHA-256:   " + r.Sha256 : "");
        DarkDialog.ShowDetails(this, "Event Details", body, r.Sha256);
    }

    void ReadOldLog() {
        try {
            if (!File.Exists(en.LogFile)) return;
            foreach (string l in File.ReadLines(en.LogFile).Reverse().Take(500).Reverse()) {
                string mainPart = l;
                string extra = "";
                int sep = l.IndexOf(" || ", StringComparison.Ordinal);
                if (sep > 0) {
                    mainPart = l.Substring(0, sep);
                    extra = l.Substring(sep + 4);
                }
                string[] a = mainPart.Split(new[] { " | " }, 4, StringSplitOptions.None);
                DateTime t;
                if (a.Length == 4 && DateTime.TryParse(a[0], out t) && !a[3].EndsWith(" to the network.")) { // old port noise
                    var row = new LogRow { Time = t, Kind = a[1], Program = a[2], Text = a[3] };
                    if (extra != "") {
                        foreach (string kv in extra.Split(';')) {
                            string tr = kv.Trim();
                            int eq = tr.IndexOf('=');
                            if (eq <= 0) continue;
                            string k = tr.Substring(0, eq).Trim();
                            string v = tr.Substring(eq + 1).Trim();
                            if (k == "file") row.File = v;
                            else if (k == "access") row.Access = v;
                            else if (k == "user") row.User = v;
                            else if (k == "pub") row.Publisher = v;
                            else if (k == "sha256") row.Sha256 = v;
                            else if (k == "parent") row.ParentPath = v;
                            else if (k == "cmd") row.CommandLine = v;
                            else if (k == "pid") { int pid; if (int.TryParse(v, out pid)) row.Pid = pid; }
                        }
                    }
                    log.Add(row);
                }
            }
        } catch (IOException) { }
    }

    static Color KindColor(string k) {
        return k == "Stopped" || k == "Error" ? T.Bad : k == "Alert" ? T.Warn : k == "Fixed" || k == "Passed" ? T.Good : T.Text;
    }

    void FillLog() {
        string q = (logSearch.Text ?? "").Trim().ToLowerInvariant();
        string kind = logFilter.SelectedItem as string ?? "All";
        var filtered = Enumerable.Reverse(log).Where(r =>
            (kind == "All" || string.Equals(r.Kind, kind, StringComparison.OrdinalIgnoreCase))
            && (q == "" || (r.Text ?? "").ToLowerInvariant().Contains(q)
                || (r.Program ?? "").ToLowerInvariant().Contains(q)
                || (r.File ?? "").ToLowerInvariant().Contains(q)))
            .Take(500)
            .ToList();

        gLog.Fill(filtered,
            r => new[] { r.Time.ToString("d MMM, HH:mm:ss"), r.Kind, r.Text, r.Program },
            r => r.Time.Ticks + "|" + r.Text,
            r => KindColor(r.Kind));
    }

    void OnLog(LogRow r) {
        log.Add(r);
        if (log.Count > 2000) log.RemoveRange(0, log.Count - 2000);
        logDirty = true;
        if (r.Kind == "Stopped" || r.Kind == "Alert" || r.Kind == "Fixed" || r.Kind == "Passed") {
            tray.ShowBalloonTip(7000,
                r.Kind == "Passed" ? "Test passed" : r.Kind == "Stopped" ? "Program stopped" : r.Kind == "Fixed" ? "Protection repaired" : "DecoyGuard alert",
                (string.IsNullOrEmpty(r.Program) ? "" : r.Program + "\n") + r.Text,
                r.Kind == "Stopped" ? ToolTipIcon.Error : r.Kind == "Alert" ? ToolTipIcon.Warning : ToolTipIcon.Info);
        }
    }
}

static class Program {
    static bool OfferInstall() {
        bool have = File.Exists(Win.InstalledExe);
        string mine = Win.VersionOf(Win.Me);
        string text = have
            ? "Version " + Win.VersionOf(Win.InstalledExe) + " is installed. Replace it with version " + mine + "?\n\nYour settings, trusted apps, and activity log are preserved."
            : "Install DecoyGuard " + mine + "?\n\nInstall folder:\n" + Path.GetDirectoryName(Win.InstalledExe) + "\n\nProgram Files requires administrator privileges to modify, protecting the binary from standard-user tampering. Choose No to run portably from this folder.";
        DialogResult r = MessageBox.Show(text, have ? "Update DecoyGuard" : "Install DecoyGuard",
            have ? MessageBoxButtons.OKCancel : MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
        if (r == DialogResult.Cancel) return true;
        if (r == DialogResult.No) return false;
        Win.CloseOthers();
        Win.Install();
        Process.Start(new ProcessStartInfo(Win.InstalledExe) { UseShellExecute = false });
        return true;
    }

    static void Uninstall() {
        int held = Win.ListQuarantine(Path.Combine(Win.Folders().ProgramData, @"DecoyGuard\Quarantine")).Count;
        if (!DarkDialog.Ask(null, "Uninstall DecoyGuard",
            "Uninstall DecoyGuard?\n\n" + (held > 0 ? held + " quarantined file(s) will be deleted forever. Restore any you need first, in Decoys & Rules > Quarantine.\n\n" : "") + "This removes generated decoy files, deletes DecoyGuard firewall rules, restores Windows auditing settings, and deletes settings and logs.\n\nWindows Firewall and Microsoft Defender stay enabled.",
            "Uninstall", "Cancel", true)) return;

        Win.CloseOthers();
        var en = new Engine();
        var errors = new List<string>();
        en.Logged += r => { if (r.Kind == "Error") errors.Add(r.Text); };
        en.RemoveEverything();

        if (errors.Count > 0) {
            DarkDialog.ShowInfo(null, "DecoyGuard - Uninstall incomplete",
                "Some changes could not be undone, so DecoyGuard remains installed to prevent orphaned rules.\n\nPlease review and try again:\n\n" + string.Join("\n", errors.ToArray()));
            return;
        }

        string msg = "DecoyGuard has been uninstalled." + (Logic.Same(Win.Me, Win.InstalledExe) ? "" : "\n\nYou can also delete this folder:\n" + Path.GetDirectoryName(Win.Me));
        DarkDialog.ShowInfo(null, "DecoyGuard", msg);
        // Schedule self-deletion ONLY AFTER the confirmation dialog has closed (fixes the 4-second lock race).
        Win.DeleteInstall(en.StateDir);
    }

    [STAThread]
    static void Main(string[] a) {
        if (a.Length == 2 && (a[0] == "--test-read" || a[0] == "--read")) {
            try { File.ReadAllText(a[1]); } catch { }
            Thread.Sleep(4000);
            return;
        }
        if (a.Length == 2 && a[0] == "--after-update") {
            try { Win.CleanupOldUpdateFiles(Win.PrepareStateDir(), null); } catch { }
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using (var g = Graphics.FromHwnd(IntPtr.Zero)) T.S = g.DpiX / 96f;

        try {
            if (a.Contains("--uninstall")) { Uninstall(); return; }
            if (!a.Contains("--tray") && !Logic.Same(Win.Me, Win.InstalledExe) && OfferInstall()) return;
        } catch (Exception x) {
            DarkDialog.ShowInfo(null, "DecoyGuard", "Setup could not finish:\n\n" + x.Message);
            return;
        }

        bool mine;
        using (EventWaitHandle show = Win.CreateSingleInstanceEvent(out mine)) {
            if (!mine) { show.Set(); return; }
            Application.ThreadException += (s, e) => DarkDialog.ShowInfo(null, "DecoyGuard Error", e.Exception.Message);
            Main m;
            try { m = new Main(new Engine(), a.Contains("--tray")); }
            catch (Exception x) { DarkDialog.ShowInfo(null, "DecoyGuard", "DecoyGuard could not start:\n\n" + x.Message); return; }
            new Thread(() => {
                while (true) {
                    try { show.WaitOne(); m.BeginInvoke(new Action(m.Reveal)); }
                    catch { return; }
                }
            }) { IsBackground = true }.Start();
            Application.Run(m);
        }
    }
}
}
