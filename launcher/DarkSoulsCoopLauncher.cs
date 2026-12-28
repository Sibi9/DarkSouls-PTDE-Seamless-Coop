using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using Microsoft.Win32;

namespace DarkSoulsCoopLauncher
{
    public class MainWindow : Window
    {
        private readonly string _appDir;
        private readonly string _xliveIni;
        private readonly string _liteIni;
        private readonly string _avatarFile;

        private RadioButton _rbOnline;
        private RadioButton _rbOffline;
        private Border _onlinePanel;
        private TextBox _txtRoom;
        private ComboBox _cmbProfile;
        private CheckBox _chkVoice;
        private Ellipse _avatarPreview;
        private TextBlock _txtAvatarStatus;
        private TextBlock _txtStatus;

        public MainWindow()
        {
            _appDir = AppDomain.CurrentDomain.BaseDirectory;
            _xliveIni = System.IO.Path.Combine(_appDir, "xlive.ini");
            _liteIni = System.IO.Path.Combine(_appDir, "xlivelite.ini");
            _avatarFile = System.IO.Path.Combine(_appDir, "coop_avatar.png");

            Title = "مشغّل التعاون — Dark Souls PTDE Co-op";
            Width = 540;
            Height = 610;
            ResizeMode = ResizeMode.NoResize;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            FlowDirection = FlowDirection.RightToLeft;
            Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(18, 17, 15));
            Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(235, 224, 200));
            FontFamily = new System.Windows.Media.FontFamily("Segoe UI, Tahoma");

            BuildUi();
            LoadState();
        }

        private System.Windows.Media.Brush HexBrush(string hex)
        {
            return (System.Windows.Media.Brush)new BrushConverter().ConvertFromString(hex);
        }

        private Button MakeButton(string text, string bgHex, string fgHex)
        {
            var btn = new Button
            {
                Content = text,
                Padding = new Thickness(12, 7, 12, 7),
                Background = HexBrush(bgHex),
                Foreground = HexBrush(fgHex),
                BorderBrush = HexBrush("#6B5732"),
                BorderThickness = new Thickness(1),
                FontSize = 13,
                Cursor = System.Windows.Input.Cursors.Hand
            };
            return btn;
        }

        private void BuildUi()
        {
            var root = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            var stack = new StackPanel { Margin = new Thickness(24, 20, 24, 20) };
            root.Content = stack;
            Content = root;

            // Header
            stack.Children.Add(new TextBlock
            {
                Text = "DARK SOULS: PTDE — التعاون الجماعي",
                FontSize = 20,
                FontWeight = FontWeights.Bold,
                Foreground = HexBrush("#D8B467"),
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 0, 0, 4)
            });
            stack.Children.Add(new TextBlock
            {
                Text = "لعب مجاني بالكامل حتى 4 لاعبين • شبكة محلية + إنترنت + صوت مدمج",
                FontSize = 12,
                Foreground = HexBrush("#A89C82"),
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 0, 0, 16)
            });

            // Separator
            stack.Children.Add(new Border
            {
                Height = 1,
                Background = HexBrush("#4C3D24"),
                Margin = new Thickness(0, 0, 0, 16)
            });

            // Mode selector card
            var modeCard = MakeCard();
            var modeStack = new StackPanel();
            modeCard.Child = modeStack;
            modeStack.Children.Add(MakeLabel("وضع اللعب"));
            var modeRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 6, 0, 0) };
            _rbOnline = new RadioButton
            {
                Content = "أونلاين (تعاوني حتى 4 لاعبين)",
                Foreground = HexBrush("#F0E6D0"),
                FontSize = 13.5,
                Margin = new Thickness(0, 0, 22, 0),
                IsChecked = true
            };
            _rbOffline = new RadioButton
            {
                Content = "أوفلاين (فردي)",
                Foreground = HexBrush("#F0E6D0"),
                FontSize = 13.5
            };
            _rbOnline.Checked += OnModeChanged;
            _rbOffline.Checked += OnModeChanged;
            modeRow.Children.Add(_rbOnline);
            modeRow.Children.Add(_rbOffline);
            modeStack.Children.Add(modeRow);
            stack.Children.Add(modeCard);

            // Profile preservation card
            var profCard = MakeCard();
            var profStack = new StackPanel();
            profCard.Child = profStack;
            profStack.Children.Add(MakeLabel("ملف الحفظ (البروفايل)"));
            profStack.Children.Add(new TextBlock
            {
                Text = "يتم البحث تلقائيًا عن ملفات الحفظ السابقة حتى لا يختفي حفظك:",
                FontSize = 11.5,
                Foreground = HexBrush("#A89C82"),
                Margin = new Thickness(0, 2, 0, 6)
            });
            _cmbProfile = new ComboBox
            {
                IsEditable = false,
                FontSize = 13,
                Padding = new Thickness(8, 5, 8, 5),
                Background = HexBrush("#2A2620"),
                Foreground = HexBrush("#1E1A15")
            };
            profStack.Children.Add(_cmbProfile);
            stack.Children.Add(profCard);

            // Online panel (RoomCode + Voice + Avatar)
            _onlinePanel = MakeCard();
            var onStack = new StackPanel();
            _onlinePanel.Child = onStack;

            onStack.Children.Add(MakeLabel("كود الغرفة (RoomCode)"));
            onStack.Children.Add(new TextBlock
            {
                Text = "أدخل نفس الكود مع أصدقائك لكي لا يدخل أي لاعب غريب إلى عالمكم:",
                FontSize = 11.5,
                Foreground = HexBrush("#A89C82"),
                Margin = new Thickness(0, 2, 0, 6)
            });

            var roomRow = new Grid();
            roomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            roomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            roomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _txtRoom = new TextBox
            {
                FontSize = 14,
                FontFamily = new System.Windows.Media.FontFamily("Consolas, Courier New"),
                Padding = new Thickness(8, 6, 8, 6),
                Background = HexBrush("#12100E"),
                Foreground = HexBrush("#E8C97A"),
                BorderBrush = HexBrush("#6B5732"),
                FlowDirection = FlowDirection.LeftToRight,
                TextAlignment = TextAlignment.Center
            };
            Grid.SetColumn(_txtRoom, 0);
            roomRow.Children.Add(_txtRoom);

            var btnGen = MakeButton("توليد", "#2E261A", "#E8C97A");
            btnGen.Margin = new Thickness(8, 0, 0, 0);
            btnGen.Click += (s, e) => { _txtRoom.Text = GenerateRoomCode(); _txtStatus.Text = "تم توليد كود غرفة جديد — شاركه مع أصدقائك."; };
            Grid.SetColumn(btnGen, 1);
            roomRow.Children.Add(btnGen);

            var btnCopy = MakeButton("نسخ", "#2E261A", "#E8C97A");
            btnCopy.Margin = new Thickness(6, 0, 0, 0);
            btnCopy.Click += (s, e) =>
            {
                if (!string.IsNullOrWhiteSpace(_txtRoom.Text))
                {
                    Clipboard.SetText(_txtRoom.Text.Trim());
                    _txtStatus.Text = "تم نسخ كود الغرفة إلى الحافظة.";
                }
            };
            Grid.SetColumn(btnCopy, 2);
            roomRow.Children.Add(btnCopy);
            onStack.Children.Add(roomRow);

            // Voice toggle
            _chkVoice = new CheckBox
            {
                Content = "تفعيل الدردشة الصوتية داخل اللعبة (زر T: فتح المايك / كتمه)",
                Foreground = HexBrush("#F0E6D0"),
                FontSize = 13,
                Margin = new Thickness(0, 14, 0, 10),
                IsChecked = true
            };
            onStack.Children.Add(_chkVoice);

            // Avatar picker row
            onStack.Children.Add(MakeLabel("صورة اللاعب (Avatar) — اختياري"));
            var avRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 2) };
            _avatarPreview = new Ellipse
            {
                Width = 60,
                Height = 60,
                Stroke = HexBrush("#E8C97A"),
                StrokeThickness = 2,
                Fill = HexBrush("#2A241B")
            };
            avRow.Children.Add(_avatarPreview);

            var avBtns = new StackPanel { Margin = new Thickness(14, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            var avBtnRow = new StackPanel { Orientation = Orientation.Horizontal };
            var btnPick = MakeButton("اختيار صورة", "#2E261A", "#E8C97A");
            btnPick.Click += OnPickAvatar;
            var btnClear = MakeButton("شعار عشوائي", "#221E1A", "#C8BEA8");
            btnClear.Margin = new Thickness(8, 0, 0, 0);
            btnClear.Click += OnClearAvatar;
            avBtnRow.Children.Add(btnPick);
            avBtnRow.Children.Add(btnClear);
            avBtns.Children.Add(avBtnRow);

            _txtAvatarStatus = new TextBlock
            {
                Text = "يُستخدم شعار فريد تلقائي لكل لاعب عند عدم اختيار صورة.",
                FontSize = 11,
                Foreground = HexBrush("#A89C82"),
                Margin = new Thickness(0, 5, 0, 0)
            };
            avBtns.Children.Add(_txtAvatarStatus);
            avRow.Children.Add(avBtns);
            onStack.Children.Add(avRow);

            stack.Children.Add(_onlinePanel);

            // Launch button
            var btnLaunch = new Button
            {
                Content = "ابدأ اللعبة",
                FontSize = 17,
                FontWeight = FontWeights.Bold,
                Padding = new Thickness(20, 12, 20, 12),
                Margin = new Thickness(0, 14, 0, 8),
                Background = HexBrush("#9C762F"),
                Foreground = HexBrush("#12100E"),
                BorderBrush = HexBrush("#E8C97A"),
                BorderThickness = new Thickness(1.5),
                Cursor = System.Windows.Input.Cursors.Hand
            };
            btnLaunch.Click += OnLaunch;
            stack.Children.Add(btnLaunch);

            _txtStatus = new TextBlock
            {
                Text = "",
                FontSize = 12,
                Foreground = HexBrush("#D8B467"),
                HorizontalAlignment = HorizontalAlignment.Center,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 4, 0, 0)
            };
            stack.Children.Add(_txtStatus);
        }

        private Border MakeCard()
        {
            return new Border
            {
                Background = HexBrush("#1B1814"),
                BorderBrush = HexBrush("#3E3220"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 12, 14, 12),
                Margin = new Thickness(0, 0, 0, 12)
            };
        }

        private TextBlock MakeLabel(string text)
        {
            return new TextBlock
            {
                Text = text,
                FontSize = 13.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = HexBrush("#D8B467")
            };
        }

        private void OnModeChanged(object sender, RoutedEventArgs e)
        {
            if (_onlinePanel == null) return;
            _onlinePanel.Visibility = (_rbOnline.IsChecked == true) ? Visibility.Visible : Visibility.Collapsed;
        }

        private static string GenerateRoomCode()
        {
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            byte[] buf = new byte[8];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(buf);
            var sb = new StringBuilder(9);
            for (int i = 0; i < 8; i++)
            {
                if (i == 4) sb.Append('-');
                sb.Append(alphabet[buf[i] % alphabet.Length]);
            }
            return sb.ToString();
        }

        private static bool IsSafeProfileName(string name)
        {
            if (string.IsNullOrWhiteSpace(name) || name.Length > 15) return false;
            foreach (char c in name)
            {
                if (c < 33 || c > 126) return false;
                if ("#<>[]{}|\\/:*?\"".IndexOf(c) >= 0) return false;
            }
            return true;
        }

        private static string MakeSafeMachineName()
        {
            var sb = new StringBuilder();
            foreach (char c in Environment.MachineName)
            {
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')
                    sb.Append(c);
                if (sb.Length >= 15) break;
            }
            return sb.Length > 0 ? sb.ToString() : "Player1";
        }

        private List<string> ScanExistingProfiles()
        {
            var found = new List<string>();
            try
            {
                string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                string dsDir = System.IO.Path.Combine(docs, "NBGI", "DarkSouls");
                if (Directory.Exists(dsDir))
                {
                    var dirs = Directory.GetDirectories(dsDir)
                        .Select(d => new DirectoryInfo(d))
                        .Where(di => File.Exists(System.IO.Path.Combine(di.FullName, "DRAKS0005.sl2")) && IsSafeProfileName(di.Name))
                        .OrderByDescending(di => File.GetLastWriteTimeUtc(System.IO.Path.Combine(di.FullName, "DRAKS0005.sl2")));
                    foreach (var di in dirs) found.Add(di.Name);
                }
            }
            catch { }
            return found;
        }

        private void LoadState()
        {
            // Mode & Profile
            string onlineVal = ReadIniValue(_xliveIni, "Online");
            if (onlineVal == "0") _rbOffline.IsChecked = true;
            else _rbOnline.IsChecked = true;
            OnModeChanged(null, null);

            string curUser = ReadIniValue(_xliveIni, "UserName");
            var profiles = ScanExistingProfiles();
            _cmbProfile.Items.Clear();
            foreach (var p in profiles) _cmbProfile.Items.Add(p);

            string safeMachine = MakeSafeMachineName();
            if (!profiles.Contains(safeMachine, StringComparer.OrdinalIgnoreCase))
                _cmbProfile.Items.Add(safeMachine + " (جديد)");

            int selIdx = 0;
            if (!string.IsNullOrEmpty(curUser) && !curUser.Equals("auto", StringComparison.OrdinalIgnoreCase))
            {
                for (int i = 0; i < _cmbProfile.Items.Count; i++)
                {
                    string item = _cmbProfile.Items[i].ToString();
                    string clean = item.Replace(" (جديد)", "");
                    if (clean.Equals(curUser, StringComparison.OrdinalIgnoreCase)) { selIdx = i; break; }
                }
            }
            if (_cmbProfile.Items.Count > 0) _cmbProfile.SelectedIndex = selIdx;

            // RoomCode & Voice
            string room = ReadIniValue(_liteIni, "RoomCode");
            if (string.IsNullOrWhiteSpace(room) || room.Equals("auto", StringComparison.OrdinalIgnoreCase))
                room = GenerateRoomCode();
            _txtRoom.Text = room;

            string voiceEn = ReadIniValue(_liteIni, "EnableVoice");
            _chkVoice.IsChecked = (voiceEn != "0");

            RefreshAvatarPreview();
        }

        private void RefreshAvatarPreview()
        {
            try
            {
                if (File.Exists(_avatarFile))
                {
                    var bi = new BitmapImage();
                    bi.BeginInit();
                    bi.CacheOption = BitmapCacheOption.OnLoad;
                    bi.UriSource = new Uri(_avatarFile, UriKind.Absolute);
                    bi.EndInit();
                    bi.Freeze();
                    _avatarPreview.Fill = new ImageBrush(bi) { Stretch = Stretch.UniformToFill };
                    _txtAvatarStatus.Text = "صورة مخصصة نشطة (coop_avatar.png).";
                    return;
                }
            }
            catch { }
            _avatarPreview.Fill = HexBrush("#2A241B");
            _txtAvatarStatus.Text = "يُستخدم شعار فريد تلقائي لكل لاعب عند عدم اختيار صورة.";
        }

        private void OnPickAvatar(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "اختر صورة اللاعب",
                Filter = "الصور (*.png;*.jpg;*.jpeg;*.bmp)|*.png;*.jpg;*.jpeg;*.bmp"
            };
            if (dlg.ShowDialog() != true) return;
            try
            {
                using (var src = new Bitmap(dlg.FileName))
                {
                    int side = Math.Min(src.Width, src.Height);
                    int sx = (src.Width - side) / 2;
                    int sy = (src.Height - side) / 2;
                    using (var dst = new Bitmap(128, 128, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
                    using (var g = Graphics.FromImage(dst))
                    {
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.SmoothingMode = SmoothingMode.AntiAlias;
                        g.DrawImage(src, new System.Drawing.Rectangle(0, 0, 128, 128), sx, sy, side, side, GraphicsUnit.Pixel);
                        dst.Save(_avatarFile, ImageFormat.Png);
                    }
                }
                RefreshAvatarPreview();
                _txtStatus.Text = "تم حفظ صورة اللاعب بنجاح (128×128 PNG).";
            }
            catch (Exception ex)
            {
                _txtStatus.Text = "تعذّر تحميل الصورة: " + ex.Message;
            }
        }

        private void OnClearAvatar(object sender, RoutedEventArgs e)
        {
            try { if (File.Exists(_avatarFile)) File.Delete(_avatarFile); } catch { }
            RefreshAvatarPreview();
            _txtStatus.Text = "سيتم استخدام شعار عشوائي فريد داخل اللعبة.";
        }

        private static string ReadIniValue(string path, string key)
        {
            if (!File.Exists(path)) return "";
            try
            {
                foreach (string raw in File.ReadAllLines(path))
                {
                    string line = raw.Trim();
                    if (line.Length == 0 || line[0] == ';' || line[0] == '#' || line[0] == '[') continue;
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = line.Substring(0, eq).Trim();
                    if (k.Equals(key, StringComparison.OrdinalIgnoreCase))
                    {
                        string v = line.Substring(eq + 1);
                        int sc = v.IndexOf(';'); if (sc >= 0) v = v.Substring(0, sc);
                        int hc = v.IndexOf('#'); if (hc >= 0) v = v.Substring(0, hc);
                        return v.Trim();
                    }
                }
            }
            catch { }
            return "";
        }

        private static void WriteIniKey(string path, string section, string key, string value)
        {
            var lines = File.Exists(path) ? File.ReadAllLines(path).ToList() : new List<string>();
            int secStart = -1, secEnd = lines.Count;
            string secHeader = "[" + section + "]";
            for (int i = 0; i < lines.Count; i++)
            {
                string t = lines[i].Trim();
                if (t.StartsWith("[") && t.EndsWith("]"))
                {
                    if (secStart >= 0) { secEnd = i; break; }
                    if (t.Equals(secHeader, StringComparison.OrdinalIgnoreCase)) secStart = i;
                }
            }
            if (secStart < 0)
            {
                if (lines.Count > 0 && lines[lines.Count - 1].Trim().Length > 0) lines.Add("");
                lines.Add(secHeader);
                lines.Add(key + "=" + value);
            }
            else
            {
                bool updated = false;
                for (int i = secStart + 1; i < secEnd; i++)
                {
                    string t = lines[i].Trim();
                    if (t.Length == 0 || t[0] == ';' || t[0] == '#') continue;
                    int eq = t.IndexOf('=');
                    if (eq > 0 && t.Substring(0, eq).Trim().Equals(key, StringComparison.OrdinalIgnoreCase))
                    {
                        lines[i] = key + "=" + value;
                        updated = true;
                        break;
                    }
                }
                if (!updated) lines.Insert(secEnd, key + "=" + value);
            }
            File.WriteAllLines(path, lines, Encoding.ASCII);
        }

        private void OnLaunch(object sender, RoutedEventArgs e)
        {
            bool online = (_rbOnline.IsChecked == true);
            string selectedProf = (_cmbProfile.SelectedItem != null)
                ? _cmbProfile.SelectedItem.ToString().Replace(" (جديد)", "").Trim()
                : "auto";
            if (!IsSafeProfileName(selectedProf)) selectedProf = "auto";

            WriteIniKey(_xliveIni, "General", "Online", online ? "1" : "0");
            WriteIniKey(_xliveIni, "General", "UserName", selectedProf);

            if (online)
            {
                string room = (_txtRoom.Text ?? "").Trim();
                if (string.IsNullOrEmpty(room))
                {
                    room = GenerateRoomCode();
                    _txtRoom.Text = room;
                }
                WriteIniKey(_liteIni, "Peer", "AutoDiscover", "1");
                WriteIniKey(_liteIni, "Peer", "RoomCode", room);
                WriteIniKey(_liteIni, "WAN", "EnableWan", "1");
                WriteIniKey(_liteIni, "WAN", "SignalUrl", "https://ntfy.sh");
                WriteIniKey(_liteIni, "Coop", "FourPlayerCoop", "1");
                WriteIniKey(_liteIni, "Voice", "EnableVoice", (_chkVoice.IsChecked == true) ? "1" : "0");
                WriteIniKey(_liteIni, "Voice", "VoiceKey", "T");
                WriteIniKey(_liteIni, "Voice", "AvatarPath", "coop_avatar.png");
            }

            string exePath = System.IO.Path.Combine(_appDir, "DARKSOULS.exe");
            if (!File.Exists(exePath))
            {
                _txtStatus.Text = "لم يتم العثور على DARKSOULS.exe في نفس المجلد.";
                MessageBox.Show("ضع DarkSoulsCoop.exe داخل مجلد اللعبة بجانب DARKSOULS.exe ثم أعد المحاولة.",
                    "Dark Souls Co-op", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = exePath,
                    WorkingDirectory = _appDir,
                    UseShellExecute = true
                });
                Close();
            }
            catch (Exception ex)
            {
                _txtStatus.Text = "فشل تشغيل اللعبة: " + ex.Message;
            }
        }
    }

    public static class Program
    {
        [STAThread]
        public static void Main()
        {
            var app = new Application();
            app.Run(new MainWindow());
        }
    }
}
