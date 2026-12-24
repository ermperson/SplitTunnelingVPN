using System;
using System.Reflection;

using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: AssemblyTitle("SplitTunnelingVPN")]
[assembly: AssemblyProduct("SplitTunnelingVPN")]
[assembly: AssemblyDescription("Раздельное туннелирование VPN")]
[assembly: AssemblyVersion("1.0.48.0")]
[assembly: AssemblyFileVersion("1.0.48.0")]

namespace SplitTunnelingVPN
{
    // ------------------------------------------------------------------ общее

    internal static class Os
    {
        public static Encoding ConsoleCodePage()
        {
            try { return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage); }
            catch { return Encoding.GetEncoding(866); }
        }

        public static int Run(string file, string args, out string output)
        {
            return Run(file, args, out output, 20000);
        }

        // stdout и stderr читаются одновременно, ожидание ограничено и процесс
        // принудительно завершается по таймауту. Раньше ReadToEnd() мог ждать
        // вечно, а WaitForExit(20000) срабатывал уже после чтения.
        public static int Run(string file, string args, out string output, int timeoutMs)
        {
            output = string.Empty;
            try
            {
                var psi = new ProcessStartInfo(file, args)
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    StandardOutputEncoding = ConsoleCodePage(),
                    StandardErrorEncoding = ConsoleCodePage()
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) return -1;
                    var so = new StringBuilder();
                    var se = new StringBuilder();
                    var outDone = new ManualResetEventSlim(false);
                    var errDone = new ManualResetEventSlim(false);
                    p.OutputDataReceived += (s, ev) =>
                    {
                        if (ev.Data == null) { try { outDone.Set(); } catch { } }
                        else { lock (so) so.AppendLine(ev.Data); }
                    };
                    p.ErrorDataReceived += (s, ev) =>
                    {
                        if (ev.Data == null) { try { errDone.Set(); } catch { } }
                        else { lock (se) se.AppendLine(ev.Data); }
                    };
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();
                    bool exited = p.WaitForExit(timeoutMs);
                    if (!exited)
                    {
                        try { p.Kill(); } catch { }
                        try { p.WaitForExit(2000); } catch { }
                        outDone.Wait(500);
                        errDone.Wait(500);
                        output = "превышено время ожидания";
                        return -1;
                    }
                    // После WaitForExit(timeout) даём асинхронным чтениям дописать буфер.
                    try { p.WaitForExit(); } catch { }
                    outDone.Wait(500);
                    errDone.Wait(500);
                    string outText, errText;
                    lock (so) outText = so.ToString();
                    lock (se) errText = se.ToString();
                    output = (outText + errText).Trim();
                    return p.ExitCode;
                }
            }
            catch (Exception ex)
            {
                output = ex.Message;
                return -1;
            }
        }

        public static string Run(string file, string args)
        {
            string o;
            Run(file, args, out o);
            return o;
        }
    }

    // ------------------------------------------------------------------ файлы

    // Атомарная запись: сначала .tmp с Flush(true), затем замена основного файла.
    // Предыдущая версия остаётся в .bak и используется при ошибке чтения.
    internal static class SafeFile
    {
        public static bool WriteAllText(string path, string text, Encoding encoding)
        {
            string tmp = path + ".tmp";
            try
            {
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var sw = new StreamWriter(fs, encoding))
                {
                    sw.Write(text ?? string.Empty);
                    sw.Flush();
                    fs.Flush(true);
                }
                if (File.Exists(path))
                {
                    string bak = path + ".bak";
                    try
                    {
                        File.Replace(tmp, path, bak, true);
                    }
                    catch
                    {
                        // На экзотических ФС Replace недоступен — оставляем резервную
                        // копию и перезаписываем основной файл, не удаляя его
                        // (окно, когда основного файла нет вовсе, не создаём).
                        try { File.Copy(path, bak, true); } catch { }
                        File.Copy(tmp, path, true);
                        File.Delete(tmp);
                    }
                }
                else File.Move(tmp, path);
                return true;
            }
            catch
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                return false;
            }
        }
    }

    internal static class Log
    {
        private static readonly object Sync = new object();
        private static readonly Dictionary<string, DateTime> Throttled = new Dictionary<string, DateTime>();
        public static event Action<string> Line;

        public static void Write(string message)
        {
            string text = DateTime.Now.ToString("HH:mm:ss") + "  " + message;
            try
            {
                lock (Sync)
                {
                    Directory.CreateDirectory(Config.Dir);
                    if (File.Exists(Config.LogPath) && new FileInfo(Config.LogPath).Length > 1024 * 1024)
                        File.Delete(Config.LogPath);
                    File.AppendAllText(Config.LogPath, text + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
            var handler = Line;
            if (handler != null) handler(text);
        }

        // Повторяющиеся диагностические сообщения (нет шлюза, DNS-ошибка)
        // не должны писаться в файл и журнал каждые 9/60 секунд.
        public static void WriteThrottled(string key, string message, int seconds)
        {
            bool write = false;
            lock (Sync)
            {
                DateTime last;
                if (!Throttled.TryGetValue(key, out last) ||
                    (DateTime.UtcNow - last).TotalSeconds >= seconds)
                {
                    Throttled[key] = DateTime.UtcNow;
                    write = true;
                }
            }
            if (write) Write(message);
        }

        public static void ResetThrottle(string key)
        {
            lock (Sync) Throttled.Remove(key);
        }
    }

    // ------------------------------------------------------------------ конфиг

    public class SiteItem
    {
        public string Value;
        public bool Enabled = true;
        public int Order = int.MinValue;

        public SiteItem() { }
        public SiteItem(string value) { Value = value; }
        public SiteItem(string value, bool enabled) { Value = value; Enabled = enabled; }
    }

    public class SiteGroup
    {
        public string Title;
        public bool Builtin;                 // стандартный набор: удалять нельзя
        public bool Enabled = true;
        public bool Snapshot;                // группа из snapshot.txt
        public List<SiteItem> Items = new List<SiteItem>();
        public List<SiteGroup> Children = new List<SiteGroup>();
        // Позиция среди ВСЕХ соседей (папок и адресов) внутри родителя.
        // Раньше папки и адреса хранились раздельно и при отрисовке все папки
        // всегда шли первыми — из-за этого нельзя было поставить подпапку
        // между адресами или выше другой подпапки.
        public int Order = int.MinValue;

        public SiteGroup() { }
        public SiteGroup(string title) { Title = title; }
        public SiteGroup(string title, IEnumerable<string> items)
        {
            Title = title;
            foreach (var i in items) Items.Add(new SiteItem(i));
        }

        public int NextOrder()
        {
            int max = -1;
            foreach (var child in Children) if (child.Order > max) max = child.Order;
            foreach (var item in Items) if (item.Order > max) max = item.Order;
            return max + 1;
        }

        public void AppendItem(SiteItem item)
        {
            item.Order = NextOrder();
            Items.Add(item);
        }

        public void AppendGroup(SiteGroup child)
        {
            child.Order = NextOrder();
            Children.Add(child);
        }

        // Папки и адреса в одном порядке. Внутри списков Children/Items
        // поддерживается сортировка по Order, поэтому сливаем два списка.
        public List<object> OrderedEntries()
        {
            var result = new List<object>(Children.Count + Items.Count);
            int ci = 0, ii = 0;
            while (ci < Children.Count || ii < Items.Count)
            {
                bool takeChild;
                if (ii >= Items.Count) takeChild = true;
                else if (ci >= Children.Count) takeChild = false;
                else takeChild = Children[ci].Order <= Items[ii].Order;
                result.Add(takeChild ? (object)Children[ci++] : Items[ii++]);
            }
            return result;
        }

        public void SetOrderedEntries(List<object> ordered)
        {
            var newChildren = new List<SiteGroup>();
            var newItems = new List<SiteItem>();
            for (int i = 0; i < ordered.Count; i++)
            {
                var child = ordered[i] as SiteGroup;
                if (child != null)
                {
                    child.Order = i;
                    newChildren.Add(child);
                }
                else
                {
                    var item = ordered[i] as SiteItem;
                    if (item != null)
                    {
                        item.Order = i;
                        newItems.Add(item);
                    }
                }
            }
            Children.Clear();
            Children.AddRange(newChildren);
            Items.Clear();
            Items.AddRange(newItems);
        }
    }

    // ------------------------------------------------------------------ язык интерфейса

    // маленькая плоская кнопка, которую рисуем сами: рамка всегда внутри границ
    // и не может обрезаться чужой отрисовкой/темой Windows
    internal class FlatButton : Control
    {
        private bool hover;

        public ContentAlignment TextAlign = ContentAlignment.MiddleCenter;
        public string SubText;
        public Color SubTextColor = Color.FromArgb(170, 174, 183);
        public Font SubTextFont;
        public bool Inactive;

        public FlatButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.ResizeRedraw | ControlStyles.AllPaintingInWmPaint, true);
            Cursor = Cursors.Hand;
            BackColor = Color.FromArgb(46, 50, 58);
            ForeColor = Color.FromArgb(232, 234, 238);
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            hover = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnTextChanged(EventArgs e)
        {
            Invalidate();
            base.OnTextChanged(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            using (var back = new SolidBrush(hover && !Inactive ? Color.FromArgb(56, 60, 70) : BackColor))
                g.FillRectangle(back, ClientRectangle);
            using (var pen = new Pen(Color.FromArgb(66, 70, 80)))
                g.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);

            var textRect = new Rectangle(
                Padding.Left + 1,
                Padding.Top,
                Math.Max(0, Width - Padding.Horizontal - 2),
                Math.Max(0, Height - Padding.Vertical));
            var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine;
            if (TextAlign == ContentAlignment.MiddleLeft) flags |= TextFormatFlags.Left;
            else if (TextAlign == ContentAlignment.MiddleRight) flags |= TextFormatFlags.Right;
            else flags |= TextFormatFlags.HorizontalCenter;
            if (string.IsNullOrEmpty(SubText))
            {
                TextRenderer.DrawText(g, Text, Font, textRect, ForeColor, flags);
                return;
            }
            int half = Height / 2;
            var mainRect = new Rectangle(textRect.X, 2, textRect.Width, Math.Max(1, half - 2));
            var subRect = new Rectangle(textRect.X, half - 1, textRect.Width, Math.Max(1, Height - half - 1));
            TextRenderer.DrawText(g, Text, Font, mainRect, ForeColor, flags);
            TextRenderer.DrawText(g, SubText, SubTextFont ?? Font, subRect, SubTextColor, flags);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && SubTextFont != null)
            {
                try { SubTextFont.Dispose(); } catch { }
                SubTextFont = null;
            }
            base.Dispose(disposing);
        }
    }

    internal static class Loc
    {
        public static bool En;

        public static string T(string ru, string en)
        {
            return En ? en : ru;
        }

        public static string F(string ru, string en, params object[] args)
        {
            return string.Format(En ? en : ru, args);
        }
    }

    public class Config
    {
        public List<SiteGroup> Groups = new List<SiteGroup>();
        public List<string> Applied = new List<string>();
        public bool UseDirectDns = true;
        public string DirectDns = "77.88.8.8";
        public string Language = "ru";
        public int RefreshSeconds = 60;

        // через сколько секунд запись Snapshot останавливается сама (600 = 10 минут)
        public int SnapshotLimitSeconds = 600;
        // Режим записи Snapshot: all — все процессы, apps — только выбранные exe.
        public string SnapshotMode = "all";
        public List<string> SnapshotApps = new List<string>();
        // Опциональный ETW-захват UDP/QUIC, коротких TCP и DNS-ответов.
        public bool SnapshotEtw;
        public bool SnapshotAppsMode
        {
            // Режим «Приложения» допустим и с пустым списком: тогда запись не
            // запускается, а кнопка показывает (None). Это даёт пользователю
            // возможность явно вернуть пустой выбор, не переключаясь на All.
            get { return string.Equals(SnapshotMode, "apps", StringComparison.OrdinalIgnoreCase); }
        }
        // Все файлы данных пишутся через один lock: иначе config.txt, standard.txt
        // и snapshot.txt могут быть записаны в разном порядке разными потоками.
        private static readonly object WriteLock = new object();

        // фоновая проверка доступности адресов (TCP 443/80) и счётчики в дереве
        public bool HealthCheck = true;

        // Если файл не удалось прочитать (занят/нет доступа), его нельзя
        // перезаписывать пустым списком до успешного чтения при следующем старте.
        public bool StandardLoadFailed;
        public bool SnapshotLoadFailed;
        public string LoadWarning = "";

        // режим инверсии: через VPN идут только отмеченные сайты
        public bool Inverted;
        // Маршруты полного туннеля снимались программой (переживает перезапуск,
        // чтобы аварийный выход в инверсии не оставлял систему без /1 навсегда).
        public bool VpnDefaultsRemoved;
        public string VpnGateway = "";
        public string VpnAddress = "";
        public int VpnIndex;
        public int VpnMetric = 1;

        public static string Dir
        {
            get
            {
                string custom = Environment.GetEnvironmentVariable("SPLITTUNNELINGVPN_DATA");
                if (!string.IsNullOrEmpty(custom)) return custom;
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SplitTunnelingVPN");
            }
        }
        public static string FilePath { get { return Path.Combine(Dir, "config.txt"); } }
        public static string ExeDir { get { return AppDomain.CurrentDomain.BaseDirectory; } }
        public static string StandardPath { get { return Path.Combine(ExeDir, "standard.txt"); } }
        public static string SnapshotPath { get { return Path.Combine(ExeDir, "snapshot.txt"); } }
        public static string LegacyStandardPath { get { return Path.Combine(Dir, "standard.txt"); } }
        public static string LegacySnapshotPath { get { return Path.Combine(Dir, "snapshot.txt"); } }
        public static string LogPath { get { return Path.Combine(Dir, "splittunnelingvpn.log"); } }
        public static string DnsCachePath { get { return Path.Combine(Dir, "dns-cache.txt"); } }
        public const string StandardRootTitle = "Без папки";

        public static Config Load()
        {
            var cfg = new Config();

            try
            {
                if (File.Exists(FilePath))
                {
                    ParseConfigLines(cfg, File.ReadAllLines(FilePath, Encoding.UTF8));
                }
            }
            catch (Exception ex)
            {
                Log.Write("не удалось прочитать config.txt: " + ex.Message);
                var backup = TryReadConfigBackup();
                if (backup != null)
                {
                    try
                    {
                        ParseConfigLines(cfg, backup);
                        cfg.LoadWarning = "config.txt был восстановлен из резервной копии (.bak).";
                        Log.Write("config.txt восстановлен из резервной копии");
                    }
                    catch { }
                }
            }

            bool stdFailed, snapFailed;
            var standard = LoadStandard(out stdFailed);
            cfg.StandardLoadFailed = stdFailed;
            cfg.Groups = standard;
            var snapshots = LoadSnapshots(out snapFailed);
            cfg.SnapshotLoadFailed = snapFailed;
            cfg.Groups.AddRange(snapshots);

            var warnings = new List<string>();
            if (!string.IsNullOrEmpty(cfg.LoadWarning)) warnings.Add(cfg.LoadWarning);
            if (stdFailed)
                warnings.Add("Не удалось прочитать standard.txt. Файл не будет перезаписан до успешного чтения при следующем запуске.");
            if (snapFailed)
                warnings.Add("Не удалось прочитать snapshot.txt. Файл не будет перезаписан до успешного чтения при следующем запуске.");
            if (warnings.Count > 0) cfg.LoadWarning = string.Join(Environment.NewLine, warnings);

            return cfg;
        }

        private static void ParseConfigLines(Config cfg, string[] lines)
        {
            string section = "";
            foreach (var raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                if (line.StartsWith("[") && line.EndsWith("]"))
                {
                    section = line.Substring(1, line.Length - 2).ToLowerInvariant();
                    continue;
                }
                if (section == "applied")
                {
                    // В config.txt не должно попадать ничего, кроме пар IP/маска:
                    // эти строки потом идут в route.exe под правами администратора.
                    if (IsValidRouteKey(line)) cfg.Applied.Add(line);
                }
                else if (section == "settings")
                {
                    int eq = line.IndexOf('=');
                    if (eq < 0) continue;
                    string k = line.Substring(0, eq).Trim().ToLowerInvariant();
                    string v = line.Substring(eq + 1).Trim();
                    if (k == "usedirectdns") cfg.UseDirectDns = v.Equals("true", StringComparison.OrdinalIgnoreCase);
                    else if (k == "directdns") { uint ignored; if (Net.TryParseIPv4(v, out ignored)) cfg.DirectDns = v; }
                    else if (k == "inverted") cfg.Inverted = v.Equals("true", StringComparison.OrdinalIgnoreCase);
                    else if (k == "vpndefaultsremoved") cfg.VpnDefaultsRemoved = v.Equals("true", StringComparison.OrdinalIgnoreCase);
                    else if (k == "language") cfg.Language = v.Equals("en", StringComparison.OrdinalIgnoreCase) ? "en" : "ru";
                    else if (k == "refreshseconds")
                    {
                        int seconds;
                        if (int.TryParse(v, out seconds))
                            cfg.RefreshSeconds = Math.Max(5, Math.Min(86400, seconds));
                    }
                    else if (k == "snapshotlimitseconds")
                    {
                        int limit;
                        if (int.TryParse(v, out limit))
                            cfg.SnapshotLimitSeconds = Math.Max(5, Math.Min(86400, limit));
                    }
                    else if (k == "snapshotmode")
                        cfg.SnapshotMode = v.Equals("apps", StringComparison.OrdinalIgnoreCase) ? "apps" : "all";
                    else if (k == "snapshotapps")
                    {
                        cfg.SnapshotApps = new List<string>();
                        foreach (string rawApp in v.Split('|'))
                        {
                            string app;
                            try { app = Path.GetFileName(rawApp.Trim()); } catch { app = ""; }
                            if (string.IsNullOrEmpty(app)) continue;
                            if (!app.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) app += ".exe";
                            if (!cfg.SnapshotApps.Any(x => string.Equals(x, app, StringComparison.OrdinalIgnoreCase)))
                                cfg.SnapshotApps.Add(app);
                        }
                    }
                    else if (k == "snapshotetw") cfg.SnapshotEtw = v.Equals("true", StringComparison.OrdinalIgnoreCase);
                    else if (k == "healthcheck") cfg.HealthCheck = !v.Equals("false", StringComparison.OrdinalIgnoreCase);
                    else if (k == "vpngateway")
                    {
                        uint ignored;
                        if (Net.TryParseIPv4(v, out ignored)) cfg.VpnGateway = v;
                        else if (v.Equals("On-link", StringComparison.OrdinalIgnoreCase)) cfg.VpnGateway = "On-link"; // WireGuard/AmneziaWG
                    }
                    else if (k == "vpnaddress") { uint ignored; if (Net.TryParseIPv4(v, out ignored)) cfg.VpnAddress = v; }
                    else if (k == "vpnindex") { int idx; if (int.TryParse(v, out idx) && idx >= 0) cfg.VpnIndex = idx; }
                    else if (k == "vpnmetric") { int metric; if (int.TryParse(v, out metric) && metric >= 0) cfg.VpnMetric = metric; }
                }
            }
        }

        private static bool IsValidRouteKey(string key)
        {
            if (string.IsNullOrEmpty(key)) return false;
            string[] parts = key.Split('/');
            uint ignored;
            return parts.Length == 2 && Net.TryParseIPv4(parts[0], out ignored) &&
                   Net.MaskToPrefix(parts[1]) >= 0;
        }

        private static string[] TryReadConfigBackup()
        {
            try
            {
                string bak = FilePath + ".bak";
                if (!File.Exists(bak)) return null;
                return File.ReadAllLines(bak, Encoding.UTF8);
            }
            catch { return null; }
        }

        private static List<string> ExistingNewestFirst(params string[] paths)
        {
            var found = new List<KeyValuePair<string, DateTime>>();
            foreach (var p in paths)
            {
                try
                {
                    if (!File.Exists(p)) continue;
                    DateTime t = File.GetLastWriteTimeUtc(p);
                    found.Add(new KeyValuePair<string, DateTime>(p, t));
                }
                catch { }
            }
            return found.OrderByDescending(x => x.Value).Select(x => x.Key).ToList();
        }

        private static string[] ReadLinesWithRetry(string path)
        {
            Exception last = null;
            for (int i = 0; i < 3; i++)
            {
                try { return File.ReadAllLines(path, Encoding.UTF8); }
                catch (Exception ex)
                {
                    last = ex;
                    if (i < 2) Thread.Sleep(80);
                }
            }
            throw last;
        }

        private static List<SiteGroup> TryLoadBackup(string path, string kind)
        {
            try
            {
                string bak = path + ".bak";
                if (!File.Exists(bak)) return null;
                var groups = ParseStandard(ReadLinesWithRetry(bak));
                Log.Write(kind + ": восстановлен из " + bak);
                return groups;
            }
            catch { return null; }
        }

        private static List<SiteGroup> LoadSnapshots(out bool failed)
        {
            failed = false;
            var candidates = ExistingNewestFirst(SnapshotPath, LegacySnapshotPath);
            if (candidates.Count == 0)
            {
                // Основной файл мог исчезнуть при сбое замены — пробуем .bak.
                foreach (var p in new[] { SnapshotPath, LegacySnapshotPath })
                {
                    var recovered = TryLoadBackup(p, "snapshot.txt");
                    if (recovered != null) { MarkSnapshot(recovered); return recovered; }
                }
                return new List<SiteGroup>();
            }

            foreach (string path in candidates)
            {
                try
                {
                    var loaded = ParseStandard(ReadLinesWithRetry(path));
                    MarkSnapshot(loaded);
                    return loaded;
                }
                catch (Exception ex)
                {
                    Log.Write("не удалось прочитать snapshot.txt: " + ex.Message);
                    var loaded = TryLoadBackup(path, "snapshot.txt");
                    if (loaded != null) { MarkSnapshot(loaded); return loaded; }
                }
            }
            failed = true;
            return new List<SiteGroup>();
        }

        private static void MarkSnapshot(IEnumerable<SiteGroup> groups)
        {
            foreach (var group in groups)
            {
                group.Snapshot = true;
                group.Builtin = false;
                MarkSnapshot(group.Children);
            }
        }
        // ------------------------------------------------------------------ стандартные адреса

        // standard.txt: редактируемый список стандартных адресов.
        // Иерархия задаётся отступами (2 пробела на уровень), адреса попадают
        // в последнюю открытую папку. «-» перед адресом/папкой — выключено.
        public static List<SiteGroup> LoadStandard(out bool failed)
        {
            failed = false;
            var candidates = ExistingNewestFirst(StandardPath, LegacyStandardPath);
            if (candidates.Count == 0)
            {
                foreach (var p in new[] { StandardPath, LegacyStandardPath })
                {
                    var recovered = TryLoadBackup(p, "standard.txt");
                    if (recovered != null) return recovered;
                }
                return new List<SiteGroup>();
            }
            foreach (string path in candidates)
            {
                try { return ParseStandard(ReadLinesWithRetry(path)); }
                catch (Exception ex)
                {
                    Log.Write("не удалось прочитать standard.txt: " + ex.Message);
                    var loaded = TryLoadBackup(path, "standard.txt");
                    if (loaded != null) return loaded;
                }
            }
            failed = true;
            return new List<SiteGroup>();
        }

        // стандартный формат: [Папка], отступ 2 пробела, «-» — выключено
        public static List<SiteGroup> ParseStandardFile(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
                return ParseStandard(File.ReadAllLines(path, Encoding.UTF8));
            }
            catch (Exception ex)
            {
                Log.Write("не удалось прочитать " + path + ": " + ex.Message);
                return null;
            }
        }

        private static List<SiteGroup> ParseStandard(string[] lines)
        {
            var result = new List<SiteGroup>();
            var stack = new List<SiteGroup>();
            SiteGroup current = null;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var raw in lines)
            {
                string line = raw.TrimEnd();
                string trimmed = line.Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith("#")) continue;

                int col = 0;
                foreach (char ch in line)
                {
                    if (ch == ' ') col++;
                    else if (ch == '\t') col += 2;
                    else break;
                }
                int level = col / 2;

                if (trimmed.StartsWith("["))
                {
                    if (!trimmed.EndsWith("]")) continue;
                    string title = trimmed.Substring(1, trimmed.Length - 2).Trim();
                    bool enabled = true;
                    if (title.StartsWith("-"))
                    {
                        enabled = false;
                        title = title.Substring(1).Trim();
                    }
                    if (title.Length == 0) continue;

                    var group = new SiteGroup(title) { Builtin = true, Enabled = enabled };
                    while (stack.Count > level) stack.RemoveAt(stack.Count - 1);
                    if (stack.Count == 0) result.Add(group);
                    else stack[stack.Count - 1].AppendGroup(group);
                    stack.Add(group);
                    current = group;
                    continue;
                }

                bool on = !trimmed.StartsWith("-");
                string value = (on ? trimmed : trimmed.Substring(1)).Trim();
                string entry = NormalizeEntry(value);
                if (entry == null) continue;
                if (!seen.Add(entry)) continue;

                // Для адресов отступ тоже важен: так после подпапки можно
                // вернуться к адресам родителя и сохранить любой порядок
                // папок/подпапок/адресов.
                SiteGroup itemParent = null;
                if (level > 0 && level - 1 < stack.Count) itemParent = stack[level - 1];
                if (itemParent == null) itemParent = current;
                if (itemParent == null)
                {
                    current = result.Find(g => string.Equals(g.Title, StandardRootTitle, StringComparison.OrdinalIgnoreCase));
                    if (current == null)
                    {
                        current = new SiteGroup(StandardRootTitle) { Builtin = true };
                        result.Add(current);
                        stack.Clear();
                        stack.Add(current);
                    }
                    itemParent = current;
                }
                itemParent.AppendItem(new SiteItem(entry, on));
                current = itemParent;
            }
            return result;
        }

        public static string StandardText(IEnumerable<SiteGroup> groups, bool backup)
        {
            var sb = new StringBuilder();
            sb.AppendLine(backup
                ? "# Резервная копия исходного списка стандартных адресов."
                : "# Стандартные адреса SplitTunnelingVPN.");
            sb.AppendLine("# Можно править вручную, пока программа закрыта.");
            sb.AppendLine("# Адрес без префикса включён, «-» перед адресом выключает его.");
            sb.AppendLine("# [Папка] — папка, [-Папка] — выключенная папка.");
            sb.AppendLine("# Вложенность задаётся отступом (2 пробела); папки, подпапки и адреса можно ставить в любом порядке.");
            WriteStandardGroups(sb, groups, 0);
            return sb.ToString();
        }

        public static string SnapshotText(IEnumerable<SiteGroup> groups)
        {
            var sb = new StringBuilder();
            sb.AppendLine("# Snapshots SplitTunnelingVPN.");
            sb.AppendLine("# Здесь только адреса: формат такой же, как у standard.txt.");
            sb.AppendLine("# Адрес без префикса включён, «-» перед адресом выключает его.");
            sb.AppendLine("# [Папка] — папка, [-Папка] — выключенная папка.");
            sb.AppendLine("# Вложенность задаётся отступом (2 пробела).");
            WriteStandardGroups(sb, groups, 0);
            return sb.ToString();
        }

        private static void WriteStandardGroups(StringBuilder sb, IEnumerable<SiteGroup> list, int level)
        {
            foreach (var group in list)
            {
                WriteStandardGroup(sb, group, level);
            }
        }

        private static void WriteStandardGroup(StringBuilder sb, SiteGroup group, int level)
        {
            sb.Append(new string(' ', level * 2));
            sb.Append('[');
            if (!group.Enabled) sb.Append('-');
            sb.Append(group.Title.Replace(']', ')'));
            sb.AppendLine("]");
            foreach (var entry in group.OrderedEntries())
            {
                var child = entry as SiteGroup;
                if (child != null)
                {
                    WriteStandardGroup(sb, child, level + 1);
                    continue;
                }
                var item = (SiteItem)entry;
                sb.AppendLine(new string(' ', (level + 1) * 2) + (item.Enabled ? "" : "-") + item.Value);
            }
        }

        private void WriteStandardFile()
        {
            if (StandardLoadFailed)
            {
                Log.WriteThrottled("std-load-failed-save", "standard.txt не был прочитан при старте — пропускаю его перезапись", 300);
                return;
            }
            string text = StandardText(Groups.FindAll(g => g.Builtin && !g.Snapshot), false);
            WriteStandardText(text);
        }

        // запись standard.txt (может вызываться из фонового потока)
        public static void WriteStandardText(string text)
        {
            lock (WriteLock)
            {
                if (SafeFile.WriteAllText(StandardPath, text, Encoding.UTF8)) return;
                try
                {
                    try
                    {
                        Directory.CreateDirectory(Dir);
                        if (SafeFile.WriteAllText(LegacyStandardPath, text, Encoding.UTF8))
                        {
                            Log.Write("standard.txt рядом с программой недоступен, сохранил в " + LegacyStandardPath);
                            return;
                        }
                    }
                    catch { }
                    Log.Write("не удалось сохранить standard.txt");
                }
                catch { }
            }
        }

        private void WriteSnapshotFile()
        {
            if (SnapshotLoadFailed)
            {
                Log.WriteThrottled("snap-load-failed-save", "snapshot.txt не был прочитан при старте — пропускаю его перезапись", 300);
                return;
            }
            string text = SnapshotText(Groups.FindAll(g => g.Snapshot));
            WriteSnapshotText(text);
        }

        // запись snapshot.txt (может вызываться из фонового потока)
        public static void WriteSnapshotText(string text)
        {
            lock (WriteLock)
            {
                if (SafeFile.WriteAllText(SnapshotPath, text, Encoding.UTF8)) return;
                try
                {
                    try
                    {
                        Directory.CreateDirectory(Dir);
                        if (SafeFile.WriteAllText(LegacySnapshotPath, text, Encoding.UTF8))
                        {
                            Log.Write("snapshot.txt рядом с программой недоступен, сохранил в " + LegacySnapshotPath);
                            return;
                        }
                    }
                    catch { }
                    Log.Write("не удалось сохранить snapshot.txt");
                }
                catch { }
            }
        }

        private static string NormalizeIPv4Entry(string s)
        {
            if (string.IsNullOrEmpty(s)) return null;
            int slash = s.IndexOf('/');
            if (slash >= 0)
            {
                uint ignored;
                int prefix;
                if (!Net.TryParseIPv4(s.Substring(0, slash), out ignored)) return null;
                if (!int.TryParse(s.Substring(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out prefix)) return null;
                if (prefix < 0 || prefix > 32) return null;
                return s.Substring(0, slash).ToLowerInvariant() + "/" + prefix.ToString(CultureInfo.InvariantCulture);
            }
            uint value;
            if (Net.TryParseIPv4(s, out value)) return s.ToLowerInvariant();
            return null;
        }

        public static string NormalizeEntry(string raw)
        {
            if (raw == null) return null;
            string s = raw.Trim().Trim('"', '\'').Trim();
            if (s.Length == 0) return null;

            int scheme = s.IndexOf("://", StringComparison.Ordinal);
            bool hadScheme = scheme >= 0;
            if (scheme >= 0) s = s.Substring(scheme + 3);

            // адрес с маской проверяем ДО отсечения пути: «/18» — это префикс, а не путь
            string ip = NormalizeIPv4Entry(s);
            if (ip != null) return ip;
            int slashFirst = s.IndexOf('/');
            if (!hadScheme && slashFirst > 0)
            {
                uint ignored;
                string tail = s.Substring(slashFirst + 1);
                if (Net.TryParseIPv4(s.Substring(0, slashFirst), out ignored) &&
                    tail.Length > 0 && tail.All(char.IsDigit))
                    return null; // неверный префикс вроде /99 — не превращаем молча в /32
            }

            int cut = s.IndexOfAny(new[] { '/', '?', '#', ' ', '\t' });
            if (cut >= 0) s = s.Substring(0, cut);

            int at = s.IndexOf('@');
            if (at >= 0) s = s.Substring(at + 1);

            s = s.TrimEnd('.');
            int colon = s.IndexOf(':');
            if (colon > 0) s = s.Substring(0, colon);
            s = s.ToLowerInvariant();
            if (s.Length == 0) return null;

            ip = NormalizeIPv4Entry(s);
            if (ip != null) return ip;
            // Wildcard-шаблоны не поддерживаются: раньше они сохранялись и только
            // писали ошибку в журнал при каждом обновлении DNS.
            if (s.StartsWith("*")) return null;
            // Числовой «домен» вроде 999.999.999.999 не должен проходить как имя.
            string[] numericParts = s.Split('.');
            bool allNumeric = numericParts.Length >= 2;
            foreach (string part in numericParts)
                if (part.Length == 0 || !part.All(char.IsDigit)) { allNumeric = false; break; }
            if (allNumeric) return null;
            if (!Regex.IsMatch(s, @"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$"))
                return null;
            return s;
        }

        // Для локального API расширения: только домен, без IP/CIDR и ссылок.
        public static string NormalizeExtensionDomain(string raw)
        {
            string entry = NormalizeEntry(raw);
            if (string.IsNullOrEmpty(entry) || entry.Contains("/") || entry.StartsWith("*")) return null;
            uint ignored;
            if (Net.TryParseIPv4(entry, out ignored)) return null;
            return entry;
        }

        // Нормализует хост текущей вкладки для сопоставления со списками:
        // нижний регистр, без «www.», порта, пути и завершающей точки.
        public static string NormalizeSiteHost(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            string s = raw.Trim().Trim('"', '\'').ToLowerInvariant();
            if (s.Length == 0) return null;
            int scheme = s.IndexOf("://", StringComparison.Ordinal);
            if (scheme >= 0) s = s.Substring(scheme + 3);
            int cut = s.IndexOfAny(new[] { '/', '?', '#', ' ', '\t', '\r', '\n' });
            if (cut >= 0) s = s.Substring(0, cut);
            int at = s.LastIndexOf('@');
            if (at >= 0) s = s.Substring(at + 1);
            int colon = s.IndexOf(':');
            if (colon > 0) s = s.Substring(0, colon);
            s = s.TrimEnd('.');
            if (s.Length == 0 || s.IndexOf(':') >= 0) return null;
            if (s.StartsWith("www.", StringComparison.Ordinal)) s = s.Substring(4);
            uint ignored;
            if (Net.TryParseIPv4(s, out ignored)) return s;
            if (!Regex.IsMatch(s, @"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$"))
                return null;
            return s;
        }

        public static string StripWwwHost(string host)
        {
            if (host == null) return "";
            string s = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (s.StartsWith("www.", StringComparison.Ordinal)) s = s.Substring(4);
            return s;
        }

        public static List<string> SplitEntries(string raw)
        {
            var result = new List<string>();
            if (string.IsNullOrEmpty(raw)) return result;
            foreach (var part in raw.Split(new[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string s = part.Trim();
                if (s.Length > 0) result.Add(s);
            }
            return result;
        }

        public void Save(bool writeLists = false)
        {
            try
            {
                lock (WriteLock)
                {
                    Directory.CreateDirectory(Dir);
                    var sb = new StringBuilder();
                    sb.AppendLine("# SplitTunnelingVPN — настройки");
                    sb.AppendLine();
                    sb.AppendLine("[applied]");
                    foreach (var s in Applied) sb.AppendLine(s);
                    sb.AppendLine();
                    sb.AppendLine("[settings]");
                    sb.AppendLine("UseDirectDns=" + (UseDirectDns ? "true" : "false"));
                    sb.AppendLine("DirectDns=" + DirectDns);
                    sb.AppendLine("Inverted=" + (Inverted ? "true" : "false"));
                    sb.AppendLine("VpnDefaultsRemoved=" + (VpnDefaultsRemoved ? "true" : "false"));
                    sb.AppendLine("Language=" + Language);
                    sb.AppendLine("RefreshSeconds=" + RefreshSeconds);
                    sb.AppendLine("SnapshotLimitSeconds=" + SnapshotLimitSeconds);
                    sb.AppendLine("SnapshotMode=" + SnapshotMode);
                    sb.AppendLine("SnapshotApps=" + string.Join("|", SnapshotApps));
                    sb.AppendLine("SnapshotEtw=" + (SnapshotEtw ? "true" : "false"));
                    sb.AppendLine("HealthCheck=" + (HealthCheck ? "true" : "false"));
                    sb.AppendLine("VpnGateway=" + VpnGateway);
                    sb.AppendLine("VpnAddress=" + VpnAddress);
                    sb.AppendLine("VpnIndex=" + VpnIndex);
                    sb.AppendLine("VpnMetric=" + VpnMetric);
                    if (!SafeFile.WriteAllText(FilePath, sb.ToString(), Encoding.UTF8))
                        Log.Write("не удалось сохранить настройки");

                    // стандартные адреса — отдельный редактируемый файл
                    if (writeLists)
                    {
                        WriteStandardFile();
                        WriteSnapshotFile();
                    }
                }
            }
            catch (Exception ex) { Log.Write("не удалось сохранить настройки: " + ex.Message); }
        }

        // включённые группы с учётом вложенности (родитель выключен — дети тоже)
        public IEnumerable<SiteGroup> ActiveGroups()
        {
            return ActiveIn(Groups, true);
        }

        private static IEnumerable<SiteGroup> ActiveIn(List<SiteGroup> list, bool parentEnabled)
        {
            foreach (var group in list)
            {
                if (!parentEnabled || !group.Enabled) continue;
                yield return group;
                foreach (var nested in ActiveIn(group.Children, true)) yield return nested;
            }
        }
    }

    // ------------------------------------------------------------------ маршруты

    public class RouteEntry
    {
        public string Dest, Mask, Gw, Iface;
        public int IfaceIndex;
        public int Metric;
        public int Type, Proto;
    }

    public class RouteTable
    {
        private static readonly Regex IfLine = new Regex(@"^\s*(\d+)\.\.\.", RegexOptions.Compiled);
        private static readonly Regex RouteLine = new Regex(
            @"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s*$",
            RegexOptions.Compiled);

        public Dictionary<int, string> Interfaces = new Dictionary<int, string>();
        public List<RouteEntry> Routes = new List<RouteEntry>();
        public string Source = "native";

        private readonly HashSet<string> exactKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> byGwKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> unknownIfaceKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public void Add(RouteEntry entry)
        {
            Routes.Add(entry);
            string baseKey = entry.Dest + "|" + entry.Mask + "|" + entry.Gw;
            byGwKeys.Add(baseKey);
            if (entry.IfaceIndex > 0) exactKeys.Add(baseKey + "|" + entry.IfaceIndex);
            else unknownIfaceKeys.Add(baseKey);
        }

        public static RouteTable Read()
        {
            if (!Net.NativeRoutesEnabled) return ReadViaRouteExe();
            try
            {
                var native = Net.ReadRouteTableNative();
                if (native != null && native.Routes.Count > 0) return native;
            }
            catch { }
            var fallback = ReadViaRouteExe();
            Log.WriteThrottled("route-read-fallback", "нативное чтение таблицы маршрутов недоступно — использую route.exe", 300);
            return fallback;
        }

        public static RouteTable ReadViaRouteExe()
        {
            var table = new RouteTable { Source = "route.exe" };
            string raw = Os.Run("route.exe", "print -4");
            var addrToIface = Net.AddressToInterface();
            foreach (var rawLine in raw.Split('\n'))
            {
                string line = rawLine.TrimEnd('\r');
                var im = IfLine.Match(line);
                if (im.Success)
                {
                    int idx;
                    if (int.TryParse(im.Groups[1].Value, out idx))
                    {
                        var parts = Regex.Split(line, @"\.{3,}");
                        string name = parts[parts.Length - 1].Trim();
                        if (name.Length > 0) table.Interfaces[idx] = name;
                    }
                    continue;
                }
                var rm = RouteLine.Match(line);
                if (rm.Success)
                {
                    string iface = rm.Groups[4].Value;
                    IfaceInfo info;
                    table.Add(new RouteEntry
                    {
                        Dest = rm.Groups[1].Value,
                        Mask = rm.Groups[2].Value,
                        Gw = rm.Groups[3].Value,
                        Iface = iface,
                        IfaceIndex = addrToIface.TryGetValue(iface, out info) ? info.Index : 0,
                        Metric = int.Parse(rm.Groups[5].Value)
                    });
                }
            }
            return table;
        }

        public bool HasRoute(string ip, string mask, string gw, int ifaceIndex = 0)
        {
            string baseKey = ip + "|" + mask + "|" + gw;
            if (ifaceIndex > 0)
            {
                if (exactKeys.Contains(baseKey + "|" + ifaceIndex)) return true;
                return unknownIfaceKeys.Contains(baseKey);
            }
            return byGwKeys.Contains(baseKey);
        }

        public bool HasDirect(string ip, string gw, int ifaceIndex = 0)
        {
            return HasRoute(ip, "255.255.255.255", gw, ifaceIndex);
        }
    }

    public class GatewayInfo
    {
        public string LanGw, LanIface, VpnAddr, VpnIface;
        public int LanIndex;
        public bool VpnActive;
        public int RouteCount;

        // параметры полного туннеля — нужны для режима инверсии
        public string VpnGw;
        public int VpnIndex;
        public int VpnMetric;
    }

    // ------------------------------------------------------------------ сеть

    public class IfaceInfo
    {
        public int Index;
        public string Name;
        public string Address;
    }

    internal static class Net
    {
        private const int AF_INET = 2;
        private const int ERROR_SUCCESS = 0;
        private const int ERROR_INSUFFICIENT_BUFFER = 122;
        private const int ERROR_OBJECT_ALREADY_EXISTS = 5010;
        private const int ERROR_NOT_FOUND = 1168;
        private const int ERROR_OBJECT_NOT_FOUND = 4312;
        private const int MIB_IPPROTO_NETMGMT = 3;

        [StructLayout(LayoutKind.Sequential)]
        private struct MibIpForwardRow
        {
            public uint dwForwardDest;
            public uint dwForwardMask;
            public uint dwForwardPolicy;
            public uint dwForwardNextHop;
            public uint dwForwardIfIndex;
            public uint dwForwardType;
            public uint dwForwardProto;
            public uint dwForwardAge;
            public uint dwForwardNextHopAS;
            public uint dwForwardMetric1;
            public uint dwForwardMetric2;
            public uint dwForwardMetric3;
            public uint dwForwardMetric4;
            public uint dwForwardMetric5;
        }

        // SOCKADDR_INET (28 байт): для IPv4 используем только family/port/addr.
        [StructLayout(LayoutKind.Explicit, Size = 28)]
        private struct SockaddrInet
        {
            [FieldOffset(0)] public ushort Family;
            [FieldOffset(2)] public ushort Port;
            [FieldOffset(4)] public uint Addr;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IpAddressPrefix
        {
            public SockaddrInet Prefix;
            public byte PrefixLength;
        }

        // MIB_IPFORWARD_ROW2 (104 байта на x64). Используется только для
        // CreateIpForwardEntry2; на x86 оставляем проверенный fallback route.exe.
        [StructLayout(LayoutKind.Sequential)]
        private struct MibIpForwardRow2
        {
            public ulong InterfaceLuid;
            public uint InterfaceIndex;
            public IpAddressPrefix DestinationPrefix;
            public SockaddrInet NextHop;
            public byte SitePrefixLength;
            public uint ValidLifetime;
            public uint PreferredLifetime;
            public uint Metric;
            public uint Protocol;
            public byte Loopback;
            public byte AutoconfigureAddress;
            public byte Publish;
            public byte Immortal;
            public uint Age;
            public uint Origin;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetIpForwardTable(IntPtr table, ref int size, bool order);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint CreateIpForwardEntry(ref MibIpForwardRow row);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint DeleteIpForwardEntry(ref MibIpForwardRow row);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern void InitializeIpForwardEntry(ref MibIpForwardRow2 row);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint CreateIpForwardEntry2(ref MibIpForwardRow2 row);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint DeleteIpForwardEntry2(ref MibIpForwardRow2 row);

        // Принудительное закрытие существующих TCP-соединений Chrome с сайтом:
        // после смены маршрута старые сокеты могут ещё держать прежний путь.
        [StructLayout(LayoutKind.Sequential)]
        private struct MibTcpRowForDelete
        {
            public uint State;
            public uint LocalAddr;
            public uint LocalPort;
            public uint RemoteAddr;
            public uint RemotePort;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MibTcpRowOwnerPidForDelete
        {
            public uint State;
            public uint LocalAddr;
            public uint LocalPort;
            public uint RemoteAddr;
            public uint RemotePort;
            public uint OwningPid;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr tcpTable, ref int size, bool order,
            int af, int tableClass, uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint SetTcpEntry(ref MibTcpRowForDelete row);

        public static int CloseTcpConnections(IEnumerable<string> remoteIps, HashSet<int> ownerPids)
        {
            if (remoteIps == null || ownerPids == null || ownerPids.Count == 0) return 0;
            var targets = new HashSet<uint>();
            foreach (string ip in remoteIps)
            {
                uint value;
                if (TryParseIPv4(ip, out value)) targets.Add(value);
            }
            if (targets.Count == 0) return 0;
            const int AF_INET_TCP = 2;
            const int TCP_TABLE_OWNER_PID_ALL = 5;
            int size = 0;
            uint result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET_TCP, TCP_TABLE_OWNER_PID_ALL, 0);
            if (result != 122 || size <= 0) return 0;
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                result = GetExtendedTcpTable(buffer, ref size, false, AF_INET_TCP, TCP_TABLE_OWNER_PID_ALL, 0);
                if (result != 0) return 0;
                int count = Marshal.ReadInt32(buffer);
                int rowSize = Marshal.SizeOf(typeof(MibTcpRowOwnerPidForDelete));
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                int closed = 0;
                for (int i = 0; i < count; i++, rowPtr = IntPtr.Add(rowPtr, rowSize))
                {
                    var row = (MibTcpRowOwnerPidForDelete)Marshal.PtrToStructure(
                        rowPtr, typeof(MibTcpRowOwnerPidForDelete));
                    if (!targets.Contains(row.RemoteAddr)) continue;
                    if (!ownerPids.Contains((int)row.OwningPid)) continue;
                    // SetTcpEntry умеет только удалять соединение: состояние
                    // должно быть MIB_TCP_STATE_DELETE_TCB (12).
                    if (row.State < 3 || row.State > 10) continue;
                    var entry = new MibTcpRowForDelete
                    {
                        State = 12,
                        LocalAddr = row.LocalAddr,
                        LocalPort = row.LocalPort,
                        RemoteAddr = row.RemoteAddr,
                        RemotePort = row.RemotePort
                    };
                    if (SetTcpEntry(ref entry) == 0) closed++;
                }
                return closed;
            }
            catch { return 0; }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        private static DateTime dnsUdpDisabledUntil = DateTime.MinValue;
        private static int dnsQueryId;

        public static bool NativeRoutesEnabled
        {
            get
            {
                string v = Environment.GetEnvironmentVariable("SPLITTUNNELINGVPN_ROUTE_FALLBACK");
                return !(v == "1" || string.Equals(v, "true", StringComparison.OrdinalIgnoreCase));
            }
        }

        public static bool NativeDnsEnabled
        {
            get
            {
                string v = Environment.GetEnvironmentVariable("SPLITTUNNELINGVPN_DNS_FALLBACK");
                return !(v == "1" || string.Equals(v, "true", StringComparison.OrdinalIgnoreCase));
            }
        }

        // адрес -> интерфейс (без внешних утилит и без прав администратора)
        public static Dictionary<string, IfaceInfo> AddressToInterface()
        {
            var map = new Dictionary<string, IfaceInfo>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                    var props = ni.GetIPProperties();
                    int idx = 0;
                    try
                    {
                        var v4 = props.GetIPv4Properties();
                        if (v4 != null) idx = v4.Index;
                    }
                    catch { }
                    foreach (var ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        map[ua.Address.ToString()] = new IfaceInfo { Index = idx, Name = ni.Name, Address = ua.Address.ToString() };
                    }
                }
            }
            catch { }
            return map;
        }

        public static bool TryParseIPv4(string text, out uint value)
        {
            value = 0;
            if (string.IsNullOrEmpty(text)) return false;
            string[] parts = text.Split('.');
            if (parts.Length != 4) return false;
            var bytes = new byte[4];
            for (int i = 0; i < 4; i++)
            {
                int octet;
                if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out octet) ||
                    octet < 0 || octet > 255) return false;
                bytes[i] = (byte)octet;
            }
            value = BitConverter.ToUInt32(bytes, 0);
            return true;
        }

        // Адреса, которые нельзя использовать как удалённую цель ни при каких
        // условиях: 0/8, loopback, link-local, multicast и 240/4.
        // Приватные диапазоны (10/8, 172.16/12, 192.168/16, CGNAT) сюда НЕ
        // входят: LAN-игра или корпоративный сервер вполне может быть нужен.
        public static bool IsReservedIPv4(string text)
        {
            uint value;
            return TryParseIPv4(text, out value) && IsReservedIPv4(value);
        }

        public static bool IsReservedIPv4(uint value)
        {
            int a = (byte)value;
            int b = (byte)(value >> 8);
            if (a == 0 || a == 127 || a >= 224) return true;
            if (a == 169 && b == 254) return true;              // link-local
            return false;
        }

        // IP-адреса, маски/широковещательные адреса, шлюзы и DNS всех активных
        // интерфейсов. Используется как «стоп-лист» для маршрутов.
        public static HashSet<string> LocalInfrastructureAddresses()
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    IPInterfaceProperties props;
                    try { props = ni.GetIPProperties(); } catch { continue; }
                    foreach (var ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string ip = ua.Address.ToString();
                        set.Add(ip);
                        try
                        {
                            var mask = ua.IPv4Mask;
                            uint ipValue, maskValue;
                            if (mask != null && TryParseIPv4(ip, out ipValue) &&
                                TryParseIPv4(mask.ToString(), out maskValue) && maskValue != 0)
                            {
                                set.Add(UIntToIPv4(ipValue & maskValue));
                                set.Add(UIntToIPv4(ipValue | ~maskValue));
                            }
                        }
                        catch { }
                    }
                    try
                    {
                        foreach (var gw in props.GatewayAddresses)
                            if (gw.Address.AddressFamily == AddressFamily.InterNetwork)
                                set.Add(gw.Address.ToString());
                    }
                    catch { }
                    try
                    {
                        foreach (var dns in props.DnsAddresses)
                            if (dns.AddressFamily == AddressFamily.InterNetwork)
                                set.Add(dns.ToString());
                    }
                    catch { }
                }
            }
            catch { }
            return set;
        }

        // Входит ли IP в IPv4-префикс (например, 192.168.0.0/24).
        public static bool PrefixContains(string networkIp, int prefix, string ip)
        {
            IPAddress network, address;
            if (!IPAddress.TryParse(networkIp ?? "", out network) ||
                !IPAddress.TryParse(ip ?? "", out address)) return false;
            if (network.AddressFamily != AddressFamily.InterNetwork ||
                address.AddressFamily != AddressFamily.InterNetwork) return false;
            if (prefix < 0) prefix = 0;
            if (prefix > 32) prefix = 32;
            byte[] nb = network.GetAddressBytes();
            byte[] ab = address.GetAddressBytes();
            int full = prefix / 8;
            int rem = prefix % 8;
            for (int i = 0; i < full; i++)
                if (nb[i] != ab[i]) return false;
            if (rem > 0)
            {
                int mask = (0xFF << (8 - rem)) & 0xFF;
                if ((nb[full] & mask) != (ab[full] & mask)) return false;
            }
            return true;
        }

        public static string UIntToIPv4(uint value)
        {
            return new IPAddress(new byte[]
            {
                (byte)value, (byte)(value >> 8), (byte)(value >> 16), (byte)(value >> 24)
            }).ToString();
        }

        public static int MaskToPrefix(string mask)
        {
            uint value;
            if (!TryParseIPv4(mask, out value)) return -1;
            byte[] bytes = BitConverter.GetBytes(value);
            int prefix = 0;
            bool zeroSeen = false;
            for (int i = 0; i < bytes.Length; i++)
            {
                for (int bit = 7; bit >= 0; bit--)
                {
                    if ((bytes[i] & (1 << bit)) != 0)
                    {
                        if (zeroSeen) return -1;
                        prefix++;
                    }
                    else zeroSeen = true;
                }
            }
            return prefix;
        }

        // Чтение таблицы IPv4 через IP Helper: один вызов вместо процесса route.exe.
        public static RouteTable ReadRouteTableNative()
        {
            int size = 0;
            uint result = GetIpForwardTable(IntPtr.Zero, ref size, false);
            if (result != ERROR_SUCCESS && result != ERROR_INSUFFICIENT_BUFFER) return null;
            if (size <= 0) return null;

            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                result = GetIpForwardTable(buffer, ref size, false);
                if (result != ERROR_SUCCESS) return null;
                int count = Marshal.ReadInt32(buffer);
                if (count < 0) return null;
                int rowSize = Marshal.SizeOf(typeof(MibIpForwardRow));
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                var table = new RouteTable { Source = "native" };

                for (int i = 0; i < count; i++)
                {
                    var row = (MibIpForwardRow)Marshal.PtrToStructure(rowPtr, typeof(MibIpForwardRow));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                    int ifaceIndex = (int)row.dwForwardIfIndex;
                    table.Add(new RouteEntry
                    {
                        Dest = UIntToIPv4(row.dwForwardDest),
                        Mask = UIntToIPv4(row.dwForwardMask),
                        // У on-link маршрутов (MIB_IPROUTE_TYPE_DIRECT) Windows хранит
                        // в next hop собственный адрес интерфейса, а route print
                        // показывает «On-link». Приводим к одному виду.
                        Gw = (row.dwForwardNextHop == 0 || row.dwForwardType == 3)
                            ? "On-link" : UIntToIPv4(row.dwForwardNextHop),
                        Iface = "",
                        IfaceIndex = ifaceIndex,
                        Metric = (int)row.dwForwardMetric1,
                        Type = (int)row.dwForwardType,
                        Proto = (int)row.dwForwardProto
                    });
                }
                return table;
            }
            catch { return null; }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        // 0 — успех; 5010 — такой маршрут уже есть; иначе код Win32.
        public static int AddRouteNative(string dest, string mask, string gw, int ifaceIndex, int metric)
        {
            if (ifaceIndex <= 0 || IntPtr.Size != 8) return -1;
            uint dst, next;
            int prefix = MaskToPrefix(mask);
            if (prefix < 0 || !TryParseIPv4(dest, out dst) || !TryParseIPv4(gw, out next)) return -1;
            try
            {
                var row = new MibIpForwardRow2();
                InitializeIpForwardEntry(ref row);
                row.InterfaceIndex = (uint)ifaceIndex;
                row.DestinationPrefix.Prefix.Family = (ushort)AF_INET;
                row.DestinationPrefix.Prefix.Port = 0;
                row.DestinationPrefix.Prefix.Addr = dst;
                row.DestinationPrefix.PrefixLength = (byte)prefix;
                row.NextHop.Family = (ushort)AF_INET;
                row.NextHop.Port = 0;
                row.NextHop.Addr = next;
                row.Metric = (uint)Math.Max(1, metric);
                row.Protocol = MIB_IPPROTO_NETMGMT;
                uint rc = CreateIpForwardEntry2(ref row);
                if (rc == ERROR_SUCCESS || rc == ERROR_OBJECT_ALREADY_EXISTS) return 0;
                return (int)rc;
            }
            catch { return -1; }
        }

        public static string Win32Message(int code)
        {
            if (code <= 0) return "нативный вызов недоступен";
            try { return new Win32Exception(code).Message + " (" + code + ")"; }
            catch { return "код Win32 " + code; }
        }

        // Удаляет все IPv4-маршруты с указанными destination/mask (как route delete).
        // true — удалено всё найденное либо ничего не найдено.
        public static bool DeleteRoutesNative(string dest, string mask, out string error)
        {
            error = "";
            uint dst, msk;
            if (!TryParseIPv4(dest, out dst) || !TryParseIPv4(mask, out msk))
            {
                error = "некорректный адрес или маска";
                return false;
            }
            int size = 0;
            uint result = GetIpForwardTable(IntPtr.Zero, ref size, false);
            if (result != ERROR_SUCCESS && result != ERROR_INSUFFICIENT_BUFFER)
            {
                error = Win32Message((int)result);
                return false;
            }
            if (size <= 0) return true;
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                result = GetIpForwardTable(buffer, ref size, false);
                if (result != ERROR_SUCCESS)
                {
                    error = Win32Message((int)result);
                    return false;
                }
                int count = Marshal.ReadInt32(buffer);
                int rowSize = Marshal.SizeOf(typeof(MibIpForwardRow));
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                bool failed = false;
                for (int i = 0; i < count; i++)
                {
                    var row = (MibIpForwardRow)Marshal.PtrToStructure(rowPtr, typeof(MibIpForwardRow));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                    if (row.dwForwardDest != dst || row.dwForwardMask != msk) continue;
                    uint rc = DeleteIpForwardEntry(ref row);
                    if (rc != ERROR_SUCCESS && rc != ERROR_NOT_FOUND && rc != ERROR_OBJECT_NOT_FOUND)
                    {
                        error = Win32Message((int)rc);
                        failed = true;
                    }
                }
                return !failed;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        public static List<string> ResolveSystem(string host)
        {
            var result = new List<string>();
            try
            {
                foreach (var a in Dns.GetHostAddresses(host))
                    if (a.AddressFamily == AddressFamily.InterNetwork) result.Add(a.ToString());
            }
            catch { }
            return result.Distinct().ToList();
        }

        public static List<string> ResolveVia(string host, string server)
        {
            if (NativeDnsEnabled && DateTime.UtcNow >= dnsUdpDisabledUntil)
            {
                var fast = ResolveViaUdp(host, server);
                if (fast != null) return fast;
                // Небольшая пауза, чтобы один сбой не переводил весь список
                // на nslookup.exe надолго; после неё снова пробуем UDP.
                dnsUdpDisabledUntil = DateTime.UtcNow.AddSeconds(60);
                Log.WriteThrottled("dns-udp-fallback", "быстрый UDP-DNS недоступен — временно использую nslookup", 300);
            }
            return ResolveViaNslookup(host, server);
        }

        private static List<string> ResolveViaNslookup(string host, string server)
        {
            var result = new List<string>();
            string raw = Os.Run("nslookup.exe", "-type=A " + host + " " + server);
            foreach (Match m in Regex.Matches(raw, @"\b(\d{1,3}(?:\.\d{1,3}){3})\b"))
            {
                string ip = m.Groups[1].Value;
                if (ip == server) continue;
                if (!result.Contains(ip)) result.Add(ip);
            }
            return result;
        }

        // Мини-клиент DNS: A-запрос по UDP напрямую указанному серверу.
        // Возвращает null при сетевой ошибке/таймауте (тогда сработает nslookup),
        // пустой список — при валидном ответе без A-записей (например, NXDOMAIN).
        public static List<string> ResolveViaUdp(string host, string server)
        {
            IPAddress dns;
            if (!IPAddress.TryParse(server, out dns) || dns.AddressFamily != AddressFamily.InterNetwork) return null;
            byte[] query;
            int id;
            if (!TryBuildDnsQuery(host, out query, out id)) return new List<string>();
            try
            {
                using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    socket.SendTimeout = 800;
                    socket.ReceiveTimeout = 1400;
                    socket.Connect(new IPEndPoint(dns, 53));
                    socket.Send(query);
                    byte[] buffer = new byte[4096];
                    int length = socket.Receive(buffer);
                    return ParseDnsResponse(buffer, length, id);
                }
            }
            catch { return null; }
        }

        private static bool TryBuildDnsQuery(string host, out byte[] query, out int id)
        {
            query = null;
            id = (Interlocked.Increment(ref dnsQueryId) & 0xFFFF);
            if (string.IsNullOrEmpty(host) || host.Length > 253) return false;
            string trimmed = host.TrimEnd('.');
            var data = new List<byte>(trimmed.Length + 20);
            data.Add((byte)(id >> 8)); data.Add((byte)id);
            data.Add(0x01); data.Add(0x00); // стандартный запрос, recursion desired
            data.Add(0); data.Add(1); // QDCOUNT=1
            data.Add(0); data.Add(0); data.Add(0); data.Add(0);
            data.Add(0); data.Add(0);
            foreach (string label in trimmed.Split('.'))
            {
                if (label.Length == 0 || label.Length > 63) return false;
                foreach (char ch in label)
                    if (ch > 127 || ch == '\\' || char.IsControl(ch)) return false;
                byte[] bytes = Encoding.ASCII.GetBytes(label);
                data.Add((byte)bytes.Length);
                data.AddRange(bytes);
            }
            data.Add(0);
            data.Add(0); data.Add(1); // QTYPE=A
            data.Add(0); data.Add(1); // QCLASS=IN
            query = data.ToArray();
            return true;
        }

        private static int SkipDnsName(byte[] buffer, int offset)
        {
            int guard = 0;
            while (offset >= 0 && offset < buffer.Length && guard++ < 128)
            {
                int len = buffer[offset];
                if (len == 0) return offset + 1;
                if ((len & 0xC0) == 0xC0) return offset + 2 <= buffer.Length ? offset + 2 : -1;
                if ((len & 0xC0) != 0) return -1;
                offset += len + 1;
            }
            return -1;
        }

        private static List<string> ParseDnsResponse(byte[] buffer, int length, int id)
        {
            if (buffer == null || length < 12 || length > buffer.Length) return null;
            if (((buffer[0] << 8) | buffer[1]) != id) return null;
            int flags = (buffer[2] << 8) | buffer[3];
            if ((flags & 0x8000) == 0) return null;      // не ответ
            if ((flags & 0x0200) != 0) return null;      // обрезан -> nslookup
            int qd = (buffer[4] << 8) | buffer[5];
            int an = (buffer[6] << 8) | buffer[7];
            int off = 12;
            for (int i = 0; i < qd; i++)
            {
                off = SkipDnsName(buffer, off);
                if (off < 0 || off + 4 > length) return null;
                off += 4;
            }
            var result = new List<string>();
            int rcode = flags & 0x0F;
            if (rcode != 0)
            {
                // NXDOMAIN — валидный ответ «адреса нет». Остальные ошибки
                // (SERVFAIL/REFUSED/FORMERR) дают шанс резервному nslookup.
                return rcode == 3 ? result : null;
            }
            for (int i = 0; i < an; i++)
            {
                off = SkipDnsName(buffer, off);
                if (off < 0 || off + 10 > length) return null;
                int type = (buffer[off] << 8) | buffer[off + 1];
                int cls = (buffer[off + 2] << 8) | buffer[off + 3];
                int rdlen = (buffer[off + 8] << 8) | buffer[off + 9];
                off += 10;
                if (off + rdlen > length) return null;
                if (type == 1 && cls == 1 && rdlen == 4)
                {
                    string ip = new IPAddress(new[] { buffer[off], buffer[off + 1], buffer[off + 2], buffer[off + 3] }).ToString();
                    if (!result.Contains(ip)) result.Add(ip);
                }
                off += rdlen;
            }
            return result;
        }
    }

    // ------------------------------------------------------------------ движок

    public class RouteManager
    {
        private readonly object gate = new object();
        public Config Cfg;
        public readonly HashSet<string> Applied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> AppliedVpn = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly object appliedLock = new object();
        private readonly object cacheLock = new object();
        // адреса, найденные при последних обновлениях DNS: держим их, даже если ответ DNS сменился
        private readonly Dictionary<string, DateTime> MapSeen = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        // для каждого найденного адреса помним, из какого адреса/сайта он получен
        private readonly Dictionary<string, string> MapLabels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        // IP отдельно по каждой записи: домены могут делить адреса, а счётчикам нужен полный список
        private readonly Dictionary<string, HashSet<string>> LabelIps = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> LabelSeen = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private const int DnsCheckSeconds = 9;
        // каждый адрес/сайт перепроверяем примерно раз в N секунд, но вразнобой:
        // за один тик обновляется лишь небольшая часть, а не всё сразу
        private int DnsEntrySeconds
        {
            get
            {
                int seconds = Cfg.RefreshSeconds;
                if (seconds < 5) seconds = 5;
                if (seconds > 86400) seconds = 86400;
                return seconds;
            }
        }
        private const int DnsJitterSeconds = 30;
        private readonly Dictionary<string, DateTime> EntryDue = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> DnsFailures = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly Random dnsRandom = new Random();
        private const int MapMemorySeconds = 6 * 3600;
        // DNS-кэш между запусками: при старте маршруты ставятся сразу, а свежие
        // адреса подтягиваются фоновым обновлением
        private const int CacheFreshSeconds = 6 * 3600;
        private const int DnsCacheSaveSeconds = 300;
        private bool cacheLoaded;
        private DateTime cacheSavedAt = DateTime.MinValue;
        private bool fastStartCacheUsed;
        private bool dnsCacheDirty;
        private DateTime lastDnsCacheSaveUtc = DateTime.MinValue;
        private volatile bool stopping;
        public bool HasVpnDefaultsRemoved { get { return Cfg.VpnDefaultsRemoved; } }
        public bool IsStopping { get { return stopping; } }
        public string LastGateway;
        public GatewayInfo LastInfo;
        public DateTime LastDns = DateTime.MinValue;

        // Временное исключение сайта из списка: действует ограниченное время
        // (по умолчанию 5 минут) и не меняет сохранённые списки и галки.
        // Пока оно активно, сайт считается не выбранным: в обычном режиме
        // идёт через VPN, в инверсном — напрямую.
        private readonly object tempLock = new object();
        private readonly Dictionary<string, TempExclusion> tempExclusions =
            new Dictionary<string, TempExclusion>(StringComparer.OrdinalIgnoreCase);
        private readonly int tempExcludeSeconds = ResolveTempExcludeSeconds();
        private const int TempExcludeDnsSeconds = 60;

        private sealed class TempExclusion
        {
            public string Host;
            public DateTime ExpiresUtc;
            public List<string> Ips = new List<string>();
            public DateTime ResolvedAtUtc = DateTime.MinValue;
        }

        private sealed class TempExcludePlan
        {
            public string Host;
            public string Label;
            public bool WantDirect;
            public List<string> Ips = new List<string>();
        }

        private static int ResolveTempExcludeSeconds()
        {
            string raw = Environment.GetEnvironmentVariable("SPLITTUNNELINGVPN_TEMP_EXCLUDE_SECONDS");
            int seconds;
            if (!string.IsNullOrEmpty(raw) && int.TryParse(raw, out seconds) && seconds >= 1)
                return Math.Min(86400, seconds);
            return 300;
        }

        public int TempExcludeDurationSeconds { get { return tempExcludeSeconds; } }

        public RouteManager(Config cfg)
        {
            Cfg = cfg;
            LoadDnsCache();
        }

        public void BeginShutdown()
        {
            stopping = true;
        }

        // Нужно ли снимать маршруты/возвращать полный туннель при выходе.
        public bool NeedsRollback()
        {
            var info = LastInfo;
            lock (appliedLock)
                return Applied.Count > 0 || AppliedVpn.Count > 0 ||
                       (Cfg.VpnDefaultsRemoved && (info == null || info.VpnActive));
        }

        public bool IsTempExcluded(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            lock (tempLock)
            {
                PruneExpiredTempExclusionsLocked(DateTime.UtcNow);
                return tempExclusions.ContainsKey(host);
            }
        }

        public int GetTempExcludeRemainingSeconds(string host)
        {
            if (string.IsNullOrEmpty(host)) return 0;
            var now = DateTime.UtcNow;
            lock (tempLock)
            {
                PruneExpiredTempExclusionsLocked(now);
                TempExclusion exclusion;
                if (!tempExclusions.TryGetValue(host, out exclusion)) return 0;
                double seconds = (exclusion.ExpiresUtc - now).TotalSeconds;
                if (seconds <= 0) return 0;
                return (int)Math.Ceiling(seconds);
            }
        }

        public void SetTempExcluded(string host, bool excluded)
        {
            if (string.IsNullOrEmpty(host)) return;
            var now = DateTime.UtcNow;
            lock (tempLock)
            {
                PruneExpiredTempExclusionsLocked(now);
                if (excluded)
                {
                    TempExclusion existing;
                    if (tempExclusions.TryGetValue(host, out existing))
                    {
                        existing.ExpiresUtc = now.AddSeconds(tempExcludeSeconds);
                    }
                    else
                    {
                        tempExclusions[host] = new TempExclusion
                        {
                            Host = host,
                            ExpiresUtc = now.AddSeconds(tempExcludeSeconds)
                        };
                    }
                    Log.Write("Временное исключение сайта: " + host + " — маршрут меняется на противоположный на " +
                        tempExcludeSeconds + " с");
                }
                else if (tempExclusions.Remove(host))
                {
                    Log.Write("Временное исключение сайта снято: " + host);
                }
            }
        }

        private void PruneExpiredTempExclusionsLocked(DateTime now)
        {
            var expired = new List<string>();
            foreach (var pair in tempExclusions)
                if (now >= pair.Value.ExpiresUtc) expired.Add(pair.Key);
            foreach (string host in expired) tempExclusions.Remove(host);
        }

        private void LoadDnsCache()
        {
            try
            {
                if (!File.Exists(Config.DnsCachePath)) return;
                var now = DateTime.UtcNow;
                int bad = 0;
                foreach (var raw in File.ReadAllLines(Config.DnsCachePath, Encoding.UTF8))
                {
                    var parts = raw.Split('\t');
                    if (parts.Length != 3) continue;
                    long ticks;
                    if (!long.TryParse(parts[0], out ticks)) continue;
                    DateTime when;
                    try { when = new DateTime(ticks, DateTimeKind.Utc); }
                    catch { continue; }
                    if ((now - when).TotalSeconds > MapMemorySeconds) continue;
                    string label = parts[1], key = parts[2];
                    if (label.Length == 0 || key.Length == 0) continue;
                    string normalizedLabel = string.Equals(label, "DNS-сервер", StringComparison.OrdinalIgnoreCase)
                        ? "DNS-сервер" : Config.NormalizeEntry(label);
                    if (normalizedLabel == null || !IsValidCachedKey(key))
                    {
                        bad++;
                        continue;
                    }
                    label = normalizedLabel;
                    MapSeen[key] = when;
                    MapLabels[key] = label;
                    string[] cached = key.Split('/');
                    if (cached.Length == 2 && cached[1] == "255.255.255.255")
                    {
                        HashSet<string> ips;
                        if (!LabelIps.TryGetValue(label, out ips)) { ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase); LabelIps[label] = ips; }
                        ips.Add(cached[0]);
                        DateTime seen;
                        if (!LabelSeen.TryGetValue(label, out seen) || when > seen) LabelSeen[label] = when;
                    }
                    if (when > cacheSavedAt) cacheSavedAt = when;
                }
                if (bad > 0) Log.WriteThrottled("bad-dns-cache", "в dns-cache.txt пропущено некорректных записей: " + bad, 600);
                cacheLoaded = MapSeen.Count > 0;
                if (cacheLoaded)
                {
                    // при старте из кэша разносим проверку сайтов по времени,
                    // чтобы не было пачки DNS-запросов в самом начале
                    lock (cacheLock)
                    {
                        var labels = new HashSet<string>(MapLabels.Values, StringComparer.OrdinalIgnoreCase);
                        foreach (var label in labels)
                            if (!EntryDue.ContainsKey(label))
                                EntryDue[label] = now.AddSeconds(dnsRandom.Next(0, DnsEntrySeconds));
                    }
                    Log.Write("DNS-кэш: " + MapSeen.Count + " адресов");
                }
            }
            catch { }
        }

        private static bool IsValidCachedKey(string key)
        {
            string[] parts = key.Split('/');
            uint ignored;
            return parts.Length == 2 && Net.TryParseIPv4(parts[0], out ignored) &&
                   Net.MaskToPrefix(parts[1]) >= 0;
        }

        private void SaveDnsCache()
        {
            lock (cacheLock)
            {
                try
                {
                    var now = DateTime.UtcNow;
                    var lines = new List<string>();
                    foreach (var pair in MapSeen)
                    {
                        if ((now - pair.Value).TotalSeconds > MapMemorySeconds) continue;
                        string label;
                        if (!MapLabels.TryGetValue(pair.Key, out label)) continue;
                        lines.Add(pair.Value.Ticks.ToString(CultureInfo.InvariantCulture) + "\t" + label + "\t" + pair.Key);
                    }
                    if (lines.Count == 0)
                    {
                        dnsCacheDirty = false;
                        lastDnsCacheSaveUtc = now;
                        try { if (File.Exists(Config.DnsCachePath)) File.Delete(Config.DnsCachePath); }
                        catch { }
                        return;
                    }
                    Directory.CreateDirectory(Config.Dir);
                    if (SafeFile.WriteAllText(Config.DnsCachePath, string.Join(Environment.NewLine, lines) + Environment.NewLine, Encoding.UTF8))
                    {
                        dnsCacheDirty = false;
                        lastDnsCacheSaveUtc = now;
                        cacheSavedAt = now;
                    }
                }
                catch { }
            }
        }

        private void MarkDnsCacheDirty()
        {
            lock (cacheLock) dnsCacheDirty = true;
        }

        // Запись кэша отложена: раз в 5 минут и при выходе/изменении списков,
        // а не каждые ~18 секунд.
        private void MaybeSaveDnsCache()
        {
            bool save;
            lock (cacheLock)
                save = dnsCacheDirty && (lastDnsCacheSaveUtc == DateTime.MinValue ||
                    (DateTime.UtcNow - lastDnsCacheSaveUtc).TotalSeconds >= DnsCacheSaveSeconds);
            if (save) SaveDnsCache();
        }

        public void FlushDnsCache()
        {
            bool dirty;
            lock (cacheLock) dirty = dnsCacheDirty;
            if (dirty) SaveDnsCache();
        }

        // активные сайты/адреса без обращения к DNS — по ним фильтруется кэш
        private HashSet<string> CollectActiveEntries()
        {
            var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (Cfg.UseDirectDns && !Cfg.Inverted) active.Add("DNS-сервер");
            foreach (var group in Cfg.ActiveGroups())
            {
                foreach (var item in group.Items)
                {
                    if (!item.Enabled) continue;
                    foreach (string token in Config.SplitEntries(item.Value))
                    {
                        string entry = Config.NormalizeEntry(token);
                        if (entry != null) active.Add(entry);
                    }
                }
            }
            return active;
        }

        public HashSet<string> ActiveEntriesSnapshot()
        {
            return CollectActiveEntries();
        }

        private void RefreshMap(GatewayInfo info)
        {
            if (TryUseCache()) return;

            HashSet<string> activeEntries;
            int dnsJobs;
            var resolved = ResolveEntries(info, out activeEntries, out dnsJobs);
            CurrentMap = MergeResolved(resolved, activeEntries);
            LastDns = DateTime.UtcNow;
            fastStartCacheUsed = true;
            if (dnsJobs > 0)
            {
                MarkDnsCacheDirty();
                MaybeSaveDnsCache();
                Log.Write("DNS: проверено сайтов: " + dnsJobs);
            }
        }

        // включили сайт/адрес — проверяем его DNS при ближайшем обновлении,
        // не дожидаясь общей очереди
        public void MarkDnsDue(IEnumerable<string> values)
        {
            var labels = LabelsFromValues(values);
            if (labels.Count == 0) return;
            lock (cacheLock)
                foreach (var label in labels) EntryDue[label] = DateTime.MinValue;
        }

        public void MarkAllDnsDue()
        {
            lock (cacheLock)
            {
                EntryDue.Clear();   // нет записи в EntryDue = можно спрашивать сразу
                fastStartCacheUsed = true;
                LastDns = DateTime.MinValue;
            }
        }

        // поменяли интервал — заново разносим проверки по времени,
        // чтобы они не сбились в одну пачку
        public void RescheduleDns()
        {
            lock (cacheLock)
            {
                var labels = new HashSet<string>(MapLabels.Values, StringComparer.OrdinalIgnoreCase);
                var now = DateTime.UtcNow;
                foreach (var label in labels)
                    EntryDue[label] = now.AddSeconds(dnsRandom.Next(0, DnsEntrySeconds));
            }
        }

        // кнопка «Обновить»: принудительно перепроверить все адреса разом
        public void ForceDnsRefreshAll()
        {
            lock (cacheLock)
            {
                EntryDue.Clear();
                fastStartCacheUsed = true;
                LastDns = DateTime.MinValue;
            }
            Log.Write("принудительное обновление всех адресов");
        }

        private static HashSet<string> LabelsFromValues(IEnumerable<string> values)
        {
            var labels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var value in values ?? new string[0])
            {
                foreach (string token in Config.SplitEntries(value ?? ""))
                {
                    string entry = Config.NormalizeEntry(token);
                    if (!string.IsNullOrEmpty(entry)) labels.Add(entry);
                }
            }
            return labels;
        }

        private bool HasDueDomainsLocked()
        {
            DateTime now = DateTime.UtcNow;
            foreach (var group in Cfg.ActiveGroups())
            {
                foreach (var item in group.Items)
                {
                    if (!item.Enabled) continue;
                    foreach (string token in Config.SplitEntries(item.Value))
                    {
                        string entry = Config.NormalizeEntry(token);
                        if (string.IsNullOrEmpty(entry) || entry.StartsWith("*")) continue;
                        int slash = entry.IndexOf('/');
                        string ipPart = slash >= 0 ? entry.Substring(0, slash) : entry;
                        uint ignored;
                        if (Net.TryParseIPv4(ipPart, out ignored)) continue; // IP/подсеть не требуют DNS
                        DateTime due;
                        if (!EntryDue.TryGetValue(entry, out due) || due <= now) return true;
                    }
                }
            }
            return false;
        }

        private bool TryUseCache()
        {
            lock (cacheLock)
            {
                if (!cacheLoaded) return false;
                if ((DateTime.UtcNow - cacheSavedAt).TotalSeconds > CacheFreshSeconds) return false;
                bool firstUse = !fastStartCacheUsed;
                if (!firstUse)
                {
                    // После старта кэш можно использовать только если ни одна
                    // активная запись не ждёт DNS. Иначе идём в ResolveEntries,
                    // но он возьмёт только реально просроченные записи.
                    if (CurrentMap == null || HasDueDomainsLocked()) return false;
                }

                var active = CollectActiveEntries();
                // Явные IP/CIDR и маршрут DNS-сервера не зависят от DNS-кэша;
                // добавляем их в карту сами, иначе новый IP не получил бы маршрут
                // до следующего планового прохода DNS.
                CurrentMap = MergeResolved(LiteralEntriesMap(), active);
                // маршруты уже ставятся из кэша, а таймер в ближайшие секунды
                // обновит DNS и поправит адреса в фоне
                LastDns = DateTime.UtcNow.AddSeconds(3 - DnsCheckSeconds);
                fastStartCacheUsed = true;
                if (firstUse) Log.Write("быстрый старт: DNS из кэша (" + CurrentMap.Count + " адресов)");
                return true;
            }
        }

        private Dictionary<string, string> LiteralEntriesMap()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (Cfg.UseDirectDns && !Cfg.Inverted)
                map[Cfg.DirectDns + "/255.255.255.255"] = "DNS-сервер";
            foreach (var group in Cfg.ActiveGroups())
            {
                foreach (var item in group.Items)
                {
                    if (!item.Enabled) continue;
                    foreach (string token in Config.SplitEntries(item.Value))
                    {
                        string entry = Config.NormalizeEntry(token);
                        if (string.IsNullOrEmpty(entry)) continue;
                        uint ignored;
                        if (Net.TryParseIPv4(entry, out ignored))
                        {
                            map[entry + "/255.255.255.255"] = entry;
                            continue;
                        }
                        string[] parts = entry.Split('/');
                        int prefix;
                        if (parts.Length == 2 && Net.TryParseIPv4(parts[0], out ignored) &&
                            int.TryParse(parts[1], out prefix) && prefix >= 0 && prefix <= 32)
                            map[parts[0] + "/" + PrefixToMask(prefix)] = entry;
                    }
                }
            }
            return map;
        }

        // выключили папку или адрес — сразу забываем их адреса в DNS-кэше,
        // чтобы старые IP не оставались в правилах и в dns-cache.txt
        public int DropDnsCache(IEnumerable<string> values)
        {
            var labels = LabelsFromValues(values);
            if (labels.Count == 0) return 0;

            lock (cacheLock)
            {
                int removed = 0;
                foreach (var label in labels) EntryDue.Remove(label);
                foreach (var label in labels)
                {
                    LabelIps.Remove(label);
                    LabelSeen.Remove(label);
                }
                foreach (var key in MapSeen.Keys.ToList())
                {
                    string label;
                    if (MapLabels.TryGetValue(key, out label) && labels.Contains(label))
                    {
                        MapSeen.Remove(key);
                        MapLabels.Remove(key);
                        removed++;
                    }
                }
                if (CurrentMap != null)
                {
                    foreach (var key in CurrentMap.Keys.ToList())
                        if (!MapSeen.ContainsKey(key)) CurrentMap.Remove(key);
                }
                if (removed > 0)
                {
                    dnsCacheDirty = true;
                    SaveDnsCache();
                    Log.Write("DNS-кэш: убрано адресов выключенных сайтов: " + removed);
                }
                return removed;
            }
        }

        // полный сброс DNS-кэша (например, когда выключили вообще все сайты)
        public void ClearDnsCache()
        {
            lock (cacheLock)
            {
                MapSeen.Clear();
                MapLabels.Clear();
                LabelIps.Clear();
                LabelSeen.Clear();
                DnsFailures.Clear();
                EntryDue.Clear();
                CurrentMap = null;
                LastDns = DateTime.MinValue;
                fastStartCacheUsed = true;
                dnsCacheDirty = false;
                cacheLoaded = false;
                cacheSavedAt = DateTime.MinValue;
                lastDnsCacheSaveUtc = DateTime.MinValue;
                try { if (File.Exists(Config.DnsCachePath)) File.Delete(Config.DnsCachePath); }
                catch { }
                try { if (File.Exists(Config.DnsCachePath + ".bak")) File.Delete(Config.DnsCachePath + ".bak"); }
                catch { }
                Log.Write("DNS-кэш сброшен");
            }
        }

        private Dictionary<string, string> SnapshotMap()
        {
            lock (cacheLock)
            {
                if (CurrentMap == null) return null;
                return new Dictionary<string, string>(CurrentMap, StringComparer.OrdinalIgnoreCase);
            }
        }

        // WireGuard/AmneziaWG (и часть других VPN) не создаёт 0.0.0.0/1, а
        // заворачивает публичные адреса набором on-link маршрутов (AllowedIPs).
        // Ищем такой интерфейс: у него есть IPv4, нет обычного шлюза по
        // умолчанию, но есть несколько широких on-link префиксов (или on-link
        // default 0.0.0.0/0). Это позволяет распознавать VPN в статусе,
        // «Проверить» и инверсном режиме.
        internal static RouteEntry DetectRouteSetVpn(RouteTable table, Dictionary<int, IfaceInfo> ifaceByIndex)
        {
            if (table == null || ifaceByIndex == null) return null;
            var physicalDefault = new HashSet<int>();
            foreach (var r in table.Routes)
            {
                if (r.Dest == "0.0.0.0" && r.Mask == "0.0.0.0" &&
                    !string.Equals(r.Gw, "On-link", StringComparison.OrdinalIgnoreCase) &&
                    r.IfaceIndex > 0)
                    physicalDefault.Add(r.IfaceIndex);
            }

            var scores = new Dictionary<int, int>();
            var best = new Dictionary<int, RouteEntry>();
            foreach (var r in table.Routes)
            {
                if (r.IfaceIndex <= 0 || !string.Equals(r.Gw, "On-link", StringComparison.OrdinalIgnoreCase)) continue;
                if (physicalDefault.Contains(r.IfaceIndex)) continue;
                IfaceInfo iface;
                if (!ifaceByIndex.TryGetValue(r.IfaceIndex, out iface) || iface == null ||
                    string.IsNullOrEmpty(iface.Address)) continue;
                int prefix = Net.MaskToPrefix(r.Mask);
                if (prefix < 0) continue;
                uint dst;
                if (!Net.TryParseIPv4(r.Dest, out dst)) continue;
                bool isDefault = prefix == 0 && r.Dest == "0.0.0.0";
                if (!isDefault && (prefix > 8 || Net.IsReservedIPv4(dst))) continue;

                int weight = isDefault ? 8 : (prefix <= 4 ? 3 : (prefix <= 6 ? 2 : 1));
                int score;
                scores.TryGetValue(r.IfaceIndex, out score);
                scores[r.IfaceIndex] = score + weight;
                RouteEntry existing;
                if (!best.TryGetValue(r.IfaceIndex, out existing) ||
                    (isDefault && !(existing.Dest == "0.0.0.0" && existing.Mask == "0.0.0.0")))
                    best[r.IfaceIndex] = r;
            }

            RouteEntry chosen = null;
            int chosenScore = 0;
            foreach (var pair in scores)
            {
                if (pair.Value < 2 || pair.Value <= chosenScore) continue;
                RouteEntry candidate;
                if (!best.TryGetValue(pair.Key, out candidate)) continue;
                chosen = candidate;
                chosenScore = pair.Value;
            }
            if (chosen == null) return null;
            return new RouteEntry
            {
                Dest = chosen.Dest,
                Mask = chosen.Mask,
                Gw = "On-link",
                IfaceIndex = chosen.IfaceIndex,
                Metric = chosen.Metric,
                Type = chosen.Type,
                Proto = chosen.Proto
            };
        }

        public GatewayInfo Detect()
        {
            var table = RouteTable.Read();
            var addrToIface = Net.AddressToInterface();
            var ifaceByIndex = new Dictionary<int, IfaceInfo>();
            foreach (var pair in addrToIface)
                if (pair.Value.Index > 0 && !ifaceByIndex.ContainsKey(pair.Value.Index))
                    ifaceByIndex[pair.Value.Index] = pair.Value;

            RouteEntry vpnRoute = null;
            foreach (var r in table.Routes)
                if (r.Dest == "0.0.0.0" && r.Mask == "128.0.0.0" &&
                    (vpnRoute == null || r.Metric < vpnRoute.Metric)) vpnRoute = r;
            if (vpnRoute == null) vpnRoute = DetectRouteSetVpn(table, ifaceByIndex);
            int vpnIndex = 0;
            IfaceInfo vpnIface = null;
            string vpnAddr = null;
            if (vpnRoute != null)
            {
                vpnIndex = vpnRoute.IfaceIndex;
                if (vpnIndex <= 0 && addrToIface.TryGetValue(vpnRoute.Iface, out vpnIface))
                    vpnIndex = vpnIface.Index;
                if (vpnIndex <= 0 || !ifaceByIndex.TryGetValue(vpnIndex, out vpnIface))
                    if (vpnIndex > 0) vpnIface = null;
                if (vpnIface != null && !string.IsNullOrEmpty(vpnIface.Address)) vpnAddr = vpnIface.Address;
                else if (!string.IsNullOrEmpty(vpnRoute.Iface) && vpnRoute.Iface != "On-link") vpnAddr = vpnRoute.Iface;
                else if (Cfg.VpnGateway == vpnRoute.Gw && !string.IsNullOrEmpty(Cfg.VpnAddress)) vpnAddr = Cfg.VpnAddress;
                if (vpnAddr == null) vpnAddr = "";
            }

            RouteEntry lan = null;
            foreach (var r in table.Routes)
            {
                if (r.Dest != "0.0.0.0" || r.Mask != "0.0.0.0" || r.Gw == "On-link") continue;
                if (vpnRoute != null &&
                    ((vpnIndex > 0 && r.IfaceIndex == vpnIndex) ||
                     (vpnIndex <= 0 && r.Iface == vpnRoute.Iface))) continue;
                if (lan == null || r.Metric < lan.Metric) lan = r;
            }

            var info = new GatewayInfo();
            info.VpnAddr = vpnAddr;
            info.VpnActive = vpnRoute != null || vpnAddr != null;
            info.RouteCount = table.Routes.Count;

            if (!string.IsNullOrEmpty(vpnAddr))
                info.VpnIface = addrToIface.TryGetValue(vpnAddr, out vpnIface) ? vpnIface.Name : vpnAddr;
            else if (vpnRoute != null) info.VpnIface = vpnRoute.Iface;

            if (vpnRoute != null)
            {
                info.VpnGw = vpnRoute.Gw;
                info.VpnMetric = vpnRoute.Metric;
                info.VpnIndex = vpnIndex;

                // запоминаем параметры туннеля — пригодятся в режиме инверсии
                if (Cfg.VpnGateway != info.VpnGw || Cfg.VpnAddress != vpnAddr ||
                    Cfg.VpnIndex != info.VpnIndex || Cfg.VpnMetric != info.VpnMetric)
                {
                    Cfg.VpnGateway = info.VpnGw;
                    Cfg.VpnAddress = vpnAddr;
                    Cfg.VpnIndex = info.VpnIndex;
                    Cfg.VpnMetric = info.VpnMetric;
                    Cfg.Save(false);
                }
            }
            else if (!string.IsNullOrEmpty(Cfg.VpnGateway) && !string.IsNullOrEmpty(Cfg.VpnAddress))
            {
                // маршруты полного туннеля сняли мы сами — работаем по запомненным параметрам
                IfaceInfo remembered;
                bool found = addrToIface.TryGetValue(Cfg.VpnAddress, out remembered);
                if (!found && Cfg.VpnIndex > 0) found = ifaceByIndex.TryGetValue(Cfg.VpnIndex, out remembered);
                if (found)
                {
                    info.VpnActive = true;
                    info.VpnAddr = !string.IsNullOrEmpty(remembered.Address) ? remembered.Address : Cfg.VpnAddress;
                    info.VpnIface = remembered.Name;
                    info.VpnGw = Cfg.VpnGateway;
                    info.VpnIndex = remembered.Index > 0 ? remembered.Index : Cfg.VpnIndex;
                    info.VpnMetric = Cfg.VpnMetric;
                }
            }

            if (lan != null)
            {
                info.LanGw = lan.Gw;
                IfaceInfo lanIface;
                if (lan.IfaceIndex > 0 && ifaceByIndex.TryGetValue(lan.IfaceIndex, out lanIface))
                {
                    info.LanIface = lanIface.Name;
                    info.LanIndex = lanIface.Index;
                }
                else if (addrToIface.TryGetValue(lan.Iface, out lanIface))
                {
                    info.LanIface = lanIface.Name;
                    info.LanIndex = lanIface.Index;
                }
                else
                {
                    info.LanIface = lan.Iface;
                    info.LanIndex = lan.IfaceIndex;
                }
            }
            LastInfo = info;
            return info;
        }

        // "ip" или "ip/маска" -> подпись, откуда взялось
        private Dictionary<string, string> ResolveEntries(GatewayInfo info, out HashSet<string> activeEntries, out int dnsJobs)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            activeEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            dnsJobs = 0;
            var table = RouteTable.Read();
            var protectedIps = Net.LocalInfrastructureAddresses();
            if (!string.IsNullOrEmpty(Cfg.VpnAddress)) protectedIps.Add(Cfg.VpnAddress);
            if (!string.IsNullOrEmpty(Cfg.VpnGateway)) protectedIps.Add(Cfg.VpnGateway);

            if (Cfg.UseDirectDns && !Cfg.Inverted && info.LanGw != null && !table.HasDirect(Cfg.DirectDns, info.LanGw, info.LanIndex))
            {
                if (AddRoute(Cfg.DirectDns, "255.255.255.255", info))
                    Log.Write("DNS-сервер напрямую: " + Cfg.DirectDns);
            }
            if (Cfg.UseDirectDns && !Cfg.Inverted)
            {
                map[Cfg.DirectDns + "/255.255.255.255"] = "DNS-сервер";
                activeEntries.Add("DNS-сервер");
            }

            var jobs = new List<KeyValuePair<string, string[]>>();
            foreach (var group in Cfg.ActiveGroups())
            {
                foreach (var item in group.Items)
                {
                    if (!item.Enabled) continue;
                    foreach (string token in Config.SplitEntries(item.Value))
                    {
                        string entry = Config.NormalizeEntry(token);
                        if (entry == null)
                        {
                            Log.WriteThrottled("bad-entry:" + token, "пропускаю «" + token + "»: не похоже на адрес сайта", 600);
                            continue;
                        }
                        // сайт/адрес всё ещё включён: его старые IP можно помнить
                        activeEntries.Add(entry);
                        if (entry.StartsWith("*"))
                        {
                            Log.WriteThrottled("wildcard:" + entry, "шаблоны не поддерживаются: " + entry + " — добавьте домен и поддомены отдельными строками", 600);
                            continue;
                        }
                        uint ignoredIp;
                        if (Net.TryParseIPv4(entry, out ignoredIp))
                        {
                            if (IsBlockedRouteTarget(entry, 32, protectedIps))
                            {
                                Log.WriteThrottled("unsafe-route:" + entry,
                                    "пропускаю «" + entry + "»: локальный/служебный адрес — такие маршруты ломают сеть или VPN", 600);
                                continue;
                            }
                            map[entry + "/255.255.255.255"] = entry;
                            continue;
                        }
                        string[] netParts = entry.Split('/');
                        int prefix;
                        if (netParts.Length == 2 && Net.TryParseIPv4(netParts[0], out ignoredIp) &&
                            int.TryParse(netParts[1], out prefix) && prefix >= 0 && prefix <= 32)
                        {
                            if (IsBlockedRouteTarget(netParts[0], prefix, protectedIps))
                            {
                                Log.WriteThrottled("unsafe-route:" + entry,
                                    "пропускаю «" + entry + "»: локальный/служебный диапазон — такие маршруты ломают сеть или VPN", 600);
                                continue;
                            }
                            map[netParts[0] + "/" + PrefixToMask(prefix)] = entry;
                            continue;
                        }

                        // сайт и его www-вариант — часто это разные адреса
                        var hosts = new List<string> { entry };
                        if (entry.StartsWith("www.")) hosts.Add(entry.Substring(4));
                        else hosts.Add("www." + entry);

                        // обновляем не всё сразу: каждый сайт спрашиваем примерно
                        // раз в N секунд, и эти моменты разнесены по времени
                        DateTime due;
                        bool isDue;
                        lock (cacheLock)
                            isDue = !EntryDue.TryGetValue(entry, out due) || due <= DateTime.UtcNow;
                        if (!isDue) continue;

                        jobs.Add(new KeyValuePair<string, string[]>(entry, hosts.ToArray()));
                    }
                }
            }

            // DNS-запросы независимы: спрашиваем их параллельно, а не по одному
            if (jobs.Count > 0)
            {
                var failures = new List<string>();
                var mapLock = new object();
                var options = new ParallelOptions
                {
                    MaxDegreeOfParallelism = Math.Max(2, Math.Min(4, Environment.ProcessorCount * 2 / 3))
                };
                Parallel.ForEach(jobs, options, job =>
                {
                    var ips = new List<string>();
                    foreach (var host in job.Value)
                    {
                        if (Cfg.UseDirectDns)
                            foreach (var ip in Net.ResolveVia(host, Cfg.DirectDns))
                                if (!ips.Contains(ip)) ips.Add(ip);
                        // системный DNS — то, что реально спросит Chrome
                        foreach (var ip in Net.ResolveSystem(host))
                            if (!ips.Contains(ip)) ips.Add(ip);
                    }

                    lock (mapLock)
                    {
                        if (ips.Count == 0)
                        {
                            failures.Add(job.Key);
                            return;
                        }
                        foreach (var ip in ips)
                        {
                            if (IsBlockedRouteTarget(ip, 32, protectedIps))
                            {
                                Log.WriteThrottled("unsafe-route:" + ip,
                                    "пропускаю «" + ip + "» (сайт " + job.Key + "): локальный/служебный адрес — такие маршруты ломают сеть или VPN", 600);
                                continue;
                            }
                            map[ip + "/255.255.255.255"] = job.Key;
                        }

                        // полный список IP именно этой записи (для счётчиков доступности)
                        lock (cacheLock)
                        {
                            var set = new HashSet<string>(ips, StringComparer.OrdinalIgnoreCase);
                            LabelIps[job.Key] = set;
                            LabelSeen[job.Key] = DateTime.UtcNow;
                            DnsFailures.Remove(job.Key);
                        }
                    }
                });
                foreach (var failed in failures)
                    Log.WriteThrottled("dns-fail:" + failed, "не удалось получить адрес " + failed, 600);

                dnsJobs = jobs.Count;
                DateTime checkedAt = DateTime.UtcNow;
                lock (cacheLock)
                {
                    foreach (var job in jobs)
                        EntryDue[job.Key] = checkedAt.AddSeconds(DnsEntrySeconds + dnsRandom.Next(0, DnsJitterSeconds + 1));
                    // Неудачный запрос повторяем с нарастающей паузой (1–30 минут),
                    // чтобы постоянная ошибка не запускала DNS каждую минуту.
                    foreach (var failed in failures)
                    {
                        int count;
                        DnsFailures.TryGetValue(failed, out count);
                        count = Math.Min(6, count + 1);
                        DnsFailures[failed] = count;
                        int delay = Math.Min(1800, 60 * (1 << (count - 1)));
                        EntryDue[failed] = checkedAt.AddSeconds(delay);
                    }
                }
            }

            return map;
        }

        // Защита от «смертельных» маршрутов: никогда не добавляем правила для
        // зарезервированных адресов, собственных IP, масок/широковещательных
        // адресов, шлюзов, DNS и адресов VPN-интерфейса — даже если они
        // вручную добавлены в список. Остальные приватные адреса (LAN-игры,
        // корпоративные сети) разрешены, если пользователь их выбрал.
        internal static bool IsBlockedRouteTarget(string ip, int prefix, HashSet<string> protectedIps)
        {
            uint value;
            if (!Net.TryParseIPv4(ip, out value)) return true;
            if (Net.IsReservedIPv4(value)) return true;
            if (protectedIps == null) return false;
            foreach (string protectedIp in protectedIps)
            {
                if (string.IsNullOrEmpty(protectedIp)) continue;
                if (prefix >= 32)
                {
                    if (string.Equals(ip, protectedIp, StringComparison.OrdinalIgnoreCase)) return true;
                }
                else if (Net.PrefixContains(ip, prefix, protectedIp)) return true;
            }
            return false;
        }

        public static string PrefixToMask(int prefix)
        {
            if (prefix < 0) prefix = 0;
            if (prefix > 32) prefix = 32;
            var bits = new StringBuilder(new string('1', prefix)).Append(new string('0', 32 - prefix)).ToString();
            var octets = new string[4];
            for (int i = 0; i < 4; i++) octets[i] = Convert.ToByte(bits.Substring(i * 8, 8), 2).ToString();
            return string.Join(".", octets);
        }

        private bool AddRoute(string ip, string mask, GatewayInfo info)
        {
            string error;
            bool ok = AddRouteWithFallback(ip, mask, info.LanGw, info.LanIndex, 1, out error);
            if (ok)
            {
                lock (appliedLock) Applied.Add(ip + "/" + mask);
                return true;
            }
            if (IsAccessDeniedMessage(error))
                Log.WriteThrottled("add-route-access", "не удалось добавить маршруты: " + error, 300);
            else Log.WriteThrottled("add-route:" + ip, "не удалось добавить " + ip + ": " + error, 300);
            return false;
        }

        private bool AddVpnRoute(string ip, string mask, GatewayInfo info)
        {
            string error;
            bool ok = AddRouteWithFallback(ip, mask, info.VpnGw, info.VpnIndex, 1, out error);
            if (ok)
            {
                lock (appliedLock) AppliedVpn.Add(ip + "/" + mask);
                return true;
            }
            if (IsAccessDeniedMessage(error))
                Log.WriteThrottled("add-route-access", "не удалось направить маршруты в VPN: " + error, 300);
            else Log.WriteThrottled("add-vpn-route:" + ip, "не удалось направить в VPN " + ip + ": " + error, 300);
            return false;
        }

        private static bool IsAccessDeniedMessage(string error)
        {
            if (string.IsNullOrEmpty(error)) return false;
            string e = error.ToLowerInvariant();
            return e.Contains("(5)") || e.Contains("(50)") || e.Contains("access is denied") ||
                   e.Contains("отказано в доступе") || e.Contains("требуется повышение") ||
                   e.Contains("elevation");
        }

        // On-link маршрут (например, в WireGuard/AmneziaWG) задаётся шлюзом
        // 0.0.0.0 и номером интерфейса; route.exe тоже это понимает.
        internal static string NormalizeRouteGateway(string gateway)
        {
            return string.Equals(gateway, "On-link", StringComparison.OrdinalIgnoreCase) ? "0.0.0.0" : gateway;
        }

        private static bool AddRouteWithFallback(string ip, string mask, string gateway, int ifaceIndex, int metric, out string error)
        {
            error = "";
            string via = NormalizeRouteGateway(gateway);
            uint ignored;
            if (string.IsNullOrEmpty(via) || ifaceIndex <= 0 && string.Equals(via, "0.0.0.0", StringComparison.Ordinal) ||
                !Net.TryParseIPv4(ip, out ignored) || !Net.TryParseIPv4(via, out ignored))
            {
                error = "некорректный адрес/шлюз";
                return false;
            }
            if (Net.NativeRoutesEnabled)
            {
                int rc = Net.AddRouteNative(ip, mask, via, ifaceIndex, metric);
                if (rc == 0) return true;
                error = Net.Win32Message(rc);
                // Нет прав — route.exe тоже не поможет; не плодим лишний процесс.
                if (rc == 5 || rc == 50) return false;
            }
            string args = string.Format("add {0} mask {1} {2} metric {3}", ip, mask, via, metric);
            if (ifaceIndex > 0) args += " if " + ifaceIndex;
            string output;
            int code = Os.Run("route.exe", args, out output);
            if (code == 0) return true;
            error = string.IsNullOrEmpty(output) ? (error + " / route.exe код " + code).Trim(' ', '/') : output;
            return false;
        }

        private bool DeleteRouteCommand(string key)
        {
            string[] parts = key.Split('/');
            string ip = parts[0];
            string mask = parts.Length > 1 ? parts[1] : "255.255.255.255";
            string error;
            if (Net.NativeRoutesEnabled && Net.DeleteRoutesNative(ip, mask, out error)) return true;
            string output;
            return Os.Run("route.exe", "delete " + ip + " mask " + mask, out output) == 0;
        }

        private bool DeleteRoute(string key)
        {
            bool removed = DeleteRouteCommand(key);
            if (!removed)
            {
                Log.WriteThrottled("del-route:" + key, "не удалось снять маршрут " + key + " — попробую ещё раз", 300);
                return false;
            }
            lock (appliedLock)
            {
                Applied.Remove(key);
                AppliedVpn.Remove(key);
            }
            return removed;
        }

        private static ParallelOptions RouteOptions()
        {
            return new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Max(2, Math.Min(4, Environment.ProcessorCount * 2 / 3))
            };
        }

        // маршруты независимы: добавляем/снимаем их параллельно, чтобы не ждать
        // по одному запуску route.exe на каждый адрес
        private void DeleteRoutesParallel(IEnumerable<string> keys)
        {
            var list = keys.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (list.Count == 0) return;
            int removed = 0;
            Parallel.ForEach(list, RouteOptions(), key =>
            {
                if (DeleteRoute(key)) Interlocked.Increment(ref removed);
            });
            if (removed > 0) Log.Write("снято маршрутов: " + removed);
        }

        private void AddRoutesParallel(List<string[]> items, GatewayInfo info, bool vpn)
        {
            if (items.Count == 0) return;
            int added = 0;
            Parallel.ForEach(items, RouteOptions(), parts =>
            {
                bool ok = vpn ? AddVpnRoute(parts[0], parts[1], info) : AddRoute(parts[0], parts[1], info);
                if (ok) Interlocked.Increment(ref added);
            });
            if (added > 0) Log.Write(vpn ? ("направлено в VPN: " + added) : ("напрямую: " + added + " маршрутов"));
        }

        // снимаем полный туннель: 0.0.0.0/1 и 128.0.0.0/1 больше не заворачивают всё в VPN
        private void RemoveVpnDefaults(GatewayInfo info)
        {
            if (string.IsNullOrEmpty(info.VpnGw)) return;
            bool beforeFirst, beforeSecond;
            VpnDefaultsPresence(out beforeFirst, out beforeSecond);
            // Оба /1 уже отсутствуют. Если мы их снимали (флаг с прошлого запуска),
            // ничего не делаем; если нет — не присваиваем себе чужое состояние
            // (иначе выход вставил бы /1 VPN-адаптеру, который их не использовал).
            if (!beforeFirst && !beforeSecond) return;
            bool wasRemoved = Cfg.VpnDefaultsRemoved;
            DeleteRouteCommand("0.0.0.0/128.0.0.0");
            DeleteRouteCommand("128.0.0.0/128.0.0.0");
            bool afterFirst, afterSecond;
            VpnDefaultsPresence(out afterFirst, out afterSecond);
            if (!afterFirst && !afterSecond)
            {
                if (!Cfg.VpnDefaultsRemoved)
                {
                    Cfg.VpnDefaultsRemoved = true;
                    Cfg.Save(false);
                }
                if (!wasRemoved) Log.Write("инверсия: полный туннель снят, по умолчанию трафик идёт напрямую");
            }
            else if (!afterFirst || !afterSecond)
            {
                // Один /1 снят, второй — нет. Запоминаем, чтобы при выходе/
                // переключении режима попытаться вернуть оба.
                if (!Cfg.VpnDefaultsRemoved)
                {
                    Cfg.VpnDefaultsRemoved = true;
                    Cfg.Save(false);
                }
                Log.WriteThrottled("inv-remove-partial", "инверсия: снят только один из маршрутов полного туннеля — повторю", 300);
            }
            else
            {
                Log.WriteThrottled("inv-remove-failed", "инверсия: не удалось полностью снять полный туннель — повторю на следующем шаге", 300);
            }
        }

        private bool VpnDefaultsAbsent()
        {
            bool first, second;
            VpnDefaultsPresence(out first, out second);
            return !first && !second;
        }

        private void VpnDefaultsPresence(out bool first, out bool second)
        {
            first = false;
            second = false;
            try
            {
                foreach (var r in RouteTable.Read().Routes)
                {
                    if (r.Mask != "128.0.0.0") continue;
                    if (r.Dest == "0.0.0.0") first = true;
                    else if (r.Dest == "128.0.0.0") second = true;
                }
            }
            catch { }
        }

        public void RestoreVpnDefaults(GatewayInfo info = null)
        {
            if (!Cfg.VpnDefaultsRemoved) return;
            var currentVpn = info ?? LastInfo;
            if (currentVpn != null && !currentVpn.VpnActive) return; // VPN отключён — /1 вернёт клиент
            if (string.IsNullOrEmpty(Cfg.VpnGateway))
            {
                Cfg.VpnDefaultsRemoved = false;
                Cfg.Save(false);
                return;
            }

            string error;
            // Как и клиент hidemy.name: смещение метрики 1 (полная метрика = метрика интерфейса + 1).
            bool first = AddRouteWithFallback("0.0.0.0", "128.0.0.0", Cfg.VpnGateway, Cfg.VpnIndex, 1, out error);
            bool second = AddRouteWithFallback("128.0.0.0", "128.0.0.0", Cfg.VpnGateway, Cfg.VpnIndex, 1, out error);
            bool presentFirst = false, presentSecond = false;
            try
            {
                foreach (var r in RouteTable.Read().Routes)
                {
                    if (r.Mask != "128.0.0.0" || r.Gw != Cfg.VpnGateway) continue;
                    if (r.Dest == "0.0.0.0") presentFirst = true;
                    else if (r.Dest == "128.0.0.0") presentSecond = true;
                }
            }
            catch { }
            if ((first && second) || (presentFirst && presentSecond))
            {
                Cfg.VpnDefaultsRemoved = false;
                Cfg.Save(false);
                Log.Write("полный туннель возвращён");
            }
            else
            {
                Log.WriteThrottled("restore-defaults-failed", "не удалось вернуть полный туннель: " + error, 300);
            }
        }

        public void Sync(bool force)
        {
            lock (gate)
            {
                if (stopping) return;
                var info = Detect();
                if (info.LanGw == null)
                {
                    Log.WriteThrottled("no-lan-gw", "не найден обычный шлюз: похоже, в клиенте включён Kill-Switch. Правила не применяю.", 300);
                    return;
                }
                Log.ResetThrottle("no-lan-gw");
                if (LastGateway != null && LastGateway != info.LanGw)
                {
                    Log.Write("сменился шлюз (" + LastGateway + " -> " + info.LanGw + "), перестраиваю правила");
                    RollbackRoutes();
                }
                LastGateway = info.LanGw;

                bool refreshDns = force || (DateTime.UtcNow - LastDns).TotalSeconds >= DnsCheckSeconds;
                if (Cfg.Inverted) SyncInverted(info, refreshDns);
                else SyncDirect(info, refreshDns);
            }
        }

        // Один и тот же домен (особенно облачные игровые серверы) может резолвиться в разные
        // адреса при каждом запросе. Держим найденные адреса полчаса, чтобы маршруты не
        // удалялись при смене ответа DNS, и постепенно накапливаем весь пул.
        private Dictionary<string, string> MergeResolved(Dictionary<string, string> fresh, HashSet<string> activeEntries)
        {
            lock (cacheLock)
            {
                DateTime now = DateTime.UtcNow;
                foreach (var pair in fresh)
                {
                    MapSeen[pair.Key] = now;
                    MapLabels[pair.Key] = pair.Value;
                    string[] parts = pair.Key.Split('/');
                    if (parts.Length == 2 && parts[1] == "255.255.255.255")
                    {
                        HashSet<string> ips;
                        if (!LabelIps.TryGetValue(pair.Value, out ips)) { ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase); LabelIps[pair.Value] = ips; }
                        ips.Add(parts[0]);
                        LabelSeen[pair.Value] = now;
                    }
                }

                var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var key in MapSeen.Keys.ToList())
                {
                    if ((now - MapSeen[key]).TotalSeconds > MapMemorySeconds)
                    {
                        MapSeen.Remove(key);
                        MapLabels.Remove(key);
                        continue;
                    }
                    string label;
                    if (fresh.TryGetValue(key, out label))
                    {
                        merged[key] = label;
                        continue;
                    }
                    // старый адрес помним, только пока жив его сайт; сняли галку — адрес забываем
                    if (!MapLabels.TryGetValue(key, out label) || !activeEntries.Contains(label))
                    {
                        MapSeen.Remove(key);
                        MapLabels.Remove(key);
                        continue;
                    }
                    merged[key] = label;
                }

                int added = CurrentMap == null ? merged.Count : merged.Keys.Count(k => !CurrentMap.ContainsKey(k));
                if (added > 0) Log.Write("адресов в правилах: " + merged.Count + " (+" + added + ")");
                return merged;
            }
        }

        // Адреса, которые недавно встречались в DNS-ответах (для проверки доступности):
        // подпись (сайт или явный IP) -> конкретные IP. Подсети сюда не попадают.
        public Dictionary<string, List<string>> RecentTargets(int maxAgeSeconds)
        {
            var result = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            lock (cacheLock)
            {
                DateTime now = DateTime.UtcNow;
                foreach (var pair in MapSeen)
                {
                    if ((now - pair.Value).TotalSeconds > maxAgeSeconds) continue;
                    string label;
                    if (!MapLabels.TryGetValue(pair.Key, out label)) continue;
                    if (string.Equals(label, "DNS-сервер", StringComparison.OrdinalIgnoreCase)) continue;
                    string[] parts = pair.Key.Split('/');
                    if (parts.Length != 2 || parts[1] != "255.255.255.255") continue;
                    List<string> list;
                    if (!result.TryGetValue(label, out list))
                    {
                        list = new List<string>();
                        result[label] = list;
                    }
                    if (!list.Contains(parts[0])) list.Add(parts[0]);
                }
            }
            return result;
        }

        // IP по каждой записи (домену/явному адресу) за последние N секунд — для счётчиков
        public Dictionary<string, List<string>> RecentTargetsByLabel(int maxAgeSeconds)
        {
            var result = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            lock (cacheLock)
            {
                DateTime now = DateTime.UtcNow;
                HashSet<string> active = null;
                try { active = CollectActiveEntries(); } catch { }
                foreach (var pair in LabelSeen.Keys.ToList())
                {
                    DateTime seen;
                    if (!LabelSeen.TryGetValue(pair, out seen)) continue;
                    if ((now - seen).TotalSeconds > maxAgeSeconds)
                    {
                        LabelSeen.Remove(pair);
                        LabelIps.Remove(pair);
                        continue;
                    }
                    // Выключенные/переименованные записи не должны продолжать
                    // проверяться в фоне и расти в словарях.
                    if (active != null && !active.Contains(pair))
                    {
                        LabelSeen.Remove(pair);
                        LabelIps.Remove(pair);
                        continue;
                    }
                    HashSet<string> ips;
                    if (!LabelIps.TryGetValue(pair, out ips) || ips.Count == 0) continue;
                    result[pair] = ips.ToList();
                }
            }
            return result;
        }

        // для диагностического режима --health: наполнить память DNS, не трогая маршруты
        public void RefreshForHealth()
        {
            try
            {
                var info = Detect();
                if (info != null && info.LanGw != null) RefreshMap(info);
            }
            catch { }
        }

        // обычный режим: всё через VPN, отмеченные сайты — напрямую
        private void SyncDirect(GatewayInfo info, bool refreshDns)
        {
            RestoreVpnDefaults(info);

            if (refreshDns) RefreshMap(info);

            var baseMap = SnapshotMap();
            if (baseMap == null) return;

            var protectedIps = ProtectedRouteIps();
            var plans = BuildTempExcludePlans(baseMap, protectedIps);
            Dictionary<string, string> desiredDirect, desiredVpn;
            BuildDesiredRouteMaps(baseMap, plans, false,
                info.VpnActive && !string.IsNullOrEmpty(info.VpnGw),
                out desiredDirect, out desiredVpn);
            ReconcileRoutes(desiredDirect, desiredVpn, info);
        }

        // инверсия: всё напрямую, в VPN идут только отмеченные сайты
        private void SyncInverted(GatewayInfo info, bool refreshDns)
        {
            bool vpnAvailable = info.VpnActive && !string.IsNullOrEmpty(info.VpnGw);
            if (vpnAvailable) RemoveVpnDefaults(info);
            else RestoreVpnDefaults(info);

            if (refreshDns) RefreshMap(info);

            var baseMap = SnapshotMap();
            if (baseMap == null) return;

            var protectedIps = ProtectedRouteIps();
            var plans = BuildTempExcludePlans(baseMap, protectedIps);
            Dictionary<string, string> desiredDirect, desiredVpn;
            BuildDesiredRouteMaps(baseMap, plans, true, vpnAvailable,
                out desiredDirect, out desiredVpn);
            ReconcileRoutes(desiredDirect, desiredVpn, info);
        }

        private HashSet<string> ProtectedRouteIps()
        {
            var protectedIps = Net.LocalInfrastructureAddresses();
            if (!string.IsNullOrEmpty(Cfg.VpnAddress)) protectedIps.Add(Cfg.VpnAddress);
            if (!string.IsNullOrEmpty(Cfg.VpnGateway)) protectedIps.Add(Cfg.VpnGateway);
            return protectedIps;
        }

        // Собирает для каждого временно исключённого сайта список его IP.
        // В обычном режиме сайт из списка идёт напрямую → исключение отправляет
        // его в VPN; в инверсном режиме — наоборот, напрямую.
        private List<TempExcludePlan> BuildTempExcludePlans(Dictionary<string, string> baseMap, HashSet<string> protectedIps)
        {
            var plans = new List<TempExcludePlan>();
            var active = new List<TempExclusion>();
            var now = DateTime.UtcNow;
            lock (tempLock)
            {
                PruneExpiredTempExclusionsLocked(now);
                foreach (var exclusion in tempExclusions.Values) active.Add(exclusion);
            }
            foreach (var exclusion in active)
            {
                string host = exclusion.Host;
                var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                // IP, уже найденные для сайта в обычной карте (включая www-вариант).
                foreach (var entry in baseMap)
                {
                    if (!string.Equals(Config.StripWwwHost(entry.Value), host, StringComparison.OrdinalIgnoreCase)) continue;
                    string ip = entry.Key.Split('/')[0];
                    if (!IsBlockedRouteTarget(ip, 32, protectedIps)) ips.Add(ip);
                }

                bool needResolve = exclusion.Ips == null || exclusion.ResolvedAtUtc == DateTime.MinValue ||
                    (now - exclusion.ResolvedAtUtc).TotalSeconds >= TempExcludeDnsSeconds;
                if (needResolve)
                {
                    exclusion.Ips = ResolveHostIps(host, protectedIps);
                    exclusion.ResolvedAtUtc = now;
                }
                if (exclusion.Ips != null)
                    foreach (string ip in exclusion.Ips) ips.Add(ip);

                bool wantDirect = Cfg.Inverted;
                var plan = new TempExcludePlan { Host = host, Label = host, WantDirect = wantDirect };
                plan.Ips.AddRange(ips);
                plans.Add(plan);
                Log.WriteThrottled("temp-exclude-plan:" + host,
                    "Временное исключение " + host + ": адресов " + ips.Count + ", временный маршрут " +
                    (wantDirect ? "напрямую" : "через VPN"), 60);
            }
            return plans;
        }

        // IP сайта по текущей карте правил (включая www-вариант и метки домена)
        // плюс свежий DNS. Используется, чтобы закрыть старые соединения Chrome
        // с сайтом после смены маршрута.
        public List<string> CollectSiteIps(string rawHost)
        {
            var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string host = Config.NormalizeSiteHost(rawHost);
            if (string.IsNullOrEmpty(host)) return result.ToList();
            var map = SnapshotMap();
            if (map != null)
            {
                foreach (var entry in map)
                {
                    if (!string.Equals(Config.StripWwwHost(entry.Value), host, StringComparison.OrdinalIgnoreCase)) continue;
                    string ip = entry.Key.Split('/')[0];
                    result.Add(ip);
                }
            }
            var protectedIps = ProtectedRouteIps();
            foreach (string ip in ResolveHostIps(host, protectedIps))
            {
                if (!IsBlockedRouteTarget(ip, 32, protectedIps)) result.Add(ip);
            }
            return result.ToList();
        }

        public int CloseConnectionsForSite(string rawHost)
        {
            string host = Config.NormalizeSiteHost(rawHost);
            if (string.IsNullOrEmpty(host)) return 0;
            var ips = CollectSiteIps(host);
            if (ips.Count == 0) return 0;
            var pids = new HashSet<int>();
            try
            {
                foreach (var process in Process.GetProcessesByName("chrome"))
                {
                    try { pids.Add(process.Id); } catch { }
                }
            }
            catch { }
            if (pids.Count == 0) return 0;
            int closed = Net.CloseTcpConnections(ips, pids);
            if (closed > 0)
                Log.Write("сброшено TCP-соединений Chrome с " + host + ": " + closed);
            return closed;
        }

        private List<string> ResolveHostIps(string host, HashSet<string> protectedIps)
        {
            var found = new List<string>();
            foreach (string h in new[] { host, "www." + host })
            {
                if (Cfg.UseDirectDns)
                    foreach (string ip in Net.ResolveVia(h, Cfg.DirectDns))
                        if (!found.Contains(ip)) found.Add(ip);
                foreach (string ip in Net.ResolveSystem(h))
                    if (!found.Contains(ip)) found.Add(ip);
            }
            var result = new List<string>();
            foreach (string ip in found)
            {
                uint ignored;
                if (!Net.TryParseIPv4(ip, out ignored)) continue;
                if (IsBlockedRouteTarget(ip, 32, protectedIps)) continue;
                if (!result.Contains(ip)) result.Add(ip);
            }
            return result;
        }

        // Строит итоговые желаемые наборы direct/VPN с учётом временных исключений.
        // В обычном режиме база — прямые маршруты выбранных сайтов; в инверсии —
        // VPN-маршруты выбранных. Исключённый сайт получает /32 в противоположную сторону.
        private void BuildDesiredRouteMaps(Dictionary<string, string> baseMap, List<TempExcludePlan> plans,
            bool inverted, bool vpnAvailable,
            out Dictionary<string, string> direct, out Dictionary<string, string> vpn)
        {
            direct = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            vpn = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var pair in baseMap)
            {
                if (inverted) vpn[pair.Key] = pair.Value;
                else direct[pair.Key] = pair.Value;
            }
            foreach (var plan in plans)
            {
                foreach (string ip in plan.Ips)
                {
                    string key = ip + "/255.255.255.255";
                    if (plan.WantDirect)
                    {
                        vpn.Remove(key);
                        direct[key] = plan.Label;
                    }
                    else
                    {
                        direct.Remove(key);
                        vpn[key] = plan.Label;
                    }
                }
            }
            if (!vpnAvailable) vpn.Clear();
        }

        private void ReconcileRoutes(Dictionary<string, string> desiredDirect,
            Dictionary<string, string> desiredVpn, GatewayInfo info)
        {
            var directKeys = new HashSet<string>(desiredDirect.Keys, StringComparer.OrdinalIgnoreCase);
            var staleDirect = Applied.Where(key => !directKeys.Contains(key)).ToList();
            DeleteRoutesParallel(staleDirect);

            var vpnKeys = new HashSet<string>(desiredVpn.Keys, StringComparer.OrdinalIgnoreCase);
            var staleVpn = AppliedVpn.Where(key => !vpnKeys.Contains(key)).ToList();
            DeleteRoutesParallel(staleVpn);

            var table = RouteTable.Read();
            var toAddDirect = new List<string[]>();
            foreach (var pair in desiredDirect)
            {
                string[] parts = pair.Key.Split('/');
                if (parts.Length != 2) continue;
                if (table.HasRoute(parts[0], parts[1], info.LanGw, info.LanIndex)) continue;
                toAddDirect.Add(parts);
            }
            AddRoutesParallel(toAddDirect, info, false);

            if (info.VpnActive && !string.IsNullOrEmpty(info.VpnGw))
            {
                var toAddVpn = new List<string[]>();
                foreach (var pair in desiredVpn)
                {
                    string[] parts = pair.Key.Split('/');
                    if (parts.Length != 2) continue;
                    if (table.HasRoute(parts[0], parts[1], info.VpnGw, info.VpnIndex)) continue;
                    toAddVpn.Add(parts);
                }
                AddRoutesParallel(toAddVpn, info, true);
            }
            else if (desiredVpn.Count > 0)
            {
                Log.WriteThrottled("temp-vpn-unavailable",
                    "Временное исключение: VPN не активен — маршруты через VPN сейчас невозможны", 120);
            }
            SaveApplied();
        }

        private void SaveApplied()
        {
            var all = Applied.Concat(AppliedVpn).ToList();
            if (!Cfg.Applied.SequenceEqual(all, StringComparer.OrdinalIgnoreCase))
            {
                Cfg.Applied = all;
                Cfg.Save(false); // только config.txt: списки не переписываем на каждое изменение маршрутов
            }
        }

        public Dictionary<string, string> CurrentMap;

        public void RollbackRoutes()
        {
            lock (gate)
            {
                DeleteRoutesParallel(Applied.ToList());
                DeleteRoutesParallel(AppliedVpn.ToList());
                RestoreVpnDefaults();
                lock (cacheLock)
                {
                    MapSeen.Clear();
                    MapLabels.Clear();
                    LabelIps.Clear();
                    LabelSeen.Clear();
                    DnsFailures.Clear();
                    CurrentMap = null;
                    LastDns = DateTime.MinValue;
                    dnsCacheDirty = true;
                }
                SaveDnsCache();
                // Успешно снятые маршруты уже убраны из наборов; оставшиеся —
                // ошибки удаления — сохраняем, чтобы CleanupStale повторил их
                // при следующем запуске, а не терял навсегда.
                Cfg.Applied = Applied.Concat(AppliedVpn).ToList();
                Cfg.Save(false);
            }
        }

        // маршруты, оставшиеся от прошлого запуска (например, после падения)
        public void CleanupStale()
        {
            lock (gate)
            {
                if (Cfg.Applied.Count == 0) return;
                Log.Write("убираю маршруты от прошлого запуска (" + Cfg.Applied.Count + ")");
                var keys = Cfg.Applied.ToList();
                var failed = new List<string>();
                var failLock = new object();
                Parallel.ForEach(keys, RouteOptions(), key =>
                {
                    if (!DeleteRouteCommand(key))
                        lock (failLock) failed.Add(key);
                });
                Applied.Clear();
                AppliedVpn.Clear();
                Cfg.Applied = failed;
                Cfg.Save(false);
                if (failed.Count > 0)
                    Log.WriteThrottled("cleanup-stale-failed", "не удалось снять маршрутов от прошлого запуска: " + failed.Count, 300);
            }
        }

        public string Describe(string domain)
        {
            var info = Detect();
            var table = RouteTable.Read();
            return DescribeEntry(info, table, domain);
        }

        // проверка сразу нескольких сайтов/папок: сеть и таблица маршрутов
        // читаются один раз, а DNS-запросы идут параллельно
        public string DescribeMany(IEnumerable<string> values)
        {
            var entries = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var value in values ?? new string[0])
            {
                foreach (string token in Config.SplitEntries(value ?? ""))
                {
                    string entry = Config.NormalizeEntry(token);
                    if (!string.IsNullOrEmpty(entry) && seen.Add(entry)) entries.Add(entry);
                }
            }
            if (entries.Count == 0) return Loc.T("Нет адресов для проверки.", "Nothing to check.");

            var info = Detect();
            var table = RouteTable.Read();
            var results = new string[entries.Count];
            Parallel.For(0, entries.Count, RouteOptions(), i =>
            {
                results[i] = DescribeEntry(info, table, entries[i]);
            });

            var sb = new StringBuilder();
            for (int i = 0; i < entries.Count; i++)
            {
                sb.AppendLine(entries[i]);
                foreach (var line in results[i].Split('\n'))
                    sb.AppendLine("   " + line.TrimEnd('\r'));
                if (i < entries.Count - 1) sb.AppendLine();
            }
            return sb.ToString().TrimEnd();
        }

        private string DescribeEntry(GatewayInfo info, RouteTable table, string domain)
        {
            string entry = Config.NormalizeEntry(domain);
            if (entry == null) return Loc.T("не похоже на адрес сайта", "not a valid site address");

            uint ignored;
            if (Net.TryParseIPv4(entry, out ignored))
            {
                bool direct = info.LanGw != null && table.HasDirect(entry, info.LanGw, info.LanIndex);
                return entry + "   — " + DescribeState(info, direct);
            }
            string[] netParts = entry.Split('/');
            int prefix;
            if (netParts.Length == 2 && Net.TryParseIPv4(netParts[0], out ignored) &&
                int.TryParse(netParts[1], out prefix) && prefix >= 0 && prefix <= 32)
            {
                string mask = PrefixToMask(prefix);
                bool direct = info.LanGw != null && table.HasRoute(netParts[0], mask, info.LanGw, info.LanIndex);
                return entry + "   — " + DescribeState(info, direct);
            }

            var ips = new List<string>();
            if (Cfg.UseDirectDns)
                foreach (var ip in Net.ResolveVia(entry, Cfg.DirectDns))
                    if (!ips.Contains(ip)) ips.Add(ip);
            foreach (var ip in Net.ResolveSystem(entry))
                if (!ips.Contains(ip)) ips.Add(ip);
            if (ips.Count == 0) return Loc.T("не удалось получить адрес", "could not resolve the address");

            var sb = new StringBuilder();
            foreach (var ip in ips)
            {
                bool direct = info.LanGw != null && table.HasDirect(ip, info.LanGw, info.LanIndex);
                sb.AppendLine(ip + "   — " + DescribeState(info, direct));
            }
            return sb.ToString().TrimEnd();
        }

        private string DescribeState(GatewayInfo info, bool direct)
        {
            if (!info.VpnActive) return Loc.T("VPN не обнаружен — маршрут идёт напрямую", "VPN not detected — traffic goes directly");
            if (Cfg.Inverted)
                return direct ? Loc.T("напрямую (в инверсии — это норма)", "directly (normal in inverted mode)") : Loc.T("через VPN", "via VPN");
            return direct ? Loc.T("напрямую, мимо VPN", "directly, bypassing VPN") : Loc.T("через VPN", "via VPN");
        }
    }

    // ------------------------------------------------------------------ наборы

    // ------------------------------------------------------------------ форма

    // Список процессов через Toolhelp: один дешёвый снимок без WMI и без
    // открытия handle на каждый процесс. Нужен для фильтра Snapshot по exe.
    internal static class ProcessCatalog
    {
        private const uint TH32CS_SNAPPROCESS = 0x00000002;
        private static readonly IntPtr InvalidHandle = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32FirstW(IntPtr snapshot, ref PROCESSENTRY32W entry);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32NextW(IntPtr snapshot, ref PROCESSENTRY32W entry);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static Dictionary<int, string> Snapshot()
        {
            var result = new Dictionary<int, string>();
            IntPtr snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snapshot == IntPtr.Zero || snapshot == InvalidHandle) return result;
            try
            {
                var entry = new PROCESSENTRY32W();
                entry.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (Process32FirstW(snapshot, ref entry))
                {
                    do
                    {
                        int pid = (int)entry.th32ProcessID;
                        if (pid > 0 && !string.IsNullOrEmpty(entry.szExeFile))
                            result[pid] = entry.szExeFile;
                    }
                    while (Process32NextW(snapshot, ref entry));
                }
            }
            catch { }
            finally { try { CloseHandle(snapshot); } catch { } }
            return result;
        }

        public static string TryGetName(int pid)
        {
            try
            {
                using (var p = Process.GetProcessById(pid))
                    return p.ProcessName + ".exe";
            }
            catch { return null; }
        }
    }

    // Необязательный ETW-сборщик для Snapshot Rec:
    //  - Microsoft-Windows-Kernel-Network: UDP/QUIC и короткие TCP-обмены;
    //  - Microsoft-Windows-DNS-Client (3008): IP-ответы DNS для процесса.
    // Работает только по явному включению в меню Snapshot Rec. Требует прав
    // администратора; при любой ошибке старта NetworkTracker продолжает
    // обычную TCP-запись, а ошибка показывается в журнале.
    internal sealed class EtwNetworkCollector : IDisposable
    {
        private const uint ERROR_SUCCESS = 0;
        private const uint ERROR_ALREADY_EXISTS = 183;
        private const uint EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1;
        private const uint EVENT_TRACE_CONTROL_FLUSH = 3;
        private const byte TRACE_LEVEL_VERBOSE = 5;
        private const uint PROCESS_TRACE_MODE_REAL_TIME = 0x00000100;
        private const uint PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000;
        private const uint WNODE_FLAG_TRACED_GUID = 0x00020000;
        private const uint EVENT_FILTER_TYPE_EVENT_ID = 0x80000200;
        private const uint ENABLE_TRACE_PARAMETERS_VERSION_2 = 2;
        private const string SessionName = "SplitTunnelingVPN-SnapshotRec";

        private static readonly Guid KernelNetworkProvider = new Guid("7dd42a49-5329-4832-8dfd-43d979153a88");
        private static readonly Guid DnsClientProvider = new Guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
        private static readonly ushort[] KernelEventIds = { 10, 11, 12, 42, 43 };
        private static readonly ushort[] DnsEventIds = { 3008 };
        private static readonly IntPtr QueryResultsName = Marshal.StringToHGlobalUni("QueryResults");

        private const int RECORD_ID_OFFSET = 40;           // EVENT_HEADER.EventDescriptor.Id
        private const int RECORD_PID_OFFSET = 12;          // EVENT_HEADER.ProcessId
        private const int RECORD_USER_DATA_LEN_OFFSET = 86;
        private const int RECORD_USER_DATA_OFFSET = 96;

        [StructLayout(LayoutKind.Sequential)]
        private struct WNODE_HEADER
        {
            public uint BufferSize;
            public uint ProviderId;
            public ulong HistoricalContext;
            public ulong TimeStamp;
            public Guid Guid;
            public uint ClientContext;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct EVENT_TRACE_PROPERTIES
        {
            public WNODE_HEADER Wnode;
            public uint BufferSize;
            public uint MinimumBuffers;
            public uint MaximumBuffers;
            public uint MaximumFileSize;
            public uint LogFileMode;
            public uint FlushTimer;
            public uint EnableFlags;
            public int AgeLimit;
            public uint NumberOfBuffers;
            public uint FreeBuffers;
            public uint EventsLost;
            public uint BuffersWritten;
            public uint LogBuffersLost;
            public uint RealTimeBuffersLost;
            public IntPtr LoggerThreadId;
            public uint LogFileNameOffset;
            public uint LoggerNameOffset;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 1024)]
            public string LoggerName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 1024)]
            public string LogFileName;
        }

        // x64-раскладка EVENT_TRACE_LOGFILEW. ETW работает только в 64-битной
        // сборке; на x86 TryStart вернёт понятную ошибку и останется TCP-режим.
        [StructLayout(LayoutKind.Explicit, Size = 448)]
        private struct EVENT_TRACE_LOGFILE
        {
            [FieldOffset(8)] public IntPtr LoggerName;
            [FieldOffset(28)] public uint ProcessTraceMode;
            [FieldOffset(424)] public IntPtr EventRecordCallback;
            [FieldOffset(440)] public IntPtr Context;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_FILTER_DESCRIPTOR
        {
            public ulong Ptr;
            public uint Size;
            public uint Type;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ENABLE_TRACE_PARAMETERS
        {
            public uint Version;
            public uint EnableProperty;
            public uint ControlFlags;
            public Guid SourceId;
            public IntPtr EnableFilterDesc;
            public uint FilterDescCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROPERTY_DATA_DESCRIPTOR
        {
            public ulong PropertyName;
            public uint ArrayIndex;
            public uint Reserved;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void EventRecordCallback(IntPtr eventRecord);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint StartTrace(out long sessionHandle, string sessionName, ref EVENT_TRACE_PROPERTIES properties);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint StopTrace(long sessionHandle, string sessionName, ref EVENT_TRACE_PROPERTIES properties);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint ControlTrace(long sessionHandle, string sessionName, ref EVENT_TRACE_PROPERTIES properties, uint controlCode);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint EnableTraceEx2(long sessionHandle, ref Guid providerId, uint controlCode,
            byte level, ulong matchAnyKeyword, ulong matchAllKeyword, uint timeout, IntPtr enableParameters);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern long OpenTrace(ref EVENT_TRACE_LOGFILE logfile);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint ProcessTrace(long[] handles, uint count, IntPtr startTime, IntPtr endTime);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint CloseTrace(long traceHandle);

        [DllImport("tdh.dll")]
        private static extern uint TdhGetPropertySize(IntPtr eventRecord, uint tdhContextCount, IntPtr tdhContext,
            uint propertyDataCount, ref PROPERTY_DATA_DESCRIPTOR propertyData, out uint propertySize);

        [DllImport("tdh.dll")]
        private static extern uint TdhGetProperty(IntPtr eventRecord, uint tdhContextCount, IntPtr tdhContext,
            uint propertyDataCount, ref PROPERTY_DATA_DESCRIPTOR propertyData, uint propertySize, IntPtr buffer);

        private long sessionHandle;
        private long traceHandle;
        private Thread thread;
        private EventRecordCallback callbackRef;
        private int stopped;
        public Action<int, uint, int, bool> RemoteEndpoint; // pid, remote IPv4 (raw), port, fromDns

        public bool TryStart(out string error)
        {
            error = "";
            if (IntPtr.Size != 8)
            {
                error = "ETW поддерживается только в 64-битной версии программы";
                return false;
            }
            try
            {
                StopOldSession();
                var props = BuildProperties();
                uint rc = StartTrace(out sessionHandle, SessionName, ref props);
                if (rc == ERROR_ALREADY_EXISTS)
                {
                    StopOldSession();
                    props = BuildProperties();
                    rc = StartTrace(out sessionHandle, SessionName, ref props);
                }
                if (rc != ERROR_SUCCESS)
                {
                    error = "StartTrace: " + ErrorText(rc);
                    return false;
                }

                // Сначала обязательный сетевой провайдер; DNS — best effort.
                rc = EnableProvider(KernelNetworkProvider, 0x10UL, KernelEventIds);
                if (rc != ERROR_SUCCESS)
                {
                    error = "включение Kernel-Network: " + ErrorText(rc);
                    Stop();
                    return false;
                }
                EnableProvider(DnsClientProvider, 0UL, DnsEventIds);

                callbackRef = OnEventRecord;
                IntPtr loggerName = Marshal.StringToHGlobalUni(SessionName);
                try
                {
                    var logfile = new EVENT_TRACE_LOGFILE
                    {
                        LoggerName = loggerName,
                        ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
                        EventRecordCallback = Marshal.GetFunctionPointerForDelegate(callbackRef)
                    };
                    traceHandle = OpenTrace(ref logfile);
                }
                finally { Marshal.FreeHGlobal(loggerName); }

                if (traceHandle == 0 || traceHandle == -1)
                {
                    error = "OpenTrace: " + ErrorText((uint)Marshal.GetLastWin32Error());
                    Stop();
                    traceHandle = 0;
                    return false;
                }
                stopped = 0;
                thread = new Thread(ProcessLoop) { IsBackground = true, Name = "SplitTunnelingVPN ETW" };
                thread.Start();
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                try { Stop(); } catch { }
                return false;
            }
        }

        private static string ErrorText(uint code)
        {
            if (code == 0) return "0";
            try { return new Win32Exception((int)code).Message + " (" + code + ")"; }
            catch { return "код " + code; }
        }

        private static EVENT_TRACE_PROPERTIES BuildProperties()
        {
            return new EVENT_TRACE_PROPERTIES
            {
                Wnode = new WNODE_HEADER
                {
                    BufferSize = (uint)Marshal.SizeOf(typeof(EVENT_TRACE_PROPERTIES)),
                    Flags = WNODE_FLAG_TRACED_GUID,
                    ClientContext = 1
                },
                LogFileMode = 0x00000100, // EVENT_TRACE_REAL_TIME_MODE
                FlushTimer = 1,
                LogFileNameOffset = 0,
                LoggerNameOffset = (uint)Marshal.OffsetOf(typeof(EVENT_TRACE_PROPERTIES), "LoggerName"),
                BufferSize = 64,
                MinimumBuffers = 8,
                MaximumBuffers = 32
            };
        }

        private void StopOldSession()
        {
            try
            {
                var props = BuildProperties();
                StopTrace(0, SessionName, ref props);
            }
            catch { }
        }

        private uint EnableProvider(Guid provider, ulong keywords, ushort[] eventIds)
        {
            IntPtr paramsPtr = IntPtr.Zero, descPtr = IntPtr.Zero, idsPtr = IntPtr.Zero;
            try
            {
                if (eventIds != null && eventIds.Length > 0)
                {
                    int idsSize = 4 + eventIds.Length * 2;
                    idsPtr = Marshal.AllocHGlobal(idsSize);
                    Marshal.WriteByte(idsPtr, 0, 1); // FilterIn
                    Marshal.WriteByte(idsPtr, 1, 0);
                    Marshal.WriteInt16(idsPtr, 2, (short)eventIds.Length);
                    for (int i = 0; i < eventIds.Length; i++)
                        Marshal.WriteInt16(idsPtr, 4 + i * 2, (short)eventIds[i]);

                    descPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(EVENT_FILTER_DESCRIPTOR)));
                    var desc = new EVENT_FILTER_DESCRIPTOR
                    {
                        Ptr = (ulong)idsPtr.ToInt64(),
                        Size = (uint)idsSize,
                        Type = EVENT_FILTER_TYPE_EVENT_ID
                    };
                    Marshal.StructureToPtr(desc, descPtr, false);

                    paramsPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(ENABLE_TRACE_PARAMETERS)));
                    var parameters = new ENABLE_TRACE_PARAMETERS
                    {
                        Version = ENABLE_TRACE_PARAMETERS_VERSION_2,
                        EnableFilterDesc = descPtr,
                        FilterDescCount = 1
                    };
                    Marshal.StructureToPtr(parameters, paramsPtr, false);
                }
                uint rc = EnableTraceEx2(sessionHandle, ref provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_VERBOSE, keywords, 0, 0, paramsPtr);
                if (rc != ERROR_SUCCESS && paramsPtr != IntPtr.Zero)
                {
                    // Фильтр по Event ID мог не поддерживаться системой — включаем
                    // провайдер без него, событие всё равно проверим в callback.
                    rc = EnableTraceEx2(sessionHandle, ref provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                        TRACE_LEVEL_VERBOSE, keywords, 0, 0, IntPtr.Zero);
                }
                return rc;
            }
            finally
            {
                if (paramsPtr != IntPtr.Zero) Marshal.FreeHGlobal(paramsPtr);
                if (descPtr != IntPtr.Zero) Marshal.FreeHGlobal(descPtr);
                if (idsPtr != IntPtr.Zero) Marshal.FreeHGlobal(idsPtr);
            }
        }

        private void ProcessLoop()
        {
            try { ProcessTrace(new[] { traceHandle }, 1, IntPtr.Zero, IntPtr.Zero); }
            catch { }
        }

        public void Flush()
        {
            long session = sessionHandle;
            if (session == 0) return;
            try
            {
                var props = BuildProperties();
                ControlTrace(session, null, ref props, EVENT_TRACE_CONTROL_FLUSH);
            }
            catch { }
        }

        public void Stop()
        {
            if (Interlocked.Exchange(ref stopped, 1) != 0) return;
            if (sessionHandle == 0 && traceHandle == 0 && thread == null) return;
            try { Flush(); } catch { }
            // Даём ядру дописать буферы после FLUSH.
            try { Thread.Sleep(180); } catch { }
            long session = sessionHandle;
            long trace = traceHandle;
            sessionHandle = 0;
            traceHandle = 0;
            try
            {
                if (session != 0)
                {
                    var props = BuildProperties();
                    StopTrace(session, SessionName, ref props);
                }
            }
            catch { }
            try { if (trace != 0 && trace != -1) CloseTrace(trace); } catch { }
            var worker = thread;
            thread = null;
            try { if (worker != null && worker.IsAlive) worker.Join(2000); } catch { }
        }

        public void Dispose()
        {
            Stop();
        }

        private void OnEventRecord(IntPtr record)
        {
            try
            {
                if (record == IntPtr.Zero) return;
                int id = Marshal.ReadInt16(record, RECORD_ID_OFFSET) & 0xFFFF;
                if (id == 3008)
                {
                    OnDnsEvent(record);
                    return;
                }
                if (id != 10 && id != 11 && id != 12 && id != 42 && id != 43) return;
                int len = Marshal.ReadInt16(record, RECORD_USER_DATA_LEN_OFFSET) & 0xFFFF;
                IntPtr data = Marshal.ReadIntPtr(record, RECORD_USER_DATA_OFFSET);
                int pid, port;
                uint remote;
                if (!TryReadKernelEvent(data, len, id, out pid, out remote, out port)) return;
                var handler = RemoteEndpoint;
                if (handler != null) handler(pid, remote, port, false);
            }
            catch { }
        }

        private void OnDnsEvent(IntPtr record)
        {
            try
            {
                int pid = Marshal.ReadInt32(record, RECORD_PID_OFFSET);
                if (pid <= 4) return;
                string results = ReadDnsResults(record);
                if (string.IsNullOrEmpty(results)) return;
                foreach (string ip in ExtractDnsIPv4(results))
                {
                    uint raw;
                    if (!Net.TryParseIPv4(ip, out raw)) continue;
                    var handler = RemoteEndpoint;
                    if (handler != null) handler(pid, raw, 0, true);
                }
            }
            catch { }
        }

        private static string ReadDnsResults(IntPtr record)
        {
            try
            {
                var desc = new PROPERTY_DATA_DESCRIPTOR
                {
                    PropertyName = (ulong)QueryResultsName.ToInt64(),
                    ArrayIndex = 0,
                    Reserved = 0
                };
                uint size;
                uint rc = TdhGetPropertySize(record, 0, IntPtr.Zero, 1, ref desc, out size);
                if (rc != ERROR_SUCCESS || size == 0 || size > 65536) return null;
                IntPtr buffer = Marshal.AllocHGlobal((int)size + 2);
                try
                {
                    rc = TdhGetProperty(record, 0, IntPtr.Zero, 1, ref desc, size, buffer);
                    if (rc != ERROR_SUCCESS) return null;
                    Marshal.WriteInt16(buffer, (int)size, 0);
                    return Marshal.PtrToStringUni(buffer);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            catch { return null; }
        }

        internal static List<string> ExtractDnsIPv4(string results)
        {
            var list = new List<string>();
            if (string.IsNullOrEmpty(results)) return list;
            foreach (Match m in Regex.Matches(results, @"\b(\d{1,3}(?:\.\d{1,3}){3})\b"))
            {
                string ip = m.Groups[1].Value;
                uint ignored;
                if (!Net.TryParseIPv4(ip, out ignored)) continue;
                if (!list.Contains(ip)) list.Add(ip);
            }
            return list;
        }

        // Читает первые 20 байт payload Kernel-Network (PID,size,daddr,saddr,dport,sport).
        // События 10/12 (TCP send/connect) и 42 (UDP send): удалённый = daddr/dport.
        // События 11 (TCP receive) и 43 (UDP receive): удалённый = saddr/sport.
        internal static bool TryReadKernelEvent(IntPtr data, int length, int eventId,
            out int pid, out uint remoteAddr, out int remotePort)
        {
            pid = 0;
            remoteAddr = 0;
            remotePort = 0;
            if (data == IntPtr.Zero || length < 20) return false;
            bool toDestination;
            switch (eventId)
            {
                case 10:
                case 12:
                case 42: toDestination = true; break;
                case 11:
                case 43: toDestination = false; break;
                default: return false;
            }
            pid = Marshal.ReadInt32(data, 0);
            if (pid <= 4) return false;
            uint daddr = (uint)Marshal.ReadInt32(data, 8);
            uint saddr = (uint)Marshal.ReadInt32(data, 12);
            ushort dport = (ushort)Marshal.ReadInt16(data, 16);
            ushort sport = (ushort)Marshal.ReadInt16(data, 18);
            remoteAddr = toDestination ? daddr : saddr;
            ushort rawPort = toDestination ? dport : sport;
            remotePort = ((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF);
            return true;
        }
    }

    // простое отслеживание сетевой активности: TCP-подключения + DNS-кэш Windows
    internal sealed class NetworkTracker : IDisposable
    {
        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const uint ERROR_INSUFFICIENT_BUFFER = 122;

        [StructLayout(LayoutKind.Sequential)]
        private struct MibTcpRowOwnerPid
        {
            public uint State;
            public uint LocalAddr;
            public uint LocalPort;
            public uint RemoteAddr;
            public uint RemotePort;
            public uint OwningPid;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr tcpTable, ref int size,
            bool order, int af, int tableClass, uint reserved);

        private readonly object sync = new object();
        private readonly HashSet<string> addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly object processLock = new object();
        private readonly Dictionary<int, string> processNames = new Dictionary<int, string>();
        private readonly HashSet<string> targetApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Собственные адреса/маски/шлюзы/DNS активных интерфейсов: их нельзя
        // писать в Snapshot, но остальные приватные адреса (LAN-игры, VPN-сети)
        // разрешены — они могут быть полезны.
        private volatile HashSet<string> protectedRemotes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly bool etwRequested;
        private EtwNetworkCollector etw;
        private volatile bool etwActive;
        private string etwError;

        private Thread thread;
        private volatile bool running;
        private DateTime started = DateTime.Now;
        private DateTime stopped = DateTime.MinValue;
        private int ticks;

        public bool Running { get { return running; } }
        public bool EtwActive { get { return etwActive; } }
        public string EtwError { get { return etwError; } }
        public bool IsApplicationMode { get { return targetApps.Count > 0; } }
        public int TargetAppCount { get { return targetApps.Count; } }
        public List<string> TargetApps
        {
            get { return targetApps.OrderBy(a => a, StringComparer.OrdinalIgnoreCase).ToList(); }
        }
        public int AddressCount { get { lock (sync) return addresses.Count; } }
        public List<string> Addresses
        {
            get { lock (sync) return addresses.OrderBy(a => a, StringComparer.OrdinalIgnoreCase).ToList(); }
        }
        public int ElapsedSeconds
        {
            get
            {
                DateTime end = running ? DateTime.Now : stopped;
                return Math.Max(0, (int)(end - started).TotalSeconds);
            }
        }

        public NetworkTracker() : this(null, false) { }

        public NetworkTracker(IEnumerable<string> apps, bool useEtw)
        {
            if (apps != null)
            {
                foreach (string raw in apps)
                {
                    string app = (raw ?? "").Trim();
                    if (app.Length == 0) continue;
                    if (!app.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) app += ".exe";
                    targetApps.Add(app);
                }
            }
            etwRequested = useEtw;
        }

        public void Start()
        {
            if (running) return;
            started = DateTime.Now;
            stopped = DateTime.MinValue;
            ticks = 0;
            etwError = null;
            etwActive = false;
            UpdateProtectedRemotes();
            if (targetApps.Count > 0) UpdateProcessNames();
            if (etwRequested)
            {
                try
                {
                    var collector = new EtwNetworkCollector();
                    collector.RemoteEndpoint = OnEtwRemote;
                    string error;
                    if (collector.TryStart(out error))
                    {
                        etw = collector;
                        etwActive = true;
                    }
                    else
                    {
                        etwError = error;
                        try { collector.Dispose(); } catch { }
                        Log.Write("ETW недоступен — Snapshot Rec продолжит только TCP: " + error);
                    }
                }
                catch (Exception ex)
                {
                    etwError = ex.Message;
                    Log.Write("ETW недоступен — Snapshot Rec продолжит только TCP: " + ex.Message);
                }
            }
            running = true;
            thread = new Thread(Loop) { IsBackground = true, Name = "SplitTunnelingVPN tracker" };
            thread.Start();
        }

        private void Loop()
        {
            while (running)
            {
                try
                {
                    if (ticks > 0 && ticks % 10 == 0) UpdateProtectedRemotes();
                    if (targetApps.Count > 0) UpdateProcessNames();
                    CaptureTcp();
                    if (etw != null) { try { etw.Flush(); } catch { } }
                    ticks++;
                    // DNS-кэш Windows живёт дольше 10 секунд, поэтому опрашивать
                    // его каждые 5 секунд не нужно (вдвое меньше ipconfig.exe).
                    // DNS-кэш глобальный: в режиме приложений он дал бы чужие адреса,
                    // поэтому там используется только TCP + (опционально) ETW DNS.
                    if (ticks % 10 == 0 && targetApps.Count == 0) CaptureDns();
                }
                catch (Exception ex)
                {
                    Log.Write("отслеживание: " + ex.Message);
                }
                for (int i = 0; i < 10 && running; i++) Thread.Sleep(100);
            }
        }

        public void Stop(bool captureDns)
        {
            if (!running && thread == null) return;
            running = false;
            var worker = thread;
            thread = null;
            try { if (worker != null) worker.Join(2500); } catch { }
            var collector = etw;
            etw = null;
            etwActive = false;
            if (collector != null) { try { collector.Stop(); } catch { } }
            if (captureDns && targetApps.Count == 0) try { CaptureDns(); } catch { }
            stopped = DateTime.Now;
        }

        public void Dispose()
        {
            Stop(false);
        }

        private void CaptureTcp()
        {
            int size = 0;
            uint result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (size <= 0) return;
            if (result != 0 && result != ERROR_INSUFFICIENT_BUFFER) return;

            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                result = GetExtendedTcpTable(buffer, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
                if (result != 0) return;

                int count = Marshal.ReadInt32(buffer);
                int structSize = Marshal.SizeOf(typeof(MibTcpRowOwnerPid));
                IntPtr rowPtr = IntPtr.Add(buffer, 4);

                for (int i = 0; i < count; i++)
                {
                    var row = (MibTcpRowOwnerPid)Marshal.PtrToStructure(rowPtr, typeof(MibTcpRowOwnerPid));
                    rowPtr = IntPtr.Add(rowPtr, structSize);

                    string remote = IPv4String(row.RemoteAddr);
                    int port = NetworkPort(row.RemotePort);
                    if (port == 0 || !IsUsableRemote(remote)) continue;
                    if (targetApps.Count > 0 && !IsTargetPid((int)row.OwningPid)) continue;

                    lock (sync) addresses.Add(remote);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private void CaptureDns()
        {
            try
            {
                // ipconfig /displaydns заметно легче, чем запуск powershell с Get-DnsClientCache.
                // Нас интересуют только IPv4-адреса в конце строк — подписи могут быть любыми.
                string ipconfig = Path.Combine(Environment.SystemDirectory, "ipconfig.exe");
                if (!File.Exists(ipconfig)) return;
                string output;
                Os.Run(ipconfig, "/displaydns", out output, 4000);
                if (string.IsNullOrEmpty(output)) return;
                foreach (var line in output.Split('\n'))
                {
                    int colon = line.LastIndexOf(':');
                    if (colon < 0) continue;
                    string token = line.Substring(colon + 1).Trim();
                    if (token.Length == 0 || token.Length > 15) continue;
                    IPAddress parsed;
                    if (IPAddress.TryParse(token, out parsed) &&
                        parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    {
                        if (!IsUsableRemote(parsed.ToString())) continue;
                        lock (sync) addresses.Add(parsed.ToString());
                    }
                }
            }
            catch { }
        }

        private static string IPv4String(uint value)
        {
            var bytes = new byte[]
            {
                (byte)value,
                (byte)(value >> 8),
                (byte)(value >> 16),
                (byte)(value >> 24)
            };
            return new IPAddress(bytes).ToString();
        }

        private static int NetworkPort(uint value)
        {
            uint p = value & 0xFFFF;
            return (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF));
        }

        private void UpdateProcessNames()
        {
            try
            {
                var names = ProcessCatalog.Snapshot();
                lock (processLock)
                {
                    processNames.Clear();
                    foreach (var pair in names) processNames[pair.Key] = pair.Value;
                }
            }
            catch { }
        }

        private void UpdateProtectedRemotes()
        {
            try { protectedRemotes = Net.LocalInfrastructureAddresses(); }
            catch { }
        }

        private bool IsTargetPid(int pid)
        {
            if (pid <= 0) return false;
            string name;
            bool found;
            lock (processLock) found = processNames.TryGetValue(pid, out name);
            if (!found || string.IsNullOrEmpty(name))
            {
                name = ProcessCatalog.TryGetName(pid);
                if (string.IsNullOrEmpty(name)) return false;
                lock (processLock) processNames[pid] = name;
            }
            return targetApps.Contains(name);
        }

        private bool IsUsableRemote(string remote)
        {
            if (string.IsNullOrEmpty(remote)) return false;
            uint value;
            if (!Net.TryParseIPv4(remote, out value)) return false;
            if (Net.IsReservedIPv4(value)) return false;
            // Собственный IP, маска/широковещательный адрес подсети, шлюз и DNS
            // активных интерфейсов — не цели для Snapshot. Другие приватные
            // адреса (LAN-игра, корпоративный сервер) не блокируем.
            var blocked = protectedRemotes;
            if (blocked != null && blocked.Contains(remote)) return false;
            return true;
        }

        private void OnEtwRemote(int pid, uint remoteAddr, int remotePort, bool fromDns)
        {
            try
            {
                if (targetApps.Count > 0 && !IsTargetPid(pid)) return;
                // DNS-сервер сам по себе не является целью маршрутизации.
                if (!fromDns && (remotePort <= 0 || remotePort == 53)) return;
                string remote = IPv4String(remoteAddr);
                if (!IsUsableRemote(remote)) return;
                lock (sync) addresses.Add(remote);
            }
            catch { }
        }

        private static string TcpStateName(uint state)
        {
            switch (state)
            {
                case 1: return "Closed";
                case 2: return "Listen";
                case 3: return "SynSent";
                case 4: return "SynReceived";
                case 5: return "Established";
                case 6: return "FinWait1";
                case 7: return "FinWait2";
                case 8: return "CloseWait";
                case 9: return "Closing";
                case 10: return "LastAck";
                case 11: return "TimeWait";
                case 12: return "DeleteTcb";
                default: return state.ToString(CultureInfo.InvariantCulture);
            }
        }
    }

    // ------------------------------------------------------------------ проверка доступности
    // Фоновый health-check: адрес считается работающим, если открывается TCP 443,
    // иначе TCP 80. Подсети (/xx) поштучно проверить нельзя — они не проверяются.
    public static class HealthCheck
    {
        public sealed class Snapshot
        {
            public Dictionary<string, bool> Up = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, List<string>> ByLabel = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            public DateTime At = DateTime.Now;
        }

        public sealed class Counts
        {
            public int Ok;
            public int Total;
            public int Networks;
            public List<string> Down = new List<string>();
        }

        public static bool IsNetwork(string entry)
        {
            if (entry == null) return false;
            int slash = entry.IndexOf('/');
            if (slash < 0) return false;
            string suffix = entry.Substring(slash + 1);
            return suffix != "255.255.255.255" && suffix != "32";
        }

        public static bool IsIp(string entry)
        {
            return Regex.IsMatch(entry ?? "", @"^\d{1,3}(\.\d{1,3}){3}$");
        }

        private static bool CanConnect(string ip, int port, int timeoutMs)
        {
            var client = new TcpClient();
            IAsyncResult ar = null;
            try
            {
                ar = client.BeginConnect(ip, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
                client.EndConnect(ar);
                return client.Connected;
            }
            catch { return false; }
            finally
            {
                if (ar != null) { try { ar.AsyncWaitHandle.Close(); } catch { } }
                try { client.Close(); } catch { }
            }
        }

        public static bool Probe(string ip)
        {
            // веб/CDN-адреса отвечают по TCP; игровые и UDP-хосты — только по ICMP
            if (CanConnect(ip, 443, 1200)) return true;
            if (CanConnect(ip, 80, 900)) return true;
            try
            {
                using (var ping = new Ping())
                {
                    var reply = ping.Send(ip, 1200);
                    return reply != null && reply.Status == IPStatus.Success;
                }
            }
            catch { return false; }
        }

        // диагностика проверки для служебного режима --probe
        public static string ProbeDebug(string ip)
        {
            var sb = new StringBuilder();
            sb.Append("tcp443=").Append(CanConnect(ip, 443, 1200));
            sb.Append(" tcp80=").Append(CanConnect(ip, 80, 900));
            try
            {
                using (var ping = new Ping())
                {
                    var reply = ping.Send(ip, 1200);
                    sb.Append(" ping=").Append(reply == null ? "null" : reply.Status.ToString());
                }
            }
            catch (Exception ex)
            {
                sb.Append(" pingERR=").Append(ex.GetType().Name).Append(':').Append(ex.Message);
                var inner = ex.InnerException;
                if (inner != null) sb.Append(" INNER=").Append(inner.GetType().Name).Append(':').Append(inner.Message);
            }
            return sb.ToString();
        }

        public static Snapshot Run(Config cfg, RouteManager mgr)
        {
            const int successTtlSeconds = 120;
            const int failureBaseSeconds = 60;
            const int failureMaxSeconds = 1800;
            const int sweepBudgetMs = 45000;

            // Цели старше интервала обновления DNS не должны исчезать из счётчиков.
            int maxAge = Math.Max(240, cfg.RefreshSeconds + 60);
            var snap = new Snapshot();
            var byLabel = mgr.RecentTargetsByLabel(maxAge); // IP по каждой записи из свежих DNS-ответов
            var all = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var list in byLabel.Values)
                foreach (var ip in list)
                    all.Add(ip);
            if (all.Count == 0) return snap;
            var up = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            var sync = new object();
            var dueIps = new List<string>();
            DateTime now = DateTime.UtcNow;

            lock (StateSync)
            {
                foreach (var ip in all)
                {
                    DateTime last;
                    bool previous;
                    if (LastProbes.TryGetValue(ip, out last) && LastResults.TryGetValue(ip, out previous))
                    {
                        // Для счётчиков сохраняем прошлый результат, пока адрес не перепроверен.
                        up[ip] = previous;
                        int failures;
                        FailureCounts.TryGetValue(ip, out failures);
                        double ttl = previous
                            ? successTtlSeconds
                            : Math.Min(failureMaxSeconds, failureBaseSeconds * Math.Pow(2, Math.Min(6, failures)));
                        if ((now - last).TotalSeconds < ttl) continue;
                    }
                    dueIps.Add(ip);
                }
                // Сначала самые давние; при ограниченном бюджете адреса не «зависают».
                dueIps.Sort((a, b) =>
                {
                    DateTime ta, tb;
                    LastProbes.TryGetValue(a, out ta);
                    LastProbes.TryGetValue(b, out tb);
                    int c = ta.CompareTo(tb);
                    return c != 0 ? c : string.CompareOrdinal(a, b);
                });
                foreach (var ip in LastProbes.Keys.ToList())
                    if (!all.Contains(ip))
                    {
                        LastProbes.Remove(ip);
                        LastResults.Remove(ip);
                        FailureCounts.Remove(ip);
                    }
            }
            if (dueIps.Count == 0)
            {
                snap.Up = up;
                snap.ByLabel = byLabel;
                snap.At = DateTime.Now;
                return snap;
            }

            var budget = Stopwatch.StartNew();
            Parallel.ForEach(dueIps, new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Max(2, Math.Min(4, Environment.ProcessorCount * 2 / 3))
            }, (ip, state) =>
            {
                if (budget.ElapsedMilliseconds >= sweepBudgetMs) { state.Stop(); return; }
                // слегка разносим старты проверок, чтобы не было одновременного залпа
                Thread.Sleep(10 + (int)((uint)ip.GetHashCode() % 30));
                bool ok = Probe(ip);
                lock (sync) up[ip] = ok;
                lock (StateSync)
                {
                    LastProbes[ip] = DateTime.UtcNow;
                    LastResults[ip] = ok;
                    if (ok) FailureCounts.Remove(ip);
                    else
                    {
                        int f;
                        FailureCounts.TryGetValue(ip, out f);
                        FailureCounts[ip] = Math.Min(6, f + 1);
                    }
                }
            });
            snap.Up = up;
            snap.ByLabel = byLabel;
            snap.At = DateTime.Now;
            return snap;
        }

        private static readonly object StateSync = new object();
        private static readonly Dictionary<string, DateTime> LastProbes = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, bool> LastResults = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, int> FailureCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        // сколько конкретных адресов отвечает у одного адреса/домена
        public static bool Lookup(Snapshot snap, string entry, out int ok, out int total)
        {
            ok = 0; total = 0;
            if (snap == null || entry == null) return false;
            if (IsNetwork(entry)) return false;
            if (IsIp(entry))
            {
                bool up;
                if (!snap.Up.TryGetValue(entry, out up)) return false;
                total = 1;
                ok = up ? 1 : 0;
                return true;
            }
            List<string> ips;
            if (!snap.ByLabel.TryGetValue(entry, out ips) || ips.Count == 0) return false;
            total = ips.Count;
            foreach (var ip in ips)
            {
                bool up;
                if (snap.Up.TryGetValue(ip, out up) && up) ok++;
            }
            return true;
        }

        public static Counts Count(SiteGroup group, bool parentEnabled, Snapshot snap)
        {
            var c = new Counts();
            CountInto(group, parentEnabled, snap, c);
            return c;
        }

        private static void CountInto(SiteGroup group, bool parentEnabled, Snapshot snap, Counts c)
        {
            bool effective = parentEnabled && group.Enabled;
            if (!effective) return;
            foreach (var item in group.Items)
            {
                if (!item.Enabled) continue;
                string entry = item.Value;
                if (string.IsNullOrEmpty(entry)) continue;
                if (IsNetwork(entry)) { c.Networks++; continue; }
                if (IsIp(entry))
                {
                    bool up;
                    if (!snap.Up.TryGetValue(entry, out up)) continue;
                    c.Total++;
                    if (up) c.Ok++; else c.Down.Add(entry);
                    continue;
                }
                List<string> ips;
                if (!snap.ByLabel.TryGetValue(entry, out ips) || ips.Count == 0) continue;
                // одна запись-домен = один счётчик: засчитываем, если ответил хотя бы один IP
                bool anyUp = false, anyKnown = false;
                foreach (var ip in ips)
                {
                    bool up;
                    if (!snap.Up.TryGetValue(ip, out up)) continue;
                    anyKnown = true;
                    if (up) { anyUp = true; break; }
                }
                if (!anyKnown) continue;
                c.Total++;
                if (anyUp) c.Ok++;
                else c.Down.Add(entry);
            }
            foreach (var child in group.Children) CountInto(child, effective, snap, c);
        }
    }

    public class MainForm : Form
    {
        private readonly RouteManager manager;
        private readonly bool smoke;
        public bool ExpandAllOnShow = true;
        private bool exitRequested;

        private Label lblStatus;
        private TreeView treeBuiltin;
        private TreeView activeTree;
        private bool contextTopLevel;
        private Panel panelBuiltin, scrollHost, cardPanel;
        private Panel panelSnapshots;
        private TreeView treeSnapshots;
        private Label lblSnapshots;
        private SplitContainer mainSplit;
        private bool splitsInitialized;
        private CheckBox chkAll;
        private FlatButton cmbMode;
        private Label lblMode;
        private Panel headerRow;
        private bool headerLayoutBusy;
        private Button btnCheck, btnRefresh;
        private TextBox txtRefresh;
        private Label lblRefreshEvery, lblRefreshUnit;
        private Panel refreshPanel;
        private WheelRouter wheelFilter;
        private LogScrollBar logScroll;
        private ExtensionApi extensionApi;
        private FlatButton btnTrack;
        private NetworkTracker tracker;
        // запись Snapshot автоматически останавливается через заданное время (по умолчанию 10 минут)
        private int SnapshotLimitSeconds
        {
            get
            {
                // служебный env-override для проверки: SPLITTUNNELINGVPN_SNAPSHOT_LIMIT=5
                string raw = Environment.GetEnvironmentVariable("SPLITTUNNELINGVPN_SNAPSHOT_LIMIT");
                int seconds;
                if (!string.IsNullOrEmpty(raw) && int.TryParse(raw, out seconds) && seconds >= 1) return seconds;
                return Math.Max(5, manager.Cfg.SnapshotLimitSeconds);
            }
        }
        private System.Windows.Forms.Timer trackUiTimer;
        // проверка доступности: отдельный редкий таймер, ничего не блокирует в UI
        private System.Threading.Timer healthWorker;
        private int healthBusy;
        private readonly object healthSync = new object();
        private HealthCheck.Snapshot healthSnapshot;
        // после фонового обновления (как «Обновить») нужно перепроверить доступность
        private bool healthAfterApply;
        // очередь фоновой записи standard.txt/snapshot.txt: UI не ждёт диск
        private readonly object listSaveLock = new object();
        private string pendingStandardText;
        private string pendingSnapshotText;
        private bool listWriterRunning;
        private readonly List<TreeNode> markedNodes = new List<TreeNode>();
        private FlatButton btnUndo, btnRedo;
        private const int UndoLimit = 25;
        private readonly List<List<SiteGroup>> undoStack = new List<List<SiteGroup>>();
        private readonly List<List<SiteGroup>> redoStack = new List<List<SiteGroup>>();
        private CheckBox chkDns;
        private Label lblDns;
        private Label lblBuiltin, lblLog;
        private TextBox txtSearch;
        private FlatButton btnClearSearch;
        private Label lblListSettings;
        private bool searchUpdating;
        private Label lblVersion;
        private const string AppVersion = "1.048";
        private const string AboutTelegramUrl = "https://t.me/PetrErmolaevVFX/135";
        private const string AboutGitHubUrl = "https://github.com/ermperson/SplitTunnelingVPN";
        private const int BuiltinHeaderHeight = 40;
        private LinkLabel lblAbout;
        private Label lblLanguage;
        private Label lblLanguageValue;
        private Label lblExit;
        private ContextMenuStrip langMenu;
        private ToolStripMenuItem langRu, langEn;
        private ContextMenuStrip trayMenu;
        private ToolStripMenuItem trayOpen, trayExit;
        private volatile bool exitCleanupStarted;
        private volatile bool exitCleanupFinished;
        private volatile bool exiting;
        private readonly ConcurrentQueue<string> pendingLogLines = new ConcurrentQueue<string>();
        private int logFlushScheduled;
        private System.Windows.Forms.Timer searchTimer;
        private bool checkBusy;
        private readonly ManualResetEventSlim listWriterIdle = new ManualResetEventSlim(true);
        private readonly ManualResetEventSlim snapshotSaveIdle = new ManualResetEventSlim(true);
        private int pendingSnapshotSaves;
        private ToolTip tips;
        private Panel artPanel;
        private Font titleFont;
        private Image headerArt;
        // галки в дереве рисуем сами: так между плюсиком и галкой можно оставить запас,
        // чтобы промах по плюсику не выключал категорию
        private ImageList checkImages;
        private List<string> expandAfterRefreshPath;
        private int checkImageWidth;
        private const string TitleText = "SplitTunnelingVPN";
        private const int TitleLeft = 28;
        private const int TitleTop = 22;
        private const int ArtWidth = 224;
        private const int ArtHeight = 72;
        private const int ArtTop = 2;
        private const int ArtTitleOverlap = 7;
        private RichTextBox txtLog;
        private NotifyIcon tray;
        private System.Threading.Timer worker;
        private Font boldFont;
        private bool ballonShown;
        private int busy;
        private int pendingApply;
        private bool loading = true;
        private bool updatingTree;

        private const uint EM_SETCUEBANNER = 0x1501;
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessage(IntPtr hWnd, uint msg, IntPtr wParam, string lParam);

        private static void SetCueBanner(TextBox box, string text)
        {
            if (box == null) return;
            EventHandler apply = null;
            apply = (s, e) =>
            {
                box.HandleCreated -= apply;
                SendMessage(box.Handle, EM_SETCUEBANNER, (IntPtr)1, text);
            };
            if (box.IsHandleCreated) SendMessage(box.Handle, EM_SETCUEBANNER, (IntPtr)1, text);
            else box.HandleCreated += apply;
        }

        private static readonly Color BgColor = Color.FromArgb(34, 37, 44);
        private static readonly Color DarkColor = Color.FromArgb(23, 24, 28);
        private static readonly Color AccentColor = Color.FromArgb(226, 55, 52);
        private static readonly Color CardColor = Color.FromArgb(34, 37, 44);
        private static readonly Color MutedColor = Color.FromArgb(150, 153, 162);
        private static readonly Color TextColor = Color.FromArgb(232, 234, 238);
        private static readonly Color ControlBack = Color.FromArgb(46, 50, 58);
        private static readonly Color ControlBorder = Color.FromArgb(66, 70, 80);
        private static readonly Color BorderColor = Color.FromArgb(52, 56, 66);
        private static readonly Color FrameColor = Color.FromArgb(100, 104, 114);
        private static readonly Color DownColor = Color.FromArgb(255, 122, 112);
        // подсети не проверяются — показываем их чуть приглушённо
        private static readonly Color SubnetColor = Color.FromArgb(150, 153, 161);

        public MainForm(bool smokeTest)
        {
            smoke = smokeTest;
            manager = new RouteManager(Config.Load());
            NormalizeEntries();
            Loc.En = manager.Cfg.Language == "en";
            BuildUi();
            KeyPreview = true;
            KeyDown += MainForm_KeyDown;
            ApplyLanguage();
            Log.Line += OnLogLine;
            manager.CleanupStale();
            StartWorkers();
        }

        // TreeView не умеет рисовать подсказку вставки между строками.
        // После штатной отрисовки WM_PAINT рисуем синюю линию поверх дерева.
        private sealed class DropHintTreeView : TreeView
        {
            private Rectangle dropLine;
            private Rectangle dropHighlight;

            public void SetDropHint(Rectangle line, Rectangle highlight)
            {
                if (dropLine == line && dropHighlight == highlight) return;
                dropLine = line;
                dropHighlight = highlight;
                Invalidate();
            }

            public void ClearDropLine()
            {
                if (dropLine.IsEmpty && dropHighlight.IsEmpty) return;
                dropLine = Rectangle.Empty;
                dropHighlight = Rectangle.Empty;
                Invalidate();
            }

            protected override void WndProc(ref Message m)
            {
                base.WndProc(ref m);
                if (m.Msg != 0x000F || (dropLine.IsEmpty && dropHighlight.IsEmpty)) return;
                try
                {
                    using (var g = Graphics.FromHwnd(Handle))
                    {
                        if (!dropHighlight.IsEmpty)
                        {
                            using (var fill = new SolidBrush(Color.FromArgb(52, 58, 154, 255)))
                                g.FillRectangle(fill, dropHighlight);
                            using (var border = new Pen(Color.FromArgb(150, 58, 154, 255), 1))
                                g.DrawRectangle(border, dropHighlight.Left, dropHighlight.Top,
                                    Math.Max(1, dropHighlight.Width - 1), Math.Max(1, dropHighlight.Height - 1));
                        }
                        if (!dropLine.IsEmpty)
                        {
                            using (var brush = new SolidBrush(Color.FromArgb(58, 154, 255)))
                            {
                                g.FillRectangle(brush, dropLine);
                                g.FillEllipse(brush, dropLine.Left - 2, dropLine.Top - 2, 5, 6);
                            }
                        }
                    }
                }
                catch { }
            }
        }

        private TreeView CreateTree()
        {
            var tv = new DropHintTreeView
            {
                Dock = DockStyle.Fill,
                HideSelection = false,
                FullRowSelect = true,
                ShowLines = false,
                ShowPlusMinus = true,
                ShowRootLines = true,
                ImageList = checkImages,
                AllowDrop = true,
                Indent = 20,
                ItemHeight = 26,
                Font = new Font("Segoe UI", 9.5f),
                BorderStyle = BorderStyle.None,
                BackColor = CardColor,
                ForeColor = TextColor,
                LineColor = BorderColor,
                ShowNodeToolTips = true
            };

            tv.MouseUp += Tree_MouseUp;
            tv.ItemDrag += Tree_ItemDrag;
            tv.DragEnter += Tree_DragEnter;
            tv.DragOver += Tree_DragOver;
            tv.DragDrop += Tree_DragDrop;
            tv.DragLeave += Tree_DragLeave;
            tv.MouseWheel += (s, e) => ScrollHostBy(e.Delta);
            tv.AfterExpand += (s, e) => LayoutLists();
            tv.AfterCollapse += (s, e) => LayoutLists();
            tv.Enter += (s, e) => activeTree = tv;
            tv.MouseDown += (s, e) => activeTree = tv;
            tv.KeyDown += (s, e) =>
            {
                if (e.Control && e.KeyCode == Keys.Z && undoStack.Count > 0)
                {
                    e.SuppressKeyPress = true;
                    UndoStandard();
                    return;
                }
                if (e.Control && e.KeyCode == Keys.Y && redoStack.Count > 0)
                {
                    e.SuppressKeyPress = true;
                    RedoStandard();
                    return;
                }
                if (e.KeyCode == Keys.Delete) { e.SuppressKeyPress = true; DeleteSelected(); }
                else if (e.KeyCode == Keys.F2) { e.SuppressKeyPress = true; RenameSelected(); }
                else if (e.KeyCode == Keys.Space)
                {
                    e.SuppressKeyPress = true;
                    var node = ActiveNode;
                    if (node != null) ToggleTreeCheck(node);
                }
            };
            tv.NodeMouseClick += (s, e) =>
            {
                if (e.Button != MouseButtons.Left || e.Node == null) return;

                // Ctrl+клик — отметить несколько сайтов/папок для проверки
                if ((Control.ModifierKeys & Keys.Control) != 0)
                {
                    ToggleMark(e.Node);
                    return;
                }
                ClearMarks();

                int textLeft = e.Node.Bounds.Left;

                // клик по нарисованной галке: левая часть картинки — «буферная зона»,
                // промах по плюсику раскрывает список, а не выключает категорию
                if (tv.HitTest(e.Location).Location == TreeViewHitTestLocations.Image)
                {
                    if (e.Node.Nodes.Count > 0 && checkImageWidth > 0 && e.X < textLeft - checkImageWidth / 2)
                        e.Node.Toggle();
                    else
                        ToggleTreeCheck(e.Node);
                    return;
                }

                if (e.Node.Nodes.Count == 0) return;
                if (e.X < textLeft) return;   // плюсик или отступ
                // одиночный клик только выделяет папку; раскрытие — двойным кликом
            };
            tv.NodeMouseDoubleClick += (s, e) =>
            {
                if (e.Button != MouseButtons.Left || e.Node == null) return;
                if ((Control.ModifierKeys & Keys.Control) != 0) return;
                if (tv.HitTest(e.Location).Location == TreeViewHitTestLocations.Image) return;
                if (e.Node.Nodes.Count > 0)
                {
                    // раскрытие/закрытие папки выполняет сам TreeView по двойному клику
                    return;
                }

                activeTree = tv;
                tv.SelectedNode = e.Node;
                RenameNode(e.Node);
            };
            return tv;
        }

        // галки рисуем сами: между плюсиком и галкой остаётся запас, а размер
        // подстраивается под текущий масштаб экрана
        private void BuildCheckImages()
        {
            int box = 16;
            int gap = 12;
            int margin = 2;
            int width = gap + box + margin;
            int height = box + 2;
            checkImageWidth = width;

            checkImages = new ImageList
            {
                ImageSize = new Size(width, height),
                ColorDepth = ColorDepth.Depth32Bit
            };
            checkImages.Images.Add(DrawCheckImage(width, height, gap, box, 1f, false, false));
            checkImages.Images.Add(DrawCheckImage(width, height, gap, box, 1f, true, false));
            checkImages.Images.Add(DrawCheckImage(width, height, gap, box, 1f, false, true));
            checkImages.Images.Add(DrawCheckImage(width, height, gap, box, 1f, true, true));
        }

        private static Bitmap DrawCheckImage(int width, int height, int gap, int box, float scale, bool on, bool dim)
        {
            var bmp = new Bitmap(width, height, PixelFormat.Format32bppArgb);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                float left = gap + 1f;
                float top = (height - box) / 2f;
                var rect = new RectangleF(left, top, box - 1f, box - 1f);
                float radius = Math.Max(2f, 3f * scale);

                Color fillColor;
                Color borderColor;
                if (on)
                {
                    fillColor = dim ? Color.FromArgb(110, AccentColor) : AccentColor;
                    borderColor = dim ? Color.FromArgb(145, AccentColor) : AccentColor;
                }
                else
                {
                    fillColor = dim ? Color.FromArgb(72, 76, 86) : Color.White;
                    borderColor = dim ? Color.FromArgb(105, 109, 119) : Color.FromArgb(160, 165, 175);
                }

                using (var path = RoundRect(rect, radius))
                {
                    using (var brush = new SolidBrush(fillColor))
                        g.FillPath(brush, path);
                    using (var pen = new Pen(borderColor, Math.Max(1f, 1.2f * scale)))
                        g.DrawPath(pen, path);
                }

                if (on)
                {
                    using (var pen = new Pen(dim ? Color.FromArgb(185, Color.White) : Color.White,
                               Math.Max(2f, 2f * scale)) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                    {
                        float s = box - 1f;
                        g.DrawLines(pen, new[]
                        {
                            new PointF(left + s * 0.25f, top + s * 0.52f),
                            new PointF(left + s * 0.43f, top + s * 0.70f),
                            new PointF(left + s * 0.76f, top + s * 0.30f)
                        });
                    }
                }
            }
            return bmp;
        }

        private static GraphicsPath RoundRect(RectangleF r, float radius)
        {
            float d = radius * 2f;
            var path = new GraphicsPath();
            path.AddArc(r.X, r.Y, d, d, 180f, 90f);
            path.AddArc(r.Right - d, r.Y, d, d, 270f, 90f);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0f, 90f);
            path.AddArc(r.X, r.Bottom - d, d, d, 90f, 90f);
            path.CloseFigure();
            return path;
        }

        private void SetNodeCheck(TreeNode node, bool state)
        {
            node.Checked = state;
            int index = state ? 1 : 0;
            if (node.ImageIndex != index)
            {
                node.ImageIndex = index;
                node.SelectedImageIndex = index;
            }
            if (node.Tag is SiteGroup || node.Tag is SiteItem)
                node.ForeColor = Color.Empty;
        }

        // шапка рисуется целиком: надпись и логотип в одном проходе, поэтому
        // начало дороги заводится прямо в правый штрих буквы «N»
        private void LayoutHeaderArt()
        {
            if (artPanel != null) artPanel.Invalidate();
        }

        private void Header_Paint(object sender, PaintEventArgs e)
        {
            if (artPanel == null || titleFont == null) return;
            var g = e.Graphics;
            float k = artPanel.Height / 100f;
            if (k <= 0f) k = 1f;

            int left = (int)Math.Round(TitleLeft * k);
            int top = (int)Math.Round(TitleTop * k);
            int textWidth = TextRenderer.MeasureText(g, TitleText, titleFont, new Size(int.MaxValue, int.MaxValue),
                TextFormatFlags.NoPadding | TextFormatFlags.SingleLine).Width;

            if (headerArt != null)
            {
                var oldInterp = g.InterpolationMode;
                var oldPixel = g.PixelOffsetMode;
                var oldSmooth = g.SmoothingMode;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.SmoothingMode = SmoothingMode.AntiAlias;

                int w = (int)Math.Round(ArtWidth * k);
                int h = (int)Math.Round(ArtHeight * k);
                int artLeft = left + textWidth - (int)Math.Round(ArtTitleOverlap * k);
                g.DrawImage(headerArt, new Rectangle(artLeft, (int)Math.Round(ArtTop * k), w, h));

                g.InterpolationMode = oldInterp;
                g.PixelOffsetMode = oldPixel;
                g.SmoothingMode = oldSmooth;
            }

            TextRenderer.DrawText(g, TitleText, titleFont, new Point(left, top), Color.White,
                TextFormatFlags.NoPadding | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }

        private sealed class HeaderPanel : Panel
        {
            public HeaderPanel()
            {
                DoubleBuffered = true;
                ResizeRedraw = true;
            }
        }

        private static Image LoadArt(string name)
        {
            try
            {
                var asm = typeof(MainForm).Assembly;
                using (var stream = asm.GetManifestResourceStream(name))
                {
                    if (stream == null) return null;
                    return Image.FromStream(stream);
                }
            }
            catch { return null; }
        }

        private void BuildUi()
        {
            Text = Loc.T("SplitTunnelingVPN — раздельное туннелирование VPN", "SplitTunnelingVPN — split tunneling VPN");
            ClientSize = new Size(940, 700);
            MinimumSize = new Size(820, 600);
            StartPosition = FormStartPosition.Manual;
            Location = new Point(60, 60);
            BackColor = BgColor;
            DoubleBuffered = true;
            AutoScaleMode = AutoScaleMode.Font;
            Font = new Font("Segoe UI", 9f);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { Icon = SystemIcons.Shield; }

            BuildCheckImages();

            var header = new HeaderPanel { Dock = DockStyle.Top, Height = 100, BackColor = DarkColor };
            titleFont = new Font("Segoe UI Semibold", 17f);
            headerArt = LoadArt("header.png");
            header.Paint += Header_Paint;
            lblStatus = new Label
            {
                Text = Loc.T("проверяю состояние сети…", "checking network state…"),
                AutoSize = false,
                Dock = DockStyle.Bottom,
                Height = 26,
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(28, 0, 0, 0),
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = Color.FromArgb(150, 200, 160),
                BackColor = DarkColor
            };
            var accent = new Panel { Dock = DockStyle.Left, Width = 6, BackColor = AccentColor };
            header.Controls.Add(lblStatus);
            header.Controls.Add(accent);

            artPanel = header;

            // неприметные подписи в правом верхнем углу тёмной шапки
            lblLanguage = new Label
            {
                Text = "Language",
                AutoSize = true,
                ForeColor = Color.FromArgb(138, 140, 148),
                BackColor = DarkColor,
                Font = new Font("Segoe UI", 8.5f)
            };
            lblLanguageValue = new Label
            {
                Text = Loc.En ? "English ▾" : "Русский ▾",
                AutoSize = true,
                ForeColor = Color.FromArgb(160, 162, 170),
                BackColor = DarkColor,
                Font = new Font("Segoe UI", 8.5f),
                Cursor = Cursors.Hand
            };
            langMenu = new ContextMenuStrip();
            langRu = new ToolStripMenuItem("Русский");
            langEn = new ToolStripMenuItem("English");
            langRu.Click += (s, e) => SetLanguage(false);
            langEn.Click += (s, e) => SetLanguage(true);
            langMenu.Items.Add(langRu);
            langMenu.Items.Add(langEn);
            ApplyDarkMenu(langMenu);
            lblLanguageValue.Click += (s, e) => langMenu.Show(lblLanguageValue, new Point(0, lblLanguageValue.Height));
            // Полный выход из шапки: то же действие, что у пункта «Выход»
            // в меню значка в трее (со снятием маршрутов и сохранением Snapshot).
            lblExit = new Label
            {
                Text = Loc.T("Выход", "Exit"),
                AutoSize = true,
                ForeColor = lblLanguage.ForeColor,
                BackColor = DarkColor,
                Font = new Font("Segoe UI", 8.5f),
                Cursor = Cursors.Hand
            };
            lblExit.Click += (s, e) =>
            {
                if (exiting || exitRequested) return;
                exitRequested = true;
                Close();
            };
            lblAbout = new LinkLabel
            {
                Text = "About",
                AutoSize = true,
                ForeColor = Color.FromArgb(138, 140, 148),
                LinkColor = Color.FromArgb(138, 140, 148),
                ActiveLinkColor = Color.FromArgb(200, 202, 208),
                VisitedLinkColor = Color.FromArgb(138, 140, 148),
                LinkBehavior = LinkBehavior.HoverUnderline,
                BackColor = DarkColor,
                Font = new Font("Segoe UI", 8.5f),
                Cursor = Cursors.Hand
            };
            lblAbout.LinkClicked += (s, e) => ShowAboutDialog();

            // версия — под About, тёмно-серым, по клику дата последнего обновления
            lblVersion = new Label
            {
                Text = "Version: " + AppVersion,
                AutoSize = true,
                ForeColor = Color.FromArgb(112, 114, 122),
                BackColor = DarkColor,
                Font = new Font("Segoe UI", 8f),
                Cursor = Cursors.Hand
            };
            lblVersion.Click += (s, e) => ShowVersionInfo();

            header.Controls.Add(lblLanguage);
            header.Controls.Add(lblLanguageValue);
            header.Controls.Add(lblExit);
            header.Controls.Add(lblAbout);
            header.Controls.Add(lblVersion);
            header.Resize += (s, e) => PositionHeaderExtras();

            var sidebar = new Panel { Dock = DockStyle.Right, Width = 244, BackColor = DarkColor };
            btnCheck = MakePrimaryButton(Loc.T("Проверить", "Check"), 67);
            chkDns = new CheckBox
            {
                Text = "",
                Location = new Point(15, 20),
                AutoSize = false,
                Size = new Size(20, 20),
                BackColor = DarkColor
            };
            lblDns = new Label
            {
                Text = Loc.T("Проверка через Яндекс", "Check via Yandex"),
                AutoSize = true,
                Location = new Point(41, 18),
                ForeColor = Color.FromArgb(205, 207, 214),
                BackColor = DarkColor,
                Font = new Font("Segoe UI", 8.5f)
            };
            lblDns.Click += (s, e) => chkDns.Checked = !chkDns.Checked;

            // блок периодического обновления: на тёмном фоне — только серая рамка
            refreshPanel = new Panel
            {
                Location = new Point(0, 120),
                Size = new Size(196, 110),
                BackColor = DarkColor
            };
            refreshPanel.Paint += (s, e) =>
            {
                using (var pen = new Pen(FrameColor))
                    e.Graphics.DrawRectangle(pen, 0, 0, refreshPanel.Width - 1, refreshPanel.Height - 1);
            };

            lblRefreshEvery = new Label
            {
                Text = Loc.T("Обновлять каждые:", "Update every:"),
                AutoSize = true,
                Location = new Point(10, 8),
                ForeColor = Color.FromArgb(205, 207, 214),
                BackColor = DarkColor,
                Font = new Font("Segoe UI", 8.5f)
            };
            txtRefresh = new TextBox
            {
                Location = new Point(10, 32),
                Width = 48,
                MaxLength = 5,
                Font = new Font("Segoe UI", 8.5f),
                BackColor = DarkColor,
                ForeColor = Color.FromArgb(225, 227, 232),
                BorderStyle = BorderStyle.FixedSingle,
                TextAlign = HorizontalAlignment.Left
            };
            txtRefresh.Text = Math.Max(5, Math.Min(3600, manager.Cfg.RefreshSeconds)).ToString();
            // при входе в поле выделяем всё: удобно сразу заменить число
            txtRefresh.Enter += (s, e) => txtRefresh.SelectAll();
            // свою обработку правого клика не перекрываем стандартным меню TextBox
            txtRefresh.ContextMenuStrip = new ContextMenuStrip();
            txtRefresh.KeyPress += (s, e) =>
            {
                if (!char.IsControl(e.KeyChar) && !char.IsDigit(e.KeyChar)) e.Handled = true;
            };
            txtRefresh.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Enter)
                {
                    e.SuppressKeyPress = true;
                    CommitRefresh();
                }
            };
            txtRefresh.Leave += (s, e) => CommitRefresh();
            // правый клик по полю — сброс на значение по умолчанию (60 секунд)
            txtRefresh.MouseDown += (s, e) =>
            {
                if (e.Button == MouseButtons.Right) SetRefreshSeconds(60);
            };

            lblRefreshUnit = new Label
            {
                Text = Loc.T("сек", "sec"),
                AutoSize = true,
                Location = new Point(64, 34),
                ForeColor = Color.FromArgb(205, 207, 214),
                BackColor = DarkColor,
                Font = new Font("Segoe UI", 8.5f)
            };
            btnRefresh = MakePrimaryButton(Loc.T("Обновить", "Refresh"), 0);
            btnRefresh.Size = new Size(176, 38);
            btnRefresh.Location = new Point(10, 62);
            btnRefresh.Click += (s, e) =>
            {
                // «Обновить» обновляет и DNS, и счётчики доступности (в фоне)
                healthAfterApply = manager.Cfg.HealthCheck;
                manager.ForceDnsRefreshAll();
                ApplyNow();
            };

            refreshPanel.Controls.Add(lblRefreshEvery);
            refreshPanel.Controls.Add(txtRefresh);
            refreshPanel.Controls.Add(lblRefreshUnit);
            refreshPanel.Controls.Add(btnRefresh);

            btnTrack = new FlatButton
            {
                Text = "Snapshot Rec",
                Location = new Point(0, 242),
                Size = new Size(196, 44),
                Font = new Font("Segoe UI", 9f),
                SubTextFont = new Font("Segoe UI", 8f),
                SubTextColor = MutedColor,
                BackColor = ControlBack,
                ForeColor = TextColor
            };
            btnTrack.MouseUp += (s, e) =>
            {
                if (e.Button == MouseButtons.Left) ToggleTracking();
                else if (e.Button == MouseButtons.Right) ShowSnapshotSettings();
            };

            trackUiTimer = new System.Windows.Forms.Timer { Interval = 1000 };
            trackUiTimer.Tick += (s, e) => UpdateTrackButton();

            sidebar.Controls.Add(btnCheck);
            sidebar.Controls.Add(chkDns);
            sidebar.Controls.Add(lblDns);
            sidebar.Controls.Add(refreshPanel);
            sidebar.Controls.Add(btnTrack);

            // колёсико над полем секунд меняет значение на ±1
            wheelFilter = new WheelRouter(this);
            Application.AddMessageFilter(wheelFilter);

            // раньше сайдбар жил внутри content с верхним отступом 16 —
            // теперь он во всю высоту справа, поэтому компенсируем этот отступ
            foreach (Control c in sidebar.Controls) c.Top += 16;
            // кнопки и блок обновления отступаем от левого края панели
            if (btnCheck != null) btnCheck.Left += 15;
            if (refreshPanel != null) refreshPanel.Left += 15;
            if (btnTrack != null) btnTrack.Left += 15;

            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 172, Padding = new Padding(18, 2, 18, 14), BackColor = BgColor };
            var logCard = new Panel { Dock = DockStyle.Fill, BackColor = CardColor, Padding = new Padding(14, 6, 4, 8) };
            logCard.Paint += (s, e) =>
            {
                // у журнала оставляем только верхнюю и нижнюю линии
                using (var pen = new Pen(FrameColor))
                {
                    e.Graphics.DrawLine(pen, 0, 0, logCard.Width - 1, 0);
                    e.Graphics.DrawLine(pen, 0, logCard.Height - 1, logCard.Width - 1, logCard.Height - 1);
                }
            };
            lblLog = new Label
            {
                Text = Loc.T("Журнал", "Journal"),
                Dock = DockStyle.Top,
                Height = 24,
                ForeColor = MutedColor,
                Font = new Font("Segoe UI", 8.5f)
            };
            var logBody = new Panel { Dock = DockStyle.Fill, BackColor = CardColor };
            txtLog = new RichTextBox
            {
                Dock = DockStyle.Fill,
                ReadOnly = true,
                BackColor = CardColor,
                ForeColor = TextColor,
                BorderStyle = BorderStyle.None,
                Font = new Font("Consolas", 8.5f),
                DetectUrls = false,
                ScrollBars = RichTextBoxScrollBars.None
            };
            logScroll = new LogScrollBar(txtLog);
            txtLog.MouseWheel += (s, e) =>
            {
                int lines = SystemInformation.MouseWheelScrollLines;
                if (lines <= 0) lines = 3;
                logScroll.ScrollBy(e.Delta > 0 ? -lines : lines);
                var handled = e as HandledMouseEventArgs;
                if (handled != null) handled.Handled = true;
            };
            logBody.Controls.Add(txtLog);
            logBody.Controls.Add(logScroll);
            logCard.Controls.Add(logBody);
            logCard.Controls.Add(lblLog);
            bottom.Controls.Add(logCard);

            var content = new Panel { Dock = DockStyle.Fill, Padding = new Padding(18, 16, 0, 8), BackColor = BgColor };
            var card = new Panel { Dock = DockStyle.Fill, BackColor = CardColor, Padding = new Padding(14, 8, 14, 12) };
            cardPanel = card;
            boldFont = new Font("Segoe UI", 9.5f, FontStyle.Bold);

            scrollHost = new Panel { Dock = DockStyle.Fill, BackColor = CardColor };

            mainSplit = new SplitContainer
            {
                Dock = DockStyle.Fill,
                Orientation = Orientation.Horizontal,
                SplitterWidth = 7,
                BackColor = Color.FromArgb(82, 86, 96),
                BorderStyle = BorderStyle.None,
                Panel1MinSize = 80,
                Panel2MinSize = 120
            };
            mainSplit.Panel1.BackColor = CardColor;
            mainSplit.Panel2.BackColor = CardColor;

            panelBuiltin = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = CardColor,
                Padding = new Padding(10, 4, 10, 6)
            };
            panelBuiltin.Paint += (s, e) =>
            {
                using (var back = new SolidBrush(CardColor))
                    e.Graphics.FillRectangle(back, ClientRectangle);
                using (var pen = new Pen(FrameColor))
                    e.Graphics.DrawRectangle(pen, 0, 0, panelBuiltin.Width - 1, panelBuiltin.Height - 1);
            };
            var builtinHeader = new Panel { Dock = DockStyle.Top, Height = BuiltinHeaderHeight, BackColor = CardColor };
            lblBuiltin = new Label
            {
                Text = Loc.T("Стандартные адреса  ·  standard.txt", "Standard addresses  ·  standard.txt"),
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                ForeColor = MutedColor,
                Font = new Font("Segoe UI", 9f)
            };
            btnUndo = new FlatButton
            {
                Text = Loc.T("Назад", "Back"),
                BackColor = ControlBack,
                ForeColor = TextColor,
                Font = new Font("Segoe UI", 8.5f),
                Size = new Size(76, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Visible = false
            };
            btnRedo = new FlatButton
            {
                Text = Loc.T("Вперёд", "Forward"),
                BackColor = ControlBack,
                ForeColor = TextColor,
                Font = new Font("Segoe UI", 8.5f),
                Size = new Size(76, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Visible = false
            };
            txtSearch = new TextBox
            {
                BackColor = ControlBack,
                ForeColor = TextColor,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 9f),
                AutoSize = false,
                Height = 24,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            btnClearSearch = new FlatButton
            {
                Text = "×",
                Font = new Font("Segoe UI", 11f, FontStyle.Bold),
                ForeColor = MutedColor,
                BackColor = ControlBack,
                Size = new Size(18, 18),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Visible = false
            };
            btnClearSearch.Click += (s, e) => ClearSearchAndRestore();

            // шестерёнка справа от надписи standard.txt: настройки отображения списка
            lblListSettings = new Label
            {
                Image = MakeGearIcon(16, MutedColor),
                Size = new Size(20, 20),
                BackColor = CardColor,
                Cursor = Cursors.Hand,
                Anchor = AnchorStyles.Top | AnchorStyles.Left
            };
            lblListSettings.Click += (s, e) => ShowListSettingsMenu();

            builtinHeader.Controls.Add(lblBuiltin);
            builtinHeader.Controls.Add(txtSearch);
            builtinHeader.Controls.Add(btnClearSearch);
            builtinHeader.Controls.Add(btnUndo);
            builtinHeader.Controls.Add(btnRedo);
            builtinHeader.Controls.Add(lblListSettings);
            txtSearch.BringToFront();
            btnClearSearch.BringToFront();
            btnUndo.BringToFront();
            btnRedo.BringToFront();
            lblListSettings.BringToFront();
            lblBuiltin.SendToBack();
            builtinHeader.Resize += (s, e) => LayoutBuiltinHeader(builtinHeader);
            LayoutBuiltinHeader(builtinHeader);
            txtSearch.TextChanged += (s, e) =>
            {
                if (btnClearSearch != null) btnClearSearch.Visible = txtSearch.Visible && txtSearch.Text.Length > 0;
                if (searchTimer != null) { searchTimer.Stop(); searchTimer.Start(); }
            };
            searchTimer = new System.Windows.Forms.Timer { Interval = 180 };
            searchTimer.Tick += (s, e) =>
            {
                searchTimer.Stop();
                RebuildTreesWithSearch();
            };
            SetCueBanner(txtSearch, Loc.T("Поиск по адресу…", "Search by address…"));

            treeBuiltin = CreateTree();
            treeBuiltin.Scrollable = true;
            panelBuiltin.Controls.Add(treeBuiltin);
            panelBuiltin.Controls.Add(builtinHeader);

            panelSnapshots = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = CardColor,
                Padding = new Padding(10, 4, 10, 6)
            };
            panelSnapshots.Paint += (s, e) =>
            {
                using (var back = new SolidBrush(CardColor))
                    e.Graphics.FillRectangle(back, ClientRectangle);
                using (var pen = new Pen(FrameColor))
                    e.Graphics.DrawRectangle(pen, 0, 0, panelSnapshots.Width - 1, panelSnapshots.Height - 1);
            };
            lblSnapshots = new Label
            {
                Text = "Snapshots  ·  snapshot.txt",
                Dock = DockStyle.Top,
                Height = 24,
                ForeColor = MutedColor,
                Font = new Font("Segoe UI", 8.5f)
            };
            treeSnapshots = CreateTree();
            treeSnapshots.Scrollable = true;
            treeSnapshots.AllowDrop = true;
            panelSnapshots.Controls.Add(treeSnapshots);
            panelSnapshots.Controls.Add(lblSnapshots);

            mainSplit.Panel1.Controls.Add(panelBuiltin);
            mainSplit.Panel2.Controls.Add(panelSnapshots);
            scrollHost.Controls.Add(mainSplit);

            EventHandler invalidateSurfaces = (s, e) => InvalidateListSurfaces();
            panelBuiltin.Resize += invalidateSurfaces;
            panelSnapshots.Resize += invalidateSurfaces;
            mainSplit.Resize += invalidateSurfaces;
            mainSplit.SplitterMoved += (s, e) => InvalidateListSurfaces();

            headerRow = new Panel { Dock = DockStyle.Top, Height = 42, BackColor = CardColor };
            chkAll = new CheckBox
            {
                Text = Loc.T("Все сайты", "All sites"),
                AutoSize = true,
                ThreeState = true,
                AutoCheck = false,
                Font = new Font("Segoe UI Semibold", 10f),
                ForeColor = TextColor,
                BackColor = CardColor,
                Location = new Point(16, 6)
            };
            lblMode = new Label
            {
                Text = Loc.T("Режим:", "Mode:"),
                AutoSize = true,
                ForeColor = MutedColor,
                BackColor = CardColor,
                Location = new Point(280, 9)
            };
            cmbMode = new FlatButton
            {
                BackColor = ControlBack,
                ForeColor = TextColor,
                Font = new Font("Segoe UI", 9f),
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(10, 0, 8, 0),
                Location = new Point(340, 2),
                Width = 240,
                Height = 32
            };
            cmbMode.Click += (s, e) => ShowModeMenu();

            // ширина по самой длинной надписи, чтобы текст не обрезался при другом масштабе
            string modeFirst = Loc.T("Выбранные игнорируют VPN", "Selected ignore VPN");
            string modeSecond = Loc.T("Только выбранные через VPN", "Only selected via VPN");
            const string modeArrow = "   ▾";
            int widest = Math.Max(
                TextRenderer.MeasureText(modeFirst + modeArrow, cmbMode.Font).Width,
                TextRenderer.MeasureText(modeSecond + modeArrow, cmbMode.Font).Width);
            cmbMode.Width = Math.Max(190, widest + 24);
            cmbMode.Text = (manager.Cfg.Inverted ? modeSecond : modeFirst) + modeArrow;

            headerRow.Controls.Add(chkAll);
            headerRow.Controls.Add(lblMode);
            headerRow.Controls.Add(cmbMode);

            card.Controls.Add(scrollHost);
            card.Controls.Add(headerRow);
            content.Controls.Add(card);

            Controls.Add(content);
            Controls.Add(sidebar);
            Controls.Add(bottom);
            Controls.Add(header);

            btnCheck.Click += (s, e) => CheckSite();
            btnUndo.Click += (s, e) => UndoStandard();
            btnRedo.Click += (s, e) => RedoStandard();
            chkAll.Click += (s, e) =>
            {
                if (updatingTree) return;
                SetAllEnabled(chkAll.CheckState != CheckState.Checked);
            };
            tips = new ToolTip();
            tips.SetToolTip(chkAll, Loc.T("Включить или выключить все сайты сразу", "Enable or disable all sites at once"));
            tips.SetToolTip(txtSearch, Loc.T(
                "Поиск по адресам в стандартном списке и Snapshots",
                "Search addresses in standard addresses and Snapshots"));
            tips.SetToolTip(btnClearSearch, Loc.T("Очистить поиск", "Clear search"));
            tips.SetToolTip(btnUndo, Loc.T("Отменить последнее изменение списков (Ctrl+Z)",
                "Undo the last change to the lists (Ctrl+Z)"));
            tips.SetToolTip(btnRedo, Loc.T("Вернуть отменённое изменение (Ctrl+Y)",
                "Redo the undone change (Ctrl+Y)"));
            tips.SetToolTip(cmbMode, Loc.T(
                "«Выбранные игнорируют VPN» — весь трафик идёт через VPN, отмеченные сайты напрямую.\n" +
                "«Только выбранные через VPN» — весь трафик напрямую, в VPN идут только отмеченные сайты.",
                "“Selected ignore VPN” — all traffic goes through VPN, selected sites go directly.\n" +
                "“Only selected via VPN” — all traffic goes directly, only selected sites use VPN."));
            tips.SetToolTip(chkDns, Loc.T(
                "Спрашивать адреса сайтов у Яндекс DNS (77.88.8.8), а не только у системного. Помогает получать российские адреса для российских сайтов.",
                "Ask Yandex DNS (77.88.8.8) for site addresses in addition to system DNS. Helps get Russian addresses for Russian sites."));
            chkDns.CheckedChanged += (s, e) =>
            {
                if (loading) return;
                manager.Cfg.UseDirectDns = chkDns.Checked;
                manager.Cfg.Save(false);
            };

            chkDns.Checked = manager.Cfg.UseDirectDns;
            loading = false;

            trayMenu = new ContextMenuStrip();
            trayOpen = new ToolStripMenuItem(Loc.T("Открыть окно", "Open window"));
            trayExit = new ToolStripMenuItem(Loc.T("Выход", "Exit"));
            trayOpen.Click += (s, e) => ShowFromTray();
            trayExit.Click += (s, e) => { exitRequested = true; Close(); };
            trayMenu.Items.Add(trayOpen);
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add(trayExit);
            ApplyDarkMenu(trayMenu);

            tray = new NotifyIcon
            {
                Icon = Icon ?? SystemIcons.Shield,
                Text = Loc.T("SplitTunnelingVPN — раздельное туннелирование", "SplitTunnelingVPN — split tunneling"),
                Visible = true,
                ContextMenuStrip = trayMenu
            };
            tray.DoubleClick += (s, e) => ShowFromTray();

            Resize += (s, e) =>
            {
                if (WindowState == FormWindowState.Minimized) Hide();
                LayoutHeader();
                LayoutLists();
            };
            FormClosing += OnFormClosing;
            Shown += (s, e) =>
            {
                ApplyDarkWindowTheme();
                StartExtensionApi();
                FitToScreen();
                LayoutHeaderArt();
                RefreshTree();
                LayoutLists();
                if (smoke && ExpandAllOnShow) treeBuiltin.ExpandAll();
                UpdateStatusAsync();
                ApplyNow(silent: true);
                if (!string.IsNullOrEmpty(manager.Cfg.LoadWarning))
                {
                    string warning = manager.Cfg.LoadWarning;
                    Log.Write(warning);
                    if (!smoke)
                        BeginInvokeSafe(() => MessageBox.Show(this, warning, "SplitTunnelingVPN",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning));
                }
            };
        }

        private void FitToScreen()
        {
            var wa = Screen.FromControl(this).WorkingArea;
            if (Right > wa.Right - 10) Left = wa.Left + 40;
            if (Bottom > wa.Bottom - 10) Top = wa.Top + 40;
            if (Left < wa.Left) Left = wa.Left + 40;
            if (Top < wa.Top) Top = wa.Top + 40;
        }

        private Button MakePrimaryButton(string text, int top)
        {
            var button = new Button
            {
                Text = text,
                Location = new Point(0, top),
                Size = new Size(196, 42),
                FlatStyle = FlatStyle.Flat,
                BackColor = AccentColor,
                ForeColor = Color.White,
                Font = new Font("Segoe UI Semibold", 9.5f),
                Cursor = Cursors.Hand
            };
            button.FlatAppearance.BorderSize = 0;
            button.FlatAppearance.MouseOverBackColor = Color.FromArgb(203, 46, 43);
            button.FlatAppearance.MouseDownBackColor = Color.FromArgb(178, 38, 36);
            return button;
        }

        private Button MakeSecondaryButton(string text, int top)
        {
            var button = new Button
            {
                Text = text,
                Location = new Point(0, top),
                Size = new Size(196, 42),
                FlatStyle = FlatStyle.Flat,
                BackColor = ControlBack,
                ForeColor = TextColor,
                Font = new Font("Segoe UI", 9.5f),
                Cursor = Cursors.Hand
            };
            button.FlatAppearance.BorderSize = 1;
            button.FlatAppearance.BorderColor = ControlBorder;
            button.FlatAppearance.MouseOverBackColor = Color.FromArgb(46, 49, 58);
            return button;
        }

        private void StartWorkers()
        {
            worker = new System.Threading.Timer(_ => Tick(), null, 9000, 9000);
            if (manager.Cfg.HealthCheck) StartHealthWorker(smoke ? 2000 : 15000);
        }

        private void StartHealthWorker(int firstDueMs)
        {
            if (healthWorker != null) return;
            healthWorker = new System.Threading.Timer(_ => HealthTick(), null, firstDueMs, 60000);
        }

        private void StopHealthWorker()
        {
            var timer = healthWorker;
            healthWorker = null;
            if (timer != null) { try { timer.Dispose(); } catch { } }
        }

        // меню настроек списка (пока один пункт — показывать/не показывать доступность)
        private void ShowListSettingsMenu()
        {
            var menu = new ContextMenuStrip();
            var item = new ToolStripMenuItem(Loc.T("Доступность", "Availability"));
            item.Image = MakeCheckMark(manager.Cfg.HealthCheck);
            item.ImageScaling = ToolStripItemImageScaling.None;
            item.ToolTipText = Loc.T(
                "Показывать рядом с папками, сколько их адресов отвечает, и подсвечивать недоступные адреса.",
                "Show how many addresses in each folder respond and highlight unavailable addresses.");
            item.Click += (s, e) => ToggleHealthCheck();
            menu.Items.Add(item);
            ApplyDarkMenu(menu);
            // показываем серую галочку в левом поле пункта (индикатор, а не чекбокс)
            menu.ShowImageMargin = true;
            menu.ImageScalingSize = new Size(16, 16);
            menu.Show(lblListSettings, new Point(0, lblListSettings.Height + 2));
        }

        private void ToggleHealthCheck()
        {
            bool on = !manager.Cfg.HealthCheck;
            manager.Cfg.HealthCheck = on;
            manager.Cfg.Save(false);
            if (on)
            {
                // сразу показываем прошлый результат, свежий — после фонового
                // обновления, как по кнопке «Обновить» (интерфейс не замирает)
                ApplyHealth();
                StartHealthWorker(60000);
                healthAfterApply = true;
                manager.ForceDnsRefreshAll();
                ApplyNow(silent: true);
                Log.Write("проверка доступности включена");
            }
            else
            {
                StopHealthWorker();
                healthAfterApply = false;
                ResetHealthDecorations(treeBuiltin.Nodes);
                ResetHealthDecorations(treeSnapshots.Nodes);
                Log.Write("проверка доступности выключена");
            }
        }

        // убрать счётчики и красную подсветку, когда доступность выключена
        private void ResetHealthDecorations(TreeNodeCollection nodes)
        {
            foreach (TreeNode node in nodes)
            {
                var group = node.Tag as SiteGroup;
                if (group != null)
                {
                    node.Text = group.Title;
                    node.ToolTipText = group.Title;
                    ResetHealthDecorations(node.Nodes);
                    continue;
                }
                var item = node.Tag as SiteItem;
                if (item != null)
                {
                    node.Text = item.Value;
                    node.ForeColor = Color.Empty;
                    node.ToolTipText = item.Value;
                }
            }
        }

        // служебный режим --uicapture: сразу наполнить DNS и прогнать проверку
        public void ForceHealthRefresh()
        {
            try { manager.Sync(true); } catch { }
            HealthTick();
        }

        // служебный режим --uicapture: показать начало деревьев
        public void ScrollTreesToTop()
        {
            try
            {
                if (treeBuiltin != null && treeBuiltin.Nodes.Count > 0) treeBuiltin.TopNode = treeBuiltin.Nodes[0];
                if (treeSnapshots != null && treeSnapshots.Nodes.Count > 0) treeSnapshots.TopNode = treeSnapshots.Nodes[0];
            }
            catch { }
        }

        // служебный режим --uicapture: открыть меню настроек списка для снимка
        public void OpenSettingsMenuForCapture()
        {
            ShowListSettingsMenu();
        }

        private void Tick()
        {
            if (exiting || manager.IsStopping) return;
            if (Interlocked.CompareExchange(ref busy, 1, 0) != 0) return;
            try { manager.Sync(false); }
            catch (Exception ex) { Log.Write("ошибка синхронизации: " + ex.Message); }
            finally { Interlocked.Exchange(ref busy, 0); }
            BeginInvokeSafe(() =>
            {
                UpdateStatus();
                // если во время синхронизации просили применить изменения — повторяем
                if (Interlocked.Exchange(ref pendingApply, 0) == 1) ApplyNow(true);
            });
        }

        private bool BeginInvokeSafe(Action action)
        {
            try
            {
                if (IsDisposed || !IsHandleCreated) return false;
                BeginInvoke(action);
                return true;
            }
            catch { return false; }
        }

        // Фоновая проверка: раз в минуту пробуем TCP 443/80 по недавно найденным адресам.
        // Результат кладём в снимок и перекрашиваем/пересчитываем дерево в UI-потоке.
        private void HealthTick()
        {
            if (exiting || manager.IsStopping) return;
            if (tracker != null) return; // не нагружаем систему во время записи Snapshot
            if (Interlocked.CompareExchange(ref healthBusy, 1, 0) != 0) return;
            try
            {
                var snap = HealthCheck.Run(manager.Cfg, manager);
                if (snap == null || !manager.Cfg.HealthCheck) return;
                lock (healthSync) { healthSnapshot = snap; }
                BeginInvokeSafe(ApplyHealth);
            }
            catch (Exception ex) { Log.Write("проверка доступности: " + ex.Message); }
            finally { Interlocked.Exchange(ref healthBusy, 0); }
        }

        // доступность для пункта: подсети не проверяются, неизвестные — пока без цвета
        private void ApplyHealth()
        {
            HealthCheck.Snapshot snap;
            lock (healthSync) { snap = healthSnapshot; }
            if (snap == null || !manager.Cfg.HealthCheck) return;
            var sw = Stopwatch.StartNew();
            ApplyHealthNodes(treeBuiltin.Nodes, true, snap);
            ApplyHealthNodes(treeSnapshots.Nodes, true, snap);
            sw.Stop();
            if (sw.ElapsedMilliseconds > 200) Log.Write("доступность: пересчёт дерева " + sw.ElapsedMilliseconds + " мс");
        }

        private void ApplyHealthNodes(TreeNodeCollection nodes, bool parentEnabled, HealthCheck.Snapshot snap)
        {
            foreach (TreeNode node in nodes)
            {
                var group = node.Tag as SiteGroup;
                if (group != null)
                {
                    bool effective = parentEnabled && group.Enabled;
                    if (!effective)
                    {
                        SetNodeTextIfChanged(node, group.Title);
                        SetNodeTipIfChanged(node, group.Title);
                        ApplyHealthNodes(node.Nodes, false, snap);
                        continue;
                    }
                    var counts = HealthCheck.Count(group, parentEnabled, snap);
                    SetNodeTextIfChanged(node, group.Title +
                        (counts.Total > 0 ? "  (" + counts.Ok + "/" + counts.Total + ")" : ""));
                    var tip = new StringBuilder(group.Title);
                    if (counts.Total > 0)
                    {
                        tip.AppendLine();
                        tip.Append(Loc.F("отвечают: {0} из {1}", "reachable: {0} of {1}", counts.Ok, counts.Total));
                        if (counts.Down.Count > 0)
                        {
                            tip.AppendLine();
                            tip.Append(Loc.T("не отвечают: ", "not responding: "));
                            tip.Append(string.Join(", ", counts.Down.Take(8).ToArray()));
                            if (counts.Down.Count > 8) tip.Append(" …");
                        }
                    }
                    else
                    {
                        tip.AppendLine();
                        tip.Append(Loc.T("проверяемых адресов пока нет", "no checkable addresses yet"));
                    }
                    if (counts.Networks > 0)
                    {
                        tip.AppendLine();
                        tip.Append(Loc.F("сетей (не учитываются в скобках): {0}", "subnets (not counted in brackets): {0}", counts.Networks));
                    }
                    tip.AppendLine();
                    tip.Append(Loc.F("проверено: {0:HH:mm:ss}", "checked: {0:HH:mm:ss}", snap.At));
                    SetNodeTipIfChanged(node, tip.ToString());
                    ApplyHealthNodes(node.Nodes, effective, snap);
                    continue;
                }
                var item = node.Tag as SiteItem;
                if (item == null) continue;
                bool itemEnabled = parentEnabled && item.Enabled;
                SetNodeTextIfChanged(node, item.Value);
                if (!itemEnabled)
                {
                    SetNodeColorIfChanged(node, Color.Empty);
                    SetNodeTipIfChanged(node, item.Value);
                    continue;
                }
                if (HealthCheck.IsNetwork(item.Value))
                {
                    SetNodeColorIfChanged(node, SubnetColor);
                    SetNodeTipIfChanged(node, item.Value + Environment.NewLine +
                        Loc.T("подсеть: в скобках не учитывается, недоступность не проверяется",
                              "subnet: not counted in brackets, availability is not checked"));
                    continue;
                }
                int ok, total;
                bool known = HealthCheck.Lookup(snap, item.Value, out ok, out total);
                if (known && total > 0)
                {
                    SetNodeColorIfChanged(node, ok == 0 ? DownColor : Color.Empty);
                    SetNodeTipIfChanged(node, item.Value + Environment.NewLine +
                        Loc.F("отвечает: {0} из {1}", "reachable: {0} of {1}", ok, total));
                }
                else
                {
                    SetNodeColorIfChanged(node, Color.Empty);
                    SetNodeTipIfChanged(node, item.Value + Environment.NewLine +
                        Loc.T("ещё не проверялся", "not checked yet"));
                }
            }
        }

        // присваиваем текст/подсказку только при изменении: иначе TreeView
        // перерисовывает узлы и создаёт лишние GDI-ресурсы при каждом обновлении
        private static void SetNodeTextIfChanged(TreeNode node, string text)
        {
            if (!string.Equals(node.Text, text, StringComparison.Ordinal)) node.Text = text;
        }

        private static void SetNodeTipIfChanged(TreeNode node, string tip)
        {
            if (!string.Equals(node.ToolTipText, tip, StringComparison.Ordinal)) node.ToolTipText = tip;
        }

        private static void SetNodeColorIfChanged(TreeNode node, Color color)
        {
            if (node.ForeColor != color) node.ForeColor = color;
        }

        private void OnLogLine(string line)
        {
            if (string.IsNullOrEmpty(line) || IsDisposed || !IsHandleCreated) return;
            pendingLogLines.Enqueue(line);
            if (Interlocked.Exchange(ref logFlushScheduled, 1) == 0)
                BeginInvokeSafe(FlushLogQueue);
        }

        // Строки журнала приходят пачками (например, при DNS-ошибках): один
        // BeginInvoke/AppendText/ScrollToCaret на пачку вместо вызова на строку.
        private void FlushLogQueue()
        {
            Interlocked.Exchange(ref logFlushScheduled, 0);
            if (txtLog == null || txtLog.IsDisposed) return;
            var sb = new StringBuilder();
            string line;
            int count = 0;
            while (count < 500 && pendingLogLines.TryDequeue(out line))
            {
                sb.AppendLine(line);
                count++;
            }
            if (sb.Length > 0)
            {
                bool atBottom = txtLog.TextLength == 0 || txtLog.SelectionStart >= txtLog.TextLength - 2;
                if (txtLog.TextLength + sb.Length > 200000) txtLog.Clear();
                txtLog.AppendText(sb.ToString());
                if (atBottom)
                {
                    txtLog.SelectionStart = txtLog.TextLength;
                    txtLog.ScrollToCaret();
                }
            }
            if (!pendingLogLines.IsEmpty && Interlocked.Exchange(ref logFlushScheduled, 1) == 0)
                BeginInvokeSafe(FlushLogQueue);
        }

        private void UpdateStatus()
        {
            var info = manager.LastInfo;
            if (info == null)
            {
                lblStatus.Text = Loc.T("определяю состояние сети…", "checking network state…");
                return;
            }
            string vpnName = info.VpnIface ?? "";
            if (vpnName.Length > 32) vpnName = vpnName.Substring(0, 31) + "…";
            string vpn = info.VpnActive
                ? Loc.T("VPN подключён", "VPN connected") + (vpnName.Length == 0 ? "" : " (" + vpnName + ")")
                : Loc.T("VPN не подключён — исключения пока не нужны", "VPN not connected — no exceptions needed yet");
            if (manager.Cfg.Inverted)
                vpn = info.VpnActive
                    ? Loc.T("режим: только выбранные через VPN", "mode: only selected via VPN")
                    : Loc.T("режим: только выбранные через VPN · VPN не подключён — трафик идёт напрямую",
                            "mode: only selected via VPN · VPN not connected — traffic goes directly");
            lblStatus.Text = Loc.F("Шлюз напрямую: {0}   ·   {1}   ·   исключений активно: {2}",
                "Gateway direct: {0}   ·   {1}   ·   active exceptions: {2}",
                info.LanGw ?? Loc.T("не найден", "not found"), vpn,
                manager.Applied.Count + manager.AppliedVpn.Count);
            if (info.LanGw == null) lblStatus.ForeColor = Color.FromArgb(255, 138, 128);
            else if (info.VpnActive) lblStatus.ForeColor = Color.FromArgb(146, 202, 158);
            else lblStatus.ForeColor = Color.FromArgb(150, 153, 162);
        }

        private void UpdateStatusAsync()
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try { manager.Detect(); } catch { }
                BeginInvokeSafe(UpdateStatus);
            });
        }

        private void RefreshTree()
        {
            var sw = Stopwatch.StartNew();
            var selection = CaptureSelection();
            ClearMarks();
            updatingTree = true;
            try
            {
                FillTree(treeBuiltin);
                FillSnapshots();
                if (expandAfterRefreshPath != null)
                {
                    ExpandGroupPath(treeBuiltin, expandAfterRefreshPath);
                    ExpandGroupPath(treeSnapshots, expandAfterRefreshPath);
                    expandAfterRefreshPath = null;
                }
            }
            finally { updatingTree = false; }
            ApplySearchFilterOnly();
            RestoreSelection(selection);
            LayoutLists();
            UpdateMasterCheck();
            ApplyHealth();
            sw.Stop();
            if (sw.ElapsedMilliseconds > 200) Log.Write("дерево: перестроено за " + sw.ElapsedMilliseconds + " мс");
        }

        // после сохранения Snapshot добавляем в дерево только новый узел,
        // не перестраивая всю область (иначе время росло с числом записей)
        private void AddSnapshotTreeNode(SiteGroup group)
        {
            try
            {
                if (treeSnapshots != null)
                {
                    treeSnapshots.BeginUpdate();
                    try { AddSnapshotNode(treeSnapshots.Nodes, group, true); }
                    finally { treeSnapshots.EndUpdate(); }
                }
                LayoutLists();
                UpdateMasterCheck();
            }
            catch { }
        }

        // перестроить только стандартную область (Snapshots не трогаем)
        private void RefreshBuiltinOnly()
        {
            updatingTree = true;
            try { FillTree(treeBuiltin); }
            finally { updatingTree = false; }
            ApplySearchFilterOnly();
            LayoutLists();
            UpdateMasterCheck();
            ApplyHealthToTree(treeBuiltin);
        }

        // перекрасить/пересчитать доступность только в одном дереве
        private void ApplyHealthToTree(TreeView tree)
        {
            if (tree == null) return;
            HealthCheck.Snapshot snap;
            lock (healthSync) { snap = healthSnapshot; }
            if (snap == null || !manager.Cfg.HealthCheck) return;
            ApplyHealthNodes(tree.Nodes, true, snap);
        }

        private void FillSnapshots()
        {
            if (treeSnapshots == null) return;
            var expanded = new HashSet<string>();
            foreach (TreeNode n in treeSnapshots.Nodes) CollectExpanded(n, expanded);
            treeSnapshots.BeginUpdate();
            try
            {
                treeSnapshots.Nodes.Clear();
                foreach (var group in manager.Cfg.Groups)
                    if (group.Snapshot) AddSnapshotNode(treeSnapshots.Nodes, group, true);
                foreach (TreeNode n in treeSnapshots.Nodes) RestoreExpanded(n, expanded);
            }
            finally { treeSnapshots.EndUpdate(); }
        }

        private void AddSnapshotNode(TreeNodeCollection nodes, SiteGroup group, bool parentEnabled)
        {
            bool effective = parentEnabled && group.Enabled;
            var node = new TreeNode(group.Title) { Tag = group };
            node.NodeFont = boldFont;
            SetNodeCheck(node, effective);
            foreach (var entry in group.OrderedEntries())
            {
                var nested = entry as SiteGroup;
                if (nested != null)
                {
                    AddSnapshotNode(node.Nodes, nested, effective);
                    continue;
                }
                var item = (SiteItem)entry;
                var itemNode = new TreeNode(item.Value) { Tag = item, ToolTipText = item.Value };
                SetNodeCheck(itemNode, effective && item.Enabled);
                node.Nodes.Add(itemNode);
            }
            nodes.Add(node);
        }
        // один общий список: раскрытие стандартных больше не двигает области
        private void LayoutLists()
        {
            if (mainSplit == null) return;
            if (!splitsInitialized)
            {
                try
                {
                    if (mainSplit.Height < 220) return;
                    // две области: стандартным адресам — примерно 2/3 высоты
                    mainSplit.SplitterDistance = Math.Max(mainSplit.Panel1MinSize + 1,
                        (int)(mainSplit.Height * 0.68));
                    splitsInitialized = true;
                }
                catch { }
            }
            InvalidateListSurfaces();
        }

        private void InvalidateListSurfaces()
        {
            if (panelBuiltin != null) panelBuiltin.Invalidate();
            if (panelSnapshots != null) panelSnapshots.Invalidate();
            if (mainSplit != null)
            {
                mainSplit.Panel1.Invalidate();
                mainSplit.Panel2.Invalidate();
            }
            if (scrollHost != null) scrollHost.Invalidate();
        }

        private void ScrollHostBy(int delta)
        {
            // списки теперь прокручиваются штатными полосами TreeView
        }

        private void FillTree(TreeView tv)
        {
            var expanded = new HashSet<string>();
            foreach (TreeNode n in tv.Nodes) CollectExpanded(n, expanded);

            tv.BeginUpdate();
            try
            {
                tv.Nodes.Clear();
                foreach (var group in manager.Cfg.Groups)
                    if (group.Builtin && !group.Snapshot) AddGroupNode(tv.Nodes, group, true);
                foreach (TreeNode n in tv.Nodes) RestoreExpanded(n, expanded);
            }
            finally { tv.EndUpdate(); }
        }

        private void AddGroupNode(TreeNodeCollection nodes, SiteGroup group, bool parentEnabled)
        {
            bool effective = parentEnabled && group.Enabled;

            var node = new TreeNode(group.Title) { Tag = group, ToolTipText = group.Title };
            node.NodeFont = boldFont;
            SetNodeCheck(node, effective);

            foreach (var entry in group.OrderedEntries())
            {
                var nested = entry as SiteGroup;
                if (nested != null)
                {
                    AddGroupNode(node.Nodes, nested, effective);
                    continue;
                }
                var item = (SiteItem)entry;
                var child = new TreeNode(item.Value) { Tag = item, ToolTipText = item.Value };
                SetNodeCheck(child, effective && item.Enabled);
                node.Nodes.Add(child);
            }

            nodes.Add(node);
        }

        private static string NodeKey(TreeNode node)
        {
            var group = node.Tag as SiteGroup;
            if (group != null) return "g:" + group.Title;
            var item = node.Tag as SiteItem;
            if (item != null) return "i:" + item.Value;
            return "t:" + node.Text;
        }

        private static void CollectExpanded(TreeNode node, HashSet<string> set)
        {
            if (node.IsExpanded) set.Add(NodeKey(node));
            foreach (TreeNode child in node.Nodes) CollectExpanded(child, set);
        }

        private static void RestoreExpanded(TreeNode node, HashSet<string> set)
        {
            if (set.Contains(NodeKey(node))) node.Expand();
            else if (node.Nodes.Count > 0 && node.IsExpanded) node.Collapse();
            foreach (TreeNode child in node.Nodes) RestoreExpanded(child, set);
        }

        private void RebuildTreesWithSearch()
        {
            if (searchUpdating || treeBuiltin == null || treeSnapshots == null) return;
            var selection = CaptureSelection();
            // Старые TreeNode после пересборки больше не в дереве; без очистки
            // Ctrl-метки продолжили бы участвовать в «Проверить».
            ClearMarks();
            searchUpdating = true;
            try
            {
                FillTree(treeBuiltin);
                FillSnapshots();
                ApplySearchFilterOnly();
            }
            finally { searchUpdating = false; }
            RestoreSelection(selection);
            ApplyHealth();
        }

        private sealed class TreeSelection
        {
            public object Tag;
            public TreeView Tree;
        }

        private TreeSelection CaptureSelection()
        {
            if (activeTree != null && activeTree.SelectedNode != null)
                return new TreeSelection { Tag = activeTree.SelectedNode.Tag, Tree = activeTree };
            if (treeSnapshots != null && treeSnapshots.SelectedNode != null)
                return new TreeSelection { Tag = treeSnapshots.SelectedNode.Tag, Tree = treeSnapshots };
            if (treeBuiltin != null && treeBuiltin.SelectedNode != null)
                return new TreeSelection { Tag = treeBuiltin.SelectedNode.Tag, Tree = treeBuiltin };
            return null;
        }

        private void RestoreSelection(TreeSelection selection)
        {
            if (selection == null || selection.Tag == null) return;
            var node = FindNodeByTag(selection.Tree != null ? selection.Tree.Nodes : null, selection.Tag);
            if (node == null && treeSnapshots != null)
                node = FindNodeByTag(treeSnapshots.Nodes, selection.Tag);
            if (node == null && treeBuiltin != null)
                node = FindNodeByTag(treeBuiltin.Nodes, selection.Tag);
            if (node == null) return;

            var tree = node.TreeView;
            tree.SelectedNode = node;
            activeTree = tree;
            ExpandToNode(node);
            node.EnsureVisible();
        }

        private static TreeNode FindNodeByTag(TreeNodeCollection nodes, object tag)
        {
            if (nodes == null) return null;
            foreach (TreeNode node in nodes)
            {
                if (ReferenceEquals(node.Tag, tag)) return node;
                var nested = FindNodeByTag(node.Nodes, tag);
                if (nested != null) return nested;
            }
            return null;
        }

        private static void ExpandToNode(TreeNode node)
        {
            var current = node;
            while (current != null)
            {
                current.Expand();
                current = current.Parent;
            }
        }

        private void ClearSearchAndRestore()
        {
            var selection = CaptureSelection();
            if (searchTimer != null) searchTimer.Stop();
            if (txtSearch.Text.Length > 0) txtSearch.Clear();
            if (searchTimer != null) searchTimer.Stop();
            if (btnClearSearch != null) btnClearSearch.Visible = false;
            RebuildTreesWithSearch();
            RestoreSelection(selection);
            if (selection != null && selection.Tree != null) selection.Tree.Focus();
            else if (txtSearch != null) txtSearch.Focus();
        }

        private void ApplySearchFilterOnly()
        {
            string query = txtSearch != null ? txtSearch.Text.Trim() : "";
            if (query.Length == 0) return;
            FilterTree(treeBuiltin, query);
            FilterTree(treeSnapshots, query);
        }

        private static void FilterTree(TreeView tv, string query)
        {
            if (tv == null) return;
            var roots = new List<TreeNode>();
            foreach (TreeNode node in tv.Nodes) roots.Add(node);
            tv.BeginUpdate();
            try
            {
                foreach (var node in roots)
                    if (!FilterNode(node, query)) tv.Nodes.Remove(node);
            }
            finally { tv.EndUpdate(); }
        }

        private static bool FilterNode(TreeNode node, string query)
        {
            // папка может совпасть по названию и остаться пустой;
            // адреса внутри неё всё равно фильтруются отдельно
            var group = node.Tag as SiteGroup;
            var item = node.Tag as SiteItem;
            string searchText = group != null ? group.Title : (item != null ? item.Value : node.Text);
            bool selfMatch = (searchText ?? "").IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;

            bool any = false;
            for (int i = node.Nodes.Count - 1; i >= 0; i--)
            {
                var child = node.Nodes[i];
                if (FilterNode(child, query)) any = true;
                else node.Nodes.Remove(child);
            }
            if (any) node.Expand();
            return selfMatch || any;
        }

        private TreeNode ActiveNode
        {
            get
            {
                // активное дерево важнее: клик по пустому месту не должен
                // подхватывать выделение из соседнего списка
                if (activeTree != null) return activeTree.SelectedNode;
                if (treeSnapshots != null && treeSnapshots.SelectedNode != null) return treeSnapshots.SelectedNode;
                return treeBuiltin.SelectedNode;
            }
        }

        private void ToggleTreeCheck(TreeNode node)
        {
            if (updatingTree || loading) return;

            var before = CloneAllGroups();
            bool state = !node.Checked;
            updatingTree = true;
            try
            {
                SetNodeCheck(node, state);

                var group = node.Tag as SiteGroup;
                if (group != null)
                {
                    group.Enabled = state;
                    SetNodeChecked(node, state);
                    RecomputeAncestorsAfterToggle(node, state);
                }
                else
                {
                    var item = node.Tag as SiteItem;
                    if (item == null) return;
                    item.Enabled = state;

                    var parent = node.Parent;
                    if (parent != null)
                    {
                        RecomputeAncestorsAfterToggle(node, state);
                    }
                }
            }
            finally { updatingTree = false; }

            if (state)
            {
                EnableAncestors(node);
                RecomputeAncestorsAfterToggle(node, true);
                MarkDnsDueForNode(node);
            }
            else DropCacheForNode(node);

            if (before != null) PushUndoSnapshot(before);
            UpdateMasterCheck();
            bool snapshotArea = node.TreeView == treeSnapshots;
            QueueListSave(!snapshotArea, snapshotArea);
            manager.Cfg.Save(false);
            ApplyNow(silent: true);
            ApplyHealth();
        }

        // Раньше при снятии галки с вложенной папки её родитель оставался
        // включённым, а при включении адреса предки отмечались целиком.
        // Пересчитываем Enabled/Checked снизу вверх по всей цепочке.
        private void RecomputeAncestorsAfterToggle(TreeNode node, bool enabling)
        {
            var current = node.Parent;
            while (current != null)
            {
                var group = current.Tag as SiteGroup;
                if (group == null) break;
                bool anyOn = false, allOn = true;
                foreach (TreeNode child in current.Nodes)
                {
                    // У частично включённой папки Checked=false, но Enabled=true:
                    // для родителя она всё ещё активна и не должна его выключать.
                    var childGroup = child.Tag as SiteGroup;
                    bool childActive = childGroup != null ? childGroup.Enabled : child.Checked;
                    if (childActive) anyOn = true;
                    if (!child.Checked) allOn = false;
                }
                if (enabling) anyOn = true;
                group.Enabled = anyOn;
                SetNodeCheck(current, allOn && current.Nodes.Count > 0 && anyOn);
                current = current.Parent;
            }
        }

        // при выключении папки/адреса сразу чистим их DNS-кэш,
        // чтобы старые IP не оставались в правилах до следующего резолва
        private void DropCacheForNode(TreeNode node)
        {
            if (node == null) return;
            var values = new List<string>();
            CollectNodeValues(node, values);
            if (values.Count > 0) manager.DropDnsCache(values);
        }

        private void MarkDnsDueForNode(TreeNode node)
        {
            if (node == null) return;
            var values = new List<string>();
            CollectNodeValues(node, values);
            if (values.Count > 0) manager.MarkDnsDue(values);
        }

        private static void CollectNodeValues(TreeNode node, List<string> values)
        {
            var group = node.Tag as SiteGroup;
            if (group != null)
            {
                foreach (var item in group.Items) values.Add(item.Value);
                foreach (TreeNode child in node.Nodes) CollectNodeValues(child, values);
                return;
            }
            var one = node.Tag as SiteItem;
            if (one != null) values.Add(one.Value);
        }

        // включили вложенное — включаем и родителей, иначе правило не сработает
        private void EnableAncestors(TreeNode node)
        {
            var parent = node.Parent;
            while (parent != null)
            {
                var group = parent.Tag as SiteGroup;
                if (group != null && !group.Enabled)
                {
                    group.Enabled = true;
                    updatingTree = true;
                    try { SetNodeCheck(parent, true); }
                    finally { updatingTree = false; }
                }
                parent = parent.Parent;
            }
        }

        // включает/выключает узел со всеми вложенными группами и адресами
        private void SetNodeChecked(TreeNode node, bool state)
        {
            var group = node.Tag as SiteGroup;
            if (group != null) group.Enabled = state;
            else
            {
                var item = node.Tag as SiteItem;
                if (item != null) item.Enabled = state;
            }

            foreach (TreeNode child in node.Nodes)
            {
                SetNodeCheck(child, state);
                var childGroup = child.Tag as SiteGroup;
                if (childGroup != null) childGroup.Enabled = state;
                var childItem = child.Tag as SiteItem;
                if (childItem != null && state) childItem.Enabled = true;
                SetNodeChecked(child, state);
            }
        }

        private void Tree_MouseUp(object sender, MouseEventArgs e)
        {
            var tv = (TreeView)sender;
            var node = tv.GetNodeAt(e.Location);
            if (e.Button == MouseButtons.Left)
            {
                // Простой левый клик по пустому месту списка снимает
                // выделение. Раньше это умел только правый клик по пустому
                // месту (он сразу выставлял SelectedNode = null и показывал меню).
                if (node == null)
                {
                    activeTree = tv;
                    tv.SelectedNode = null;
                }
                return;
            }
            if (e.Button != MouseButtons.Right) return;
            activeTree = tv;
            // клик по пустому месту внизу списка = действие на верхнем уровне
            contextTopLevel = node == null;
            tv.SelectedNode = node;
            ShowTreeMenu(tv, e.Location);
        }

        private void ShowTreeMenu(TreeView tv, Point location)
        {
            var menu = new ContextMenuStrip();
            bool builtinArea = tv == treeBuiltin;
            bool snapshotArea = tv == treeSnapshots;
            bool topLevel = contextTopLevel;

            // все три области редактируются по одной логике
            menu.Items.Add(Loc.T("Создать папку", "Create folder"), null, (s, e) => CreateFolder(builtinArea, topLevel, snapshotArea));
            menu.Items.Add(Loc.T("Добавить адрес", "Add address"), null, (s, e) => AddAddressDialog(builtinArea, topLevel, snapshotArea));

            var node = tv.SelectedNode;
            if (node != null)
            {
                menu.Items.Add(new ToolStripSeparator());

                var rename = new ToolStripMenuItem(Loc.T("Переименовать", "Rename"));
                rename.Click += (s, e) => RenameSelected();
                menu.Items.Add(rename);

                var delete = new ToolStripMenuItem(Loc.T("Удалить", "Delete"));
                delete.Click += (s, e) => DeleteSelected();
                menu.Items.Add(delete);
            }

            ApplyDarkMenu(menu);
            menu.Show(tv, location);
        }

        private void Tree_ItemDrag(object sender, ItemDragEventArgs e)
        {
            var node = e.Item as TreeNode;
            if (node == null || e.Button != MouseButtons.Left) return;
            try { ((Control)sender).DoDragDrop(node, DragDropEffects.Move); }
            finally { ClearDropLines(); }
        }

        private void Tree_DragEnter(object sender, DragEventArgs e)
        {
            e.Effect = e.Data.GetDataPresent(typeof(TreeNode)) ? DragDropEffects.Move : DragDropEffects.None;
        }

        private void Tree_DragLeave(object sender, EventArgs e)
        {
            var tv = sender as DropHintTreeView;
            if (tv != null) tv.ClearDropLine();
        }

        private void Tree_DragOver(object sender, DragEventArgs e)
        {
            var tv = (DropHintTreeView)sender;
            var dragged = e.Data.GetData(typeof(TreeNode)) as TreeNode;
            if (dragged == null)
            {
                tv.ClearDropLine();
                e.Effect = DragDropEffects.None;
                return;
            }
            var point = tv.PointToClient(new Point(e.X, e.Y));
            var plan = BuildDropPlan(tv, dragged, point);
            if (plan == null)
            {
                tv.ClearDropLine();
                e.Effect = DragDropEffects.None;
                return;
            }
            int y = plan.LineY - 1;
            if (y < 0) y = 0;
            if (y > tv.ClientSize.Height - 2) y = Math.Max(0, tv.ClientSize.Height - 2);
            int x = 8 + Math.Max(0, plan.LineIndent) * tv.Indent;
            if (x > tv.ClientSize.Width - 30) x = Math.Max(8, tv.ClientSize.Width - 30);
            int w = Math.Max(16, tv.ClientSize.Width - x - 8);
            var highlight = plan.InsideFolder
                ? new Rectangle(4, plan.HighlightTop,
                    Math.Max(16, tv.ClientSize.Width - 8),
                    Math.Max(1, plan.HighlightBottom - plan.HighlightTop))
                : Rectangle.Empty;
            tv.SetDropHint(new Rectangle(x, y, w, 2), highlight);
            e.Effect = DragDropEffects.Move;
        }

        private void Tree_DragDrop(object sender, DragEventArgs e)
        {
            var tv = (TreeView)sender;
            var dragged = e.Data.GetData(typeof(TreeNode)) as TreeNode;
            ClearDropLines();
            if (dragged == null) return;
            var point = tv.PointToClient(new Point(e.X, e.Y));
            var plan = BuildDropPlan(tv, dragged, point);
            if (plan == null) return;
            ApplyDropPlan(tv, dragged, plan);
        }

        private void ClearDropLines()
        {
            var builtin = treeBuiltin as DropHintTreeView;
            if (builtin != null) builtin.ClearDropLine();
            var snapshots = treeSnapshots as DropHintTreeView;
            if (snapshots != null) snapshots.ClearDropLine();
        }

        private sealed class DropPlan
        {
            public SiteGroup ParentGroup;
            public bool TopLevelGroups;
            public int Index;
            public int LineY;
            public int LineIndent;
            public bool InsideFolder;
            public int HighlightTop;
            public int HighlightBottom;
        }

        // Куда встанет узел при отпускании в данной точке:
        // верхняя четверть строки — перед целью, нижняя — после, середина
        // папки — в конец её содержимого. Для адресов середина делится пополам.
        private DropPlan BuildDropPlan(TreeView tv, TreeNode dragged, Point point)
        {
            var draggedGroup = dragged.Tag as SiteGroup;
            var draggedItem = dragged.Tag as SiteItem;
            if (draggedGroup == null && draggedItem == null) return null;
            if (dragged.TreeView == null) return null;
            var target = DropNodeAt(tv, point);
            if (target == dragged) return null;

            var plan = new DropPlan();
            if (target == null)
            {
                plan.LineY = DropBottomY(tv);
                plan.LineIndent = 0;
                if (draggedGroup != null)
                {
                    plan.TopLevelGroups = true;
                    int count = 0;
                    foreach (var group in manager.Cfg.Groups)
                        if (!ReferenceEquals(group, draggedGroup)) count++;
                    plan.Index = count;
                }
                else
                {
                    var root = RootGroupForTree(tv);
                    if (root == null) return null;
                    plan.ParentGroup = root;
                    plan.Index = EntriesWithout(root, draggedItem, draggedGroup).Count;
                    plan.LineIndent = 1;
                }
                return plan;
            }

            var targetGroup = target.Tag as SiteGroup;
            var targetItem = target.Tag as SiteItem;
            if (targetGroup == null && targetItem == null) return null;

            if (draggedGroup != null)
            {
                SiteGroup owner = targetGroup != null
                    ? targetGroup
                    : (target.Parent != null ? target.Parent.Tag as SiteGroup : null);
                if (owner != null && (ReferenceEquals(owner, draggedGroup) || IsGroupInside(owner, draggedGroup)))
                    return null;
            }

            bool inside;
            bool after;
            if (targetGroup != null)
            {
                double rel = target.Bounds.Height > 0
                    ? (point.Y - target.Bounds.Top) / (double)target.Bounds.Height
                    : 0.5;
                inside = rel > 0.25 && rel < 0.75;
                after = rel >= 0.75;
            }
            else
            {
                inside = false;
                after = point.Y > target.Bounds.Top + target.Bounds.Height / 2;
            }

            if (inside)
            {
                if (draggedGroup != null && (ReferenceEquals(targetGroup, draggedGroup) ||
                    IsGroupInside(targetGroup, draggedGroup))) return null;
                plan.ParentGroup = targetGroup;
                plan.Index = EntriesWithout(targetGroup, draggedItem, draggedGroup).Count;
                plan.InsideFolder = true;
                int bottom = target.IsExpanded ? SubtreeBottom(target) : target.Bounds.Bottom;
                plan.HighlightTop = target.Bounds.Top;
                plan.HighlightBottom = bottom;
                plan.LineY = bottom;
                plan.LineIndent = target.Level + 1;
                return plan;
            }

            if (targetGroup != null)
            {
                if (manager.Cfg.Groups.Contains(targetGroup))
                {
                    // Адрес не может лежать «рядом» с папкой верхнего уровня:
                    // он всегда внутри какой-то папки. Для адреса бросок на
                    // верхнюю/нижнюю кромку такой папки не принимаем; внутрь —
                    // средняя зона строки папки.
                    if (draggedGroup == null) return null;
                    plan.TopLevelGroups = true;
                    int targetIndex = -1, count = 0;
                    foreach (var group in manager.Cfg.Groups)
                    {
                        if (ReferenceEquals(group, draggedGroup)) continue;
                        if (ReferenceEquals(group, targetGroup)) targetIndex = count;
                        count++;
                    }
                    if (targetIndex < 0) return null;
                    plan.Index = targetIndex + (after ? 1 : 0);
                }
                else
                {
                    var parent = FindGroupParentGroup(manager.Cfg.Groups, targetGroup);
                    if (parent == null) return null;
                    plan.ParentGroup = parent;
                    var entries = EntriesWithout(parent, draggedItem, draggedGroup);
                    int targetIndex = entries.IndexOf(targetGroup);
                    if (targetIndex < 0) return null;
                    plan.Index = targetIndex + (after ? 1 : 0);
                }
            }
            else
            {
                var parent = target.Parent != null ? target.Parent.Tag as SiteGroup : null;
                if (parent == null) parent = RootGroupForTree(tv);
                if (parent == null) return null;
                plan.ParentGroup = parent;
                var entries = EntriesWithout(parent, draggedItem, draggedGroup);
                int targetIndex = entries.IndexOf(targetItem);
                if (targetIndex < 0) return null;
                plan.Index = targetIndex + (after ? 1 : 0);
            }

            if (plan.ParentGroup != null && draggedGroup != null &&
                (ReferenceEquals(plan.ParentGroup, draggedGroup) || IsGroupInside(plan.ParentGroup, draggedGroup)))
                return null;

            plan.LineY = after ? target.Bounds.Bottom : target.Bounds.Top;
            plan.LineIndent = target.Level;
            return plan;
        }

        private static List<object> EntriesWithout(SiteGroup group, SiteItem draggedItem, SiteGroup draggedGroup)
        {
            var entries = group.OrderedEntries();
            if (draggedItem != null) entries.Remove(draggedItem);
            if (draggedGroup != null) entries.Remove(draggedGroup);
            return entries;
        }

        private static SiteGroup FindGroupParentGroup(List<SiteGroup> groups, SiteGroup target)
        {
            foreach (var group in groups)
            {
                if (group.Children.Contains(target)) return group;
                var found = FindGroupParentGroup(group.Children, target);
                if (found != null) return found;
            }
            return null;
        }

        private static TreeNode DropNodeAt(TreeView tv, Point point)
        {
            var node = tv.GetNodeAt(point);
            if (node != null) return node;
            TreeNode found = null;
            FindDropNodeAt(tv.Nodes, point.Y, ref found);
            return found;
        }

        private static void FindDropNodeAt(TreeNodeCollection nodes, int y, ref TreeNode found)
        {
            foreach (TreeNode node in nodes)
            {
                if (!node.IsVisible) continue;
                if (node.Bounds.Top <= y && y < node.Bounds.Bottom) found = node;
                if (node.IsExpanded) FindDropNodeAt(node.Nodes, y, ref found);
            }
        }

        private static int SubtreeBottom(TreeNode node)
        {
            var last = node;
            while (last.IsExpanded && last.Nodes.Count > 0)
                last = last.Nodes[last.Nodes.Count - 1];
            return last.Bounds.Bottom;
        }

        private static int DropBottomY(TreeView tv)
        {
            if (tv.Nodes.Count == 0) return Math.Max(2, tv.ClientSize.Height - 4);
            return SubtreeBottom(tv.Nodes[tv.Nodes.Count - 1]);
        }

        private static void NormalizeGroupOrder(SiteGroup group)
        {
            if (group == null) return;
            group.SetOrderedEntries(group.OrderedEntries());
        }

        private void ApplyDropPlan(TreeView tv, TreeNode dragged, DropPlan plan)
        {
            var sourceTree = dragged.TreeView;
            if (sourceTree == null) return;
            var before = CloneAllGroups();
            var draggedGroup = dragged.Tag as SiteGroup;
            var draggedItem = dragged.Tag as SiteItem;
            if (draggedGroup == null && draggedItem == null) return;

            if (draggedGroup != null)
            {
                var oldParent = FindGroupParentGroup(manager.Cfg.Groups, draggedGroup);
                if (plan.TopLevelGroups)
                {
                    RemoveGroupFromTree(manager.Cfg.Groups, draggedGroup);
                    SetGroupArea(draggedGroup, tv == treeBuiltin, tv == treeSnapshots);
                    int index = Math.Max(0, Math.Min(plan.Index, manager.Cfg.Groups.Count));
                    manager.Cfg.Groups.Insert(index, draggedGroup);
                    if (oldParent != null) NormalizeGroupOrder(oldParent);
                }
                else
                {
                    if (plan.ParentGroup == null ||
                        ReferenceEquals(plan.ParentGroup, draggedGroup) ||
                        IsGroupInside(plan.ParentGroup, draggedGroup)) return;
                    RemoveGroupFromTree(manager.Cfg.Groups, draggedGroup);
                    SetGroupArea(draggedGroup, tv == treeBuiltin, tv == treeSnapshots);
                    var entries = plan.ParentGroup.OrderedEntries();
                    entries.Insert(Math.Max(0, Math.Min(plan.Index, entries.Count)), draggedGroup);
                    plan.ParentGroup.SetOrderedEntries(entries);
                    if (oldParent != null && !ReferenceEquals(oldParent, plan.ParentGroup))
                        NormalizeGroupOrder(oldParent);
                }
            }
            else
            {
                SiteGroup oldGroup;
                if (dragged.Parent != null) oldGroup = dragged.Parent.Tag as SiteGroup;
                else oldGroup = RootGroupForTree(sourceTree);
                if (oldGroup == null) return;
                var destination = plan.ParentGroup;
                if (destination == null) return;
                oldGroup.Items.Remove(draggedItem);
                var entries = destination.OrderedEntries();
                entries.Insert(Math.Max(0, Math.Min(plan.Index, entries.Count)), draggedItem);
                destination.SetOrderedEntries(entries);
                if (!ReferenceEquals(oldGroup, destination)) NormalizeGroupOrder(oldGroup);
            }

            if (before != null) PushUndoSnapshot(before);
            var movedValues = new List<string>();
            CollectNodeValues(dragged, movedValues);
            // Перетаскивание не должно раскрывать перемещённую папку или
            // папку-получателя. Снимаем выделение перед пересборкой дерева,
            // чтобы RestoreSelection не вызвал ExpandToNode/EnsureVisible.
            if (treeBuiltin != null) treeBuiltin.SelectedNode = null;
            if (treeSnapshots != null) treeSnapshots.SelectedNode = null;
            RefreshTree();
            var movedNode = FindNodeByTag(tv.Nodes, dragged.Tag);
            if (movedNode != null && movedNode.IsVisible)
            {
                tv.SelectedNode = movedNode;
                activeTree = tv;
                try { movedNode.EnsureVisible(); } catch { }
            }
            else if (plan.ParentGroup != null)
            {
                var parentNode = FindNodeByTag(tv.Nodes, plan.ParentGroup);
                if (parentNode != null)
                {
                    tv.SelectedNode = parentNode;
                    activeTree = tv;
                }
            }
            else activeTree = tv;
            if (movedValues.Count > 0) manager.MarkDnsDue(movedValues);
            SaveAfterAreaMove(sourceTree, tv);
            ApplyNow(silent: true);
        }

        // переносим узел в дереве без полного перестроения (это и было причиной тормозов)
        private void MoveNodeInTree(TreeNode dragged, TreeView destTree, TreeNode newParent, int index)
        {
            try
            {
                if (dragged.TreeView != null) dragged.Remove();
                var collection = newParent != null ? newParent.Nodes : destTree.Nodes;
                if (index < 0) index = 0;
                if (index > collection.Count) index = collection.Count;
                collection.Insert(index, dragged);
                if (newParent != null) newParent.Expand();
                var parentGroup = newParent != null ? newParent.Tag as SiteGroup : null;
                UpdateNodeCheckRecursive(dragged, parentGroup == null || parentGroup.Enabled);
                LayoutLists();
                UpdateMasterCheck();
                ApplySearchFilterOnly();
            }
            catch { }
        }

        private void UpdateNodeCheckRecursive(TreeNode node, bool parentEnabled)
        {
            var group = node.Tag as SiteGroup;
            if (group != null)
            {
                bool effective = parentEnabled && group.Enabled;
                SetNodeCheck(node, effective);
                foreach (TreeNode child in node.Nodes) UpdateNodeCheckRecursive(child, effective);
                return;
            }
            var item = node.Tag as SiteItem;
            if (item != null) SetNodeCheck(node, parentEnabled && item.Enabled);
        }

        // после переноса между областями пишем в фоне только изменившиеся списки
        private void SaveAfterAreaMove(TreeView source, TreeView destination)
        {
            bool standard = source == treeBuiltin || destination == treeBuiltin;
            bool snapshot = source == treeSnapshots || destination == treeSnapshots;
            QueueListSave(standard, snapshot);
        }

        private static bool RemoveGroupFromTree(List<SiteGroup> groups, SiteGroup target)
        {
            if (groups.Remove(target)) return true;
            foreach (var group in groups)
                if (RemoveGroupFromTree(group.Children, target)) return true;
            return false;
        }

        private static bool IsGroupInside(SiteGroup node, SiteGroup ancestor)
        {
            if (node == null || ancestor == null) return false;
            if (node == ancestor) return true;
            foreach (var child in ancestor.Children)
                if (IsGroupInside(node, child)) return true;
            return false;
        }

        private static List<SiteGroup> FindGroupParentList(List<SiteGroup> groups, SiteGroup target)
        {
            if (groups.Contains(target)) return groups;
            foreach (var group in groups)
            {
                var found = FindGroupParentList(group.Children, target);
                if (found != null) return found;
            }
            return null;
        }

        private List<string> GroupPathOf(SiteGroup target)
        {
            var path = new List<string>();
            if (target != null) FindGroupPath(manager.Cfg.Groups, target, path);
            return path;
        }

        private static bool FindGroupPath(List<SiteGroup> groups, SiteGroup target, List<string> path)
        {
            foreach (var group in groups)
            {
                path.Add(group.Title);
                if (group == target) return true;
                if (FindGroupPath(group.Children, target, path)) return true;
                path.RemoveAt(path.Count - 1);
            }
            return false;
        }

        private static void ExpandGroupPath(TreeView tv, List<string> path)
        {
            if (tv == null || path == null || path.Count == 0) return;
            TreeNodeCollection nodes = tv.Nodes;
            TreeNode current = null;
            foreach (var title in path)
            {
                current = null;
                foreach (TreeNode node in nodes)
                {
                    if (string.Equals(node.Text, title, StringComparison.OrdinalIgnoreCase))
                    {
                        current = node;
                        break;
                    }
                }
                if (current == null) return;
                current.Expand();
                nodes = current.Nodes;
            }
            if (current != null) current.EnsureVisible();
        }

        private SiteGroup SelectedGroup()
        {
            var node = ActiveNode;
            if (node == null) return null;
            var group = node.Tag as SiteGroup;
            if (group != null) return group;
            if (node.Parent != null) return node.Parent.Tag as SiteGroup;
            return null;
        }

        private bool ContainsEntry(string entry)
        {
            foreach (var g in manager.Cfg.Groups)
                if (GroupHasEntry(g, entry)) return true;
            return false;
        }

        private static bool GroupHasEntry(SiteGroup group, string entry)
        {
            foreach (var i in group.Items)
                if (string.Equals(i.Value, entry, StringComparison.OrdinalIgnoreCase)) return true;
            foreach (var child in group.Children)
                if (GroupHasEntry(child, entry)) return true;
            return false;
        }

        // узел принадлежит стандартному набору (сам набор или адрес внутри него)
        private bool IsBuiltinNode(TreeNode node)
        {
            if (node == null) return false;
            var group = node.Tag as SiteGroup;
            if (group != null) return group.Builtin;
            if (node.Parent != null)
            {
                var parentGroup = node.Parent.Tag as SiteGroup;
                return parentGroup != null && parentGroup.Builtin;
            }
            return false;
        }

        private SiteGroup StandardRootGroup()
        {
            var group = manager.Cfg.Groups.Find(g => g.Builtin && !g.Snapshot &&
                string.Equals(g.Title, Config.StandardRootTitle, StringComparison.OrdinalIgnoreCase));
            if (group == null)
            {
                group = new SiteGroup(Config.StandardRootTitle) { Builtin = true };
                manager.Cfg.Groups.Add(group);
            }
            return group;
        }

        private SiteGroup ChromeGroup()
        {
            var group = manager.Cfg.Groups.Find(g => g.Builtin && !g.Snapshot &&
                string.Equals(g.Title, "Chrome", StringComparison.OrdinalIgnoreCase));
            if (group == null)
            {
                group = new SiteGroup("Chrome") { Builtin = true };
                manager.Cfg.Groups.Add(group);
            }
            return group;
        }

        private SiteGroup SnapshotRootGroup()
        {
            var group = manager.Cfg.Groups.Find(g => g.Snapshot &&
                string.Equals(g.Title, Config.StandardRootTitle, StringComparison.OrdinalIgnoreCase));
            if (group == null)
            {
                group = new SiteGroup(Config.StandardRootTitle) { Snapshot = true };
                manager.Cfg.Groups.Add(group);
            }
            return group;
        }

        private SiteGroup RootGroupForTree(TreeView tv)
        {
            if (tv == treeSnapshots) return SnapshotRootGroup();
            return StandardRootGroup();
        }

        private static void SetGroupArea(SiteGroup group, bool builtin, bool snapshot)
        {
            if (group == null) return;
            group.Snapshot = snapshot;
            group.Builtin = builtin && !snapshot;
            foreach (var child in group.Children) SetGroupArea(child, builtin, snapshot);
        }

        private void AddEntries(string text, bool builtinArea, bool topLevel = false, bool snapshotArea = false)
        {
            SiteGroup target;
            if (topLevel)
            {
                target = RootGroupForTree(activeTree ?? treeBuiltin);
            }
            else
            {
                target = SelectedGroup();
                if (target == null) target = RootGroupForTree(activeTree ?? treeBuiltin);
            }

            var newEntries = new List<string>();
            int bad = 0;
            foreach (var token in Config.SplitEntries(text ?? ""))
            {
                string entry = Config.NormalizeEntry(token);
                if (entry == null) { bad++; continue; }
                if (ContainsEntry(entry)) continue;
                if (newEntries.Any(e => string.Equals(e, entry, StringComparison.OrdinalIgnoreCase))) continue;
                newEntries.Add(entry);
            }

            if (newEntries.Count == 0 && bad > 0)
            {
                MessageBox.Show(this, Loc.T("Не понял адрес. Примеры: dtf.ru, https://dtf.ru/, 87.240.128.0/18",
                        "Could not parse the address. Examples: dtf.ru, https://dtf.ru/, 87.240.128.0/18"),
                    "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (newEntries.Count == 0) return;

            var before = CloneAllGroups();
            foreach (string entry in newEntries) target.AppendItem(new SiteItem(entry));
            if (before != null) PushUndoSnapshot(before);
            // Только новые/просроченные записи: не сбрасываем расписание всего списка.
            manager.MarkDnsDue(newEntries);
            bool saveSnapshot = target.Snapshot || snapshotArea;
            QueueListSave(!saveSnapshot, saveSnapshot);
            manager.Cfg.Save(false);
            RefreshTree();
            ApplyNow(silent: true);
        }

        // ---------------------------------------------------------- Chrome extension

        private void StartExtensionApi()
        {
            if (extensionApi != null) return;
            try { extensionApi = new ExtensionApi(this); }
            catch (Exception ex) { Log.Write("не удалось запустить API для расширения Chrome: " + ex.Message); }
        }

        private void ToggleTracking()
        {
            if (tracker == null)
            {
                if (manager.Cfg.SnapshotAppsMode && manager.Cfg.SnapshotApps.Count == 0)
                {
                    OnLogLine(Loc.T("Snapshot Rec: приложения не выбраны — запись не начата. Правый клик — настройки.",
                        "Snapshot Rec: no applications selected — recording not started. Right-click — settings."));
                    return;
                }
                try
                {
                    bool appMode = manager.Cfg.SnapshotAppsMode;
                    var apps = appMode ? manager.Cfg.SnapshotApps.ToList() : null;
                    var started = new NetworkTracker(apps, manager.Cfg.SnapshotEtw);
                    started.Start();
                    tracker = started;
                    if (trackUiTimer != null) trackUiTimer.Start();
                    UpdateTrackButton();
                    string what = started.IsApplicationMode
                        ? Loc.F("приложения: {0}", "applications: {0}", string.Join(", ", started.TargetApps.ToArray()))
                        : Loc.T("все процессы", "all processes");
                    OnLogLine(Loc.F("Начата запись Snapshot ({0}, лимит {1} с).",
                        "Snapshot recording started ({0}, limit {1} s).", what, SnapshotLimitSeconds));
                    if (manager.Cfg.SnapshotEtw)
                    {
                        if (started.EtwActive)
                            OnLogLine(Loc.T("ETW: UDP/QUIC, короткие TCP и DNS-ответы включены.",
                                "ETW: UDP/QUIC, short TCP and DNS answers enabled."));
                        else
                            OnLogLine(Loc.T("ETW недоступен — запись идёт только по TCP: ",
                                "ETW unavailable — TCP-only recording: ") + (started.EtwError ?? ""));
                    }
                }
                catch (Exception ex)
                {
                    tracker = null;
                    Log.Write("не удалось начать отслеживание: " + ex.Message);
                    OnLogLine(Loc.T("Не удалось начать отслеживание: ", "Could not start tracking: ") + ex.Message);
                }
            }
            else
            {
                StopTrackingAndSave(false);
            }
        }

        private void StopTrackingAndSave(bool autoLimit)
        {
            var stopped = tracker;
            if (stopped == null) return;
            tracker = null;
            if (trackUiTimer != null) trackUiTimer.Stop();
            UpdateTrackButton(); // кнопка сразу возвращается в обычный вид
            int limit = SnapshotLimitSeconds;
            // финальный сбор DNS-кэша нужен только для совсем короткой записи:
            // он запускает ipconfig — для длинной записи не повторяем
            bool captureDns = stopped.ElapsedSeconds < 6;
            var total = Stopwatch.StartNew();
            if (Interlocked.Increment(ref pendingSnapshotSaves) == 1) snapshotSaveIdle.Reset();

            ThreadPool.QueueUserWorkItem(state =>
            {
                long stopMs = -1;
                try
                {
                    var sw = Stopwatch.StartNew();
                    stopped.Stop(captureDns);
                    sw.Stop();
                    stopMs = sw.ElapsedMilliseconds;
                }
                catch { }
                try { stopped.Dispose(); } catch { }
                bool posted = BeginInvokeSafe(() =>
                {
                    try
                    {
                        var save = Stopwatch.StartNew();
                        var added = SaveTrackedSnapshot(stopped);
                        if (added != null) AddSnapshotTreeNode(added);
                        save.Stop();
                        Log.Write("Snapshot: остановка " + stopMs + " мс, сохранение " +
                                  save.ElapsedMilliseconds + " мс, всего " + total.ElapsedMilliseconds + " мс");
                        if (autoLimit && added != null)
                            OnLogLine(Loc.F("Snapshot Rec: авто-остановка (лимит {0} с) — Snapshot сохранён.",
                                "Snapshot Rec: auto-stop ({0} s limit) — Snapshot saved.", limit));
                    }
                    catch (Exception ex) { Log.Write("Snapshot: ошибка сохранения: " + ex.Message); }
                    finally
                    {
                        if (Interlocked.Decrement(ref pendingSnapshotSaves) == 0) snapshotSaveIdle.Set();
                    }
                });
                if (!posted && Interlocked.Decrement(ref pendingSnapshotSaves) == 0) snapshotSaveIdle.Set();
            });
        }

        private sealed class SnapshotAppChoice
        {
            public string Name;
            public int Count;
            public bool Missing;

            public override string ToString()
            {
                if (Missing) return Name + "  (" + Loc.T("не запущено", "not running") + ")";
                return Count > 1 ? Name + "  (" + Count + ")" : Name;
            }
        }

        // правый клик по «Snapshot Rec»: отдельное окно со всеми настройками записи
        private void ShowSnapshotSettings()
        {
            bool recording = tracker != null;
            var selectedApps = new List<string>(manager.Cfg.SnapshotApps);
            using (var form = new Form())
            {
                form.Text = Loc.T("Настройки Snapshot Rec", "Snapshot Rec settings");
                form.FormBorderStyle = FormBorderStyle.FixedDialog;
                form.StartPosition = FormStartPosition.CenterParent;
                form.AutoScaleMode = AutoScaleMode.Dpi;
                form.AutoScaleDimensions = new SizeF(96f, 96f);
                form.AutoSize = true;
                form.AutoSizeMode = AutoSizeMode.GrowAndShrink;
                form.MinimumSize = new Size(560, 360);
                form.MinimizeBox = false;
                form.MaximizeBox = false;
                form.ShowInTaskbar = false;
                form.BackColor = CardColor;
                form.ForeColor = TextColor;
                form.Font = new Font("Segoe UI", 9.5f);

                var root = new TableLayoutPanel
                {
                    Dock = DockStyle.Fill,
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    ColumnCount = 2,
                    RowCount = 6,
                    BackColor = CardColor,
                    Padding = new Padding(20, 16, 20, 16),
                    Margin = new Padding(0)
                };
                root.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
                root.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
                for (int i = 0; i < 6; i++) root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

                var lblTrack = new Label
                {
                    Text = Loc.T("Отслеживать:", "Track:"),
                    AutoSize = true,
                    ForeColor = TextColor,
                    BackColor = CardColor,
                    Margin = new Padding(0, 7, 16, 0)
                };
                var cmbScope = new ComboBox
                {
                    Name = "cmbSnapshotScope",
                    Width = 300,
                    DropDownStyle = ComboBoxStyle.DropDownList,
                    FlatStyle = FlatStyle.Standard,
                    BackColor = ControlBack,
                    ForeColor = TextColor,
                    Font = new Font("Segoe UI", 9.5f),
                    DrawMode = DrawMode.OwnerDrawFixed,
                    ItemHeight = 24,
                    IntegralHeight = false,
                    Margin = new Padding(0, 4, 0, 0)
                };
                cmbScope.DrawItem += (s, e) =>
                {
                    if (e.Index < 0) return;
                    bool selected = (e.State & DrawItemState.Selected) != 0;
                    using (var back = new SolidBrush(selected ? Color.FromArgb(66, 72, 85) : ControlBack))
                        e.Graphics.FillRectangle(back, e.Bounds);
                    TextRenderer.DrawText(e.Graphics, Convert.ToString(cmbScope.Items[e.Index]), cmbScope.Font,
                        e.Bounds, selected ? Color.White : TextColor,
                        TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                };
                cmbScope.Items.Add(Loc.T("Всё", "All"));
                cmbScope.Items.Add(Loc.T("Приложения", "Applications"));

                var lblApps = new Label
                {
                    Text = Loc.T("Приложения:", "Applications:"),
                    AutoSize = true,
                    ForeColor = TextColor,
                    BackColor = CardColor,
                    Margin = new Padding(0, 7, 16, 0)
                };
                var lblAppsSummary = new Label
                {
                    Name = "lblSnapshotAppsSummary",
                    AutoSize = true,
                    MaximumSize = new Size(330, 0),
                    ForeColor = MutedColor,
                    BackColor = CardColor,
                    Font = new Font("Segoe UI", 8.5f),
                    Margin = new Padding(0, 8, 10, 0)
                };
                var btnPick = MakeDialogButton(Loc.T("Выбрать…", "Choose…"), "btnSnapshotPickApps", false);
                var appsPanel = new FlowLayoutPanel
                {
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    FlowDirection = FlowDirection.LeftToRight,
                    WrapContents = false,
                    BackColor = CardColor,
                    Margin = new Padding(0, 2, 0, 0)
                };
                appsPanel.Controls.Add(lblAppsSummary);
                appsPanel.Controls.Add(btnPick);

                var chkFull = new CheckBox
                {
                    Name = "chkSnapshotFull",
                    Text = Loc.T("Полное отслеживание UDP/QUIC · DNS · короткие TCP",
                        "Full capture: UDP/QUIC · DNS · short TCP"),
                    AutoSize = true,
                    MaximumSize = new Size(580, 0),
                    BackColor = CardColor,
                    ForeColor = TextColor,
                    Checked = manager.Cfg.SnapshotEtw,
                    Enabled = !recording,
                    Margin = new Padding(0, 14, 0, 0)
                };
                var lblLimit = new Label
                {
                    Text = Loc.T("Остановка через:", "Auto-stop after:"),
                    AutoSize = true,
                    ForeColor = TextColor,
                    BackColor = CardColor,
                    Margin = new Padding(0, 7, 16, 0)
                };
                var txtLimit = new TextBox
                {
                    Name = "txtSnapshotLimit",
                    Width = 80,
                    MaxLength = 5,
                    Text = Math.Max(5, Math.Min(86400, manager.Cfg.SnapshotLimitSeconds)).ToString(),
                    BackColor = ControlBack,
                    ForeColor = TextColor,
                    BorderStyle = BorderStyle.FixedSingle,
                    Font = new Font("Segoe UI", 9.5f),
                    TextAlign = HorizontalAlignment.Left,
                    Margin = new Padding(0, 2, 0, 0)
                };
                txtLimit.Enter += (s, e) => txtLimit.SelectAll();
                txtLimit.KeyPress += (s, e) =>
                {
                    if (!char.IsControl(e.KeyChar) && !char.IsDigit(e.KeyChar)) e.Handled = true;
                };
                var lblSec = new Label
                {
                    Text = Loc.T("сек", "s"),
                    AutoSize = true,
                    ForeColor = Color.FromArgb(205, 207, 214),
                    BackColor = CardColor,
                    Font = new Font("Segoe UI", 8.5f),
                    Margin = new Padding(8, 7, 0, 0)
                };
                var lblLimitHint = new Label
                {
                    Text = Loc.T("от 5 до 86400", "5 to 86400"),
                    AutoSize = true,
                    ForeColor = MutedColor,
                    BackColor = CardColor,
                    Font = new Font("Segoe UI", 8f),
                    Margin = new Padding(14, 7, 0, 0)
                };
                var limitPanel = new FlowLayoutPanel
                {
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    FlowDirection = FlowDirection.LeftToRight,
                    WrapContents = false,
                    BackColor = CardColor,
                    Margin = new Padding(0, 2, 0, 0)
                };
                limitPanel.Controls.Add(txtLimit);
                limitPanel.Controls.Add(lblSec);
                limitPanel.Controls.Add(lblLimitHint);

                var lblNote = new Label
                {
                    Name = "lblSnapshotSettingsNote",
                    AutoSize = true,
                    MaximumSize = new Size(580, 0),
                    ForeColor = recording ? Color.FromArgb(235, 190, 120) : MutedColor,
                    BackColor = CardColor,
                    Font = new Font("Segoe UI", 8.5f),
                    Margin = new Padding(0, 14, 0, 0),
                    Text = recording
                        ? Loc.T("Идёт запись Snapshot. Режим и полное отслеживание можно изменить после её остановки; авто-остановку — сейчас.",
                            "Snapshot recording is active. Tracking mode and full capture can be changed after stopping; auto-stop can be changed now.")
                        : Loc.T("Настройки сохраняются для следующих запусков; левая кнопка мыши запускает и останавливает запись.",
                            "Settings are saved for future recordings; the left mouse button starts and stops recording.")
                };

                var ok = MakeDialogButton(Loc.T("Сохранить", "Save"), "btnSnapshotSettingsSave", true);
                var cancel = MakeDialogButton(Loc.T("Отмена", "Cancel"), "btnSnapshotSettingsCancel", false);
                cancel.DialogResult = DialogResult.Cancel;
                var reset = MakeDialogButton(Loc.T("Сбросить", "Reset"), "btnSnapshotSettingsReset", false);
                reset.Enabled = !recording;
                var buttons = new FlowLayoutPanel
                {
                    Dock = DockStyle.Fill,
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    FlowDirection = FlowDirection.RightToLeft,
                    WrapContents = false,
                    BackColor = CardColor,
                    Margin = new Padding(0, 10, 0, 0)
                };
                buttons.Controls.Add(cancel);
                buttons.Controls.Add(ok);
                buttons.Controls.Add(reset);

                var tip = new ToolTip
                {
                    AutoPopDelay = 20000,
                    InitialDelay = 250,
                    ReshowDelay = 100,
                    ShowAlways = true
                };
                string fullTip = Loc.T(
                    "Полное отслеживание (ETW) — что даёт:\n" +
                    "• UDP и QUIC: HTTP/3 в браузерах, звонки и видео\n" +
                    "  (Discord, Telegram, Zoom/Meet), игровые серверы, P2P;\n" +
                    "• короткие TCP-соединения, которые закрываются между\n" +
                    "  опросами TCP-таблицы;\n" +
                    "• DNS-ответы процесса в момент запроса.\n\n" +
                    "ETW не заменяет обычную запись, а дополняет её:\n" +
                    "TCP и DNS-кэш продолжают работать.\n" +
                    "ETW-сессия живёт только пока идёт запись и требует прав\n" +
                    "администратора. Если ETW не запустится, запись продолжится\n" +
                    "по TCP, а причина попадёт в журнал.\n\n" +
                    "Это дополнительная нагрузка во время записи\n" +
                    "и больше адресов в Snapshot — в том числе рекламные\n" +
                    "и телеметрические (CDN, трекеры).",
                    "Full capture (ETW) — what it adds:\n" +
                    "• UDP and QUIC: HTTP/3 in browsers, voice/video calls\n" +
                    "  (Discord, Telegram, Zoom/Meet), game servers, P2P;\n" +
                    "• short TCP connections that close between TCP table polls;\n" +
                    "• DNS answers of the process at query time.\n\n" +
                    "ETW adds to the regular capture rather than replacing it:\n" +
                    "TCP and the DNS cache keep working.\n" +
                    "The ETW session exists only while recording and requires\n" +
                    "administrator rights. If ETW fails, recording\n" +
                    "continues over TCP and the reason is written to the journal.\n\n" +
                    "This adds load while recording and more addresses\n" +
                    "to the Snapshot — including advertising and telemetry ones\n" +
                    "(CDNs, trackers).");
                string modeAllTip = Loc.T(
                    "Отслеживать TCP-подключения всех процессов.",
                    "Track TCP connections of all processes.");
                string modeAppsTip = Loc.T(
                    "Отслеживать TCP-подключения у приложений.",
                    "Track TCP connections of applications.");
                string modeEmptyTip = Loc.T(
                    "Приложения не выбраны — запись не идёт.",
                    "No applications selected — recording will not start.");
                tip.SetToolTip(chkFull, fullTip);
                tip.SetToolTip(reset, Loc.T("Сбросить настройки Snapshot Rec: «Всё», без ETW, остановка через 600 секунд.",
                    "Reset Snapshot Rec settings: All, no ETW, auto-stop after 600 seconds."));

                Action updateScopeUi = () =>
                {
                    bool apps = cmbScope.SelectedIndex == 1;
                    lblApps.ForeColor = apps ? TextColor : MutedColor;
                    lblAppsSummary.ForeColor = apps ? TextColor : MutedColor;
                    btnPick.Enabled = apps && !recording;
                    if (!apps)
                        lblAppsSummary.Text = Loc.T("не используются", "not used");
                    else if (selectedApps.Count == 0)
                        lblAppsSummary.Text = Loc.T("не выбраны — запись не идёт", "none — recording will not start");
                    else
                        lblAppsSummary.Text = Loc.F("выбрано ({0}): {1}", "selected ({0}): {1}",
                            selectedApps.Count, string.Join(", ", selectedApps.ToArray()));
                    string modeTip = !apps ? modeAllTip : (selectedApps.Count == 0 ? modeEmptyTip : modeAppsTip);
                    tip.SetToolTip(cmbScope, modeTip);
                    tip.SetToolTip(lblTrack, modeTip);
                };
                cmbScope.SelectedIndex = manager.Cfg.SnapshotAppsMode ? 1 : 0;
                cmbScope.Enabled = !recording;
                cmbScope.SelectedIndexChanged += (s, e) => updateScopeUi();
                btnPick.Click += (s, e) =>
                {
                    var picked = ShowApplicationPicker(form, selectedApps);
                    if (picked == null) return;
                    selectedApps = picked;
                    updateScopeUi();
                };
                reset.Click += (s, e) =>
                {
                    if (recording) return;
                    selectedApps = new List<string>();
                    cmbScope.SelectedIndex = 0;
                    chkFull.Checked = false;
                    txtLimit.Text = "600";
                    updateScopeUi();
                    lblNote.Text = Loc.T("Настройки сброшены к значениям по умолчанию. Нажмите «Сохранить», чтобы применить.",
                        "Settings reset to defaults. Click Save to apply.");
                    lblNote.ForeColor = Color.FromArgb(235, 190, 120);
                };
                updateScopeUi();

                ok.Click += (s, e) =>
                {
                    int seconds;
                    if (!int.TryParse(txtLimit.Text.Trim(), out seconds) || seconds < 5 || seconds > 86400)
                    {
                        MessageBox.Show(form, Loc.T("Нужно целое число от 5 до 86400 секунд.",
                                "Enter a whole number from 5 to 86400 seconds."),
                            "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        txtLimit.Focus();
                        txtLimit.SelectAll();
                        return;
                    }
                    bool apps = cmbScope.SelectedIndex == 1;
                    if (!recording)
                    {
                        manager.Cfg.SnapshotApps = selectedApps.ToList();
                        manager.Cfg.SnapshotMode = apps ? "apps" : "all";
                        manager.Cfg.SnapshotEtw = chkFull.Checked;
                    }
                    manager.Cfg.SnapshotLimitSeconds = seconds;
                    manager.Cfg.Save(false);
                    UpdateTrackButton();
                    form.DialogResult = DialogResult.OK;
                    form.Close();
                };

                root.Controls.Add(lblTrack, 0, 0);
                root.Controls.Add(cmbScope, 1, 0);
                root.Controls.Add(lblApps, 0, 1);
                root.Controls.Add(appsPanel, 1, 1);
                root.Controls.Add(chkFull, 0, 2);
                root.SetColumnSpan(chkFull, 2);
                root.Controls.Add(lblLimit, 0, 3);
                root.Controls.Add(limitPanel, 1, 3);
                root.Controls.Add(lblNote, 0, 4);
                root.SetColumnSpan(lblNote, 2);
                root.Controls.Add(buttons, 0, 5);
                root.SetColumnSpan(buttons, 2);

                form.Controls.Add(root);
                form.AcceptButton = ok;
                form.CancelButton = cancel;
                form.ShowDialog(this);
            }
        }

        private List<string> ShowApplicationPicker(Form owner, List<string> initialApps)
        {
            var seedApps = initialApps ?? manager.Cfg.SnapshotApps;
            var checkedApps = new HashSet<string>(seedApps, StringComparer.OrdinalIgnoreCase);
            var allChoices = new List<SnapshotAppChoice>();
            bool rebuilding = false;
            Action rebuild = null, reload = null;
            using (var form = new Form())
            {
                form.Text = Loc.T("Приложения для Snapshot Rec", "Applications for Snapshot Rec");
                form.FormBorderStyle = FormBorderStyle.FixedDialog;
                form.StartPosition = FormStartPosition.CenterParent;
                form.AutoScaleMode = AutoScaleMode.Dpi;
                form.AutoScaleDimensions = new SizeF(96f, 96f);
                form.ClientSize = new Size(640, 660);
                form.MinimumSize = new Size(620, 580);
                form.MinimizeBox = false;
                form.MaximizeBox = false;
                form.ShowInTaskbar = false;
                form.BackColor = CardColor;
                form.ForeColor = TextColor;
                form.Font = new Font("Segoe UI", 9.5f);

                var root = new TableLayoutPanel
                {
                    Dock = DockStyle.Fill,
                    ColumnCount = 1,
                    RowCount = 6,
                    BackColor = CardColor,
                    Padding = new Padding(14, 12, 14, 12)
                };
                root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
                root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
                root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

                var hint = new Label
                {
                    Text = Loc.T("Отметьте приложения (или оставьте список пустым — тогда запись не идёт). Для UDP/QUIC и DNS включите полное отслеживание в настройках Snapshot Rec.",
                        "Select applications (or leave the list empty — recording will not start). For UDP/QUIC and DNS, enable full capture in Snapshot Rec settings."),
                    AutoSize = true,
                    MaximumSize = new Size(600, 0),
                    ForeColor = MutedColor,
                    BackColor = CardColor,
                    Margin = new Padding(0, 0, 0, 8)
                };

                var searchPanel = new TableLayoutPanel
                {
                    Dock = DockStyle.Fill,
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    ColumnCount = 2,
                    RowCount = 1,
                    BackColor = CardColor,
                    Margin = new Padding(0, 0, 0, 8)
                };
                searchPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
                searchPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
                var search = new TextBox
                {
                    Name = "txtSnapshotAppSearch",
                    Anchor = AnchorStyles.Left | AnchorStyles.Right,
                    BackColor = ControlBack,
                    ForeColor = TextColor,
                    BorderStyle = BorderStyle.FixedSingle,
                    Font = new Font("Segoe UI", 9.5f),
                    Margin = new Padding(0, 4, 8, 0)
                };
                SetCueBanner(search, Loc.T("Поиск приложения…", "Search application…"));
                var reloadBtn = MakeDialogButton(Loc.T("Обновить", "Refresh"), "btnSnapshotPickerRefresh", false);
                reloadBtn.Margin = new Padding(0);
                searchPanel.Controls.Add(search, 0, 0);
                searchPanel.Controls.Add(reloadBtn, 1, 0);

                var list = new CheckedListBox
                {
                    Name = "lstSnapshotApps",
                    Dock = DockStyle.Fill,
                    CheckOnClick = true,
                    IntegralHeight = false,
                    BorderStyle = BorderStyle.FixedSingle,
                    BackColor = ControlBack,
                    ForeColor = TextColor,
                    Font = new Font("Segoe UI", 9.5f),
                    Margin = new Padding(0, 0, 0, 8)
                };
                var note = new Label
                {
                    Text = Loc.T("Выбранные приложения используются в режиме «Приложения».",
                        "Selected applications are used in Applications mode."),
                    AutoSize = true,
                    MaximumSize = new Size(600, 0),
                    ForeColor = MutedColor,
                    BackColor = CardColor,
                    Font = new Font("Segoe UI", 8.5f),
                    Margin = new Padding(0, 0, 0, 4)
                };
                var countLbl = new Label
                {
                    Name = "lblSnapshotAppsCount",
                    Location = new Point(0, 0),
                    AutoSize = true,
                    ForeColor = TextColor,
                    BackColor = CardColor,
                    Margin = new Padding(0, 0, 0, 8)
                };
                var ok = MakeDialogButton(Loc.T("Выбрать", "Select"), "btnSnapshotPickerSelect", true);
                var cancel = MakeDialogButton(Loc.T("Отмена", "Cancel"), "btnSnapshotPickerCancel", false);
                cancel.DialogResult = DialogResult.Cancel;
                var resetSel = MakeDialogButton(Loc.T("Сбросить", "Reset"), "btnSnapshotPickerReset", false);
                var buttons = new FlowLayoutPanel
                {
                    Dock = DockStyle.Fill,
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    FlowDirection = FlowDirection.RightToLeft,
                    WrapContents = false,
                    BackColor = CardColor,
                    Margin = new Padding(0, 4, 0, 0)
                };
                buttons.Controls.Add(cancel);
                buttons.Controls.Add(ok);
                buttons.Controls.Add(resetSel);

                Action updateCount = () =>
                {
                    countLbl.Text = Loc.F("Выбрано приложений: {0}", "Applications selected: {0}", checkedApps.Count);
                };
                rebuild = () =>
                {
                    rebuilding = true;
                    try
                    {
                        string q = search.Text.Trim();
                        list.BeginUpdate();
                        try
                        {
                            list.Items.Clear();
                            foreach (var choice in allChoices)
                            {
                                if (q.Length > 0 && choice.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                                int idx = list.Items.Add(choice);
                                if (checkedApps.Contains(choice.Name)) list.SetItemChecked(idx, true);
                            }
                        }
                        finally { list.EndUpdate(); }
                    }
                    finally { rebuilding = false; }
                    updateCount();
                };
                reload = () =>
                {
                    var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    foreach (var pair in ProcessCatalog.Snapshot())
                    {
                        if (string.IsNullOrEmpty(pair.Value)) continue;
                        int c;
                        counts.TryGetValue(pair.Value, out c);
                        counts[pair.Value] = c + 1;
                    }
                    foreach (string saved in seedApps)
                        if (!counts.ContainsKey(saved)) counts[saved] = 0;
                    allChoices.Clear();
                    foreach (var pair in counts.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
                        allChoices.Add(new SnapshotAppChoice { Name = pair.Key, Count = pair.Value, Missing = pair.Value == 0 });
                    rebuild();
                };
                list.ItemCheck += (s, e) =>
                {
                    if (rebuilding) return;
                    var choice = e.Index >= 0 && e.Index < list.Items.Count ? list.Items[e.Index] as SnapshotAppChoice : null;
                    if (choice == null) return;
                    if (e.NewValue == CheckState.Checked) checkedApps.Add(choice.Name);
                    else checkedApps.Remove(choice.Name);
                    updateCount();
                };
                search.TextChanged += (s, e) => rebuild();
                reloadBtn.Click += (s, e) => reload();
                resetSel.Click += (s, e) =>
                {
                    checkedApps.Clear();
                    rebuild();
                };
                ok.Click += (s, e) =>
                {
                    form.DialogResult = DialogResult.OK;
                    form.Close();
                };

                root.Controls.Add(hint, 0, 0);
                root.Controls.Add(searchPanel, 0, 1);
                root.Controls.Add(list, 0, 2);
                root.Controls.Add(note, 0, 3);
                root.Controls.Add(countLbl, 0, 4);
                root.Controls.Add(buttons, 0, 5);
                form.Controls.Add(root);
                form.AcceptButton = ok;
                form.CancelButton = cancel;
                reload();
                search.Focus();

                if (form.ShowDialog(owner ?? this) != DialogResult.OK) return null;
                return checkedApps.OrderBy(a => a, StringComparer.OrdinalIgnoreCase).ToList();
            }
        }

        // ставим в очередь фоновую запись списков (standard и/или snapshot).
        // Последняя версия текста всегда перезаписывает предыдущую — порядок не важен.
        private void QueueListSave(bool standard, bool snapshot)
        {
            if (standard && manager.Cfg.StandardLoadFailed) standard = false;
            if (snapshot && manager.Cfg.SnapshotLoadFailed) snapshot = false;
            if (!standard && !snapshot) return;
            string stdText = null, snapText = null;
            if (standard)
            {
                try { stdText = Config.StandardText(manager.Cfg.Groups.FindAll(g => g.Builtin && !g.Snapshot), false); }
                catch { }
            }
            if (snapshot)
            {
                try { snapText = Config.SnapshotText(manager.Cfg.Groups.FindAll(g => g.Snapshot)); }
                catch { }
            }
            lock (listSaveLock)
            {
                if (stdText != null) pendingStandardText = stdText;
                if (snapText != null) pendingSnapshotText = snapText;
                if (listWriterRunning) return;
                listWriterRunning = true;
                listWriterIdle.Reset();
            }
            ThreadPool.QueueUserWorkItem(state => ListWriterLoop());
        }

        private void ListWriterLoop()
        {
            while (true)
            {
                string stdText, snapText;
                lock (listSaveLock)
                {
                    if (pendingStandardText == null && pendingSnapshotText == null)
                    {
                        listWriterRunning = false;
                        listWriterIdle.Set();
                        return;
                    }
                    stdText = pendingStandardText;
                    snapText = pendingSnapshotText;
                    pendingStandardText = null;
                    pendingSnapshotText = null;
                }
                if (stdText != null) { try { Config.WriteStandardText(stdText); } catch { } }
                if (snapText != null) { try { Config.WriteSnapshotText(snapText); } catch { } }
            }
        }

        // Дождаться фоновой записи списков перед закрытием (без блокировки UI:
        // вызывается из фонового cleanup-потока).
        private bool FlushListWrites(int timeoutMs)
        {
            try { return listWriterIdle.Wait(timeoutMs); }
            catch { return false; }
        }

        private SiteGroup BuildTrackedSnapshotGroup(NetworkTracker stopped)
        {
            var values = stopped.Addresses;
            if (values.Count == 0)
            {
                return null;
            }

            int number = 1;
            var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            CollectSnapshotTitles(manager.Cfg.Groups, used);
            while (used.Contains("Snapshot" + number)) number++;

            var group = new SiteGroup("Snapshot" + number) { Snapshot = true, Enabled = false };
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in values)
            {
                string entry = Config.NormalizeEntry(raw);
                if (entry == null) continue;
                if (!seen.Add(entry)) continue;
                group.AppendItem(new SiteItem(entry));
            }
            return group.Items.Count == 0 ? null : group;
        }

        private SiteGroup SaveTrackedSnapshot(NetworkTracker stopped)
        {
            if (manager.Cfg.SnapshotLoadFailed)
            {
                OnLogLine(Loc.T("Snapshot не сохранён: snapshot.txt не был прочитан при старте.",
                    "Snapshot not saved: snapshot.txt could not be read at startup."));
                return null;
            }
            var group = BuildTrackedSnapshotGroup(stopped);
            if (group == null)
            {
                OnLogLine(Loc.T("Snapshot: адреса не найдены.", "Snapshot: no addresses found."));
                return null;
            }

            PushUndoSnapshot(CloneAllGroups());
            manager.Cfg.Groups.Add(group);
            QueueListSave(false, true); // файл пишется в фоне

            OnLogLine(Loc.F("Snapshot сохранён: {0} ({1} адресов)", "Snapshot saved: {0} ({1} addresses)",
                group.Title, group.Items.Count));
            if (stopped.IsApplicationMode)
                OnLogLine(Loc.T("Snapshot: приложения — ", "Snapshot applications — ") +
                    string.Join(", ", stopped.TargetApps.ToArray()));
            ApplyNow(silent: true);
            return group;
        }

        private static void CollectSnapshotTitles(List<SiteGroup> groups, HashSet<string> used)
        {
            // учитываем ВСЕ папки, включая перенесённые в стандартные адреса:
            // иначе новый Snapshot получил бы занятое имя (Snapshot1)
            foreach (var group in groups)
            {
                used.Add(group.Title);
                CollectSnapshotTitles(group.Children, used);
            }
        }

        private void StopTrackingOnExit()
        {
            if (tracker == null) return;
            if (trackUiTimer != null) trackUiTimer.Stop();
            var stopped = tracker;
            tracker = null;
            try { stopped.Stop(false); } catch { }
            try { stopped.Dispose(); } catch { }
        }

        private void UpdateTrackButton()
        {
            if (btnTrack == null) return;
            if (tracker != null && tracker.ElapsedSeconds >= SnapshotLimitSeconds)
            {
                StopTrackingAndSave(true);
                return;
            }
            if (tracker != null)
            {
                btnTrack.Text = "Snapshot Rec · " + tracker.ElapsedSeconds +
                                Loc.T("с", "s") + " · " + tracker.AddressCount;
                btnTrack.SubText = tracker.IsApplicationMode
                    ? "Applications (" + tracker.TargetAppCount + ")" : "(All)";
                btnTrack.SubTextColor = Color.FromArgb(255, 232, 228);
                btnTrack.BackColor = AccentColor;
                btnTrack.ForeColor = Color.White;
                btnTrack.Inactive = false;
                btnTrack.Cursor = Cursors.Hand;
            }
            else
            {
                bool none = manager.Cfg.SnapshotAppsMode && manager.Cfg.SnapshotApps.Count == 0;
                btnTrack.Inactive = none;
                btnTrack.Cursor = none ? Cursors.Default : Cursors.Hand;
                btnTrack.Text = "Snapshot Rec";
                btnTrack.SubText = manager.Cfg.SnapshotAppsMode
                    ? (none ? "(None)" : "Applications (" + manager.Cfg.SnapshotApps.Count + ")") : "(All)";
                btnTrack.SubTextColor = none ? Color.FromArgb(128, 131, 140) : MutedColor;
                btnTrack.BackColor = ControlBack;
                btnTrack.ForeColor = none ? Color.FromArgb(128, 131, 140) : TextColor;
            }
            btnTrack.Invalidate();
        }

        // вызывается из фонового HTTP-потока расширения
        private string AddAddressFromExtensionBlocking(string raw)
        {
            if (exiting || manager == null || manager.IsStopping) return "error";
            if (InvokeRequired)
            {
                try { return (string)Invoke(new Func<string, string>(AddAddressFromExtensionBlocking), raw); }
                catch { return "error"; }
            }

            // API расширения принимает только домен: IP/подсети и ссылки отклоняем.
            string entry = Config.NormalizeExtensionDomain(raw);
            if (string.IsNullOrEmpty(entry)) return "bad";
            if (ContainsEntry(entry)) return "exists";
            if (manager.Cfg.StandardLoadFailed) return "load-failed";

            try
            {
                var before = CloneAllGroups();
                var target = ChromeGroup();
                target.Enabled = true;
                target.AppendItem(new SiteItem(entry));
                if (before != null) PushUndoSnapshot(before);
                manager.MarkDnsDue(new[] { entry });
                QueueListSave(true, false);
                manager.Cfg.Save(false);
                RefreshTree();
                UpdateMasterCheck();
                ApplyNow(silent: true);
                Log.Write("адрес из Chrome: " + entry);
                return "ok";
            }
            catch (Exception ex)
            {
                Log.Write("ошибка добавления адреса из Chrome: " + ex.Message);
                return "error";
            }
        }

        // Статус сайта для расширения: "found|active|excluded|remaining|host".
        // found — адрес есть в списках; active — он включён (действительно
        // исключён из VPN); excluded — сайт временно исключён из списка.
        private string SiteStatusFromExtensionBlocking(string rawHost)
        {
            if (exiting || manager == null || manager.IsStopping) return "error";
            if (InvokeRequired)
            {
                try { return (string)Invoke(new Func<string, string>(SiteStatusOnUi), rawHost); }
                catch { return "error"; }
            }
            return SiteStatusOnUi(rawHost);
        }

        private string SiteStatusOnUi(string rawHost)
        {
            string host = Config.NormalizeSiteHost(rawHost);
            if (string.IsNullOrEmpty(host)) return "0|0|0|0|";
            bool found, active;
            CollectSiteMatches(host, out found, out active);
            if (!active && manager.IsTempExcluded(host)) manager.SetTempExcluded(host, false);
            bool excluded = active && manager.IsTempExcluded(host);
            int remaining = excluded ? manager.GetTempExcludeRemainingSeconds(host) : 0;
            return FormatSiteStatus(host, found, active, excluded, remaining);
        }

        private static string FormatSiteStatus(string host, bool found, bool active, bool excluded, int remaining)
        {
            return (found ? "1" : "0") + "|" + (active ? "1" : "0") + "|" +
                (excluded ? "1" : "0") + "|" + Math.Max(0, remaining) + "|" + (host ?? "");
        }

        private string SetSiteExcludedFromExtensionBlocking(string rawHost, bool excluded)
        {
            if (exiting || manager == null || manager.IsStopping) return "error";
            string status;
            try
            {
                if (InvokeRequired)
                    status = (string)Invoke(new Func<string, bool, string>(SetSiteExcludedOnUi), rawHost, excluded);
                else
                    status = SetSiteExcludedOnUi(rawHost, excluded);
            }
            catch (Exception ex)
            {
                Log.Write("Временное исключение сайта: ошибка: " + ex.Message);
                return "error";
            }
            if (status == "0|0|0|0|") return status;
            try { manager.Sync(true); }
            catch (Exception ex) { Log.Write("Временное исключение сайта: не удалось применить маршрут: " + ex.Message); }
            try { manager.CloseConnectionsForSite(rawHost); }
            catch (Exception ex) { Log.Write("Временное исключение сайта: не удалось сбросить соединения: " + ex.Message); }
            BeginInvokeSafe(() => { UpdateStatus(); });
            return status;
        }

        // Ручное принудительное обновление из расширения: синхронизировать
        // маршруты и закрыть текущие TCP-соединения Chrome с сайтом.
        private string ResetSiteConnectionsFromExtensionBlocking(string rawHost)
        {
            if (exiting || manager == null || manager.IsStopping) return "error";
            string host = Config.NormalizeSiteHost(rawHost);
            if (string.IsNullOrEmpty(host)) return "bad";
            try
            {
                manager.Sync(true);
                manager.CloseConnectionsForSite(host);
                BeginInvokeSafe(() => { UpdateStatus(); });
                return "ok";
            }
            catch (Exception ex)
            {
                Log.Write("Принудительное обновление сайта: " + ex.Message);
                return "error";
            }
        }

        private string SetSiteExcludedOnUi(string rawHost, bool excluded)
        {
            string host = Config.NormalizeSiteHost(rawHost);
            if (string.IsNullOrEmpty(host)) return "0|0|0|0|";
            bool found, active;
            CollectSiteMatches(host, out found, out active);
            bool wantExcluded = excluded && active;
            if (wantExcluded)
                manager.SetTempExcluded(host, true);
            else
                manager.SetTempExcluded(host, false);
            int remaining = wantExcluded ? manager.GetTempExcludeRemainingSeconds(host) : 0;
            return FormatSiteStatus(host, found, active, wantExcluded, remaining);
        }

        private void CollectSiteMatches(string host, out bool found, out bool active)
        {
            found = false;
            active = false;
            WalkSiteMatches(manager.Cfg.Groups, true, host, ref found, ref active);
        }

        private static void WalkSiteMatches(List<SiteGroup> groups, bool parentEnabled, string host,
            ref bool found, ref bool active)
        {
            foreach (var group in groups)
            {
                bool effective = parentEnabled && group.Enabled;
                foreach (var item in group.Items)
                {
                    if (!SiteEntryMatchesHost(item.Value, host)) continue;
                    found = true;
                    if (effective && item.Enabled) active = true;
                }
                WalkSiteMatches(group.Children, effective, host, ref found, ref active);
            }
        }

        private static bool SiteEntryMatchesHost(string value, string host)
        {
            if (string.IsNullOrEmpty(value) || string.IsNullOrEmpty(host)) return false;
            uint hostIp;
            bool hostIsIp = Net.TryParseIPv4(host, out hostIp);
            foreach (string token in Config.SplitEntries(value))
            {
                string entry = Config.NormalizeEntry(token);
                if (string.IsNullOrEmpty(entry) || entry.StartsWith("*")) continue;
                uint entryIp;
                if (Net.TryParseIPv4(entry, out entryIp))
                {
                    if (hostIsIp && entryIp == hostIp) return true;
                    continue;
                }
                if (entry.Contains("/"))
                {
                    string[] parts = entry.Split('/');
                    int prefix;
                    if (hostIsIp && parts.Length == 2 && Net.TryParseIPv4(parts[0], out entryIp) &&
                        int.TryParse(parts[1], out prefix) && prefix >= 0 && prefix <= 32 &&
                        Net.PrefixContains(parts[0], prefix, host)) return true;
                    continue;
                }
                if (!hostIsIp && string.Equals(Config.StripWwwHost(entry), host, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private bool TryCleanFolderTitle(string input, out string title)
        {
            title = (input ?? "").Trim();
            if (title.Length == 0) return false;
            if (title.StartsWith("-") || title.IndexOf(']') >= 0 ||
                title.IndexOfAny(new[] { '\r', '\n', '\t' }) >= 0)
            {
                MessageBox.Show(this, Loc.T(
                        "Название папки не должно начинаться с «-», содержать «]» или переводы строк.",
                        "Folder name must not start with “-” or contain “]” or line breaks."),
                    "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return false;
            }
            return true;
        }

        private void CreateFolder(bool builtinArea, bool topLevel, bool snapshotArea = false)
        {
            string name = Prompt(Loc.T("Новая папка", "New folder"),
                Loc.T("Название папки (например, «Работа»):", "Folder name (e.g. “Work”):"), "");
            if (name == null) return;
            if (!TryCleanFolderTitle(name, out name)) return;

            var before = CloneAllGroups();
            var group = new SiteGroup(name) { Builtin = builtinArea && !snapshotArea, Snapshot = snapshotArea };
            if (topLevel)
            {
                // правый клик по пустому месту — всегда верхний уровень
                manager.Cfg.Groups.Add(group);
            }
            else
            {
                var selected = SelectedGroup();
                if (selected != null) selected.AppendGroup(group);
                else manager.Cfg.Groups.Add(group);
            }

            if (before != null) PushUndoSnapshot(before);
            bool saveSnapshot = group.Snapshot;
            QueueListSave(!saveSnapshot, saveSnapshot);
            manager.Cfg.Save(false);
            RefreshTree();
        }

        private void AddAddressDialog(bool builtinArea, bool topLevel, bool snapshotArea = false)
        {
            var group = SelectedGroup();
            bool areaMatch = activeTree != null &&
                (snapshotArea ? activeTree == treeSnapshots : activeTree == treeBuiltin);
            string targetName = (!topLevel && group != null && areaMatch) ? group.Title : null;
            string label = targetName != null
                ? Loc.T("Адрес добавится в «", "Address will be added to “") + targetName + Loc.T("»:", "”:")
                : (snapshotArea
                    ? Loc.T("Адрес попадёт в Snapshots:", "Address will be added to Snapshots:")
                    : Loc.T("Адрес попадёт в стандартный список:", "Address will be added to the standard list:"));

            string text = Prompt(Loc.T("Добавить адрес", "Add address"), label, "");
            if (text == null) return;
            AddEntries(text, builtinArea, topLevel, snapshotArea);
        }

        private void RenameSelected()
        {
            RenameNode(ActiveNode);
        }

        private static SiteGroup CloneGroupForUndo(SiteGroup source)
        {
            var copy = new SiteGroup(source.Title)
            {
                Builtin = source.Builtin,
                Enabled = source.Enabled,
                Snapshot = source.Snapshot,
                Order = source.Order
            };
            foreach (var item in source.Items)
            {
                var itemCopy = new SiteItem(item.Value, item.Enabled) { Order = item.Order };
                copy.Items.Add(itemCopy);
            }
            foreach (var child in source.Children)
                copy.Children.Add(CloneGroupForUndo(child));
            return copy;
        }

        private List<SiteGroup> CloneAllGroups()
        {
            var result = new List<SiteGroup>();
            foreach (var group in manager.Cfg.Groups)
                result.Add(CloneGroupForUndo(group));
            return result;
        }

        private void PushUndoSnapshot(List<SiteGroup> before)
        {
            if (before == null) return;
            undoStack.Add(before);
            TrimUndoStack(undoStack);
            redoStack.Clear();
            UpdateUndoButtons();
        }

        private static void TrimUndoStack(List<List<SiteGroup>> stack)
        {
            while (stack.Count > UndoLimit) stack.RemoveAt(0);
        }

        private void UpdateUndoButtons()
        {
            if (btnUndo != null) btnUndo.Visible = undoStack.Count > 0;
            if (btnRedo != null) btnRedo.Visible = redoStack.Count > 0;
            var header = btnUndo != null ? btnUndo.Parent as Panel : null;
            if (header != null) LayoutBuiltinHeader(header);
        }

        private void RestoreGroups(List<SiteGroup> state)
        {
            var oldActive = manager.ActiveEntriesSnapshot();
            manager.Cfg.Groups.Clear();
            manager.Cfg.Groups.AddRange(state);
            var newActive = manager.ActiveEntriesSnapshot();
            var removed = oldActive.Except(newActive, StringComparer.OrdinalIgnoreCase).ToList();
            var restored = newActive.Except(oldActive, StringComparer.OrdinalIgnoreCase).ToList();
            if (removed.Count > 0) manager.DropDnsCache(removed);
            if (restored.Count > 0) manager.MarkDnsDue(restored);
            manager.Cfg.Save(false);
            QueueListSave(true, true);
            RefreshTree();
            ApplyNow(silent: true);
            UpdateUndoButtons();
        }

        private void UndoStandard()
        {
            if (undoStack.Count == 0) return;
            var current = CloneAllGroups();
            var state = undoStack[undoStack.Count - 1];
            undoStack.RemoveAt(undoStack.Count - 1);
            redoStack.Add(current);
            TrimUndoStack(redoStack);
            RestoreGroups(state);
        }

        private void RedoStandard()
        {
            if (redoStack.Count == 0) return;
            var current = CloneAllGroups();
            var state = redoStack[redoStack.Count - 1];
            redoStack.RemoveAt(redoStack.Count - 1);
            undoStack.Add(current);
            TrimUndoStack(undoStack);
            RestoreGroups(state);
        }

        private void MainForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (ActiveControl is TextBoxBase || ActiveControl is ComboBox) return;
            if (e.Control && e.KeyCode == Keys.Z && undoStack.Count > 0)
            {
                UndoStandard();
                e.Handled = true;
                e.SuppressKeyPress = true;
            }
            else if (e.Control && e.KeyCode == Keys.Y && redoStack.Count > 0)
            {
                RedoStandard();
                e.Handled = true;
                e.SuppressKeyPress = true;
            }
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (ActiveControl is TextBoxBase || ActiveControl is ComboBox)
                return base.ProcessCmdKey(ref msg, keyData);

            if ((keyData & Keys.Control) != 0)
            {
                if ((keyData & Keys.KeyCode) == Keys.Z)
                {
                    if (undoStack.Count > 0) { UndoStandard(); return true; }
                }
                else if ((keyData & Keys.KeyCode) == Keys.Y)
                {
                    if (redoStack.Count > 0) { RedoStandard(); return true; }
                }
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        private void RenameNode(TreeNode node)
        {
            if (node == null) return;

            var group = node.Tag as SiteGroup;
            if (group != null)
            {
                string name = Prompt(Loc.T("Переименовать папку", "Rename folder"), Loc.T("Новое название:", "New name:"), group.Title);
                if (name == null) return;
                if (!TryCleanFolderTitle(name, out name)) return;
                if (string.Equals(group.Title, name, StringComparison.Ordinal)) return;
                var before = CloneAllGroups();
                group.Title = name;
                if (before != null) PushUndoSnapshot(before);
            }
            else
            {
                var item = node.Tag as SiteItem;
                if (item == null) return;

                string oldValue = item.Value;
                string value = Prompt(Loc.T("Переименовать адрес", "Rename address"),
                    Loc.T("Новый адрес или домен:", "New address or domain:"), item.Value);
                if (value == null) return;

                string normalized = Config.NormalizeEntry(value);
                if (string.IsNullOrEmpty(normalized))
                {
                    MessageBox.Show(this, Loc.T("Не понял адрес. Примеры: dtf.ru, 87.240.128.0/18",
                            "Could not parse the address. Examples: dtf.ru, 87.240.128.0/18"),
                        "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                if (string.Equals(oldValue, normalized, StringComparison.OrdinalIgnoreCase)) return;
                if (ContainsEntry(normalized))
                {
                    MessageBox.Show(this, Loc.T("Такой адрес уже есть в списке.",
                            "This address is already in the list."),
                        "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                var before = CloneAllGroups();
                item.Value = normalized;
                if (before != null) PushUndoSnapshot(before);
                manager.DropDnsCache(new[] { oldValue });
                manager.MarkDnsDue(new[] { normalized });
            }

            bool snapshotArea = node.TreeView == treeSnapshots;
            QueueListSave(!snapshotArea, snapshotArea);
            manager.Cfg.Save(false);
            RefreshTree();
            ApplyNow(silent: true);
        }

        private SiteGroup FindOwnerGroup(SiteItem item)
        {
            foreach (var group in manager.Cfg.Groups)
            {
                var found = FindOwnerIn(group, item);
                if (found != null) return found;
            }
            return null;
        }

        private static SiteGroup FindOwnerIn(SiteGroup group, SiteItem item)
        {
            if (group.Items.Contains(item)) return group;
            foreach (var child in group.Children)
            {
                var found = FindOwnerIn(child, item);
                if (found != null) return found;
            }
            return null;
        }

        private void DeleteSelected()
        {
            var node = ActiveNode;
            if (node == null) return;

            var group = node.Tag as SiteGroup;
            var item = node.Tag as SiteItem;
            if (group == null && item == null) return;

            var sw = Stopwatch.StartNew();
            bool snapshotArea = node.TreeView == treeSnapshots;

            var before = CloneAllGroups();
            if (group != null)
            {
                RemoveGroupFromConfig(group);
            }
            else
            {
                var parent = node.Parent != null ? node.Parent.Tag as SiteGroup : FindOwnerGroup(item);
                if (parent == null) return;
                parent.Items.Remove(item);
            }

            if (before != null) PushUndoSnapshot(before);
            if (node.Checked) DropCacheForNode(node); // у выключенных записей кэша нет — не тратим время

            // дерево и файл обновляем без перестроения: убираем узел, пишем список в фоне
            try { node.Remove(); } catch { }
            QueueListSave(!snapshotArea, snapshotArea);
            LayoutLists();
            UpdateMasterCheck();
            ApplyNow(silent: true);

            sw.Stop();
            if (sw.ElapsedMilliseconds > 200) Log.Write("удаление: " + sw.ElapsedMilliseconds + " мс");
        }

        private bool RemoveGroupFromConfig(SiteGroup group)
        {
            if (manager.Cfg.Groups.Remove(group)) return true;
            return RemoveGroupFromList(manager.Cfg.Groups, group);
        }

        private static bool RemoveGroupFromList(List<SiteGroup> list, SiteGroup group)
        {
            foreach (var current in list)
            {
                if (current.Children.Remove(group)) return true;
                if (RemoveGroupFromList(current.Children, group)) return true;
            }
            return false;
        }

        private string Prompt(string title, string label, string initial)
        {
            using (var form = new Form())
            {
                form.Text = title;
                form.FormBorderStyle = FormBorderStyle.FixedDialog;
                form.StartPosition = FormStartPosition.CenterParent;
                form.ClientSize = new Size(430, 132);
                form.MinimizeBox = false;
                form.MaximizeBox = false;
                form.ShowInTaskbar = false;
                form.BackColor = CardColor;
                form.ForeColor = TextColor;

                var lbl = new Label { Text = label, Location = new Point(12, 12), AutoSize = true, ForeColor = TextColor, BackColor = CardColor };
                var tb = new TextBox
                {
                    Text = initial ?? "",
                    Location = new Point(12, 38),
                    Width = 400,
                    BackColor = ControlBack,
                    ForeColor = TextColor,
                    BorderStyle = BorderStyle.FixedSingle
                };
                var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Location = new Point(240, 82), Size = new Size(80, 28) };
                var cancel = new Button { Text = Loc.T("Отмена", "Cancel"), DialogResult = DialogResult.Cancel, Location = new Point(330, 82), Size = new Size(82, 28) };
                StyleDialogButton(ok);
                StyleDialogButton(cancel);

                form.Controls.Add(lbl);
                form.Controls.Add(tb);
                form.Controls.Add(ok);
                form.Controls.Add(cancel);
                form.AcceptButton = ok;
                form.CancelButton = cancel;
                tb.SelectAll();

                return form.ShowDialog(this) == DialogResult.OK ? tb.Text : null;
            }
        }

        // нормализует адреса внутри групп, чинит старые записи, убирает дубликаты
        private void NormalizeEntries()
        {
            bool changed = false;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var group in AllGroups(manager.Cfg.Groups))
            {
                var ordered = group.OrderedEntries();
                var normalized = new List<object>();
                foreach (var orderedEntry in ordered)
                {
                    var child = orderedEntry as SiteGroup;
                    if (child != null)
                    {
                        normalized.Add(child);
                        continue;
                    }
                    var item = (SiteItem)orderedEntry;
                    foreach (var token in Config.SplitEntries(item.Value))
                    {
                        string entry = Config.NormalizeEntry(token);
                        if (entry == null)
                        {
                            Log.Write("удалён некорректный адрес: " + token);
                            changed = true;
                            continue;
                        }
                        if (!seen.Add(entry))
                        {
                            changed = true;
                            continue;
                        }
                        if (!string.Equals(entry, item.Value, StringComparison.Ordinal)) changed = true;
                        normalized.Add(new SiteItem(entry, item.Enabled));
                    }
                }
                if (normalized.Count != ordered.Count) changed = true;
                // Пересобираем Children/Items, сохраняя общий порядок папок
                // и адресов: иначе запуск сбрасывал бы перемешанный порядок.
                group.SetOrderedEntries(normalized);
            }

            if (changed) manager.Cfg.Save(true);
        }

        private static IEnumerable<SiteGroup> AllGroups(List<SiteGroup> list)
        {
            foreach (var group in list)
            {
                yield return group;
                foreach (var nested in AllGroups(group.Children)) yield return nested;
            }
        }

        private void ApplyNow()
        {
            ApplyNow(false);
        }

        private void ApplyNow(bool silent)
        {
            if (exiting || manager.IsStopping) return;
            if (Interlocked.CompareExchange(ref busy, 1, 0) != 0)
            {
                // галки могут щёлкать быстрее, чем применяются правила — повторим после
                Interlocked.Exchange(ref pendingApply, 1);
                return;
            }
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try { manager.Sync(true); }
                catch (Exception ex) { Log.Write("ошибка применения: " + ex.Message); }
                finally { Interlocked.Exchange(ref busy, 0); }
                BeginInvokeSafe(() =>
                {
                    UpdateStatus();
                    int activeRoutes = manager.Applied.Count + manager.AppliedVpn.Count;
                    if (!silent && !exiting) MessageBox.Show(this, Loc.T("Правила применены.\n\nАктивных исключений: ",
                            "Rules applied.\n\nActive exceptions: ") + activeRoutes,
                        "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    bool again = Interlocked.Exchange(ref pendingApply, 0) == 1;
                    if (again) ApplyNow(true);
                    else if (healthAfterApply)
                    {
                        // обновление завершилось — в фоне перепроверяем доступность
                        healthAfterApply = false;
                        ThreadPool.QueueUserWorkItem(state => HealthTick());
                    }
                });
            });
        }

        private void ToggleMark(TreeNode node)
        {
            if (node == null) return;
            if (markedNodes.Contains(node))
            {
                markedNodes.Remove(node);
                try { node.BackColor = Color.Empty; } catch { }
            }
            else
            {
                markedNodes.Add(node);
                try { node.BackColor = Color.FromArgb(255, 242, 204); } catch { }
            }
        }

        private void ClearMarks()
        {
            foreach (var node in markedNodes)
            {
                try { node.BackColor = Color.Empty; } catch { }
            }
            markedNodes.Clear();
        }

        private void CheckSite()
        {
            var nodes = new List<TreeNode>();
            if (markedNodes.Count > 0) nodes.AddRange(markedNodes);
            else
            {
                var current = ActiveNode;
                if (current != null) nodes.Add(current);
            }
            nodes.RemoveAll(n => n.TreeView == null);

            if (nodes.Count == 0)
            {
                MessageBox.Show(this,
                    Loc.T("Выберите сайт или папку в дереве. Несколько сайтов — Ctrl+клик.",
                        "Select a site or folder in the tree. For several, Ctrl+click."),
                    "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var values = new List<string>();
            foreach (var node in nodes) CollectNodeValues(node, values);
            if (values.Count == 0)
            {
                MessageBox.Show(this, Loc.T("В выбранных папках нет адресов.", "No addresses in the selected folders."),
                    "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (checkBusy) return;
            checkBusy = true;
            Cursor = Cursors.WaitCursor;
            if (btnCheck != null) btnCheck.Enabled = false;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string report = null;
                Exception error = null;
                try { report = manager.DescribeMany(values); }
                catch (Exception ex) { error = ex; }
                BeginInvokeSafe(() =>
                {
                    if (exiting) return;
                    checkBusy = false;
                    Cursor = Cursors.Default;
                    if (btnCheck != null) btnCheck.Enabled = true;
                    if (error != null)
                    {
                        MessageBox.Show(this, Loc.T("Не удалось проверить: ", "Could not check: ") + error.Message,
                            "SplitTunnelingVPN", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                    else if (report != null) ShowCheckDialog(report);
                });
            });
        }

        private void ShowCheckDialog(string text)
        {
            using (var form = new Form())
            {
                form.Text = Loc.T("Проверка", "Check");
                form.StartPosition = FormStartPosition.CenterParent;
                form.ClientSize = new Size(760, 520);
                form.MinimizeBox = false;
                form.MaximizeBox = false;
                form.ShowInTaskbar = false;
                form.BackColor = BgColor;
                form.ForeColor = TextColor;

                var box = new TextBox
                {
                    Multiline = true,
                    ReadOnly = true,
                    WordWrap = false,
                    ScrollBars = ScrollBars.Both,
                    Dock = DockStyle.Fill,
                    Font = new Font("Consolas", 8.5f),
                    BackColor = CardColor,
                    ForeColor = TextColor,
                    BorderStyle = BorderStyle.None,
                    Text = text
                };
                var buttonPanel = new Panel { Dock = DockStyle.Bottom, Height = 48, BackColor = BgColor };
                var ok = new Button
                {
                    Text = "OK",
                    DialogResult = DialogResult.OK,
                    Size = new Size(96, 30),
                    Anchor = AnchorStyles.Top | AnchorStyles.Right
                };
                StyleDialogButton(ok);
                ok.Location = new Point(buttonPanel.ClientSize.Width - ok.Width, 8);
                buttonPanel.Resize += (s, e) => ok.Location = new Point(buttonPanel.ClientSize.Width - ok.Width - 8, 8);
                buttonPanel.Controls.Add(ok);

                form.Controls.Add(box);
                form.Controls.Add(buttonPanel);
                form.AcceptButton = ok;
                form.CancelButton = ok;
                form.ShowDialog(this);
            }
        }

        private static void CountActive(List<SiteGroup> list, bool parentEnabled, ref int total, ref int on)
        {
            foreach (var group in list)
            {
                if (group.Snapshot) continue;
                bool effective = parentEnabled && group.Enabled;
                foreach (var item in group.Items)
                {
                    total++;
                    if (effective && item.Enabled) on++;
                }
                CountActive(group.Children, effective, ref total, ref on);
            }
        }

        // Режим всегда остаётся в одной строке с «Все сайты». При сужении
        // окна он не переносится вниз, а просто обрезается правым краем панели.
        private void LayoutHeader()
        {
            if (headerRow == null || chkAll == null || lblMode == null || cmbMode == null) return;
            if (headerLayoutBusy) return;

            headerLayoutBusy = true;
            try
            {
                int left = chkAll.Right + 28;
                headerRow.Height = 42;
                lblMode.Location = new Point(left, 9);
                cmbMode.Location = new Point(lblMode.Right + 8, 2);
            }
            finally { headerLayoutBusy = false; }
        }

        private void UpdateModeButton()
        {
            if (cmbMode == null) return;
            string first = Loc.T("Выбранные игнорируют VPN", "Selected ignore VPN");
            string second = Loc.T("Только выбранные через VPN", "Only selected via VPN");
            const string modeArrow = "   ▾";
            cmbMode.Text = (manager.Cfg.Inverted ? second : first) + modeArrow;
            int widest = Math.Max(
                TextRenderer.MeasureText(first + modeArrow, cmbMode.Font).Width,
                TextRenderer.MeasureText(second + modeArrow, cmbMode.Font).Width);
            cmbMode.Width = Math.Max(190, widest + 24);
            LayoutHeader();
        }

        private void SetMode(bool inverted)
        {
            if (loading) return;
            manager.Cfg.Inverted = inverted;
            manager.Cfg.Save(false);
            UpdateModeButton();
            UpdateMasterCheck();
            ApplyNow(silent: true);
        }

        private void ShowModeMenu()
        {
            var menu = new ContextMenuStrip();
            var first = new ToolStripMenuItem(Loc.T("Выбранные игнорируют VPN", "Selected ignore VPN"));
            var second = new ToolStripMenuItem(Loc.T("Только выбранные через VPN", "Only selected via VPN"));
            first.Checked = !manager.Cfg.Inverted;
            second.Checked = manager.Cfg.Inverted;
            first.Click += (s, e) => SetMode(false);
            second.Click += (s, e) => SetMode(true);
            menu.Items.Add(first);
            menu.Items.Add(second);
            ApplyDarkMenu(menu);
            menu.Show(cmbMode, new Point(0, cmbMode.Height));
        }

        private void PositionHeaderExtras()
        {
            if (artPanel == null || lblAbout == null || lblLanguageValue == null || lblLanguage == null) return;
            int right = artPanel.ClientSize.Width - 16;
            lblAbout.Location = new Point(right - lblAbout.Width, 8);
            int x = lblAbout.Left - 20;
            lblLanguageValue.Location = new Point(x - lblLanguageValue.Width, 8);
            lblLanguage.Location = new Point(lblLanguageValue.Left - 8 - lblLanguage.Width, 8);
            if (lblExit != null)
                lblExit.Location = new Point(lblLanguage.Left, lblLanguage.Bottom + 4);
            if (lblVersion != null)
                lblVersion.Location = new Point(lblAbout.Right - lblVersion.Width, lblAbout.Bottom + 5);
        }

        private void LayoutBuiltinHeader(Panel header)
        {
            if (header == null) return;
            int right = header.ClientSize.Width - 6;
            int y = 3;
            if (btnRedo != null && btnRedo.Visible)
            {
                y = Math.Max(0, (header.ClientSize.Height - btnRedo.Height) / 2);
                btnRedo.Location = new Point(right - btnRedo.Width, y);
                right = btnRedo.Left - 6;
            }
            if (btnUndo != null && btnUndo.Visible)
            {
                y = Math.Max(0, (header.ClientSize.Height - btnUndo.Height) / 2);
                btnUndo.Location = new Point(right - btnUndo.Width, y);
                right = btnUndo.Left - 8;
            }
            if (lblListSettings != null)
            {
                int labelWidth = lblBuiltin != null && lblBuiltin.Font != null
                    ? TextRenderer.MeasureText(lblBuiltin.Text, lblBuiltin.Font).Width
                    : 180;
                int lx = labelWidth + 8;
                if (lx + lblListSettings.Width > right) lx = Math.Max(0, right - lblListSettings.Width);
                lblListSettings.Location = new Point(lx, Math.Max(1, (header.ClientSize.Height - lblListSettings.Height) / 2));
            }
            if (txtSearch != null)
            {
                // Поиск начинается ПОСЛЕ шестерёнки и уменьшается/обрезается
                // справа, а не уезжает под неё при сужении окна.
                int searchLeft = (lblListSettings != null ? lblListSettings.Right : 210) + 8;
                int available = Math.Max(0, right - searchLeft);
                int width = Math.Min(230, available);
                bool showSearch = width >= 70;
                txtSearch.Visible = showSearch;
                txtSearch.Width = Math.Max(0, width);
                txtSearch.Location = new Point(showSearch ? right - width : right,
                    Math.Max(1, (header.ClientSize.Height - txtSearch.Height) / 2));
                if (btnClearSearch != null)
                    btnClearSearch.Visible = showSearch && txtSearch.Text.Length > 0;
            }
            if (btnClearSearch != null && txtSearch != null && txtSearch.Visible)
            {
                btnClearSearch.Location = new Point(
                    txtSearch.Right - btnClearSearch.Width - 2,
                    txtSearch.Top + Math.Max(1, (txtSearch.Height - btnClearSearch.Height) / 2));
            }
        }

        private void ShowVersionInfo()
        {
            string date;
            try { date = File.GetLastWriteTime(Application.ExecutablePath).ToString("dd.MM.yyyy HH:mm"); }
            catch { date = Loc.T("неизвестно", "unknown"); }

            using (var form = new Form())
            {
                form.Text = Loc.T("SplitTunnelingVPN — о программе", "SplitTunnelingVPN — about");
                form.FormBorderStyle = FormBorderStyle.FixedDialog;
                form.StartPosition = FormStartPosition.CenterParent;
                form.ClientSize = new Size(500, 250);
                form.MinimizeBox = false;
                form.MaximizeBox = false;
                form.ShowInTaskbar = false;
                form.BackColor = CardColor;
                form.ForeColor = TextColor;
                form.Font = new Font("Segoe UI", 9f);
                try { form.Icon = Icon; } catch { }

                var title = new Label
                {
                    Text = "SplitTunnelingVPN",
                    AutoSize = true,
                    Location = new Point(20, 18),
                    Font = new Font("Segoe UI Semibold", 12f),
                    ForeColor = TextColor,
                    BackColor = CardColor
                };
                var version = new Label
                {
                    Text = Loc.T("Версия: ", "Version: ") + AppVersion,
                    AutoSize = true,
                    Location = new Point(20, 54),
                    ForeColor = TextColor,
                    BackColor = CardColor
                };
                var updated = new Label
                {
                    Text = Loc.T("Последнее обновление: ", "Last update: ") + date,
                    AutoSize = true,
                    Location = new Point(20, 78),
                    ForeColor = MutedColor,
                    BackColor = CardColor
                };
                var folderButton = new Button
                {
                    Text = Loc.T("Открыть папку программы", "Open program folder"),
                    Location = new Point(20, 118),
                    Size = new Size(360, 38),
                    Image = MakeFolderIcon(),
                    ImageAlign = ContentAlignment.MiddleLeft,
                    TextAlign = ContentAlignment.MiddleCenter,
                    TextImageRelation = TextImageRelation.ImageBeforeText,
                    Padding = new Padding(10, 0, 0, 0)
                };
                StyleDialogButton(folderButton);
                var path = new Label
                {
                    Text = Path.GetDirectoryName(Application.ExecutablePath),
                    Location = new Point(20, 164),
                    Size = new Size(460, 20),
                    AutoEllipsis = true,
                    ForeColor = MutedColor,
                    BackColor = CardColor,
                    Font = new Font("Segoe UI", 8f)
                };
                var close = new Button
                {
                    Text = Loc.T("Закрыть", "Close"),
                    DialogResult = DialogResult.OK,
                    Location = new Point(380, 200),
                    Size = new Size(100, 32)
                };
                StyleDialogButton(close);

                folderButton.Click += (s, e) => OpenProgramFolder();

                form.Controls.Add(title);
                form.Controls.Add(version);
                form.Controls.Add(updated);
                form.Controls.Add(folderButton);
                form.Controls.Add(path);
                form.Controls.Add(close);
                form.AcceptButton = close;
                form.CancelButton = close;
                form.ShowDialog(this);
            }
        }

        // About в шапке: окно со ссылками на Telegram и GitHub.
        private void ShowAboutDialog()
        {
            using (var form = CreateAboutForm(OpenExternalLink, Icon))
                form.ShowDialog(this);
        }

        internal static Form CreateAboutForm(Action<string> openLink, Icon icon = null)
        {
            if (openLink == null) openLink = OpenExternalLink;

            var form = new Form
            {
                Name = "AboutDialog",
                Text = Loc.T("О программе — SplitTunnelingVPN", "About — SplitTunnelingVPN"),
                FormBorderStyle = FormBorderStyle.FixedDialog,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(560, 350),
                MinimizeBox = false,
                MaximizeBox = false,
                ShowInTaskbar = false,
                BackColor = CardColor,
                ForeColor = TextColor,
                Font = new Font("Segoe UI", 9.5f),
                AutoScaleMode = AutoScaleMode.Dpi,
                AutoScaleDimensions = new SizeF(96f, 96f)
            };
            if (icon != null)
            {
                try { form.Icon = icon; } catch { }
            }

            var accent = new Panel
            {
                Dock = DockStyle.Left,
                Width = 5,
                BackColor = AccentColor
            };
            var title = new Label
            {
                Name = "lblAboutTitle",
                Text = "SplitTunnelingVPN",
                AutoSize = true,
                Location = new Point(30, 20),
                Font = new Font("Segoe UI Semibold", 15f),
                ForeColor = TextColor,
                BackColor = CardColor
            };
            var subtitle = new Label
            {
                Name = "lblAboutSubtitle",
                Text = Loc.T("Раздельное туннелирование VPN для Windows",
                    "Split tunneling VPN for Windows"),
                AutoSize = true,
                Location = new Point(30, 59),
                ForeColor = MutedColor,
                BackColor = CardColor
            };
            var version = new Label
            {
                Name = "lblAboutVersion",
                Text = Loc.T("Версия ", "Version ") + AppVersion,
                AutoSize = true,
                ForeColor = MutedColor,
                BackColor = CardColor,
                Font = new Font("Segoe UI", 8.5f),
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            var separator = new Panel
            {
                Location = new Point(28, 98),
                Size = new Size(504, 1),
                BackColor = BorderColor
            };
            var linksTitle = new Label
            {
                Name = "lblAboutLinksTitle",
                Text = Loc.T("Полезные ссылки", "Links"),
                AutoSize = true,
                Location = new Point(30, 114),
                ForeColor = MutedColor,
                BackColor = CardColor,
                Font = new Font("Segoe UI Semibold", 8.5f)
            };
            var telegramTitle = new Label
            {
                Text = "Telegram",
                AutoSize = true,
                Location = new Point(30, 145),
                ForeColor = TextColor,
                BackColor = CardColor,
                Font = new Font("Segoe UI Semibold", 9.5f)
            };
            var telegramLink = MakeAboutLink("lnkAboutTelegram", AboutTelegramUrl, openLink);
            telegramLink.Location = new Point(30, 167);
            telegramLink.TabIndex = 0;
            var githubTitle = new Label
            {
                Text = "GitHub",
                AutoSize = true,
                Location = new Point(30, 204),
                ForeColor = TextColor,
                BackColor = CardColor,
                Font = new Font("Segoe UI Semibold", 9.5f)
            };
            var githubLink = MakeAboutLink("lnkAboutRepository", AboutGitHubUrl, openLink);
            githubLink.Location = new Point(30, 226);
            githubLink.TabIndex = 1;
            var hint = new Label
            {
                Text = Loc.T("Ссылки откроются в браузере.", "Links open in your browser."),
                AutoSize = true,
                Location = new Point(30, 264),
                ForeColor = MutedColor,
                BackColor = CardColor,
                Font = new Font("Segoe UI", 8.5f)
            };
            var close = MakeDialogButton(Loc.T("Закрыть", "Close"), "btnAboutClose", false);
            close.DialogResult = DialogResult.OK;
            close.TabIndex = 2;
            close.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;

            form.Controls.Add(accent);
            form.Controls.Add(title);
            form.Controls.Add(subtitle);
            form.Controls.Add(version);
            form.Controls.Add(separator);
            form.Controls.Add(linksTitle);
            form.Controls.Add(telegramTitle);
            form.Controls.Add(telegramLink);
            form.Controls.Add(githubTitle);
            form.Controls.Add(githubLink);
            form.Controls.Add(hint);
            form.Controls.Add(close);

            version.Location = new Point(form.ClientSize.Width - version.Width - 28, 31);
            close.Location = new Point(form.ClientSize.Width - close.Width - 28,
                form.ClientSize.Height - close.Height - 18);
            form.AcceptButton = close;
            form.CancelButton = close;
            return form;
        }

        private static LinkLabel MakeAboutLink(string name, string url, Action<string> openLink)
        {
            var link = new LinkLabel
            {
                Name = name,
                Text = url,
                AutoSize = true,
                ForeColor = TextColor,
                LinkColor = Color.FromArgb(255, 128, 118),
                ActiveLinkColor = Color.White,
                VisitedLinkColor = Color.FromArgb(255, 170, 160),
                LinkBehavior = LinkBehavior.HoverUnderline,
                BackColor = CardColor,
                Font = new Font("Segoe UI", 9.5f),
                Cursor = Cursors.Hand,
                TabStop = true
            };
            link.LinkClicked += (s, e) =>
            {
                try { openLink(url); } catch { }
            };
            return link;
        }

        private static void OpenExternalLink(string url)
        {
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
            catch { }
        }

        private static void OpenProgramFolder()
        {
            try
            {
                Process.Start(new ProcessStartInfo("explorer.exe",
                    "/select,\"" + Application.ExecutablePath + "\"")
                {
                    UseShellExecute = true
                });
            }
            catch { }
        }

        private static Image MakeFolderIcon()
        {
            var bmp = new Bitmap(18, 16);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (var fill = new SolidBrush(Color.FromArgb(224, 190, 90)))
                {
                    g.FillRectangle(fill, 1, 5, 16, 10);
                    g.FillRectangle(fill, 1, 2, 7, 4);
                }
                using (var pen = new Pen(Color.FromArgb(180, 150, 70)))
                    g.DrawRectangle(pen, 1, 5, 15, 9);
            }
            return bmp;
        }

        // серая шестерёнка для кнопки настроек списка
        private static Image MakeGearIcon(int size, Color color)
        {
            var bmp = new Bitmap(size, size);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using (var brush = new SolidBrush(color))
                {
                    float cx = size / 2f, cy = size / 2f;
                    float toothW = size * 0.17f, toothH = size * 0.30f;
                    for (int i = 0; i < 8; i++)
                    {
                        var state = g.Save();
                        g.TranslateTransform(cx, cy);
                        g.RotateTransform(i * 45f);
                        g.FillRectangle(brush, -toothW / 2f, -size * 0.49f, toothW, toothH);
                        g.Restore(state);
                    }
                    float body = size * 0.34f;
                    g.FillEllipse(brush, cx - body, cy - body, body * 2f, body * 2f);
                }
                var oldMode = g.CompositingMode;
                g.CompositingMode = CompositingMode.SourceCopy;
                using (var clear = new SolidBrush(Color.Transparent))
                {
                    float hole = size * 0.13f;
                    g.FillEllipse(clear, size / 2f - hole, size / 2f - hole, hole * 2f, hole * 2f);
                }
                g.CompositingMode = oldMode;
            }
            return bmp;
        }

        // формальная серая галочка для пункта меню (не чекбокс, просто индикатор)
        private static Image MakeCheckMark(bool on)
        {
            var bmp = new Bitmap(16, 16);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                if (on)
                {
                    using (var pen = new Pen(MutedColor, 2f))
                    {
                        pen.StartCap = LineCap.Round;
                        pen.EndCap = LineCap.Round;
                        g.DrawLines(pen, new[]
                        {
                            new PointF(3.5f, 8.5f),
                            new PointF(6.5f, 11.5f),
                            new PointF(12.5f, 4.5f)
                        });
                    }
                }
            }
            return bmp;
        }

        private void SetLanguage(bool english)
        {
            manager.Cfg.Language = english ? "en" : "ru";
            Loc.En = english;
            manager.Cfg.Save(false);
            ApplyLanguage();
        }

        private void ApplyLanguage()
        {
            Text = Loc.T("SplitTunnelingVPN — раздельное туннелирование VPN", "SplitTunnelingVPN — split tunneling VPN");
            if (btnCheck != null) btnCheck.Text = Loc.T("Проверить", "Check");
            if (btnRefresh != null) btnRefresh.Text = Loc.T("Обновить", "Refresh");
            if (lblRefreshEvery != null) lblRefreshEvery.Text = Loc.T("Обновлять каждые:", "Update every:");
            if (lblRefreshUnit != null) lblRefreshUnit.Text = Loc.T("сек", "sec");
            if (btnUndo != null) btnUndo.Text = Loc.T("Назад", "Back");
            if (btnRedo != null) btnRedo.Text = Loc.T("Вперёд", "Forward");
            if (lblBuiltin != null)
            {
                lblBuiltin.Text = Loc.T("Стандартные адреса  ·  standard.txt", "Standard addresses  ·  standard.txt");
                var builtinPanel = lblBuiltin.Parent as Panel;
                if (builtinPanel != null) LayoutBuiltinHeader(builtinPanel);
            }
            if (lblLog != null) lblLog.Text = Loc.T("Журнал", "Journal");
            if (lblDns != null) lblDns.Text = Loc.T("Проверка через Яндекс", "Check via Yandex");
            if (lblMode != null) lblMode.Text = Loc.T("Режим:", "Mode:");
            if (lblLanguageValue != null) lblLanguageValue.Text = Loc.En ? "English ▾" : "Русский ▾";
            if (lblExit != null) lblExit.Text = Loc.T("Выход", "Exit");
            if (langRu != null) langRu.Checked = !Loc.En;
            if (langEn != null) langEn.Checked = Loc.En;

            if (cmbMode != null) UpdateModeButton();
            if (btnTrack != null) UpdateTrackButton();

            if (tray != null) tray.Text = Loc.T("SplitTunnelingVPN — раздельное туннелирование", "SplitTunnelingVPN — split tunneling");
            if (trayOpen != null) trayOpen.Text = Loc.T("Открыть окно", "Open window");
            if (trayExit != null) trayExit.Text = Loc.T("Выход", "Exit");

            if (tips != null)
            {
                tips.SetToolTip(chkAll, Loc.T("Включить или выключить все сайты сразу", "Enable or disable all sites at once"));
                tips.SetToolTip(btnUndo, Loc.T("Отменить последнее изменение списков (Ctrl+Z)",
                    "Undo the last change to the lists (Ctrl+Z)"));
                tips.SetToolTip(btnRedo, Loc.T("Вернуть отменённое изменение (Ctrl+Y)",
                    "Redo the undone change (Ctrl+Y)"));
                tips.SetToolTip(txtSearch, Loc.T(
                    "Поиск по адресам в стандартном списке и Snapshots",
                    "Search addresses in standard addresses and Snapshots"));
                tips.SetToolTip(cmbMode, Loc.T(
                    "«Выбранные игнорируют VPN» — весь трафик идёт через VPN, отмеченные сайты напрямую.\n" +
                    "«Только выбранные через VPN» — весь трафик напрямую, в VPN идут только отмеченные сайты.",
                    "“Selected ignore VPN” — all traffic goes through VPN, selected sites go directly.\n" +
                    "“Only selected via VPN” — all traffic goes directly, only selected sites use VPN."));
                tips.SetToolTip(btnTrack, Loc.T(
                    "Отследить адреса в реальном времени и записать их в Snapshot",
                    "Track addresses in real time and save them to Snapshot"));
                tips.SetToolTip(chkDns, Loc.T(
                    "Спрашивать адреса сайтов у Яндекс DNS (77.88.8.8), а не только у системного. Помогает получать российские адреса для российских сайтов.",
                    "Ask Yandex DNS (77.88.8.8) for site addresses in addition to system DNS. Helps get Russian addresses for Russian sites."));
                tips.SetToolTip(lblListSettings, Loc.T(
                    "Настройки списка: показывать доступность адресов",
                    "List settings: show address availability"));
                tips.SetToolTip(lblExit, Loc.T(
                    "Полностью закрыть SplitTunnelingVPN и снять исключения маршрутов",
                    "Exit SplitTunnelingVPN completely and remove the exception routes"));
            }

            LayoutHeader();
            UpdateMasterCheck();
            UpdateStatus();
            PositionHeaderExtras();
            if (txtSearch != null) SetCueBanner(txtSearch, Loc.T("Поиск по адресу…", "Search by address…"));
        }

        private void AdjustRefreshByWheel(int delta)
        {
            if (txtRefresh == null || delta == 0) return;
            int value;
            if (!int.TryParse(txtRefresh.Text.Trim(), out value)) value = manager.Cfg.RefreshSeconds;
            value += delta > 0 ? 1 : -1;
            SetRefreshSeconds(value);
        }

        private void SetRefreshSeconds(int seconds)
        {
            seconds = Math.Max(5, Math.Min(3600, seconds));
            if (txtRefresh != null) txtRefresh.Text = seconds.ToString();
            if (loading) return;
            if (manager.Cfg.RefreshSeconds == seconds) return;
            manager.Cfg.RefreshSeconds = seconds;
            manager.Cfg.Save(false);
            manager.RescheduleDns();
        }

        private void CommitRefresh()
        {
            if (txtRefresh == null) return;
            int seconds;
            if (!int.TryParse(txtRefresh.Text.Trim(), out seconds)) seconds = 60;
            SetRefreshSeconds(seconds);
            if (txtRefresh != null) txtRefresh.Text = manager.Cfg.RefreshSeconds.ToString();
        }

        private void SetAllEnabled(bool enabled)
        {
            var before = CloneAllGroups();
            SetAllIn(manager.Cfg.Groups, enabled);
            if (before != null) PushUndoSnapshot(before);
            if (!enabled) manager.ClearDnsCache();
            else manager.MarkAllDnsDue();
            QueueListSave(true, false);
            manager.Cfg.Save(false);
            RefreshTree();
            ApplyNow(silent: true);
        }

        private static void SetAllIn(List<SiteGroup> list, bool enabled)
        {
            foreach (var group in list)
            {
                if (group.Snapshot) continue;
                group.Enabled = enabled;
                foreach (var item in group.Items) item.Enabled = enabled;
                SetAllIn(group.Children, enabled);
            }
        }

        private void UpdateMasterCheck()
        {
            bool was = updatingTree;
            updatingTree = true;
            try
            {
                int total = 0, on = 0;
                CountActive(manager.Cfg.Groups, true, ref total, ref on);

                if (total == 0) chkAll.CheckState = CheckState.Unchecked;
                else if (on == total) chkAll.CheckState = CheckState.Checked;
                else if (on == 0) chkAll.CheckState = CheckState.Unchecked;
                else chkAll.CheckState = CheckState.Indeterminate;

                if (on == total) chkAll.Text = Loc.F("Все сайты включены ({0})", "All sites enabled ({0})", total);
                else if (on == 0) chkAll.Text = Loc.F("Все сайты выключены (0 из {0})", "All sites disabled (0 of {0})", total);
                else chkAll.Text = Loc.F("Включено {0} из {1}", "Enabled {0} of {1}", on, total);

                if (manager.Cfg.Inverted)
                {
                    if (on == total) chkAll.Text = Loc.F("Все сайты идут через VPN ({0})", "All sites via VPN ({0})", total);
                    else if (on == 0) chkAll.Text = Loc.F("Через VPN ничего не идёт (0 из {0})", "Nothing goes via VPN (0 of {0})", total);
                    else chkAll.Text = Loc.F("Через VPN: {0} из {1}", "Via VPN: {0} of {1}", on, total);
                }

                // переключатель режима: справа от надписи, а если не влезает — на второй строке
                LayoutHeader();
            }
            finally { updatingTree = was; }
        }

        private void ShowFromTray()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        private void ApplyDarkWindowTheme()
        {
            try
            {
                int dark = 1;
                if (NativeTheme.DwmSetWindowAttribute(Handle, 20, ref dark, sizeof(int)) != 0)
                    NativeTheme.DwmSetWindowAttribute(Handle, 19, ref dark, sizeof(int));
            }
            catch { }
            ApplyDarkThemeRecursive(this);
        }

        private static void ApplyDarkThemeRecursive(Control root)
        {
            if (root == null) return;
            if (root.IsHandleCreated)
            {
                try { NativeTheme.SetWindowTheme(root.Handle, "DarkMode_Explorer", null); }
                catch { }
            }
            foreach (Control child in root.Controls) ApplyDarkThemeRecursive(child);
        }

        // маленький локальный HTTP-сервер для расширения Chrome:
        // расширение шлёт домен, программа сразу добавляет его в стандартные адреса
        private sealed class ExtensionApi : IDisposable
        {
            private static readonly int[] Ports = { 48620, 48621, 48622, 48623, 48624 };
            private const string ClientHeader = "X-STVPN-Client";
            private const string ClientValue = "split-tunneling-vpn-extension/1.0.8";
            private const string ClientValuePrev = "split-tunneling-vpn-extension/1.0.7";
            private const string TokenHeader = "X-STVPN-Token";
            private const string PairHeader = "X-STVPN-Pair";
            private const string PairValue = "stvpn-chrome-extension-1.0.8";
            private const string PairValuePrev = "stvpn-chrome-extension-1.0.7";
            private const int MaxBodyBytes = 1024;
            private readonly MainForm form;
            private readonly string token;
            private HttpListener listener;
            private Thread thread;
            private volatile bool stopping;
            private readonly object rateLock = new object();
            private DateTime rateStart = DateTime.UtcNow;
            private int pingCount, addCount, siteCount;

            public ExtensionApi(MainForm form)
            {
                this.form = form;
                this.token = NewToken();
                foreach (int port in ResolvePorts())
                {
                    var candidate = new HttpListener();
                    try
                    {
                        candidate.Prefixes.Add("http://127.0.0.1:" + port + "/");
                        candidate.Start();
                        listener = candidate;
                        thread = new Thread(Loop) { IsBackground = true, Name = "SplitTunnelingVPN extension API" };
                        thread.Start();
                        Log.Write("API расширения Chrome: порт " + port + " (доступ только для расширения)");
                        return;
                    }
                    catch
                    {
                        try { candidate.Close(); } catch { }
                    }
                }
                Log.Write("API расширения Chrome: нет свободного порта");
            }

            // Служебный env-override для изолированных тестов; в обычной работе —
            // фиксированные порты 48620–48624, которые знает расширение.
            private static int[] ResolvePorts()
            {
                string raw = Environment.GetEnvironmentVariable("SPLITTUNNELINGVPN_API_PORTS");
                if (!string.IsNullOrEmpty(raw))
                {
                    var list = new List<int>();
                    foreach (string part in raw.Split(','))
                    {
                        int port;
                        if (int.TryParse(part.Trim(), out port) && port >= 1024 && port <= 65535)
                            list.Add(port);
                    }
                    if (list.Count > 0) return list.ToArray();
                }
                return Ports;
            }

            private static string NewToken()
            {
                var bytes = new byte[24];
                using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(bytes);
                var sb = new StringBuilder(bytes.Length * 2);
                foreach (byte b in bytes) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }

            private static bool FixedTimeEquals(string a, string b)
            {
                if (a == null || b == null || a.Length != b.Length) return false;
                int diff = 0;
                for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
                return diff == 0;
            }

            private static bool IsLoopbackHost(string host)
            {
                if (string.IsNullOrEmpty(host)) return false;
                return host == "127.0.0.1" || host.StartsWith("127.0.0.1:", StringComparison.Ordinal);
            }

            // kind: 0 — ping, 1 — добавление адреса, 2 — статус/временное исключение сайта
            private bool AllowRate(int kind)
            {
                lock (rateLock)
                {
                    DateTime now = DateTime.UtcNow;
                    if ((now - rateStart).TotalSeconds >= 60)
                    {
                        rateStart = now;
                        pingCount = 0;
                        addCount = 0;
                        siteCount = 0;
                    }
                    if (kind == 1)
                    {
                        if (addCount >= 30) return false;
                        addCount++;
                    }
                    else if (kind == 2)
                    {
                        if (siteCount >= 240) return false;
                        siteCount++;
                    }
                    else
                    {
                        if (pingCount >= 240) return false;
                        pingCount++;
                    }
                    return true;
                }
            }

            private static string ReadBody(HttpListenerRequest request)
            {
                using (var reader = new StreamReader(request.InputStream, Encoding.UTF8))
                    return reader.ReadToEnd().Trim();
            }

            private void Loop()
            {
                while (!stopping && listener != null)
                {
                    HttpListenerContext context = null;
                    try { context = listener.GetContext(); }
                    catch
                    {
                        if (stopping) return;
                        Thread.Sleep(50);
                        continue;
                    }
                    ThreadPool.QueueUserWorkItem(_ => Handle(context));
                }
            }

            private void Handle(HttpListenerContext context)
            {
                try
                {
                    var request = context.Request;
                    var response = context.Response;
                    response.Headers["Cache-Control"] = "no-store";

                    string host = request.Headers["Host"] ?? "";
                    if (!IsLoopbackHost(host))
                    {
                        Send(response, 403, "bad-host", null);
                        return;
                    }
                    string origin = request.Headers["Origin"] ?? "";
                    if (origin.Length > 0 &&
                        !origin.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase))
                    {
                        Send(response, 403, "bad-origin", null);
                        return;
                    }
                    string allowOrigin = origin.Length > 0 ? origin : null;

                    if (string.Equals(request.HttpMethod, "OPTIONS", StringComparison.OrdinalIgnoreCase))
                    {
                        // CORS отвечаем только расширению Chrome, без wildcard и PNA.
                        if (allowOrigin == null)
                        {
                            Send(response, 403, "bad-origin", null);
                            return;
                        }
                        response.Headers["Access-Control-Allow-Origin"] = allowOrigin;
                        response.Headers["Vary"] = "Origin";
                        response.Headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
                        response.Headers["Access-Control-Allow-Headers"] =
                            ClientHeader + ", " + TokenHeader + ", " + PairHeader + ", Content-Type";
                        response.Headers["Access-Control-Max-Age"] = "600";
                        response.StatusCode = 204;
                        response.Close();
                        return;
                    }

                    string client = request.Headers[ClientHeader] ?? "";
                    string pair = request.Headers[PairHeader] ?? "";
                    bool currentClient = FixedTimeEquals(client, ClientValue) && FixedTimeEquals(pair, PairValue);
                    bool prevClient = FixedTimeEquals(client, ClientValuePrev) && FixedTimeEquals(pair, PairValuePrev);
                    if (!currentClient && !prevClient)
                    {
                        Send(response, 403, "bad-client", allowOrigin);
                        return;
                    }

                    string path = (request.Url.AbsolutePath ?? "/").TrimEnd('/').ToLowerInvariant();
                    if (path == "/ping")
                    {
                        if (!string.Equals(request.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase))
                        {
                            Send(response, 405, "bad-method", allowOrigin);
                            return;
                        }
                        if (!AllowRate(0))
                        {
                            Send(response, 429, "rate-limited", allowOrigin);
                            return;
                        }
                        // Токен одноразовый на запуск; сторонняя страница не может
                        // прочитать ответ из-за отсутствия для неё CORS-заголовков.
                        Send(response, 200, token, allowOrigin);
                        return;
                    }
                    if (path == "/add")
                    {
                        if (!string.Equals(request.HttpMethod, "POST", StringComparison.OrdinalIgnoreCase))
                        {
                            Send(response, 405, "bad-method", allowOrigin);
                            return;
                        }
                        if (!AllowRate(1))
                        {
                            Send(response, 429, "rate-limited", allowOrigin);
                            return;
                        }
                        string supplied = request.Headers[TokenHeader] ?? "";
                        if (!FixedTimeEquals(supplied, token))
                        {
                            Send(response, 403, "bad-token", allowOrigin);
                            return;
                        }
                        if (request.ContentLength64 < 0 || request.ContentLength64 > MaxBodyBytes)
                        {
                            Send(response, 400, "bad", allowOrigin);
                            return;
                        }
                        string body = ReadBody(request);
                        string result = form.AddAddressFromExtensionBlocking(body);
                        Send(response, 200, result, allowOrigin);
                        return;
                    }
                    if (path == "/site-status" || path == "/site-exclude" || path == "/site-reset")
                    {
                        if (!string.Equals(request.HttpMethod, "POST", StringComparison.OrdinalIgnoreCase))
                        {
                            Send(response, 405, "bad-method", allowOrigin);
                            return;
                        }
                        if (!AllowRate(2))
                        {
                            Send(response, 429, "rate-limited", allowOrigin);
                            return;
                        }
                        string supplied = request.Headers[TokenHeader] ?? "";
                        if (!FixedTimeEquals(supplied, token))
                        {
                            Send(response, 403, "bad-token", allowOrigin);
                            return;
                        }
                        if (request.ContentLength64 < 0 || request.ContentLength64 > MaxBodyBytes)
                        {
                            Send(response, 400, "bad", allowOrigin);
                            return;
                        }
                        string body = ReadBody(request);
                        string result;
                        if (path == "/site-status")
                        {
                            if (body.Length == 0) { Send(response, 400, "bad", allowOrigin); return; }
                            result = form.SiteStatusFromExtensionBlocking(body);
                        }
                        else if (path == "/site-exclude")
                        {
                            int bar = body.IndexOf('|');
                            if (bar != 1 || (body[0] != '0' && body[0] != '1'))
                            {
                                Send(response, 400, "bad", allowOrigin);
                                return;
                            }
                            string siteHost = body.Substring(bar + 1).Trim();
                            if (siteHost.Length == 0) { Send(response, 400, "bad", allowOrigin); return; }
                            bool exclude = body[0] == '1';
                            result = form.SetSiteExcludedFromExtensionBlocking(siteHost, exclude);
                        }
                        else
                        {
                            if (body.Length == 0) { Send(response, 400, "bad", allowOrigin); return; }
                            result = form.ResetSiteConnectionsFromExtensionBlocking(body);
                        }
                        Send(response, 200, result, allowOrigin);
                        return;
                    }

                    Send(response, 404, "not found", allowOrigin);
                }
                catch
                {
                    try { context.Response.Abort(); } catch { }
                }
            }

            private static void Send(HttpListenerResponse response, int status, string body, string allowOrigin)
            {
                response.StatusCode = status;
                if (allowOrigin != null)
                {
                    response.Headers["Access-Control-Allow-Origin"] = allowOrigin;
                    response.Headers["Vary"] = "Origin";
                }
                byte[] data = Encoding.UTF8.GetBytes(body ?? "");
                response.ContentType = "text/plain; charset=utf-8";
                response.ContentLength64 = data.Length;
                try { response.OutputStream.Write(data, 0, data.Length); } catch { }
                response.Close();
            }

            public void Dispose()
            {
                stopping = true;
                try
                {
                    if (listener != null)
                    {
                        listener.Stop();
                        listener.Close();
                    }
                }
                catch { }
                listener = null;
            }
        }

        private static class NativeTheme
        {
            [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
            public static extern int SetWindowTheme(IntPtr hWnd, string appName, string idList);

            [DllImport("dwmapi.dll")]
            public static extern int DwmSetWindowAttribute(IntPtr hWnd, int attribute, ref int value, int size);
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            // Завершение Windows/сеанса тоже должно сохранить Snapshot и вернуть
            // полный туннель, а не просто уничтожить трекер.
            if (!smoke && !exitRequested && e.CloseReason != CloseReason.UserClosing)
                exitRequested = true;
            if (!exitRequested && !smoke && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                if (!ballonShown)
                {
                    ballonShown = true;
                    tray.ShowBalloonTip(3000,
                        Loc.T("SplitTunnelingVPN работает", "SplitTunnelingVPN is running"),
                        Loc.T("Программа осталась в трее. Полный выход — правой кнопкой по значку.",
                            "The program is still in the tray. Right-click the icon to exit fully."), ToolTipIcon.Info);
                }
                return;
            }

            // Окно прячем сразу, а маршруты снимаем в фоне: иначе выход
            // заметно тормозит на удалении маршрутов через route.exe.
            if (exitRequested && !smoke && !exitCleanupFinished)
            {
                e.Cancel = true;
                if (!exitCleanupStarted)
                {
                    exitCleanupStarted = true;
                    exiting = true;
                    try { manager.BeginShutdown(); } catch { }
                    Hide();
                    try { if (tray != null) tray.Visible = false; } catch { }
                    try { if (extensionApi != null) { extensionApi.Dispose(); extensionApi = null; } } catch { }
                    NetworkTracker trackerToSave = tracker;
                    tracker = null;
                    if (trackUiTimer != null) trackUiTimer.Stop();
                    if (searchTimer != null) searchTimer.Stop();
                    try
                    {
                        if (worker != null) { worker.Dispose(); worker = null; }
                        if (healthWorker != null) { healthWorker.Dispose(); healthWorker = null; }
                    }
                    catch { }

                    ThreadPool.QueueUserWorkItem(_ => CompleteExitCleanup(trackerToSave));
                }
                return;
            }

            try
            {
                try { StopTrackingOnExit(); } catch { }
                try { FlushListWrites(3000); } catch { }
                try { if (manager != null) manager.FlushDnsCache(); } catch { }
                if (searchTimer != null) { searchTimer.Stop(); searchTimer.Dispose(); searchTimer = null; }
                if (trackUiTimer != null) { trackUiTimer.Stop(); trackUiTimer.Dispose(); trackUiTimer = null; }
                if (worker != null) { worker.Dispose(); worker = null; }
                if (healthWorker != null) { healthWorker.Dispose(); healthWorker = null; }
                if (extensionApi != null) { extensionApi.Dispose(); extensionApi = null; }
                if (tray != null) { tray.Visible = false; tray.Dispose(); tray = null; }
                if (wheelFilter != null) { Application.RemoveMessageFilter(wheelFilter); wheelFilter = null; }
                Log.Line -= OnLogLine;
            }
            catch { }
        }

        // Завершение в фоне: дождаться текущего Sync, сохранить активный
        // Snapshot, снять маршруты и вернуть полный туннель в инверсии,
        // дождаться записи списков и только потом закрыть окно.
        private void CompleteExitCleanup(NetworkTracker trackerToSave)
        {
            try
            {
                var wait = Stopwatch.StartNew();
                while (Volatile.Read(ref busy) != 0 && wait.ElapsedMilliseconds < 15000) Thread.Sleep(50);
                // Дожидаемся сохранения Snapshot, которое могло быть запущено
                // за мгновение до выхода (StopTrackingAndSave уже обнулил tracker).
                // Это также исключает одновременное создание SnapshotN из двух мест.
                try { snapshotSaveIdle.Wait(6000); } catch { }
                try
                {
                    if (trackerToSave != null)
                    {
                        try
                        {
                            trackerToSave.Stop(trackerToSave.ElapsedSeconds < 6);
                            var group = BuildTrackedSnapshotGroup(trackerToSave);
                            if (group != null)
                            {
                                if (manager.Cfg.SnapshotLoadFailed)
                                    Log.Write("Snapshot при выходе не записан: snapshot.txt не был прочитан при старте.");
                                else
                                {
                                    manager.Cfg.Groups.Add(group);
                                    QueueListSave(false, true);
                                    Log.Write("Snapshot при выходе сохранён: " + group.Title + " (" + group.Items.Count + " адресов)");
                                    if (trackerToSave.IsApplicationMode)
                                        Log.Write("Snapshot приложения: " + string.Join(", ", trackerToSave.TargetApps.ToArray()));
                                }
                            }
                            else Log.Write("Snapshot: адреса не найдены.");
                        }
                        catch (Exception ex) { Log.Write("Snapshot при выходе: " + ex.Message); }
                        finally { try { trackerToSave.Dispose(); } catch { } }
                    }
                }
                catch { }

                try
                {
                    if (manager != null && manager.NeedsRollback())
                    {
                        manager.RollbackRoutes();
                        if (manager.NeedsRollback())
                            Log.Write("не все маршруты удалось снять при выходе — повторю при следующем запуске");
                        else Log.Write("исключения сняты при выходе");
                    }
                }
                catch (Exception ex) { Log.Write("не удалось снять маршруты при выходе: " + ex.Message); }

                try { if (manager != null) manager.FlushDnsCache(); } catch { }
                FlushListWrites(7000);
                try { if (manager != null) manager.Cfg.Save(false); } catch { }
            }
            catch (Exception ex) { Log.Write("ошибка завершения: " + ex.Message); }
            finally
            {
                exitCleanupFinished = true;
                BeginInvokeSafe(() =>
                {
                    exitRequested = true;
                    Close();
                });
            }
        }

        private static void StyleDialogButton(Button button)
        {
            button.FlatStyle = FlatStyle.Flat;
            button.BackColor = ControlBack;
            button.ForeColor = TextColor;
            button.FlatAppearance.BorderColor = ControlBorder;
            button.FlatAppearance.MouseOverBackColor = Color.FromArgb(46, 49, 58);
            button.Cursor = Cursors.Hand;
        }

        // Кнопка окна настроек: сама растёт под размер шрифта/DPI, поэтому
        // подписи «Сохранить», «Выбрать» и «Сбросить» не обрезаются.
        private static Button MakeDialogButton(string text, string name, bool primary)
        {
            var button = new Button
            {
                Name = name,
                Text = text,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                MinimumSize = new Size(92, 34),
                Padding = new Padding(10, 2, 10, 2),
                Margin = new Padding(6, 0, 0, 0)
            };
            StyleDialogButton(button);
            if (primary)
            {
                button.BackColor = AccentColor;
                button.ForeColor = Color.White;
                button.FlatAppearance.MouseOverBackColor = Color.FromArgb(240, 70, 66);
            }
            return button;
        }

        private static void ApplyDarkMenu(ContextMenuStrip menu)
        {
            menu.Renderer = new ToolStripProfessionalRenderer(new DarkMenuColorTable()) { RoundedEdges = false };
            menu.BackColor = CardColor;
            menu.ForeColor = TextColor;
            menu.ShowImageMargin = false;
            foreach (ToolStripItem item in menu.Items) item.ForeColor = TextColor;
        }

        private sealed class DarkMenuColorTable : ProfessionalColorTable
        {
            public override Color ToolStripDropDownBackground { get { return CardColor; } }
            public override Color ImageMarginGradientBegin { get { return CardColor; } }
            public override Color ImageMarginGradientMiddle { get { return CardColor; } }
            public override Color ImageMarginGradientEnd { get { return CardColor; } }
            public override Color MenuBorder { get { return ControlBorder; } }
            public override Color MenuItemBorder { get { return BorderColor; } }
            public override Color MenuItemSelected { get { return Color.FromArgb(56, 60, 70); } }
            public override Color MenuItemSelectedGradientBegin { get { return Color.FromArgb(56, 60, 70); } }
            public override Color MenuItemSelectedGradientEnd { get { return Color.FromArgb(56, 60, 70); } }
            public override Color SeparatorDark { get { return ControlBorder; } }
            public override Color SeparatorLight { get { return ControlBorder; } }
            public override Color ToolStripBorder { get { return ControlBorder; } }
        }

        // тонкая полоса прокрутки журнала: фон совпадает с фоном журнала,
        // видна только сама «палочка»
        private sealed class LogScrollBar : Control
        {
            private readonly RichTextBox box;
            private bool dragging;

            public LogScrollBar(RichTextBox box)
            {
                this.box = box;
                Dock = DockStyle.Right;
                Width = 10;
                BackColor = CardColor;
                Cursor = Cursors.Hand;
                SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                         ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);

                box.TextChanged += (s, e) => Invalidate();
                box.Resize += (s, e) => Invalidate();
                box.SelectionChanged += (s, e) => Invalidate();
            }

            private void Metrics(out int total, out int first, out int visible)
            {
                total = Math.Max(1, box.GetLineFromCharIndex(box.TextLength) + 1);
                first = box.GetLineFromCharIndex(box.GetCharIndexFromPosition(new Point(1, 1)));
                int lineHeight = Math.Max(1, box.Font.Height);
                visible = Math.Max(1, (box.ClientSize.Height - 2) / lineHeight);
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                using (var back = new SolidBrush(BackColor))
                    e.Graphics.FillRectangle(back, ClientRectangle);

                int total, first, visible;
                Metrics(out total, out first, out visible);
                if (total <= visible) return;

                int thumbHeight = Math.Max(24, (int)((double)Height * visible / total));
                int maxTop = Math.Max(0, Height - thumbHeight);
                int top = (int)((double)first / Math.Max(1, total - visible) * maxTop);
                top = Math.Max(0, Math.Min(maxTop, top));

                using (var thumb = new SolidBrush(Color.FromArgb(145, 149, 159)))
                    e.Graphics.FillRectangle(thumb, (Width - 4) / 2, top, 4, thumbHeight);
            }

            public void ScrollBy(int lines)
            {
                int total, first, visible;
                Metrics(out total, out first, out visible);
                if (total <= visible) return;
                ScrollToLine(Math.Max(0, Math.Min(total - 1, first + lines)));
            }

            private void ScrollToY(int y)
            {
                int total, first, visible;
                Metrics(out total, out first, out visible);
                if (total <= visible) return;

                int thumbHeight = Math.Max(24, (int)((double)Height * visible / total));
                int maxTop = Math.Max(1, Height - thumbHeight);
                double ratio = (double)(y - thumbHeight / 2) / maxTop;
                ratio = Math.Max(0, Math.Min(1, ratio));
                int target = (int)Math.Round(ratio * (total - visible));
                ScrollToLine(target);
            }

            private void ScrollToLine(int line)
            {
                int index = box.GetFirstCharIndexFromLine(line);
                if (index < 0) return;
                box.SelectionStart = index;
                box.SelectionLength = 0;
                box.ScrollToCaret();
                Invalidate();
            }

            protected override void OnMouseDown(MouseEventArgs e)
            {
                if (e.Button == MouseButtons.Left)
                {
                    dragging = true;
                    ScrollToY(e.Y);
                }
                base.OnMouseDown(e);
            }

            protected override void OnMouseMove(MouseEventArgs e)
            {
                if (dragging) ScrollToY(e.Y);
                base.OnMouseMove(e);
            }

            protected override void OnMouseUp(MouseEventArgs e)
            {
                dragging = false;
                base.OnMouseUp(e);
            }
        }

        // перехватывает колесо мыши над полем секунд: +1 / -1 за щелчок
        private sealed class WheelRouter : IMessageFilter
        {
            private readonly MainForm form;
            public WheelRouter(MainForm form) { this.form = form; }

            public bool PreFilterMessage(ref Message m)
            {
                const int WM_MOUSEWHEEL = 0x020A;
                if (m.Msg != WM_MOUSEWHEEL) return false;
                var box = form.txtRefresh;
                if (box == null || box.IsDisposed || !box.Visible) return false;

                long lp = m.LParam.ToInt64();
                int sx = (short)(lp & 0xFFFF);
                int sy = (short)((lp >> 16) & 0xFFFF);
                if (!box.ClientRectangle.Contains(box.PointToClient(new Point(sx, sy)))) return false;

                int delta = (short)((m.WParam.ToInt64() >> 16) & 0xFFFF);
                form.AdjustRefreshByWheel(delta);
                return true;
            }
        }
    }

    // ------------------------------------------------------------------ вход

    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            // не разгоняем пул потоков: работа и так ограничена несколькими параллельными задачами
            try
            {
                int threads = Math.Max(4, Math.Min(8, Environment.ProcessorCount));
                ThreadPool.SetMinThreads(threads, threads);
                // утилита не должна отбирать процессор у игр и других программ
                Process.GetCurrentProcess().PriorityClass = ProcessPriorityClass.BelowNormal;
            }
            catch { }

            bool selfTest = args.Any(a => a.Equals("--selftest", StringComparison.OrdinalIgnoreCase));
            bool uiSmoke = args.Any(a => a.Equals("--uismoke", StringComparison.OrdinalIgnoreCase));
            bool uiShot = args.Any(a => a.Equals("--uishot", StringComparison.OrdinalIgnoreCase));
            bool uiSmall = args.Any(a => a.Equals("--small", StringComparison.OrdinalIgnoreCase));
            bool repair = args.Any(a => a.Equals("--repair", StringComparison.OrdinalIgnoreCase));
            bool apply = args.Any(a => a.Equals("--apply", StringComparison.OrdinalIgnoreCase));
            bool health = args.Any(a => a.Equals("--health", StringComparison.OrdinalIgnoreCase));
            bool probeArg = args.Any(a => a.Equals("--probe", StringComparison.OrdinalIgnoreCase));
            bool uiCapture = args.Any(a => a.Equals("--uicapture", StringComparison.OrdinalIgnoreCase));

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // необработанные исключения пишем в журнал со стеком — чтобы понимать причину
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (s, e) =>
            {
                try { Log.Write("НЕОБРАБОТАННОЕ ИСКЛЮЧЕНИЕ (UI): " + e.Exception); } catch { }
                try
                {
                    MessageBox.Show(e.Exception.ToString(), "SplitTunnelingVPN — ошибка (подробности в журнале)",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                catch { }
            };
            AppDomain.CurrentDomain.UnhandledException += (s, e) =>
            {
                try { Log.Write("НЕОБРАБОТАННОЕ ИСКЛЮЧЕНИЕ: " + e.ExceptionObject); } catch { }
            };

            if (apply)
            {
                var cfg = Config.Load();
                var mgr = new RouteManager(cfg);
                mgr.Sync(true);
                Console.WriteLine("режим: " + (cfg.Inverted ? "инверсия (в VPN только отмеченные)" : "обычный (всё в VPN, отмеченные — напрямую)"));
                Console.WriteLine("прямых маршрутов: " + mgr.Applied.Count + ", через VPN: " + mgr.AppliedVpn.Count);
                return;
            }

            if (repair)
            {
                var cfg = Config.Load();
                cfg.Save(true);
                int groups = 0, items = 0;
                CountStandard(cfg.Groups, ref groups, ref items);
                Console.WriteLine("стандартных групп: " + groups + ", адресов: " + items);
                Console.WriteLine("standard.txt: " + Config.StandardPath);
                return;
            }

            if (selfTest)
            {
                var cfg = Config.Load();
                var mgr = new RouteManager(cfg);
                var info = mgr.Detect();
                var addrMap = Net.AddressToInterface();
                Console.WriteLine("интерфейсов по адресам: " + addrMap.Count);
                Console.WriteLine("VPN: " + (info.VpnActive ? info.VpnIface : "не подключён"));
                Console.WriteLine("Шлюз напрямую: " + info.LanGw + " (" + info.LanIface + ", index " + info.LanIndex + ")");
                Console.WriteLine("Маршрутов: " + info.RouteCount);
                Console.WriteLine("Групп: " + cfg.Groups.Count + ", адресов: " + cfg.Groups.Sum(g => g.Items.Count));
                foreach (var g in cfg.Groups)
                {
                    Console.WriteLine("[" + g.Title + "]" + (g.Enabled ? "" : " (выкл)") + " адресов: " + g.Items.Count);
                    foreach (var it in g.Items.Take(4)) Console.WriteLine("    " + (it.Enabled ? "+" : "-") + it.Value);
                }
                foreach (var g in cfg.Groups.Take(3))
                {
                    foreach (var it in g.Items.Take(1))
                    {
                        if (it.Value.Contains("/")) continue;
                        Console.WriteLine(it.Value + ": " + mgr.Describe(it.Value).Replace(Environment.NewLine, " | "));
                    }
                }
                return;
            }

            if (probeArg)
            {
                int pi = Array.FindIndex(args, a => a.Equals("--probe", StringComparison.OrdinalIgnoreCase));
                string target = pi >= 0 && pi + 1 < args.Length ? args[pi + 1] : "";
                Console.WriteLine(target + ": " + HealthCheck.ProbeDebug(target) + " -> probe=" + HealthCheck.Probe(target));
                return;
            }

            if (health)
            {
                var cfg = Config.Load();
                var mgr = new RouteManager(cfg);
                mgr.RefreshForHealth();
                var snap = HealthCheck.Run(cfg, mgr);
                int total = 0, ok = 0, nets = 0;
                int down = 0;
                PrintHealth(cfg.Groups, true, "", snap, ref total, ref ok, ref nets, ref down);
                Console.WriteLine("итого: " + ok + "/" + total + ", сетей не проверяется: " + nets + ", недоступно: " + down);
                return;
            }

            if (uiSmoke || uiShot || uiCapture)
            {
                var form = new MainForm(true);
                if (uiSmoke) { form.Opacity = 0; form.ShowInTaskbar = false; }
                if (uiCapture)
                {
                    // служебный режим: снимок окна в PNG для проверки интерфейса
                    form.ShowInTaskbar = false;
                    form.StartPosition = FormStartPosition.Manual;
                    form.Location = new Point(-4000, -4000);
                }
                if (uiShot || uiCapture) form.ExpandAllOnShow = true;
                if (uiSmall) { form.MinimumSize = new Size(600, 500); form.ClientSize = new Size(700, 600); }
                if (uiCapture)
                {
                    int argIndex = Array.FindIndex(args, a => a.Equals("--uicapture", StringComparison.OrdinalIgnoreCase));
                    string shotPath = argIndex >= 0 && argIndex + 1 < args.Length
                        ? args[argIndex + 1]
                        : Path.Combine(Path.GetTempPath(), "split-ui.png");
                    var wait = new System.Windows.Forms.Timer { Interval = 35000 };
                    wait.Tick += (s, e) =>
                    {
                        wait.Stop();
                        try
                        {
                            form.ScrollTreesToTop();
                            form.StartPosition = FormStartPosition.Manual;
                            form.Location = new Point(30, 30);
                            form.TopMost = true;
                            form.Activate();
                            form.Refresh();
                            Application.DoEvents();
                            if (Array.IndexOf(args, "--menu") >= 0)
                            {
                                form.OpenSettingsMenuForCapture();
                                Application.DoEvents();
                            }
                            Thread.Sleep(700);
                            Application.DoEvents();
                            using (var bmp = new Bitmap(form.Width, form.Height))
                            {
                                using (var g = Graphics.FromImage(bmp))
                                    g.CopyFromScreen(form.Left, form.Top, 0, 0, form.Size);
                                bmp.Save(shotPath, ImageFormat.Png);
                            }
                            form.TopMost = false;
                        }
                        catch { }
                        form.Close();
                    };
                    form.Shown += (s, e) =>
                    {
                        wait.Start();
                        ThreadPool.QueueUserWorkItem(_ =>
                        {
                            try { form.ForceHealthRefresh(); } catch { }
                        });
                    };
                }
                else
                {
                    int smokeMs = 2000;
                    int overrideMs;
                    if (int.TryParse(Environment.GetEnvironmentVariable("SPLITTUNNELINGVPN_SMOKE_MS"), out overrideMs) &&
                        overrideMs >= 500) smokeMs = overrideMs;
                    var closer = new System.Windows.Forms.Timer { Interval = uiShot ? 4000 : smokeMs };
                    closer.Tick += (s, e) => { closer.Stop(); form.Close(); };
                    form.Shown += (s, e) => closer.Start();
                }
                Application.Run(form);
                return;
            }

            bool created;
            using (var mutex = new Mutex(true, "SplitTunnelingVPN_SingleInstance", out created))
            {
                if (!created)
                {
                    MessageBox.Show("SplitTunnelingVPN уже запущен — ищите значок щита в трее.", "SplitTunnelingVPN",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                Application.Run(new MainForm(false));
            }
        }

        private static void CountStandard(List<SiteGroup> groups, ref int groupsCount, ref int itemsCount)
        {
            foreach (var group in groups)
            {
                if (!group.Builtin) continue;
                groupsCount++;
                itemsCount += group.Items.Count;
                CountStandard(group.Children, ref groupsCount, ref itemsCount);
            }
        }

        // диагностический режим --health: печать счётчиков без интерфейса
        private static void PrintHealth(IEnumerable<SiteGroup> groups, bool parentEnabled, string indent,
            HealthCheck.Snapshot snap, ref int total, ref int ok, ref int nets, ref int down)
        {
            foreach (var group in groups)
            {
                if (group.Snapshot) continue;
                bool effective = parentEnabled && group.Enabled;
                var counts = HealthCheck.Count(group, parentEnabled, snap);
                total += counts.Total;
                ok += counts.Ok;
                nets += counts.Networks;
                down += counts.Down.Count;
                string line = indent + "[" + group.Title + (effective ? "" : " (выкл)") + "]";
                if (counts.Total > 0) line += "  " + counts.Ok + "/" + counts.Total;
                if (counts.Networks > 0) line += "  сетей: " + counts.Networks + " (не проверяются)";
                Console.WriteLine(line);
                if (counts.Down.Count > 0)
                    Console.WriteLine(indent + "  не отвечают: " + string.Join(", ", counts.Down.Take(12).ToArray()) +
                                      (counts.Down.Count > 12 ? " …" : ""));
                PrintHealth(group.Children, effective, indent + "  ", snap, ref total, ref ok, ref nets, ref down);
            }
        }
    }
}
