using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using SplitTunnelingVPN;

namespace SplitTunnelingVPN.Tests
{
    // Небольшая проверка UI-логики без реального изменения маршрутов (запуск без
    // прав администратора; приложение при этом не сможет менять таблицу).
    internal static class UiProbe
    {
        private static int failures;
        private static BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;

        private static void Check(bool condition, string name)
        {
            Console.WriteLine((condition ? "PASS " : "FAIL ") + name);
            if (!condition) failures++;
        }

        private static object Field(object target, string name)
        {
            return target.GetType().GetField(name, flags).GetValue(target);
        }

        private static object Call(object target, string name, params object[] args)
        {
            var method = target.GetType().GetMethod(name, flags);
            if (method == null) throw new Exception("method not found: " + name);
            return method.Invoke(target, args);
        }

        private static TreeNode FindNode(TreeNodeCollection nodes, Predicate<TreeNode> predicate)
        {
            foreach (TreeNode n in nodes)
            {
                if (predicate(n)) return n;
                var found = FindNode(n.Nodes, predicate);
                if (found != null) return found;
            }
            return null;
        }

        private static Control FindControl(Control root, string name)
        {
            foreach (Control c in root.Controls)
            {
                if (c.Name == name) return c;
                var found = FindControl(c, name);
                if (found != null) return found;
            }
            return null;
        }

        private static void Pump(int milliseconds)
        {
            var end = Environment.TickCount + milliseconds;
            while (Environment.TickCount < end)
            {
                Application.DoEvents();
                Thread.Sleep(15);
            }
        }

        private static Rectangle DropLine(TreeView tree)
        {
            var field = tree.GetType().GetField("dropLine", flags);
            return field == null ? Rectangle.Empty : (Rectangle)field.GetValue(tree);
        }

        private static Rectangle DropHighlight(TreeView tree)
        {
            var field = tree.GetType().GetField("dropHighlight", flags);
            return field == null ? Rectangle.Empty : (Rectangle)field.GetValue(tree);
        }

        private static Point FindBlankPoint(TreeView tree)
        {
            foreach (TreeNode root in tree.Nodes) root.Collapse();
            Application.DoEvents();
            for (int y = tree.ClientSize.Height - 6; y >= 0; y -= 4)
            {
                for (int x = tree.ClientSize.Width / 2; x < tree.ClientSize.Width - 20; x += 20)
                    if (tree.GetNodeAt(x, y) == null) return new Point(x, y);
            }
            return new Point(-1, -1);
        }

        private static DragEventArgs DragArgsAt(TreeView tree, TreeNode node, double fraction, TreeNode dragged = null)
        {
            int y = node.Bounds.Top + Math.Max(1, (int)(node.Bounds.Height * fraction));
            var point = tree.PointToScreen(new Point(node.Bounds.Left + 20, y));
            var data = new DataObject();
            data.SetData(typeof(TreeNode), dragged ?? node);
            return new DragEventArgs(data, 0,
                point.X, point.Y, DragDropEffects.Move, DragDropEffects.Move);
        }

        [STAThread]
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            if (!exeDir.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) &&
                exeDir.IndexOf("\\Temp\\stvpn-", StringComparison.OrdinalIgnoreCase) < 0)
            {
                Console.Error.WriteLine("Запускайте UiProbe из отдельной временной папки: он пишет standard.txt рядом с exe.");
                Environment.Exit(2);
            }
            string data = Path.Combine(exeDir, "data");
            Directory.CreateDirectory(data);
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_DATA", data);
            File.WriteAllText(Path.Combine(exeDir, "standard.txt"),
                "[Outer]\n  [Inner]\n    x.example\n    y.example\n[Second]\n  z.example\n", Encoding.UTF8);
            File.WriteAllText(Path.Combine(exeDir, "snapshot.txt"),
                "[Snapshot1]\n  snap.example\n", Encoding.UTF8);
            File.WriteAllText(Path.Combine(data, "config.txt"),
                "# test\n[settings]\nHealthCheck=false\nRefreshSeconds=3600\nUseDirectDns=false\n", Encoding.UTF8);

            Application.EnableVisualStyles();
            var form = new MainForm(true);
            form.Opacity = 0;
            form.ShowInTaskbar = false;
            form.Show();
            Pump(700);

            var tree = (TreeView)Field(form, "treeBuiltin");
            var cfg = (Config)Field(form, "manager").GetType().GetField("Cfg").GetValue(Field(form, "manager"));
            Check(tree.Nodes.Count == 2, "Дерево построено");
            tree.SelectedNode = tree.Nodes[0];
            var blankPoint = FindBlankPoint(tree);
            Check(blankPoint.X >= 0, "Найдено пустое место в списке");
            Call(form, "Tree_MouseUp", tree, new MouseEventArgs(MouseButtons.Left, 1, blankPoint.X, blankPoint.Y, 0));
            Check(tree.SelectedNode == null, "Левый клик по пустому месту снимает выделение");

            var lblLanguage = (Label)Field(form, "lblLanguage");
            var lblExit = (Label)Field(form, "lblExit");
            Check(lblExit != null && lblLanguage != null && lblExit.Text == "Выход" &&
                  lblExit.ForeColor == lblLanguage.ForeColor && lblExit.Parent == lblLanguage.Parent &&
                  lblExit.Top > lblLanguage.Top,
                "Кнопка «Выход» в шапке под Language, в том же цвете");

            var aboutLinks = new List<string>();
            using (var about = MainForm.CreateAboutForm(aboutLinks.Add, null))
            {
                var aboutTelegram = FindControl(about, "lnkAboutTelegram") as LinkLabel;
                var aboutRepository = FindControl(about, "lnkAboutRepository") as LinkLabel;
                Check(about.Name == "AboutDialog" &&
                      aboutTelegram != null && aboutTelegram.Text == "https://t.me/PetrErmolaevVFX/135" &&
                      aboutRepository != null && aboutRepository.Text == "https://github.com/ermperson/SplitTunnelingVPN",
                    "Окно About содержит ссылки на Telegram и GitHub");

                var onLinkClicked = typeof(LinkLabel).GetMethod("OnLinkClicked",
                    BindingFlags.Instance | BindingFlags.NonPublic);
                if (onLinkClicked != null)
                {
                    if (aboutTelegram != null)
                        onLinkClicked.Invoke(aboutTelegram,
                            new object[] { new LinkLabelLinkClickedEventArgs(new LinkLabel.Link()) });
                    if (aboutRepository != null)
                        onLinkClicked.Invoke(aboutRepository,
                            new object[] { new LinkLabelLinkClickedEventArgs(new LinkLabel.Link()) });
                }
                Check(aboutLinks.SequenceEqual(new[]
                    {
                        "https://t.me/PetrErmolaevVFX/135",
                        "https://github.com/ermperson/SplitTunnelingVPN"
                    }),
                    "Ссылки в окне About ведут на Telegram и репозиторий");
            }

            Loc.En = true;
            using (var aboutEn = MainForm.CreateAboutForm(aboutLinks.Add, null))
            {
                var subtitleEn = FindControl(aboutEn, "lblAboutSubtitle");
                Check(aboutEn.Text == "About — SplitTunnelingVPN" &&
                      subtitleEn != null && subtitleEn.Text == "Split tunneling VPN for Windows",
                    "Окно About переведено на английский");
            }
            Loc.En = false;

            bool sawAbout = false;
            var aboutCloser = new System.Windows.Forms.Timer { Interval = 80 };
            aboutCloser.Tick += (s, e) =>
            {
                var aboutForm = Application.OpenForms.Cast<Form>().FirstOrDefault(f => f.Name == "AboutDialog");
                if (aboutForm == null) return;
                aboutCloser.Stop();
                sawAbout = FindControl(aboutForm, "lnkAboutTelegram") is LinkLabel &&
                           FindControl(aboutForm, "lnkAboutRepository") is LinkLabel;
                aboutForm.Close();
            };
            aboutCloser.Start();
            var lblAbout = (LinkLabel)Field(form, "lblAbout");
            var onAboutClicked = typeof(LinkLabel).GetMethod("OnLinkClicked",
                BindingFlags.Instance | BindingFlags.NonPublic);
            if (onAboutClicked != null)
                onAboutClicked.Invoke(lblAbout,
                    new object[] { new LinkLabelLinkClickedEventArgs(new LinkLabel.Link()) });
            aboutCloser.Dispose();
            Check(sawAbout, "Нажатие About открывает окно со ссылками");

            var headerRow = (Panel)Field(form, "headerRow");
            var lblMode = (Label)Field(form, "lblMode");
            var modeControl = (Control)Field(form, "cmbMode");
            int oldHeaderWidth = headerRow.Width;
            int oldModeTop = lblMode.Top;
            int oldModeControlTop = modeControl.Top;
            headerRow.Width = 320;
            Call(form, "LayoutHeader");
            Check(headerRow.Height == 42 && lblMode.Top == oldModeTop && modeControl.Top == oldModeControlTop,
                "При сужении окна режим не переносится вниз, а обрезается справа");
            headerRow.Width = oldHeaderWidth;
            Call(form, "LayoutHeader");

            var lblBuiltin = (Label)Field(form, "lblBuiltin");
            var builtinHeaderPanel = lblBuiltin.Parent as Panel;
            var txtSearch = (TextBox)Field(form, "txtSearch");
            var lblListSettings = (Label)Field(form, "lblListSettings");
            int oldBuiltinHeaderWidth = builtinHeaderPanel.Width;
            builtinHeaderPanel.Width = 420;
            Call(form, "LayoutBuiltinHeader", builtinHeaderPanel);
            Check(txtSearch.Visible && txtSearch.Left >= lblListSettings.Right,
                "При сужении поле поиска не залезает под шестерёнку настроек");
            builtinHeaderPanel.Width = 320;
            Call(form, "LayoutBuiltinHeader", builtinHeaderPanel);
            Check(!txtSearch.Visible || txtSearch.Left >= lblListSettings.Right,
                "В узкой панели поиск скрывается/обрезается, а не перекрывает настройки");
            builtinHeaderPanel.Width = oldBuiltinHeaderWidth;
            Call(form, "LayoutBuiltinHeader", builtinHeaderPanel);

            var btnTrack = (FlatButton)Field(form, "btnTrack");
            Check(btnTrack.SubText == "(All)", "Индикатор режима Snapshot: (All)");
            cfg.SnapshotMode = "apps";
            cfg.SnapshotApps = new List<string> { "chrome.exe", "game.exe" };
            Call(form, "UpdateTrackButton");
            Check(btnTrack.SubText == "Applications (2)", "Индикатор режима Snapshot: Applications (2)");
            cfg.SnapshotMode = "all";
            Call(form, "UpdateTrackButton");
            Check(btnTrack.SubText == "(All)", "Индикатор возвращается к (All)");
            cfg.SnapshotApps = new List<string>();

            // Правый клик по Snapshot Rec открывает отдельное окно настроек.
            int originalLimit = cfg.SnapshotLimitSeconds;
            bool settingsOpened = false, settingsSaved = false;
            var settingsTimer = new System.Windows.Forms.Timer { Interval = 120 };
            settingsTimer.Tick += (s, e) =>
            {
                Form dlg = null;
                foreach (Form f in Application.OpenForms)
                    if (f != form && f.Text == "Настройки Snapshot Rec") { dlg = f; break; }
                if (dlg == null) return;
                settingsTimer.Stop();
                var cmb = (ComboBox)FindControl(dlg, "cmbSnapshotScope");
                var chk = (CheckBox)FindControl(dlg, "chkSnapshotFull");
                var tb = (TextBox)FindControl(dlg, "txtSnapshotLimit");
                var pick = (Button)FindControl(dlg, "btnSnapshotPickApps");
                var save = (Button)FindControl(dlg, "btnSnapshotSettingsSave");
                var cancel = (Button)FindControl(dlg, "btnSnapshotSettingsCancel");
                var reset = (Button)FindControl(dlg, "btnSnapshotSettingsReset");
                Check(cmb != null && chk != null && tb != null && pick != null && save != null && cancel != null && reset != null,
                    "Окно настроек Snapshot Rec открылось и содержит все поля");
                if (cmb == null || chk == null || tb == null || pick == null || save == null || reset == null)
                {
                    if (cancel != null) cancel.PerformClick();
                    return;
                }
                settingsOpened = true;
                Check(cmb.Items.Count == 2 && cmb.SelectedIndex == 0, "Настройка «Отслеживать»: Всё / Приложения");
                Check(!chk.Checked && chk.Enabled, "Полное отслеживание по умолчанию выключено");
                Check(!pick.Enabled, "Выбор приложений недоступен в режиме «Всё»");
                cmb.SelectedIndex = 1;
                var summary = FindControl(dlg, "lblSnapshotAppsSummary") as Label;
                Check(pick.Enabled && summary != null &&
                      summary.Text.IndexOf("не выбраны", StringComparison.OrdinalIgnoreCase) >= 0,
                    "В режиме «Приложения» доступен выбор приложений");
                cmb.SelectedIndex = 0;
                Check(!pick.Enabled, "При возврате к «Всё» выбор приложений снова недоступен");
                chk.Checked = true;
                tb.Text = "180";
                reset.PerformClick();
                Check(cmb.SelectedIndex == 0 && !chk.Checked && tb.Text == "600",
                    "Кнопка «Сбросить» возвращает настройки по умолчанию");
                chk.Checked = true;
                tb.Text = "180";
                settingsSaved = true;
                save.PerformClick();
            };
            settingsTimer.Start();
            Call(form, "ShowSnapshotSettings");
            settingsTimer.Stop();
            settingsTimer.Dispose();
            Check(settingsOpened && settingsSaved, "Окно настроек Snapshot Rec сохранило настройки");
            Check(cfg.SnapshotMode == "all" && cfg.SnapshotEtw && cfg.SnapshotLimitSeconds == 180,
                "Настройки из окна применились (All, ETW, 180 с)");
            cfg.SnapshotEtw = false;
            cfg.SnapshotLimitSeconds = originalLimit;
            cfg.Save(false);
            Call(form, "UpdateTrackButton");

            // Режим «Приложения» с пустым списком: сохраняется, (None), запись не стартует.
            cfg.SnapshotApps = new List<string>();
            cfg.SnapshotMode = "all";
            bool emptyDialogDone = false;
            var emptyTimer = new System.Windows.Forms.Timer { Interval = 120 };
            emptyTimer.Tick += (s, e) =>
            {
                Form dlg = null;
                foreach (Form f in Application.OpenForms)
                    if (f != form && f.Text == "Настройки Snapshot Rec") { dlg = f; break; }
                if (dlg == null) return;
                emptyTimer.Stop();
                var cmb = (ComboBox)FindControl(dlg, "cmbSnapshotScope");
                var save = (Button)FindControl(dlg, "btnSnapshotSettingsSave");
                var summary = FindControl(dlg, "lblSnapshotAppsSummary") as Label;
                if (cmb != null && save != null)
                {
                    cmb.SelectedIndex = 1;
                    Check(summary != null && summary.Text.IndexOf("не идёт", StringComparison.OrdinalIgnoreCase) >= 0,
                        "Пустой список в режиме «Приложения»: запись не идёт");
                    emptyDialogDone = true;
                    save.PerformClick();
                }
            };
            emptyTimer.Start();
            Call(form, "ShowSnapshotSettings");
            emptyTimer.Stop();
            emptyTimer.Dispose();
            Check(emptyDialogDone && cfg.SnapshotMode == "apps" && cfg.SnapshotApps.Count == 0,
                "Пустой список приложений можно сохранить");
            Call(form, "UpdateTrackButton");
            Check(btnTrack.SubText == "(None)", "При пустом списке кнопка показывает (None)");
            Call(form, "ToggleTracking");
            Check((NetworkTracker)Field(form, "tracker") == null, "При пустом списке запись не запускается");
            cfg.SnapshotMode = "all";
            cfg.Save(false);
            Call(form, "UpdateTrackButton");

            // Окно выбора приложений: сброс выделения.
            bool pickerResetTested = false;
            var pickerTimer = new System.Windows.Forms.Timer { Interval = 120 };
            pickerTimer.Tick += (s, e) =>
            {
                Form picker = null;
                foreach (Form f in Application.OpenForms)
                    if (f != form && f.Text == "Приложения для Snapshot Rec") { picker = f; break; }
                if (picker == null) return;
                pickerTimer.Stop();
                var list = FindControl(picker, "lstSnapshotApps") as CheckedListBox;
                var reset = FindControl(picker, "btnSnapshotPickerReset") as Button;
                var cancel = FindControl(picker, "btnSnapshotPickerCancel") as Button;
                var select = FindControl(picker, "btnSnapshotPickerSelect") as Button;
                var count = FindControl(picker, "lblSnapshotAppsCount") as Label;
                Check(list != null && reset != null && cancel != null && select != null && count != null,
                    "Окно выбора приложений содержит список, сброс и кнопки");
                if (list != null && reset != null && count != null && list.Items.Count > 0)
                {
                    list.SetItemChecked(0, true);
                    bool wasChecked = list.CheckedItems.Count == 1 && count.Text.EndsWith("1");
                    reset.PerformClick();
                    pickerResetTested = wasChecked && list.CheckedItems.Count == 0 && count.Text.EndsWith("0");
                }
                if (select != null) select.PerformClick();
                else if (cancel != null) cancel.PerformClick();
            };
            pickerTimer.Start();
            var emptyPick = (List<string>)Call(form, "ShowApplicationPicker", form, new List<string>());
            pickerTimer.Stop();
            pickerTimer.Dispose();
            Check(pickerResetTested, "Кнопка «Сбросить» снимает все галки приложений");
            Check(emptyPick != null && emptyPick.Count == 0, "Пустой выбор приложений разрешён");

            var outer = FindNode(tree.Nodes, n => (n.Tag as SiteGroup) != null && ((SiteGroup)n.Tag).Title == "Outer");
            var inner = FindNode(tree.Nodes, n => (n.Tag as SiteGroup) != null && ((SiteGroup)n.Tag).Title == "Inner");
            var x = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "x.example");
            var y = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "y.example");
            var z = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "z.example");
            Check(outer != null && inner != null && x != null && y != null && z != null, "Найдены узлы дерева");

            var outerGroup = (SiteGroup)outer.Tag;
            var innerGroup = (SiteGroup)inner.Tag;

            // Снятие одного адреса идёт в Undo и не ломает предков.
            Call(form, "ToggleTreeCheck", x);
            Check(!((SiteItem)x.Tag).Enabled, "Галка адреса снята");
            Check(innerGroup.Enabled && outerGroup.Enabled, "Родители остались включены");
            Check(!inner.Checked && !outer.Checked, "Частичное состояние отражено у предков");
            var undo = (System.Collections.IList)Field(form, "undoStack");
            Check(undo.Count == 1, "Переключение галки попало в Undo");

            Call(form, "UndoStandard");
            Pump(250);
            tree = (TreeView)Field(form, "treeBuiltin");
            x = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "x.example");
            Check(((SiteItem)x.Tag).Enabled, "Undo вернул галку");
            Call(form, "RedoStandard");
            Pump(250);
            tree = (TreeView)Field(form, "treeBuiltin");
            x = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "x.example");
            Check(!((SiteItem)x.Tag).Enabled, "Redo снова снял галку");
            Call(form, "UndoStandard");
            Pump(250);

            // Снятие обоих адресов вложенной папки должно выключить и предков.
            tree = (TreeView)Field(form, "treeBuiltin");
            outer = FindNode(tree.Nodes, n => (n.Tag as SiteGroup) != null && ((SiteGroup)n.Tag).Title == "Outer");
            inner = FindNode(tree.Nodes, n => (n.Tag as SiteGroup) != null && ((SiteGroup)n.Tag).Title == "Inner");
            x = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "x.example");
            y = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "y.example");
            outerGroup = (SiteGroup)outer.Tag;
            innerGroup = (SiteGroup)inner.Tag;
            Call(form, "ToggleTreeCheck", x);
            Call(form, "ToggleTreeCheck", y);
            Check(!innerGroup.Enabled, "Inner выключен после снятия обоих адресов");
            Check(!outerGroup.Enabled, "Outer выключен после опустошения Inner");
            Pump(350);
            Call(form, "UndoStandard");
            Call(form, "UndoStandard");
            Pump(350);
            tree = (TreeView)Field(form, "treeBuiltin");
            outer = FindNode(tree.Nodes, n => (n.Tag as SiteGroup) != null && ((SiteGroup)n.Tag).Title == "Outer");
            inner = FindNode(tree.Nodes, n => (n.Tag as SiteGroup) != null && ((SiteGroup)n.Tag).Title == "Inner");
            x = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "x.example");
            y = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "y.example");
            Check(((SiteGroup)inner.Tag).Enabled && ((SiteGroup)outer.Tag).Enabled && ((SiteItem)x.Tag).Enabled && ((SiteItem)y.Tag).Enabled, "Два Undo вернули вложенную структуру");

            // Добавление адреса и сохранение в файл.
            Call(form, "AddEntries", "new.example, 1.2.3.4/99", true, false, false);
            Pump(400);
            var newItem = FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "new.example");
            Check(newItem != null, "AddEntries добавил адрес в дерево");
            Call(form, "FlushListWrites", 3000);
            Check(File.ReadAllText(Path.Combine(exeDir, "standard.txt"), Encoding.UTF8).Contains("new.example"), "Добавленный адрес записан в standard.txt");

            // Статус сайта и временное исключение через мост расширения.
            tree = (TreeView)Field(form, "treeBuiltin");
            typeof(MainForm).GetField("activeTree", flags).SetValue(form, tree);
            Call(form, "AddEntries", "vk.ru", true, true, false);
            Pump(350);
            string siteStatus = (string)Call(form, "SiteStatusFromExtensionBlocking", "www.vk.ru");
            Check(siteStatus == "1|1|0|0|vk.ru", "Статус сайта: www-вариант найден в списках и активен");
            string excludedStatus = (string)Call(form, "SetSiteExcludedFromExtensionBlocking", "vk.ru", true);
            Check(excludedStatus.StartsWith("1|1|1|") && excludedStatus.EndsWith("|vk.ru"),
                "Временное исключение включается через мост расширения");
            string restoredStatus = (string)Call(form, "SetSiteExcludedFromExtensionBlocking", "vk.ru", false);
            Check(restoredStatus == "1|1|0|0|vk.ru", "Временное исключение снимается через мост расширения");
            string unknownStatus = (string)Call(form, "SiteStatusFromExtensionBlocking", "not-listed.example");
            Check(unknownStatus == "0|0|0|0|not-listed.example", "Отсутствующий в списках сайт не предлагает исключение");
            Call(form, "AddEntries", "198.51.100.0/24", true, true, false);
            Pump(300);
            string ipStatus = (string)Call(form, "SiteStatusFromExtensionBlocking", "198.51.100.55");
            Check(ipStatus == "1|1|0|0|198.51.100.55", "Статус IP-адреса, входящего в подсеть списка");

            // Поиск и очистка.
            var search = (TextBox)Field(form, "txtSearch");
            search.Text = "z.example";
            Pump(450);
            tree = (TreeView)Field(form, "treeBuiltin");
            Check(FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "z.example") != null, "Поиск оставляет совпавший адрес");
            Check(FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "x.example") == null, "Поиск скрывает несовпавшие адреса");
            Call(form, "ClearSearchAndRestore");
            Pump(450);
            tree = (TreeView)Field(form, "treeBuiltin");
            Check(FindNode(tree.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "x.example") != null, "Очистка поиска возвращает адреса");

            // Произвольный порядок папок, подпапок и адресов + синяя линия
            // вставки при перетаскивании.
            var orderParent = new SiteGroup("OrderTest") { Builtin = true };
            var subA = new SiteGroup("SubA") { Builtin = true };
            var subB = new SiteGroup("SubB") { Builtin = true };
            subA.AppendItem(new SiteItem("sub-a.example"));
            subB.AppendItem(new SiteItem("sub-b.example"));
            orderParent.AppendGroup(subA);
            orderParent.AppendGroup(subB);
            orderParent.AppendItem(new SiteItem("addr-a.example"));
            orderParent.AppendItem(new SiteItem("addr-b.example"));
            cfg.Groups.Add(orderParent);
            Call(form, "RefreshTree");
            Pump(250);
            tree = (TreeView)Field(form, "treeBuiltin");
            typeof(MainForm).GetField("activeTree", flags).SetValue(form, tree);
            var orderNode = FindNode(tree.Nodes, n => n.Tag == orderParent);
            Check(orderNode != null, "Узел для проверки перемещения найден");
            orderNode.Expand();
            orderNode.EnsureVisible();
            Pump(100);
            var subANode = FindNode(orderNode.Nodes, n => n.Tag == subA);
            var subBNode = FindNode(orderNode.Nodes, n => n.Tag == subB);
            var addrANode = FindNode(orderNode.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "addr-a.example");
            var addrBNode = FindNode(orderNode.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "addr-b.example");
            Check(subANode != null && subBNode != null && addrANode != null && addrBNode != null,
                "Вложенные папки и адреса для перемещения найдены");
            Func<string> orderText = () => string.Join(",",
                orderParent.OrderedEntries().Select(e => e is SiteGroup ? ((SiteGroup)e).Title : ((SiteItem)e).Value));
            Check(orderText() == "SubA,SubB,addr-a.example,addr-b.example", "Исходный смешанный порядок");

            var over = DragArgsAt(tree, subANode, 0.1, subBNode);
            Call(form, "Tree_DragOver", tree, over);
            Pump(30);
            var hintLine = DropLine(tree);
            Check(!hintLine.IsEmpty && hintLine.Top <= subANode.Bounds.Top + 1,
                "При перетаскивании показывается синяя линия вставки");
            Check(over.Effect == DragDropEffects.Move, "Перетаскивание подпапки к подпапке разрешено");
            Call(form, "Tree_DragDrop", tree, DragArgsAt(tree, subANode, 0.1, subBNode));
            Pump(300);
            Check(orderText() == "SubB,SubA,addr-a.example,addr-b.example",
                "Подпапку можно поставить перед другой подпапкой");
            Check(DropLine((TreeView)Field(form, "treeBuiltin")).IsEmpty,
                "После отпускания синяя линия вставки убирается");
            tree = (TreeView)Field(form, "treeBuiltin");
            var movedSubBNode = FindNode(tree.Nodes, n => n.Tag == subB);
            Check(movedSubBNode != null && !movedSubBNode.IsExpanded,
                "Перемещённая папка не раскрывается после переноса");

            tree = (TreeView)Field(form, "treeBuiltin");
            orderNode = FindNode(tree.Nodes, n => n.Tag == orderParent);
            orderNode.Expand();
            orderNode.EnsureVisible();
            Pump(100);
            subANode = FindNode(orderNode.Nodes, n => n.Tag == subA);
            addrBNode = FindNode(orderNode.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "addr-b.example");
            Call(form, "Tree_DragDrop", tree, DragArgsAt(tree, addrBNode, 0.9, subANode));
            Pump(300);
            Check(orderText() == "SubB,addr-a.example,addr-b.example,SubA",
                "Подпапку можно переставить после адреса");

            tree = (TreeView)Field(form, "treeBuiltin");
            orderNode = FindNode(tree.Nodes, n => n.Tag == orderParent);
            orderNode.Expand();
            orderNode.EnsureVisible();
            Pump(100);
            subBNode = FindNode(orderNode.Nodes, n => n.Tag == subB);
            addrBNode = FindNode(orderNode.Nodes, n => (n.Tag as SiteItem) != null && ((SiteItem)n.Tag).Value == "addr-b.example");
            Call(form, "Tree_DragDrop", tree, DragArgsAt(tree, subBNode, 0.1, addrBNode));
            Pump(300);
            Check(orderText() == "addr-b.example,SubB,addr-a.example,SubA",
                "Адрес можно поставить перед подпапкой");

            tree = (TreeView)Field(form, "treeBuiltin");
            orderNode = FindNode(tree.Nodes, n => n.Tag == orderParent);
            orderNode.Expand();
            orderNode.EnsureVisible();
            Pump(100);
            subANode = FindNode(orderNode.Nodes, n => n.Tag == subA);
            var insideOver = DragArgsAt(tree, orderNode, 0.5, subANode);
            Call(form, "Tree_DragOver", tree, insideOver);
            Pump(30);
            var highlighted = DropHighlight(tree);
            Check(!highlighted.IsEmpty && highlighted.Height >= orderNode.Bounds.Height,
                "Папка-получатель подсвечивается при перетаскивании внутрь");
            Check(!DropLine(tree).IsEmpty && DropLine(tree).Top >= highlighted.Bottom - 2,
                "При вложении синяя линия стоит в конце содержимого папки");
            Call(form, "Tree_DragLeave", tree, EventArgs.Empty);
            Pump(30);
            Check(DropHighlight(tree).IsEmpty && DropLine(tree).IsEmpty,
                "Подсветка и линия убираются при уходе курсора");

            Call(form, "NormalizeEntries");
            Pump(300);
            Check(orderText() == "addr-b.example,SubB,addr-a.example,SubA",
                "Нормализация адресов при запуске сохраняет смешанный порядок");

            // Активный Snapshot при выходе.
            var tracker = (NetworkTracker)Field(form, "tracker");
            Check(tracker == null, "Трекер не запущен");
            form.Close();
            Pump(500);

            // Выход в обычном режиме: активный Snapshot должен сохраниться,
            // а не потеряться вместе с трекером.
            var form2 = new MainForm(false);
            form2.Opacity = 0;
            form2.ShowInTaskbar = false;
            form2.Show();
            Pump(700);
            var tracker2 = new NetworkTracker();
            tracker2.Start();
            var addresses = (HashSet<string>)tracker2.GetType().GetField("addresses", flags).GetValue(tracker2);
            lock (addresses) addresses.Add("203.0.113.7");
            typeof(MainForm).GetField("tracker", flags).SetValue(form2, tracker2);
            typeof(MainForm).GetField("exitRequested", flags).SetValue(form2, true);
            form2.Close();
            Pump(2500);
            string snapText = File.ReadAllText(Path.Combine(exeDir, "snapshot.txt"), Encoding.UTF8);
            Check(snapText.Contains("203.0.113.7") && snapText.Contains("Snapshot"), "Активный Snapshot сохранён при выходе");

            // Остановка Snapshot и сразу выход: фоновая запись должна успеть завершиться.
            var form3 = new MainForm(false);
            form3.Opacity = 0;
            form3.ShowInTaskbar = false;
            form3.Show();
            Pump(700);
            var tracker3 = new NetworkTracker();
            tracker3.Start();
            var addresses3 = (HashSet<string>)tracker3.GetType().GetField("addresses", flags).GetValue(tracker3);
            lock (addresses3) addresses3.Add("203.0.113.8");
            typeof(MainForm).GetField("tracker", flags).SetValue(form3, tracker3);
            Call(form3, "StopTrackingAndSave", false);
            typeof(MainForm).GetField("exitRequested", flags).SetValue(form3, true);
            form3.Close();
            Pump(2500);
            snapText = File.ReadAllText(Path.Combine(exeDir, "snapshot.txt"), Encoding.UTF8);
            Check(snapText.Contains("203.0.113.8"), "Snapshot, остановленный прямо перед выходом, успел сохраниться");

            Console.WriteLine(failures == 0 ? "ALL UI TESTS PASSED" : "FAILURES: " + failures);
            Environment.Exit(failures == 0 ? 0 : 1);
        }
    }
}
