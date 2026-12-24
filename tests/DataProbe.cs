using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using SplitTunnelingVPN;

namespace SplitTunnelingVPN.Tests
{
    // Проверка загрузки/сохранения списков, резервных копий и валидации адресов.
    // Запускать в отдельной временной папке: Config.ExeDir — папка этого exe.
    internal static class DataProbe
    {
        private static int failures;

        private static void Check(bool condition, string name)
        {
            Console.WriteLine((condition ? "PASS " : "FAIL ") + name);
            if (!condition) failures++;
        }

        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            if (!exeDir.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) &&
                exeDir.IndexOf("\\Temp\\stvpn-", StringComparison.OrdinalIgnoreCase) < 0)
            {
                Console.Error.WriteLine("Запускайте DataProbe из отдельной временной папки: он пишет standard.txt рядом с exe.");
                Environment.Exit(2);
            }
            string data = Path.Combine(exeDir, "data");
            Directory.CreateDirectory(data);
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_DATA", data);

            // Нормальное сохранение и чтение.
            var cfg = new Config();
            cfg.Groups.Add(new SiteGroup("Тест") { Builtin = true, Items = { new SiteItem("one.example"), new SiteItem("two.example", false) } });
            cfg.Groups.Add(new SiteGroup("Snapshot1") { Snapshot = true, Enabled = false, Items = { new SiteItem("snap.example") } });
            cfg.RefreshSeconds = 77;
            cfg.HealthCheck = false;
            cfg.SnapshotMode = "apps";
            cfg.SnapshotApps = new List<string> { "chrome.exe", "game.exe" };
            cfg.SnapshotEtw = true;
            cfg.Save(true);
            Check(File.Exists(Config.StandardPath) && File.Exists(Config.SnapshotPath) && File.Exists(Config.FilePath), "Save(true) создаёт три файла");

            var loaded = Config.Load();
            Check(!loaded.StandardLoadFailed && !loaded.SnapshotLoadFailed, "Flags after normal load");
            Check(loaded.RefreshSeconds == 77 && !loaded.HealthCheck, "Настройки прочитаны");
            Check(loaded.SnapshotMode == "apps" && loaded.SnapshotApps.Count == 2 &&
                  loaded.SnapshotApps.Contains("game.exe") && loaded.SnapshotEtw &&
                  loaded.SnapshotAppsMode, "Настройки Snapshot-приложений и ETW прочитаны");
            var emptyAppsMode = new Config { SnapshotMode = "apps" };
            Check(emptyAppsMode.SnapshotAppsMode && emptyAppsMode.SnapshotApps.Count == 0,
                "Режим «Приложения» с пустым списком допустим");
            Check(loaded.Groups.Count == 2 && loaded.Groups[0].Items.Count == 2 && !loaded.Groups[0].Items[1].Enabled, "standard.txt прочитан с состоянием");
            Check(loaded.Groups[1].Snapshot && loaded.Groups[1].Items.Count == 1, "snapshot.txt прочитан");

            // Вторая запись должна оставить .bak с предыдущей версией.
            cfg.Groups[0].Items.Add(new SiteItem("three.example"));
            cfg.Save(true);
            Check(File.Exists(Config.StandardPath + ".bak") && !File.ReadAllText(Config.StandardPath + ".bak").Contains("three.example"), "standard.txt.bak хранит предыдущую версию");
            cfg.Save(true);
            Check(File.ReadAllText(Config.StandardPath + ".bak").Contains("three.example"), "Повторная запись обновляет .bak");

            // Валидация адресов.
            Check(Config.NormalizeEntry("https://DTF.ru/music") == "dtf.ru", "URL нормализуется в домен");
            Check(Config.NormalizeEntry("87.240.128.0/18") == "87.240.128.0/18", "CIDR принимается");
            Check(Config.NormalizeEntry("999.999.999.999") == null, "Неверные октеты отклоняются");
            Check(Config.NormalizeEntry("1.2.3.4/99") == null, "Неверный префикс отклоняется");
            Check(Config.NormalizeEntry("*vk.com") == null, "Wildcard отклоняется");
            Check(Config.NormalizeEntry("http://1.2.3.4/999") == "1.2.3.4", "IP с путём превращается в IP");
            Check(Config.NormalizeExtensionDomain("new.example") == "new.example", "API принимает домен");
            Check(Config.NormalizeExtensionDomain("1.2.3.4") == null && Config.NormalizeExtensionDomain("10.0.0.0/8") == null, "API отклоняет IP/CIDR");

            // Занятый primary: ошибка чтения не должна считаться пустым файлом.
            string orig = File.ReadAllText(Config.StandardPath, Encoding.UTF8);
            bool failed;
            File.Delete(Config.StandardPath + ".bak");
            using (var lockStream = new FileStream(Config.StandardPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var bad = Config.Load();
                Check(bad.StandardLoadFailed && !bad.SnapshotLoadFailed, "Занятый standard.txt помечается как ошибка чтения");
                var list = Config.LoadStandard(out failed);
                Check(failed && list.Count == 0, "LoadStandard возвращает failed=true");
            }
            Check(File.ReadAllText(Config.StandardPath, Encoding.UTF8) == orig, "Ошибка чтения не меняет файл");

            // Резервная копия: primary занят, .bak читается.
            File.WriteAllText(Config.StandardPath + ".bak", "[Recovered]\n  recovered.example\n", Encoding.UTF8);
            using (var lockStream = new FileStream(Config.StandardPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var recovered = Config.Load();
                Check(!recovered.StandardLoadFailed && recovered.Groups.Any(g => g.Title == "Recovered"), "При занятом primary читается .bak");
            }
            File.Delete(Config.StandardPath);
            var withoutPrimary = Config.Load();
            Check(!withoutPrimary.StandardLoadFailed && withoutPrimary.Groups.Any(g => g.Title == "Recovered"), "Если primary отсутствует, читается .bak");

            // Хост текущей вкладки для сопоставления со списками.
            Check(Config.NormalizeSiteHost("https://WWW.VK.ru/blank.php?rkn=1") == "vk.ru" &&
                  Config.NormalizeSiteHost("m.vk.ru.") == "m.vk.ru" &&
                  Config.NormalizeSiteHost("1.2.3.4:8080") == "1.2.3.4",
                "Хост вкладки нормализуется: lowercase, без www/порта/пути");
            Check(Config.NormalizeSiteHost("localhost") == null &&
                  Config.NormalizeSiteHost("bad host") == null &&
                  Config.NormalizeSiteHost("*.vk.ru") == null,
                "Некорректный хост вкладки отклоняется");

            // После отката URL-исключений старые строки с полным URL должны
            // снова приводиться к домену и дедуплицироваться с основанием.
            string legacyList = Path.Combine(exeDir, "legacy-url-lines.txt");
            File.WriteAllText(legacyList,
                "[Chrome]\n  https://vk.ru/blank.php?rkn=226823602\n  vk.ru\n", Encoding.UTF8);
            var legacyParsed = Config.ParseStandardFile(legacyList);
            Check(legacyParsed != null && legacyParsed.Count == 1 && legacyParsed[0].Items.Count == 1 &&
                  legacyParsed[0].Items[0].Value == "vk.ru",
                "Старые URL-строки после отката приводятся к домену и дедуплицируются");

            // Более свежий legacy-файл в %APPDATA% имеет приоритет.
            string legacy = Path.Combine(data, "standard.txt");
            File.WriteAllText(legacy, "[Legacy]\n  legacy.example\n", Encoding.UTF8);
            File.SetLastWriteTimeUtc(legacy, DateTime.UtcNow.AddMinutes(5));
            var newest = Config.Load();
            Check(newest.Groups.Any(g => g.Title == "Legacy"), "Выбирается более свежий standard.txt в AppData");

            // Смешанный порядок папок, подпапок и адресов должен пережить
            // запись и повторное чтение, а не превращаться снова в
            // «сначала все папки, потом все адреса».
            string orderFile = Path.Combine(exeDir, "order.txt");
            File.WriteAllText(orderFile,
                "[Parent]\n  first.example\n  [Child]\n    child.example\n  middle.example\n  [SecondChild]\n    second.example\n  last.example\n",
                Encoding.UTF8);
            var orderParsed = Config.ParseStandardFile(orderFile);
            var orderParent = orderParsed.Find(g => g.Title == "Parent");
            Func<SiteGroup, List<string>> orderNames = group =>
                group.OrderedEntries().Select(e => e is SiteGroup ? "[" + ((SiteGroup)e).Title + "]" : ((SiteItem)e).Value).ToList();
            string orderGot = orderParent == null ? "" : string.Join(",", orderNames(orderParent));
            Check(orderGot == "first.example,[Child],middle.example,[SecondChild],last.example",
                "Смешанный порядок адресов и подпапок читается из файла");
            string writtenOrder = Config.StandardText(orderParsed, false);
            string orderFile2 = Path.Combine(exeDir, "order2.txt");
            File.WriteAllText(orderFile2, writtenOrder, Encoding.UTF8);
            var orderParsed2 = Config.ParseStandardFile(orderFile2);
            var orderParent2 = orderParsed2.Find(g => g.Title == "Parent");
            string orderGot2 = orderParent2 == null ? "" : string.Join(",", orderNames(orderParent2));
            Check(orderGot2 == orderGot, "Смешанный порядок сохраняется после записи и повторного чтения");
            Check(writtenOrder.IndexOf("first.example") < writtenOrder.IndexOf("[Child]") &&
                  writtenOrder.IndexOf("[Child]") < writtenOrder.IndexOf("middle.example") &&
                  writtenOrder.IndexOf("middle.example") < writtenOrder.IndexOf("[SecondChild]"),
                "Писатель standard.txt сохраняет папки между адресами");

            Console.WriteLine(failures == 0 ? "ALL DATA TESTS PASSED" : "FAILURES: " + failures);
            Environment.Exit(failures == 0 ? 0 : 1);
        }
    }
}
