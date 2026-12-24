using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using SplitTunnelingVPN;

namespace SplitTunnelingVPN.Tests
{
    // Проверяет, что быстрый путь по DNS-кэшу не теряет явные IP/CIDR.
    // Запускать из временной папки; маршруты менять права не позволят.
    internal static class RouteProbe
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
                Console.Error.WriteLine("Запускайте RouteProbe из отдельной временной папки.");
                Environment.Exit(2);
            }
            string data = Path.Combine(exeDir, "data");
            Directory.CreateDirectory(data);
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_DATA", data);

            // Свежий кэш с одним доменом.
            File.WriteAllText(Path.Combine(data, "dns-cache.txt"),
                DateTime.UtcNow.Ticks + "\texample.com\t93.184.216.34/255.255.255.255\n", Encoding.UTF8);

            var cfg = new Config { UseDirectDns = false, RefreshSeconds = 3600 };
            var g = new SiteGroup("Test") { Builtin = true };
            g.Items.Add(new SiteItem("example.com"));
            g.Items.Add(new SiteItem("203.0.113.7")); // нового IP в кэше нет
            g.Items.Add(new SiteItem("198.51.100.0/24"));
            cfg.Groups.Add(g);

            var mgr = new RouteManager(cfg);
            mgr.Sync(true); // первый Sync использует быстрый кэш
            var map = mgr.CurrentMap;
            Check(map != null, "CurrentMap построен");
            if (map != null)
            {
                Check(map.ContainsKey("203.0.113.7/255.255.255.255"), "Новый явный IP попал в карту при быстром старте");
                Check(map.ContainsKey("198.51.100.0/255.255.255.0"), "Новая подсеть попала в карту при быстром старте");
                Check(map.ContainsKey("93.184.216.34/255.255.255.255"), "Адрес из DNS-кэша сохранён");
            }

            // После полного сброса кэша карта должна строиться заново, а не из старого кэша.
            mgr.ClearDnsCache();
            mgr.Sync(true);
            Check(mgr.CurrentMap != null && mgr.CurrentMap.ContainsKey("203.0.113.7/255.255.255.255"), "После ClearDnsCache явный IP снова в карте");

            // Временное исключение сайта из списка: действует ограниченное время
            // и не меняет сами списки/галки.
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_TEMP_EXCLUDE_SECONDS", "1");
            var tempCfg = new Config { UseDirectDns = false, RefreshSeconds = 3600 };
            var vk = new SiteGroup("VK") { Builtin = true };
            vk.Items.Add(new SiteItem("vk.ru"));
            tempCfg.Groups.Add(vk);
            var tempMgr = new RouteManager(tempCfg);
            Check(tempMgr.TempExcludeDurationSeconds == 1, "Временное исключение: тестовый таймер 1 с");
            Check(!tempMgr.IsTempExcluded("vk.ru") && tempMgr.GetTempExcludeRemainingSeconds("vk.ru") == 0,
                "Временное исключение: по умолчанию сайт не исключён");
            tempMgr.SetTempExcluded("vk.ru", true);
            Check(tempMgr.IsTempExcluded("vk.ru") && tempMgr.GetTempExcludeRemainingSeconds("vk.ru") == 1,
                "Временное исключение: сайт исключён, остаток времени считается");
            Check(vk.Items[0].Enabled && vk.Enabled, "Временное исключение не меняет галки и списки");
            Thread.Sleep(1150);
            Check(!tempMgr.IsTempExcluded("vk.ru") && tempMgr.GetTempExcludeRemainingSeconds("vk.ru") == 0,
                "Временное исключение: по истечении времени сайт автоматически возвращается в список");
            tempMgr.SetTempExcluded("vk.ru", true);
            tempMgr.SetTempExcluded("vk.ru", false);
            Check(!tempMgr.IsTempExcluded("vk.ru"), "Временное исключение: снимается вручную досрочно");
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_TEMP_EXCLUDE_SECONDS", null);

            Console.WriteLine(failures == 0 ? "ALL ROUTE TESTS PASSED" : "FAILURES: " + failures);
            Environment.Exit(failures == 0 ? 0 : 1);
        }
    }
}
