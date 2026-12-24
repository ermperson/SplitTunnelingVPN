using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using SplitTunnelingVPN;

namespace SplitTunnelingVPN.Tests
{
    // Проверка нативного чтения маршрутов, UDP-DNS и структуры MIB_IPFORWARD_ROW2.
    // Ничего не меняет в системе (только GetIpForwardTable/GetIpForwardTable2-подобные чтения и DNS-запросы).
    internal static class NetProbe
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

            var sw = Stopwatch.StartNew();
            var table = RouteTable.Read();
            sw.Stop();
            Console.WriteLine("RouteTable.Read: " + sw.ElapsedMilliseconds + " ms, source=" + table.Source + ", routes=" + table.Routes.Count);

            sw.Restart();
            var textTable = RouteTable.ReadViaRouteExe();
            sw.Stop();
            Console.WriteLine("RouteTable.ReadViaRouteExe: " + sw.ElapsedMilliseconds + " ms, routes=" + textTable.Routes.Count);

            Check(table.Source == "native", "Таблица читается нативно");
            Check(table.Routes.Count == textTable.Routes.Count, "Число маршрутов совпадает с route.exe");
            var nativeKeys = new HashSet<string>(table.Routes.Select(r => r.Dest + "/" + r.Mask + "/" + r.Gw + "/" + r.Metric));
            var textKeys = new HashSet<string>(textTable.Routes.Select(r => r.Dest + "/" + r.Mask + "/" + r.Gw + "/" + r.Metric));
            if (!nativeKeys.SetEquals(textKeys))
            {
                foreach (var k in nativeKeys.Except(textKeys)) Console.WriteLine("  native only: " + k);
                foreach (var k in textKeys.Except(nativeKeys)) Console.WriteLine("  route.exe only: " + k);
            }
            Check(nativeKeys.SetEquals(textKeys), "Маршруты native и route.exe совпадают");
            Check(table.Routes.All(r => r.IfaceIndex > 0), "У нативных маршрутов есть InterfaceIndex");

            var row2 = typeof(Net).GetNestedType("MibIpForwardRow2", BindingFlags.NonPublic);
            var row1 = typeof(Net).GetNestedType("MibIpForwardRow", BindingFlags.NonPublic);
            Check(row2 != null && Marshal.SizeOf(row2) == 104, "MIB_IPFORWARD_ROW2 = 104 байта (x64)");
            Check(row1 != null && Marshal.SizeOf(row1) == 56, "MIB_IPFORWARDROW = 56 байт");
            if (row2 != null)
                Check((int)Marshal.OffsetOf(row2, "Metric") == 84 && (int)Marshal.OffsetOf(row2, "Protocol") == 88 &&
                      (int)Marshal.OffsetOf(row2, "NextHop") == 44, "Смещения MIB_IPFORWARD_ROW2 корректны");

            sw.Restart();
            var udp = Net.ResolveViaUdp("example.com", "77.88.8.8");
            sw.Stop();
            Console.WriteLine("ResolveViaUdp: " + sw.ElapsedMilliseconds + " ms, " + (udp == null ? "null" : string.Join(",", udp.ToArray())));
            Check(udp != null && udp.Count > 0 && udp.All(ip => ip.Split('.').Length == 4), "UDP-DNS возвращает A-записи");

            sw.Restart();
            var via = Net.ResolveVia("example.com", "77.88.8.8");
            sw.Stop();
            Console.WriteLine("ResolveVia: " + sw.ElapsedMilliseconds + " ms, " + string.Join(",", via.ToArray()));
            Check(via.Count > 0, "ResolveVia возвращает адреса");

            Check(Net.MaskToPrefix("255.255.192.0") == 18 && Net.MaskToPrefix("255.0.255.0") == -1, "MaskToPrefix");
            uint v;
            Check(Net.TryParseIPv4("10.0.0.1", out v) && !Net.TryParseIPv4("999.1.1.1", out v), "TryParseIPv4");
            Check(Net.IsReservedIPv4("0.0.0.0") &&
                  Net.IsReservedIPv4("127.0.0.1") &&
                  Net.IsReservedIPv4("169.254.1.1") &&
                  Net.IsReservedIPv4("224.0.0.1") &&
                  Net.IsReservedIPv4("255.255.255.255"),
                "Зарезервированные IPv4 распознаны");
            Check(!Net.IsReservedIPv4("192.168.0.239") &&
                  !Net.IsReservedIPv4("10.87.198.42") &&
                  !Net.IsReservedIPv4("172.16.0.1") &&
                  !Net.IsReservedIPv4("100.64.0.1") &&
                  !Net.IsReservedIPv4("77.88.8.8") &&
                  !Net.IsReservedIPv4("203.0.113.7"),
                "Приватные и публичные IPv4 допустимы как цели");
            Check(Net.PrefixContains("192.168.0.0", 24, "192.168.0.255") &&
                  !Net.PrefixContains("192.168.0.0", 24, "192.168.1.5") &&
                  Net.PrefixContains("10.0.0.0", 8, "10.87.198.42"),
                "PrefixContains");
            var protectedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "192.168.0.1", "192.168.0.255", "10.87.198.42", "193.141.60.116"
            };
            Check(RouteManager.IsBlockedRouteTarget("192.168.0.1", 32, protectedSet) &&
                  RouteManager.IsBlockedRouteTarget("192.168.0.0", 24, protectedSet) &&
                  RouteManager.IsBlockedRouteTarget("192.168.0.255", 32, protectedSet) &&
                  RouteManager.IsBlockedRouteTarget("10.87.198.42", 32, protectedSet) &&
                  RouteManager.IsBlockedRouteTarget("193.141.60.116", 32, protectedSet) &&
                  RouteManager.IsBlockedRouteTarget("193.141.60.0", 24, protectedSet) &&
                  RouteManager.IsBlockedRouteTarget("224.0.0.1", 32, protectedSet) &&
                  !RouteManager.IsBlockedRouteTarget("1.1.1.1", 32, protectedSet) &&
                  !RouteManager.IsBlockedRouteTarget("34.141.0.0", 17, protectedSet) &&
                  !RouteManager.IsBlockedRouteTarget("192.168.0.50", 32, protectedSet) &&
                  !RouteManager.IsBlockedRouteTarget("10.20.30.40", 32, protectedSet),
                "Защита маршрутов: инфраструктура блокируется, LAN/приватные цели разрешены");

            var ifaces = new Dictionary<int, IfaceInfo>
            {
                { 18, new IfaceInfo { Index = 18, Name = "Wi-Fi", Address = "192.168.0.239" } },
                { 46, new IfaceInfo { Index = 46, Name = "hidemy.name_VPN", Address = "10.87.237.64" } }
            };
            var routes = new RouteTable();
            routes.Add(new RouteEntry { Dest = "0.0.0.0", Mask = "0.0.0.0", Gw = "192.168.0.1", IfaceIndex = 18, Metric = 0 });
            routes.Add(new RouteEntry { Dest = "0.0.0.0", Mask = "248.0.0.0", Gw = "On-link", IfaceIndex = 46, Metric = 0 });
            routes.Add(new RouteEntry { Dest = "8.0.0.0", Mask = "254.0.0.0", Gw = "On-link", IfaceIndex = 46, Metric = 0 });
            routes.Add(new RouteEntry { Dest = "11.0.0.0", Mask = "255.0.0.0", Gw = "On-link", IfaceIndex = 46, Metric = 0 });
            routes.Add(new RouteEntry { Dest = "64.0.0.0", Mask = "192.0.0.0", Gw = "On-link", IfaceIndex = 46, Metric = 0 });
            routes.Add(new RouteEntry { Dest = "10.117.0.1", Mask = "255.255.255.255", Gw = "On-link", IfaceIndex = 46, Metric = 0 });
            var detectedVpn = RouteManager.DetectRouteSetVpn(routes, ifaces);
            Check(detectedVpn != null && detectedVpn.IfaceIndex == 46 && detectedVpn.Gw == "On-link",
                "VPN распознан по набору AllowedIPs (WireGuard/AmneziaWG)");
            Check(RouteManager.NormalizeRouteGateway("On-link") == "0.0.0.0" &&
                  RouteManager.NormalizeRouteGateway("192.168.0.1") == "192.168.0.1",
                "On-link шлюз преобразуется в 0.0.0.0");

            var routesDefault = new RouteTable();
            routesDefault.Add(new RouteEntry { Dest = "0.0.0.0", Mask = "0.0.0.0", Gw = "192.168.0.1", IfaceIndex = 18, Metric = 0 });
            routesDefault.Add(new RouteEntry { Dest = "0.0.0.0", Mask = "0.0.0.0", Gw = "On-link", IfaceIndex = 46, Metric = 5 });
            var detectedDefault = RouteManager.DetectRouteSetVpn(routesDefault, ifaces);
            Check(detectedDefault != null && detectedDefault.IfaceIndex == 46,
                "VPN распознан по on-link default 0.0.0.0/0");

            var routesPlain = new RouteTable();
            routesPlain.Add(new RouteEntry { Dest = "0.0.0.0", Mask = "0.0.0.0", Gw = "192.168.0.1", IfaceIndex = 18, Metric = 0 });
            routesPlain.Add(new RouteEntry { Dest = "192.168.0.50", Mask = "255.255.255.255", Gw = "On-link", IfaceIndex = 18, Metric = 0 });
            Check(RouteManager.DetectRouteSetVpn(routesPlain, ifaces) == null,
                "Обычная LAN-подсеть не принимается за VPN");

            string dir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "stvpn-safe-test-" + Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(dir);
            try
            {
                string f = System.IO.Path.Combine(dir, "data.txt");
                bool w1 = SafeFile.WriteAllText(f, "first", Encoding.UTF8);
                bool w2 = SafeFile.WriteAllText(f, "second", Encoding.UTF8);
                bool w3 = SafeFile.WriteAllText(f, "third", Encoding.UTF8);
                Check(w1 && w2 && w3, "SafeFile пишет три версии");
                Check(System.IO.File.ReadAllText(f, Encoding.UTF8).Trim() == "third" &&
                      System.IO.File.ReadAllText(f + ".bak", Encoding.UTF8).Trim() == "second", "SafeFile: текущий файл и .bak");
            }
            finally { try { System.IO.Directory.Delete(dir, true); } catch { } }

            Console.WriteLine(failures == 0 ? "ALL NET TESTS PASSED" : "FAILURES: " + failures);
            Environment.Exit(failures == 0 ? 0 : 1);
        }
    }
}
