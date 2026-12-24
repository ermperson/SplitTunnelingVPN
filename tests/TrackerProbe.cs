using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using SplitTunnelingVPN;

namespace SplitTunnelingVPN.Tests
{
    // Проверка Snapshot Rec по приложениям: Toolhelp, разбор ETW-payload,
    // фильтрация TCP по PID/имени и аккуратная деградация ETW без прав.
    internal static class TrackerProbe
    {
        private static int failures;

        private static void Check(bool condition, string name)
        {
            Console.WriteLine((condition ? "PASS " : "FAIL ") + name);
            if (!condition) failures++;
        }

        private static ushort Swap16(int port)
        {
            return (ushort)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));
        }

        private static void TestKernelEvent(int eventId, string daddr, int dport, string saddr, int sport,
            string expectedIp, int expectedPort)
        {
            uint d, s;
            Net.TryParseIPv4(daddr, out d);
            Net.TryParseIPv4(saddr, out s);
            IntPtr buf = Marshal.AllocHGlobal(28);
            try
            {
                for (int i = 0; i < 28; i++) Marshal.WriteByte(buf, i, 0);
                Marshal.WriteInt32(buf, 0, 4321);      // PID
                Marshal.WriteInt32(buf, 4, 64);        // size
                Marshal.WriteInt32(buf, 8, unchecked((int)d));
                Marshal.WriteInt32(buf, 12, unchecked((int)s));
                Marshal.WriteInt16(buf, 16, unchecked((short)Swap16(dport)));
                Marshal.WriteInt16(buf, 18, unchecked((short)Swap16(sport)));
                int pid, port;
                uint remote;
                bool ok = EtwNetworkCollector.TryReadKernelEvent(buf, 28, eventId, out pid, out remote, out port);
                string got = Net.UIntToIPv4(remote);
                Check(ok && pid == 4321 && got == expectedIp && port == expectedPort,
                    "ETW event " + eventId + ": " + expectedIp + ":" + expectedPort + " (got " + got + ":" + port + ")");
                int badPid, badPort;
                uint badAddr;
                Check(!EtwNetworkCollector.TryReadKernelEvent(buf, 12, eventId, out badPid, out badAddr, out badPort),
                    "ETW event " + eventId + ": короткий payload отклонён");
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private static IPAddress FindLocalLanIp()
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    string s = ua.Address.ToString();
                    if (s.StartsWith("127.") || s.StartsWith("169.254.")) continue;
                    return ua.Address;
                }
            }
            return null;
        }

        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            if (!exeDir.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) &&
                exeDir.IndexOf("\\Temp\\stvpn-", StringComparison.OrdinalIgnoreCase) < 0)
            {
                Console.Error.WriteLine("Запускайте TrackerProbe из временной папки.");
                Environment.Exit(2);
            }
            string data = Path.Combine(exeDir, "data");
            Directory.CreateDirectory(data);
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_DATA", data);

            // Toolhelp.
            var names = ProcessCatalog.Snapshot();
            int selfPid = System.Diagnostics.Process.GetCurrentProcess().Id;
            string selfName = System.Diagnostics.Process.GetCurrentProcess().ProcessName + ".exe";
            string gotName;
            names.TryGetValue(selfPid, out gotName);
            Check(names.Count > 5 && string.Equals(gotName, selfName, StringComparison.OrdinalIgnoreCase),
                "ProcessCatalog видит текущий процесс: " + selfName + " (" + names.Count + " процессов)");

            // Разбор ETW Kernel-Network (первые 20 байт payload).
            TestKernelEvent(42, "203.0.113.9", 3074, "192.0.2.10", 50000, "203.0.113.9", 3074);
            TestKernelEvent(43, "192.0.2.20", 50000, "198.51.100.7", 443, "198.51.100.7", 443);
            TestKernelEvent(10, "203.0.113.11", 443, "10.87.198.42", 51000, "203.0.113.11", 443);
            TestKernelEvent(11, "10.87.198.42", 51000, "203.0.113.12", 443, "203.0.113.12", 443);
            TestKernelEvent(12, "203.0.113.13", 8443, "10.87.198.42", 51001, "203.0.113.13", 8443);
            int pid, port;
            uint addr;
            IntPtr empty = IntPtr.Zero;
            Check(!EtwNetworkCollector.TryReadKernelEvent(empty, 28, 42, out pid, out addr, out port), "ETW: пустой указатель отклонён");

            // Разбор DNS QueryResults.
            var dns = EtwNetworkCollector.ExtractDnsIPv4("2606:4700:10::6814:179a;::ffff:104.20.23.154; 93.184.216.34; 999.1.1.1;");
            Check(dns.Contains("104.20.23.154") && dns.Contains("93.184.216.34") && !dns.Contains("999.1.1.1"),
                "DNS QueryResults: IPv4 и ::ffff:IPv4 извлечены, мусор отброшен");

            // TCP-фильтр: локальные адреса исключаются, публичные адреса
            // выбранного процесса попадают в Snapshot.
            var lanIp = FindLocalLanIp();
            string publicIp = null;
            TcpClient publicClient = null;
            foreach (var candidate in new[] { new[] { "example.com", "80" }, new[] { "www.example.com", "443" }, new[] { "1.0.0.1", "443" } })
            {
                try
                {
                    var c = new TcpClient();
                    var ar = c.BeginConnect(candidate[0], int.Parse(candidate[1]), null, null);
                    if (ar.AsyncWaitHandle.WaitOne(2500))
                    {
                        c.EndConnect(ar);
                        publicClient = c;
                        publicIp = ((IPEndPoint)c.Client.RemoteEndPoint).Address.ToString();
                        break;
                    }
                    c.Close();
                }
                catch { }
            }
            TcpListener listener = null;
            TcpClient lanClient = null;
            TcpClient accepted = null;
            try
            {
                string lan = null;
                if (lanIp != null)
                {
                    listener = new TcpListener(lanIp, 0);
                    listener.Start();
                    lanClient = new TcpClient();
                    lanClient.Connect(lanIp, ((IPEndPoint)listener.LocalEndpoint).Port);
                    accepted = listener.AcceptTcpClient();
                    lan = lanIp.ToString();
                    Thread.Sleep(150);
                }
                if (lan != null)
                {
                    var all = new NetworkTracker();
                    all.Start();
                    Thread.Sleep(1100);
                    all.Stop(false);
                    Check(!all.Addresses.Contains(lan), "Snapshot (All): собственный LAN-адрес не попадает (" + lan + ")");

                    var checker = new NetworkTracker();
                    checker.Start();
                    Thread.Sleep(250);
                    checker.Stop(false);
                    var usable = typeof(NetworkTracker).GetMethod("IsUsableRemote",
                        BindingFlags.Instance | BindingFlags.NonPublic);
                    if (usable != null)
                    {
                        Check(!(bool)usable.Invoke(checker, new object[] { lan }),
                            "Фильтр: собственный адрес интерфейса блокируется");
                        Check((bool)usable.Invoke(checker, new object[] { "192.168.250.250" }),
                            "Фильтр: другой приватный LAN-адрес разрешён (LAN-игра)");
                        Check((bool)usable.Invoke(checker, new object[] { "10.20.30.40" }),
                            "Фильтр: адрес удалённой приватной сети разрешён");
                        Check(!(bool)usable.Invoke(checker, new object[] { "224.0.0.1" }),
                            "Фильтр: multicast запрещён");
                    }
                }
                if (publicIp == null)
                {
                    Console.WriteLine("SKIP TCP-фильтр: нет подключения к публичному сайту");
                }
                else
                {
                    var mine = new NetworkTracker(new[] { selfName }, false);
                    mine.Start();
                    Thread.Sleep(1100);
                    mine.Stop(false);
                    Check(mine.IsApplicationMode && mine.TargetAppCount == 1, "NetworkTracker: режим одного приложения");
                    Check(mine.Addresses.Contains(publicIp), "TCP-фильтр: публичный адрес своего процесса попал в Snapshot (" + publicIp + ")");
                    if (lan != null) Check(!mine.Addresses.Contains(lan), "Snapshot (Applications): локальный адрес не попал");

                    var other = new NetworkTracker(new[] { "definitely-not-running-stvpn.exe" }, false);
                    other.Start();
                    Thread.Sleep(1100);
                    other.Stop(false);
                    Check(!other.Addresses.Contains(publicIp) && (lan == null || !other.Addresses.Contains(lan)),
                        "TCP-фильтр: чужой процесс не попал в Snapshot");

                    var ext = new NetworkTracker(new[] { selfName }, true);
                    ext.Start();
                    Thread.Sleep(1100);
                    bool etwActive = ext.EtwActive;
                    string etwError = ext.EtwError;
                    ext.Stop(false);
                    Check(etwActive || !string.IsNullOrEmpty(etwError), "ETW: либо активен, либо есть понятная ошибка (" + (etwError ?? "active") + ")");
                    Check(ext.Addresses.Contains(publicIp), "ETW-режим: TCP-часть продолжает работать при любом исходе ETW");
                }
            }
            finally
            {
                try { if (accepted != null) accepted.Close(); } catch { }
                try { if (lanClient != null) lanClient.Close(); } catch { }
                try { if (listener != null) listener.Stop(); } catch { }
                try { if (publicClient != null) publicClient.Close(); } catch { }
            }

            Console.WriteLine(failures == 0 ? "ALL TRACKER TESTS PASSED" : "FAILURES: " + failures);
            Environment.Exit(failures == 0 ? 0 : 1);
        }
    }
}
