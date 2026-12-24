using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using SplitTunnelingVPN;

namespace SplitTunnelingVPN.Tests
{
    // Проверка локального API расширения Chrome: ping/add, статус сайта
    // (есть ли в списках, активен ли, временно ли исключён) и временное
    // исключение с автоматическим истечением. Запускается в temp-папке и на
    // отдельном свободном порту (SPLITTUNNELINGVPN_API_PORTS), поэтому не
    // конфликтует с рабочим экземпляром программы и не меняет реальные списки.
    internal static class ApiProbe
    {
        private static int failures;
        private static BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
        private const string Client = "split-tunneling-vpn-extension/1.0.8";
        private const string Pair = "stvpn-chrome-extension-1.0.8";
        private const int TempSeconds = 2;
        private static int port;

        private static void Check(bool condition, string name)
        {
            Console.WriteLine((condition ? "PASS " : "FAIL ") + name);
            if (!condition) failures++;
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

        private static object Call(object target, string name, params object[] args)
        {
            var method = target.GetType().GetMethod(name, flags);
            if (method == null) throw new Exception("method not found: " + name);
            return method.Invoke(target, args);
        }

        private static string Request(string method, string path, string body, string token,
            out int status, bool withClientHeaders = true)
        {
            status = 0;
            try
            {
                var req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + port + path);
                req.Method = method;
                req.Proxy = null;
                req.Timeout = 20000;
                req.ReadWriteTimeout = 20000;
                if (withClientHeaders)
                {
                    req.Headers["X-STVPN-Client"] = Client;
                    req.Headers["X-STVPN-Pair"] = Pair;
                }
                if (token != null) req.Headers["X-STVPN-Token"] = token;
                if (body != null)
                {
                    byte[] data = Encoding.UTF8.GetBytes(body);
                    req.ContentType = "text/plain; charset=utf-8";
                    req.ContentLength = data.Length;
                    using (var s = req.GetRequestStream()) s.Write(data, 0, data.Length);
                }
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    status = (int)resp.StatusCode;
                    return reader.ReadToEnd().Trim();
                }
            }
            catch (WebException ex)
            {
                var resp = ex.Response as HttpWebResponse;
                if (resp == null) return "";
                using (resp)
                using (var reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    status = (int)resp.StatusCode;
                    return reader.ReadToEnd().Trim();
                }
            }
        }

        // Запрос из фонового потока + прокачка сообщений UI: обработчики API
        // вызывают Invoke на UI-поток, поэтому блокировать его ожиданием HTTP нельзя.
        private static string RequestPump(string method, string path, string body, string token,
            out int status, bool withClientHeaders = true)
        {
            string result = "";
            int localStatus = 0;
            Exception error = null;
            var worker = new Thread(() =>
            {
                try
                {
                    int s;
                    string r = Request(method, path, body, token, out s, withClientHeaders);
                    localStatus = s;
                    result = r;
                }
                catch (Exception ex) { error = ex; }
            });
            worker.IsBackground = true;
            worker.Start();
            int end = Environment.TickCount + 30000;
            while (worker.IsAlive && Environment.TickCount < end)
            {
                Application.DoEvents();
                Thread.Sleep(10);
            }
            if (worker.IsAlive) { status = 0; return ""; }
            status = localStatus;
            if (error != null) throw error;
            return result;
        }

        private static string GetToken()
        {
            int status;
            for (int i = 0; i < 30; i++)
            {
                string token = RequestPump("GET", "/ping", null, null, out status);
                if (status == 200 && token.Length == 48) return token;
                Pump(150);
            }
            return null;
        }

        private static string[] SplitStatus(string text)
        {
            return (text ?? "").Split('|');
        }

        [STAThread]
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            if (!exeDir.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) &&
                exeDir.IndexOf("\\Temp\\stvpn-", StringComparison.OrdinalIgnoreCase) < 0)
            {
                Console.Error.WriteLine("Запускайте ApiProbe из отдельной временной папки.");
                Environment.Exit(2);
            }
            string data = Path.Combine(exeDir, "data");
            Directory.CreateDirectory(data);
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_DATA", data);
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_TEMP_EXCLUDE_SECONDS", TempSeconds.ToString());

            var probeListener = new TcpListener(IPAddress.Loopback, 0);
            probeListener.Start();
            port = ((IPEndPoint)probeListener.LocalEndpoint).Port;
            probeListener.Stop();
            Environment.SetEnvironmentVariable("SPLITTUNNELINGVPN_API_PORTS", port.ToString());

            File.WriteAllText(Path.Combine(exeDir, "standard.txt"),
                "[Chrome]\n", Encoding.UTF8);
            File.WriteAllText(Path.Combine(exeDir, "snapshot.txt"),
                "# Snapshots\n", Encoding.UTF8);
            File.WriteAllText(Path.Combine(data, "config.txt"),
                "# test\n[settings]\nHealthCheck=false\nRefreshSeconds=3600\nUseDirectDns=false\n", Encoding.UTF8);

            Application.EnableVisualStyles();
            var form = new MainForm(true);
            form.Opacity = 0;
            form.ShowInTaskbar = false;
            form.Show();
            Pump(900);

            string token = GetToken();
            Check(token != null, "API /ping: расширение получает токен");
            if (token == null)
            {
                Console.WriteLine("FAILURES: " + (++failures));
                try { form.Close(); } catch { }
                Environment.Exit(1);
            }

            int status;
            string body = RequestPump("GET", "/ping", null, token, out status, false);
            Check(status == 403 && body == "bad-client", "API: запрос без заголовков расширения отклоняется");

            body = RequestPump("GET", "/ping", null, null, out status);
            Check(status == 200 && body == token, "API: /ping не требует токен, но требует заголовки расширения");

            const string host = "api-test.invalid";
            const string fullHost = "https://api-test.invalid/blank.php?rkn=226823602";

            body = RequestPump("POST", "/site-status", host, token, out status);
            Check(status == 200 && body == "0|0|0|0|api-test.invalid", "API /site-status: сайта нет в списках");

            body = RequestPump("POST", "/add", fullHost, token, out status);
            Check(status == 200 && body == "ok", "API /add: обычный домен добавляется (и полный URL режется до домена)");
            Pump(200);
            body = RequestPump("POST", "/site-status", host, token, out status);
            Check(status == 200 && body == "1|1|0|0|api-test.invalid", "API /site-status: сайт есть в списках и активен");
            body = RequestPump("POST", "/site-status", "www.api-test.invalid", token, out status);
            Check(status == 200 && body == "1|1|0|0|api-test.invalid", "API /site-status: www-вариант сопоставляется с основанием");

            body = RequestPump("POST", "/site-status", "absent.invalid", token, out status);
            Check(status == 200 && body == "0|0|0|0|absent.invalid", "API /site-status: чужой сайт не найден");

            body = RequestPump("POST", "/site-reset", host, token, out status);
            Check(status == 200 && body == "ok", "API /site-reset: принудительное обновление сайта выполняется");
            body = RequestPump("POST", "/site-reset", host, "000000000000000000000000000000000000000000000000", out status);
            Check(status == 403 && body == "bad-token", "API /site-reset: чужой токен отклоняется");

            body = RequestPump("POST", "/site-exclude", "bad-body", token, out status);
            Check(status == 400 && body == "bad", "API /site-exclude: некорректное тело отклоняется");
            body = RequestPump("POST", "/site-exclude", "1|api-test.invalid", "000000000000000000000000000000000000000000000000", out status);
            Check(status == 403 && body == "bad-token", "API /site-exclude: чужой токен отклоняется");

            body = RequestPump("POST", "/site-exclude", "1|api-test.invalid", token, out status);
            string[] st = SplitStatus(body);
            int remaining;
            Check(status == 200 && st.Length == 5 && st[0] == "1" && st[1] == "1" && st[2] == "1" &&
                  st[4] == "api-test.invalid" && int.TryParse(st[3], out remaining) && remaining >= 1 && remaining <= TempSeconds,
                "API /site-exclude: сайт временно исключён из списка");

            body = RequestPump("POST", "/site-status", host, token, out status);
            st = SplitStatus(body);
            Check(status == 200 && st.Length == 5 && st[2] == "1" && int.TryParse(st[3], out remaining) && remaining >= 1,
                "API /site-status: показывает активное временное исключение");

            Pump(TempSeconds * 1000 + 350);
            body = RequestPump("POST", "/site-status", host, token, out status);
            Check(status == 200 && body == "1|1|0|0|api-test.invalid",
                "API /site-status: временное исключение автоматически истекает");

            body = RequestPump("POST", "/site-exclude", "1|api-test.invalid", token, out status);
            Check(status == 200 && SplitStatus(body)[2] == "1", "API /site-exclude: исключение включается повторно");
            body = RequestPump("POST", "/site-exclude", "0|api-test.invalid", token, out status);
            Check(status == 200 && body == "1|1|0|0|api-test.invalid", "API /site-exclude: исключение снимается вручную");
            body = RequestPump("POST", "/site-status", host, token, out status);
            Check(status == 200 && body == "1|1|0|0|api-test.invalid", "API /site-status: после снятия сайт снова в списках");

            body = RequestPump("POST", "/site-exclude", "1|absent.invalid", token, out status);
            Check(status == 200 && body == "0|0|0|0|absent.invalid", "API /site-exclude: чужой сайт нельзя временно исключить");
            body = RequestPump("POST", "/site-status", "absent.invalid", token, out status);
            Check(status == 200 && body == "0|0|0|0|absent.invalid", "API /site-status: чужой сайт не получил временное состояние");

            try { form.Close(); } catch { }
            Pump(600);

            Console.WriteLine(failures == 0 ? "ALL API TESTS PASSED" : "FAILURES: " + failures);
            Environment.Exit(failures == 0 ? 0 : 1);
        }
    }
}
