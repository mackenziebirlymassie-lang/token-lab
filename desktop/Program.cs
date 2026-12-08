using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace TokenLabDesktop
{
    internal sealed class AssetEntry
    {
        public string ContentType;
        public byte[] Bytes;
        public AssetEntry(string contentType, byte[] bytes)
        {
            ContentType = contentType;
            Bytes = bytes;
        }
    }

    internal static class Program
    {
        private const string LoopbackCsp =
            "default-src 'self'; script-src 'self'; style-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; " +
            "font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src 'none'; worker-src 'none'; " +
            "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
        private static readonly Dictionary<string, AssetEntry> Assets = new Dictionary<string, AssetEntry>(StringComparer.Ordinal);
        private static volatile bool _running = true;
        private static TcpListener _listener;

        [STAThread]
        private static int Main(string[] args)
        {
            LoadEmbeddedAssets();

            if (args.Length > 0 && string.Equals(args[0], "--self-check", StringComparison.OrdinalIgnoreCase))
            {
                string reportPath = args.Length > 1 ? args[1] : null;
                return RunSelfCheck(reportPath);
            }

            int port = StartServer();
            string url = "http://127.0.0.1:" + port + "/index.html";

            try
            {
                string browser = FindChromiumBrowser();
                if (browser != null)
                {
                    string profileDir = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        "TOKEN-LAB",
                        "profile"
                    );
                    Directory.CreateDirectory(profileDir);

                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = browser;
                    psi.Arguments = string.Format(
                        "--app=\"{0}\" --user-data-dir=\"{1}\" --window-size=1400,900 --no-first-run --no-default-browser-check",
                        url,
                        profileDir
                    );
                    psi.UseShellExecute = false;

                    Stopwatch sw = Stopwatch.StartNew();
                    Process proc = Process.Start(psi);
                    if (proc != null)
                    {
                        proc.WaitForExit();
                        sw.Stop();
                        if (sw.ElapsedMilliseconds >= 1500)
                        {
                            return 0;
                        }
                    }
                    // Browser handed off to an existing process and exited immediately; keep server alive via tray/control window.
                    ShowFallbackControlWindow(url);
                }
                else
                {
                    Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                    ShowFallbackControlWindow(url);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "Failed to launch TOKEN-LAB: " + ex.Message,
                    "TOKEN-LAB",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }
            finally
            {
                StopServer();
            }

            return 0;
        }

        private static void LoadEmbeddedAssets()
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            string[][] specs = new string[][]
            {
                new string[] { "index.html", "text/html; charset=utf-8" },
                new string[] { "style.css", "text/css; charset=utf-8" },
                new string[] { "crypto.js", "application/javascript; charset=utf-8" },
                new string[] { "protocol.js", "application/javascript; charset=utf-8" },
                new string[] { "ui-shared.js", "application/javascript; charset=utf-8" },
                new string[] { "app.js", "application/javascript; charset=utf-8" }
            };

            for (int i = 0; i < specs.Length; i++)
            {
                string name = specs[i][0];
                string mime = specs[i][1];
                using (Stream s = asm.GetManifestResourceStream(name))
                {
                    if (s == null)
                    {
                        throw new InvalidOperationException("Missing embedded resource: " + name);
                    }
                    byte[] data = new byte[s.Length];
                    int offset = 0;
                    while (offset < data.Length)
                    {
                        int read = s.Read(data, offset, data.Length - offset);
                        if (read <= 0) break;
                        offset += read;
                    }
                    Assets["/" + name] = new AssetEntry(mime, data);
                }
            }

            Assets["/"] = Assets["/index.html"];
            byte[] faviconSvg = Encoding.UTF8.GetBytes(
                "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>" +
                "<rect width='32' height='32' fill='#131211'/>" +
                "<rect x='1' y='1' width='30' height='30' fill='none' stroke='#EAE4DC' stroke-width='2'/>" +
                "<path d='M6 11h8v10H6zm8 3h11v4H14zm5 4h2v4h-2zm4 0h2v5h-2z' fill='#CE5E32'/>" +
                "</svg>"
            );
            Assets["/favicon.ico"] = new AssetEntry("image/svg+xml", faviconSvg);
        }

        private static int StartServer()
        {
            _running = true;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            int port = ((IPEndPoint)_listener.LocalEndpoint).Port;

            Thread acceptThread = new Thread(AcceptLoop);
            acceptThread.IsBackground = true;
            acceptThread.Start();
            return port;
        }

        private static void StopServer()
        {
            _running = false;
            if (_listener != null)
            {
                try { _listener.Stop(); } catch { }
                _listener = null;
            }
        }

        private static void AcceptLoop()
        {
            while (_running)
            {
                try
                {
                    TcpClient client = _listener.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(HandleClient, client);
                }
                catch
                {
                    if (!_running) break;
                }
            }
        }

        private static void HandleClient(object state)
        {
            TcpClient client = (TcpClient)state;
            try
            {
                using (client)
                using (NetworkStream stream = client.GetStream())
                {
                    client.ReceiveTimeout = 3000;
                    client.SendTimeout = 5000;

                    StreamReader reader = new StreamReader(stream, Encoding.ASCII, false, 1024, true);
                    string requestLine = reader.ReadLine();
                    if (string.IsNullOrEmpty(requestLine)) return;

                    // Drain remaining request headers until blank line.
                    string line;
                    while ((line = reader.ReadLine()) != null && line.Length > 0) { }

                    string[] parts = requestLine.Split(' ');
                    if (parts.Length < 2)
                    {
                        WriteResponse(stream, 400, "Bad Request", "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("Bad Request"));
                        return;
                    }

                    string method = parts[0].ToUpperInvariant();
                    if (method != "GET" && method != "HEAD")
                    {
                        WriteResponse(stream, 405, "Method Not Allowed", "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("Method Not Allowed"));
                        return;
                    }

                    string rawTarget = parts[1];
                    int qIdx = rawTarget.IndexOf('?');
                    string cleanPath = qIdx >= 0 ? rawTarget.Substring(0, qIdx) : rawTarget;

                    AssetEntry asset;
                    if (!Assets.TryGetValue(cleanPath, out asset))
                    {
                        WriteResponse(stream, 404, "Not Found", "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("Not Found"));
                        return;
                    }

                    byte[] body = method == "HEAD" ? new byte[0] : asset.Bytes;
                    WriteResponse(stream, 200, "OK", asset.ContentType, body, asset.Bytes.Length);
                }
            }
            catch
            {
                // Ignore closed/aborted browser sockets.
            }
        }

        private static void WriteResponse(NetworkStream stream, int statusCode, string statusText, string contentType, byte[] body, int? explicitLength = null)
        {
            int len = explicitLength.HasValue ? explicitLength.Value : body.Length;
            string headers = string.Format(
                "HTTP/1.1 {0} {1}\r\n" +
                "Content-Type: {2}\r\n" +
                "Content-Length: {3}\r\n" +
                "Cache-Control: no-store\r\n" +
                "X-Content-Type-Options: nosniff\r\n" +
                "X-Frame-Options: DENY\r\n" +
                "Referrer-Policy: no-referrer\r\n" +
                "Cross-Origin-Opener-Policy: same-origin\r\n" +
                "Cross-Origin-Resource-Policy: same-origin\r\n" +
                "Content-Security-Policy: {4}\r\n" +
                "Connection: close\r\n\r\n",
                statusCode,
                statusText,
                contentType,
                len,
                LoopbackCsp
            );
            byte[] headerBytes = Encoding.ASCII.GetBytes(headers);
            stream.Write(headerBytes, 0, headerBytes.Length);
            if (body.Length > 0)
            {
                stream.Write(body, 0, body.Length);
            }
            stream.Flush();
        }

        private static string FindChromiumBrowser()
        {
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string pf64 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            string[] candidates = new string[]
            {
                Path.Combine(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
                Path.Combine(pf64, "Microsoft", "Edge", "Application", "msedge.exe"),
                Path.Combine(pf64, "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(pf86, "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(local, "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(pf64, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")
            };

            for (int i = 0; i < candidates.Length; i++)
            {
                if (!string.IsNullOrEmpty(candidates[i]) && File.Exists(candidates[i]))
                {
                    return candidates[i];
                }
            }
            return null;
        }

        private static void ShowFallbackControlWindow(string url)
        {
            Application.EnableVisualStyles();
            Form form = new Form();
            form.Text = "TOKEN-LAB Desktop Server";
            form.FormBorderStyle = FormBorderStyle.FixedDialog;
            form.MaximizeBox = false;
            form.StartPosition = FormStartPosition.CenterScreen;
            form.ClientSize = new Size(380, 120);
            form.BackColor = Color.FromArgb(19, 18, 17);
            form.ForeColor = Color.FromArgb(234, 228, 220);

            Label lbl = new Label();
            lbl.Text = "TOKEN-LAB is serving offline at:\n" + url;
            lbl.Location = new Point(16, 16);
            lbl.Size = new Size(348, 42);
            form.Controls.Add(lbl);

            Button openBtn = new Button();
            openBtn.Text = "Open in Browser";
            openBtn.Location = new Point(16, 70);
            openBtn.Size = new Size(165, 34);
            openBtn.FlatStyle = FlatStyle.Flat;
            openBtn.BackColor = Color.FromArgb(206, 94, 50);
            openBtn.ForeColor = Color.FromArgb(10, 10, 9);
            openBtn.Click += delegate { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); };
            form.Controls.Add(openBtn);

            Button quitBtn = new Button();
            quitBtn.Text = "Quit TOKEN-LAB";
            quitBtn.Location = new Point(199, 70);
            quitBtn.Size = new Size(165, 34);
            quitBtn.FlatStyle = FlatStyle.Flat;
            quitBtn.Click += delegate { form.Close(); };
            form.Controls.Add(quitBtn);

            Application.Run(form);
        }

        private static int RunSelfCheck(string reportPath)
        {
            int port = StartServer();
            StringBuilder report = new StringBuilder();
            bool allOk = true;
            try
            {
                string[] expected = new string[] { "/", "/index.html", "/style.css", "/crypto.js", "/protocol.js", "/ui-shared.js", "/app.js", "/favicon.ico" };
                for (int i = 0; i < expected.Length; i++)
                {
                    string route = expected[i];
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + port + route);
                    req.Method = "GET";
                    using (HttpWebResponse res = (HttpWebResponse)req.GetResponse())
                    using (MemoryStream ms = new MemoryStream())
                    {
                        res.GetResponseStream().CopyTo(ms);
                        int actualBytes = (int)ms.Length;
                        int expectedBytes = Assets[route].Bytes.Length;
                        string csp = res.Headers["Content-Security-Policy"] ?? "";
                        bool headersOk = res.Headers["X-Content-Type-Options"] == "nosniff" &&
                            res.Headers["Cross-Origin-Opener-Policy"] == "same-origin" &&
                            csp.Contains("script-src 'self'") &&
                            csp.Contains("style-src-elem 'self'") &&
                            csp.Contains("frame-src 'none'");
                        bool ok = res.StatusCode == HttpStatusCode.OK && actualBytes == expectedBytes && actualBytes > 0 && headersOk;
                        if (!ok) allOk = false;
                        report.AppendFormat("{0} | GET {1} -> {2} ({3}/{4} bytes){5}",
                            ok ? "PASS" : "FAIL", route, (int)res.StatusCode, actualBytes, expectedBytes, Environment.NewLine);
                    }
                }

                HttpWebRequest req404 = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + port + "/nonexistent");
                req404.Method = "GET";
                try
                {
                    using (HttpWebResponse r = (HttpWebResponse)req404.GetResponse())
                    {
                        allOk = false;
                        report.AppendLine("FAIL | GET /nonexistent -> expected 404, got " + (int)r.StatusCode);
                    }
                }
                catch (WebException wex)
                {
                    HttpWebResponse errRes = wex.Response as HttpWebResponse;
                    bool ok404 = errRes != null && errRes.StatusCode == HttpStatusCode.NotFound;
                    if (!ok404) allOk = false;
                    report.AppendFormat("{0} | GET /nonexistent -> {1}{2}",
                        ok404 ? "PASS" : "FAIL", errRes != null ? ((int)errRes.StatusCode).ToString() : "no-response", Environment.NewLine);
                }
            }
            catch (Exception ex)
            {
                allOk = false;
                report.AppendLine("FAIL | Exception: " + ex);
            }
            finally
            {
                StopServer();
            }

            report.AppendLine(allOk ? "SELF-CHECK: PASS" : "SELF-CHECK: FAIL");
            if (!string.IsNullOrEmpty(reportPath))
            {
                File.WriteAllText(reportPath, report.ToString(), Encoding.UTF8);
            }
            return allOk ? 0 : 1;
        }
    }
}
