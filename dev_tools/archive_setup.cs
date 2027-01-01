// Bootstrap only. The payload stays alongside this file. Never run this process elevated.
using System;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Windows.Forms;
using System.Drawing;
using System.Reflection;
using System.ComponentModel;
using Microsoft.Win32;

internal sealed class ArchiveSetup : Form {
    readonly Label caption = new Label();
    readonly ProgressBar bar = new ProgressBar();
    readonly Timer timer = new Timer();
    readonly Stopwatch clock = Stopwatch.StartNew();
    readonly string channel = @"Local\StretchBIT-Zip-" + Guid.NewGuid().ToString("N");
    MemoryMappedFile map;
    MemoryMappedViewAccessor status;
    Process child;
    int result = 1;

    ArchiveSetup() {
        Text = "StretchBIT · Подготовка установки";
        Font = new Font("Segoe UI", 10);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(480, 108);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterScreen;
        ControlBox = false;
        try {
            if (Convert.ToInt32(Registry.GetValue(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "AppsUseLightTheme", 1)) == 0) {
                BackColor = Color.FromArgb(45, 45, 48);
                ForeColor = Color.WhiteSmoke;
            }
        } catch (System.Security.SecurityException) {} catch (UnauthorizedAccessException) {}
        caption.SetBounds(20, 20, 440, 34);
        caption.Text = "Проверка файлов StretchBIT…";
        bar.SetBounds(20, 62, 440, 18);
        Controls.AddRange(new Control[] {caption, bar});
        timer.Interval = 150;
        timer.Tick += delegate {
            int phase = status == null ? 0 : status.ReadInt32(0);
            if (child.HasExited || phase == 4) {
                result = phase == 4 ? 0 : child.ExitCode;
                Close();
                return;
            }
            string text = phase == 1 ? "Ожидание подтверждения Windows" :
                          phase == 2 ? "Подготовка защищённой копии" :
                          phase == 3 ? "Проверка выпуска и предыдущей установки" : "Запуск мастера";
            caption.Text = text + "…    " + (long)clock.Elapsed.TotalSeconds + " с";
        };
    }

    protected override void OnShown(EventArgs args) {
        base.OnShown(args);
        var worker = new BackgroundWorker { WorkerReportsProgress = true };
        worker.DoWork += delegate { VerifyAndStart(worker); };
        worker.ProgressChanged += delegate(object sender, ProgressChangedEventArgs e) {
            bar.Value = e.ProgressPercentage;
            caption.Text = "Проверка файлов StretchBIT…    " + bar.Value + "%";
        };
        worker.RunWorkerCompleted += delegate(object sender, RunWorkerCompletedEventArgs e) {
            worker.Dispose();
            if (e.Error != null) {
                MessageBox.Show(this, "Не удалось открыть комплект StretchBIT. Распакуйте ZIP целиком.\n" +
                    e.Error.Message, "StretchBIT", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Close();
            } else {
                bar.Style = ProgressBarStyle.Marquee;
                timer.Start();
            }
        };
        worker.RunWorkerAsync();
    }

    void VerifyAndStart(BackgroundWorker worker) {
        var dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "package");
        var exe = Path.Combine(dir, "StretchBIT.exe");
        using (var stream = File.Open(exe, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var sha = SHA256.Create())
        using (var list = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("checksums"))) {
            var lines = list.ReadToEnd().Split(new char[] {'\n'}, StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length == 0) throw new InvalidDataException("Список файлов пуст.");
            int last = -1;
            for (int i = 0; i < lines.Length; i++) {
                string line = lines[i].TrimEnd('\r');
                var path = Path.Combine(dir, line.Substring(65));
                using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                                               262144, FileOptions.SequentialScan)) {
                    var hash = BitConverter.ToString(sha.ComputeHash(f)).Replace("-", "");
                    if (!String.Equals(hash, line.Substring(0, 64), StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Изменён файл " + Path.GetFileName(path));
                }
                int percent = (i + 1) * 100 / lines.Length;
                if (percent != last) worker.ReportProgress(last = percent);
            }
            var start = new ProcessStartInfo(exe, "--zip-wizard") {
                WorkingDirectory = dir, UseShellExecute = false
            };
            // Канал только для индикации между двумя обычными процессами.
            map = MemoryMappedFile.CreateNew(channel, 4);
            status = map.CreateViewAccessor(0, 4, MemoryMappedFileAccess.Read);
            start.EnvironmentVariables["STRETCHBIT_ZIP_STATUS"] = channel;
            start.EnvironmentVariables["STRETCHBIT_ZIP_CHECK_MS"] = clock.ElapsedMilliseconds.ToString();
            start.EnvironmentVariables["STRETCHBIT_ZIP_LAUNCH_MS"] =
                ((long)(Stopwatch.GetTimestamp() * 1000.0 / Stopwatch.Frequency)).ToString();
            child = Process.Start(start);
        }
    }

    protected override void Dispose(bool disposing) {
        if (disposing) {
            timer.Dispose();
            if (child != null) child.Dispose();
            if (status != null) status.Dispose();
            if (map != null) map.Dispose();
        }
        base.Dispose(disposing);
    }

    [STAThread]
    static int Main() {
        Application.EnableVisualStyles();
        using (var window = new ArchiveSetup()) {
            Application.Run(window);
            return window.result;
        }
    }
}
