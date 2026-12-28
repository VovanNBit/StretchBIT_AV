// Bootstrap only. The payload stays alongside this file. Never run this process elevated.
using System;
using System.IO;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Windows.Forms;
using System.Reflection;

internal static class ArchiveSetup {
    [STAThread]
    static int Main() {
        try {
            var dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "package");
            var exe = Path.Combine(dir, "StretchBIT.exe");
            using (var stream = File.Open(exe, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sha = SHA256.Create())
            using (var list = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("checksums"))) {
                string line;
                while ((line = list.ReadLine()) != null) {
                    var path = Path.Combine(dir, line.Substring(65));
                    using (var f = File.OpenRead(path)) {
                        var hash = BitConverter.ToString(sha.ComputeHash(f)).Replace("-", "");
                        if (!String.Equals(hash, line.Substring(0, 64), StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Изменён файл " + Path.GetFileName(path));
                    }
                }
                Process.Start(new ProcessStartInfo(exe, "--zip-wizard") {
                    WorkingDirectory = dir, UseShellExecute = false
                });
            }
            return 0;
        } catch (Exception e) {
            MessageBox.Show("Не удалось открыть комплект StretchBIT. Распакуйте ZIP целиком.\n" + e.Message,
                            "StretchBIT", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
