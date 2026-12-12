// NEXOR launcher - hosts PowerShell inside a native windowless app.
// No powershell.exe process, no console window: NEXOR.exe IS the application.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("NEXOR")]
[assembly: AssemblyDescription("NEXOR system audit and cleanup")]
[assembly: AssemblyCompany("NEXOR")]
[assembly: AssemblyProduct("NEXOR")]
[assembly: AssemblyCopyright("Copyright (C) 2026 NEXOR")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]

namespace Nexor
{
    internal static class Program
    {
        private static bool IsWidgetMode(string[] args)
        {
            if (args == null) return false;
            foreach (string a in args)
            {
                if (a != null && a.Trim().Equals("--widget", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static bool HasElevatedFlag(string[] args)
        {
            if (args == null) return false;
            foreach (string a in args)
            {
                if (a != null && a.Trim().Equals("--elevated", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        [STAThread]
        private static int Main(string[] args)
        {
            string exeDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            string script = Path.Combine(exeDir, "NEXOR.ps1");

            if (!File.Exists(script))
            {
                MessageBox.Show(
                    "Не найден файл программы:\n" + script + "\n\nПереустановите NEXOR.",
                    "NEXOR", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 2;
            }

            // --- elevation: same contract as the script expects (--elevated flag) ---
            // Виджет в трее намеренно работает без прав администратора: иначе при каждом
            // входе в систему появлялся бы запрос UAC.
            // Используем аргумент командной строки вместо переменной окружения, т.к.
            // при UseShellExecute=true + Verb=runas дочерний процесс может не унаследовать
            // переменные окружения родителя, что приводит к зацикливанию UAC.
            if (!IsWidgetMode(args) && NeedsElevation(exeDir) && !IsElevated() && !HasElevatedFlag(args))
            {
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = Assembly.GetExecutingAssembly().Location,
                        UseShellExecute = true,
                        Verb = "runas",
                        WorkingDirectory = exeDir
                    };
                    var elevatedArgs = new List<string>();
                    if (args != null)
                        elevatedArgs.AddRange(args);
                    elevatedArgs.Add("--elevated");
                    psi.Arguments = string.Join(" ", elevatedArgs);
                    Process.Start(psi);
                    return 0;
                }
                catch
                {
                    // user declined UAC - carry on unelevated
                }
            }

            try
            {
                return RunScript(script, exeDir, args);
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "NEXOR не смог запуститься.\n\n" + ex.GetType().Name + ": " + ex.Message,
                    "NEXOR", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        private static int RunScript(string script, string exeDir, string[] args)
        {
            // Hide the host console that WinForms may create for the message loop.
            IntPtr console = GetConsoleWindow();
            if (console != IntPtr.Zero) ShowWindow(console, 0);

            Application.EnableVisualStyles();

            var state = InitialSessionState.CreateDefault();
            state.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.Bypass;

            using (var runspace = RunspaceFactory.CreateRunspace(state))
            {
                runspace.ApartmentState = ApartmentState.STA;
                runspace.ThreadOptions = PSThreadOptions.UseCurrentThread;
                runspace.Open();

                using (var ps = PowerShell.Create())
                {
                    ps.Runspace = runspace;
                    ps.AddCommand(script);
                    if (args != null)
                    {
                        foreach (string a in args)
                            ps.AddArgument(a);
                    }

                    // The script blocks on ShowDialog(), which needs a message pump.
                    // ShowDialog pumps its own loop, so running on the STA main thread is fine.
                    try
                    {
                        var output = ps.Invoke();
                    }
                    catch (Exception ex)
                    {
                        // fatal: the script never even opened its window
                        MessageBox.Show(
                            "NEXOR не смог запуститься.\n\n" + ex.GetType().Name + ": " + ex.Message,
                            "NEXOR", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return 1;
                    }

                    // Non-fatal stream errors: log them instead of scaring the user with a popup.
                    try
                    {
                        string logDir = Path.Combine(
                            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NEXOR");
                        string log = Path.Combine(logDir, "nexor.log");
                        Directory.CreateDirectory(logDir);
                        foreach (var err in ps.Streams.Error)
                        {
                            File.AppendAllText(log,
                                DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  [launcher] " +
                                err.FullyQualifiedErrorId + ": " + err.Exception.Message + "\r\n" +
                                "   " + err.InvocationInfo.PositionMessage + "\r\n");
                        }
                    }
                    catch { }

                    return 0;
                }
            }
        }

        private static bool NeedsElevation(string exeDir)
        {
            string cfg = Path.Combine(exeDir, "nexor.cfg");
            if (!File.Exists(cfg)) return false;
            try
            {
                foreach (string line in File.ReadAllLines(cfg))
                {
                    if (System.Text.RegularExpressions.Regex.IsMatch(
                            line.Trim(), @"^(?i)admin\s*=\s*1$"))
                        return true;
                }
            }
            catch { }
            return false;
        }

        private static bool IsElevated()
        {
            try
            {
                using (var id = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    var p = new System.Security.Principal.WindowsPrincipal(id);
                    return p.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetConsoleWindow();

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    }
}
