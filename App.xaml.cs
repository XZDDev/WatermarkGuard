using Microsoft.UI.Xaml;
using System.Runtime.InteropServices;

namespace WatermarkGuard;

public partial class App : Microsoft.UI.Xaml.Application
{
    private MainWindow? _window;

    public App()
    {
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            _window = new MainWindow();
            _window.Activate();
            if (StartupRegistration.IsStartMinimized ||
                args.Arguments.Contains("--background", StringComparison.OrdinalIgnoreCase))
                _window.HideToTray();
        }
        catch (Exception ex)
        {
            var line = ex.GetType().GetProperty("LineNumber")?.GetValue(ex);
            var position = ex.GetType().GetProperty("LinePosition")?.GetValue(ex);
            var location = line is not null || position is not null
                ? $"\nXAML location: line {line ?? "?"}, position {position ?? "?"}"
                : string.Empty;
            var details = $"{ex}{location}\nHRESULT: 0x{ex.HResult:X8}";
            MessageBoxW(IntPtr.Zero, details, "Watermark Guard failed to start", 0x10);
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr owner, string text, string caption, uint type);
}
