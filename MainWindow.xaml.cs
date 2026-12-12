using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.UI.Windowing;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Windows.Storage;

namespace WatermarkGuard;

public sealed partial class MainWindow : Window
{
    private readonly ExplorerMonitor _monitor = new();
    private readonly TrayHost _tray;
    private bool _loading;
    private bool _allowClose;

    public MainWindow()
    {
        InitializeComponent();
        _ = LoadHeaderIconAsync();
        var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "WatermarkGuard.ico");
        AppWindow.SetIcon(iconPath);
        AppWindow.Resize(new Windows.Graphics.SizeInt32(640, 620));
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        _tray = new TrayHost(hwnd, ShowWindow, () => DispatcherQueue.TryEnqueue(() => { _allowClose = true; Close(); }));
        _tray.Show();
        _loading = true;
        PersistenceSwitch.IsOn = StartupRegistration.IsEnabled;
        _loading = false;
        SystemText.Text = $"Windows {Environment.OSVersion.Version} | {RuntimeInformation.ProcessArchitecture} | {(IsAdministrator() ? "Administrator" : "Standard user")}";
        _monitor.StatusChanged += Monitor_StatusChanged;
        _monitor.Start();
        Closed += (_, _) => { _monitor.Dispose(); _tray.Dispose(); };
        AppWindow.Closing += (_, e) =>
        {
            if (_allowClose) return;
            e.Cancel = true;
            AppWindow.Hide();
        };
    }

    public void HideToTray() => AppWindow.Hide();

    private async Task LoadHeaderIconAsync()
    {
        try
        {
            var file = await StorageFile.GetFileFromPathAsync(Path.Combine(AppContext.BaseDirectory, "Assets", "WatermarkGuardIcon.png"));
            using var stream = await file.OpenReadAsync();
            var image = new BitmapImage();
            await image.SetSourceAsync(stream);
            HeaderIcon.Source = image;
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Could not load app icon: {ex.Message}";
        }
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private void Monitor_StatusChanged(object? sender, string message) =>
        DispatcherQueue.TryEnqueue(() => StatusText.Text = message);

    private async void ApplyButton_Click(object sender, RoutedEventArgs e)
    {
        ApplyButton.IsEnabled = false;
        StatusText.Text = "Finding the current watermark routine...";
        var result = await _monitor.ApplyNowAsync();
        StatusText.Text = result;
        ApplyButton.IsEnabled = true;
    }

    private void PersistenceSwitch_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        try
        {
            StartupRegistration.SetEnabled(PersistenceSwitch.IsOn);
            if (PersistenceSwitch.IsOn) _monitor.Start();
            else _monitor.Stop();
        }
        catch (Exception ex)
        {
            _loading = true;
            PersistenceSwitch.IsOn = StartupRegistration.IsEnabled;
            _loading = false;
            StatusText.Text = $"Could not update sign-in setting: {ex.Message}";
        }
    }

    private void SettingsButton_Click(object sender, RoutedEventArgs e) =>
        Process.Start(new ProcessStartInfo("ms-settings:windowsinsiderprogram") { UseShellExecute = true });

    private void ShowWindow()
    {
        DispatcherQueue.TryEnqueue(() => Activate());
    }
}
