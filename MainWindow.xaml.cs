using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.UI.Windowing;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using Windows.Storage;

namespace WatermarkGuard;

public sealed partial class MainWindow : Window
{
    private const string SvsvcRegistryPath = @"SYSTEM\CurrentControlSet\Services\svsvc";
    private const string SvsvcUserSettingsPath = @"Software\WatermarkGuard";
    private const string SvsvcOriginalStartSetting = "SvsvcOriginalStart";
    private readonly ExplorerMonitor _monitor = new();
    private readonly TrayHost _tray;
    private bool _loading;
    private bool _allowClose;

    public MainWindow()
    {
        InitializeComponent();
        _ = LoadHeaderIconAsync();
        VersionText.Text = $"Version {typeof(MainWindow).Assembly.GetName().Version?.ToString(3) ?? "unknown"}";
        var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "WatermarkGuard.ico");
        AppWindow.SetIcon(iconPath);
        AppWindow.Resize(new Windows.Graphics.SizeInt32(640, 620));
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        _tray = new TrayHost(hwnd, ShowWindow, () => DispatcherQueue.TryEnqueue(() => { _allowClose = true; Close(); }));
        _tray.Show();
        _loading = true;
        PersistenceSwitch.IsOn = StartupRegistration.IsEnabled;
        StartMinimizedSwitch.IsOn = StartupRegistration.IsStartMinimized;
        _loading = false;
        UpdateSvsvcStatus();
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
            SetStatus($"Could not load app icon: {ex.Message}");
        }
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private void Monitor_StatusChanged(object? sender, string message) =>
        DispatcherQueue.TryEnqueue(() => SetStatus(message));

    private async void ApplyButton_Click(object sender, RoutedEventArgs e)
    {
        ApplyButton.IsEnabled = false;
        SetStatus("Looking for the watermark routine…");
        var result = await _monitor.ApplyNowAsync();
        SetStatus(result);
        ApplyButton.IsEnabled = true;
    }

    private void SetStatus(string message)
    {
        var summary = message;
        var detail = string.Empty;

        if (message.StartsWith("Apply failed:", StringComparison.OrdinalIgnoreCase))
        {
            summary = "Couldn't locate the watermark routine. No changes were made.";
            detail = message["Apply failed:".Length..].Trim();
        }
        else if (message.StartsWith("Applied to Explorer", StringComparison.OrdinalIgnoreCase))
        {
            summary = "The watermark routine was disabled for this Explorer session.";
            detail = message;
        }
        else if (message.Contains("already disabled", StringComparison.OrdinalIgnoreCase))
        {
            summary = "The watermark routine is already disabled for this Explorer session.";
            detail = message;
        }
        else if (message.StartsWith("Monitor error:", StringComparison.OrdinalIgnoreCase))
        {
            summary = "Automatic reapplication encountered an error.";
            detail = message["Monitor error:".Length..].Trim();
        }

        StatusText.Text = summary;
        StatusDetailText.Text = detail;
        StatusDetailText.Visibility = string.IsNullOrWhiteSpace(detail) ? Visibility.Collapsed : Visibility.Visible;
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
            SetStatus($"Could not update sign-in setting: {ex.Message}");
        }
    }

    private void StartMinimizedSwitch_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        try
        {
            StartupRegistration.SetStartMinimized(StartMinimizedSwitch.IsOn);
        }
        catch (Exception ex)
        {
            _loading = true;
            StartMinimizedSwitch.IsOn = StartupRegistration.IsStartMinimized;
            _loading = false;
            SetStatus($"Could not update start-minimized setting: {ex.Message}");
        }
    }

    private void SettingsButton_Click(object sender, RoutedEventArgs e) =>
        Process.Start(new ProcessStartInfo("ms-settings:windowsinsiderprogram") { UseShellExecute = true });

    private void ActivationSettingsButton_Click(object sender, RoutedEventArgs e) =>
        Process.Start(new ProcessStartInfo("ms-settings:activation") { UseShellExecute = true });

    private async void DisableActivationWatermarkButton_Click(object sender, RoutedEventArgs e)
    {
        var confirmation = new ContentDialog
        {
            XamlRoot = Content.XamlRoot,
            Title = "Enable beta watermark workaround?",
            Content = "This sets the svsvc service startup value to Disabled. svsvc is the Spot Verifier service, and disabling it may affect Windows system protection or restore tasks. Watermark Guard does not activate Windows or unlock paid features. Continue only if you understand and accept the risk.",
            PrimaryButtonText = "Disable service",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close
        };
        if (await confirmation.ShowAsync() != ContentDialogResult.Primary) return;

        try
        {
            if (!HasSavedSvsvcStartValue())
                SaveSvsvcStartValue(ReadSvsvcStartValue());

            await SetSvsvcStartValueElevatedAsync(4);
            SvsvcStatusText.Text = "svsvc startup is set to Disabled. Restart Windows for the change to take effect.";
            UpdateRestoreButton();
        }
        catch (Exception ex)
        {
            SvsvcStatusText.Text = $"Could not change the svsvc setting: {ex.Message}";
        }
    }

    private async void RestoreSvsvcButton_Click(object sender, RoutedEventArgs e)
    {
        var originalStart = ReadSavedSvsvcStartValue();
        if (originalStart is null)
        {
            SvsvcStatusText.Text = "There is no saved svsvc startup value to restore.";
            return;
        }

        try
        {
            await SetSvsvcStartValueElevatedAsync(originalStart.Value);
            ClearSavedSvsvcStartValue();
            SvsvcStatusText.Text = $"Restored the saved svsvc startup value ({originalStart.Value}). Restart Windows for the change to take effect.";
            UpdateRestoreButton();
        }
        catch (Exception ex)
        {
            SvsvcStatusText.Text = $"Could not restore the svsvc setting: {ex.Message}";
        }
    }

    private static int ReadSvsvcStartValue()
    {
        using var key = Registry.LocalMachine.OpenSubKey(SvsvcRegistryPath, writable: false)
            ?? throw new InvalidOperationException("The svsvc service registry key was not found.");
        return (int)(key.GetValue("Start") ?? throw new InvalidOperationException("The svsvc Start value was not found."));
    }

    private static bool HasSavedSvsvcStartValue() => ReadSavedSvsvcStartValue() is not null;

    private static int? ReadSavedSvsvcStartValue()
    {
        using var key = Registry.CurrentUser.OpenSubKey(SvsvcUserSettingsPath, writable: false);
        var value = key?.GetValue(SvsvcOriginalStartSetting);
        return value is int startValue ? startValue : null;
    }

    private static void SaveSvsvcStartValue(int value)
    {
        using var key = Registry.CurrentUser.CreateSubKey(SvsvcUserSettingsPath, writable: true)
            ?? throw new InvalidOperationException("Could not open Watermark Guard's per-user settings key.");
        key.SetValue(SvsvcOriginalStartSetting, value, RegistryValueKind.DWord);
    }

    private static void ClearSavedSvsvcStartValue()
    {
        using var key = Registry.CurrentUser.OpenSubKey(SvsvcUserSettingsPath, writable: true);
        key?.DeleteValue(SvsvcOriginalStartSetting, throwOnMissingValue: false);
    }

    private static async Task SetSvsvcStartValueElevatedAsync(int value)
    {
        var startInfo = new ProcessStartInfo("reg.exe")
        {
            UseShellExecute = true,
            Verb = "runas",
            Arguments = $"add HKLM\\{SvsvcRegistryPath} /v Start /t REG_DWORD /d {value} /f",
            WindowStyle = ProcessWindowStyle.Hidden
        };
        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start the elevated registry command.");
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"The elevated registry command failed with exit code {process.ExitCode}.");
    }

    private void UpdateSvsvcStatus()
    {
        try
        {
            SvsvcStatusText.Text = $"Current svsvc Start value: {ReadSvsvcStartValue()}. The saved restore value is {(HasSavedSvsvcStartValue() ? "available" : "not set")}.";
        }
        catch (Exception ex)
        {
            SvsvcStatusText.Text = $"Could not read the svsvc setting: {ex.Message}";
        }
        UpdateRestoreButton();
    }

    private void UpdateRestoreButton() =>
        RestoreSvsvcButton.IsEnabled = HasSavedSvsvcStartValue();

    private void ShowWindow()
    {
        DispatcherQueue.TryEnqueue(() => Activate());
    }
}
