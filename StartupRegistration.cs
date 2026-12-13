using Microsoft.Win32;
using System.Diagnostics;

namespace WatermarkGuard;

internal static class StartupRegistration
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "WatermarkGuard";
    private const string PreferencesKey = @"Software\XZDDev\WatermarkGuard";
    private const string StartMinimizedValueName = "StartMinimized";

    public static bool IsEnabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: false);
            return key?.GetValue(ValueName) is string value && !string.IsNullOrWhiteSpace(value);
        }
    }

    public static bool IsStartMinimized
    {
        get
        {
            using var preferences = Registry.CurrentUser.OpenSubKey(PreferencesKey, writable: false);
            if (preferences?.GetValue(StartMinimizedValueName) is int setting)
                return setting != 0;

            // Preserve the previous sign-in behavior for existing installs
            // until the user chooses a value in the new setting.
            using var run = Registry.CurrentUser.OpenSubKey(RunKey, writable: false);
            return run?.GetValue(ValueName) is string command &&
                   command.Contains("--background", StringComparison.OrdinalIgnoreCase);
        }
    }

    public static void SetEnabled(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey, writable: true);
        if (enabled)
        {
            var path = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName
                ?? throw new InvalidOperationException("Could not locate the application executable.");
            var backgroundArgument = IsStartMinimized ? " --background" : string.Empty;
            key.SetValue(ValueName, $"\"{path}\"{backgroundArgument}");
        }
        else
        {
            if (IsStartMinimized)
            {
                using var preferences = Registry.CurrentUser.OpenSubKey(PreferencesKey, writable: true) ??
                                       Registry.CurrentUser.CreateSubKey(PreferencesKey, writable: true);
                if (preferences?.GetValue(StartMinimizedValueName) is not int)
                    preferences?.SetValue(StartMinimizedValueName, 1, RegistryValueKind.DWord);
            }
            key.DeleteValue(ValueName, throwOnMissingValue: false);
        }
    }

    public static void SetStartMinimized(bool enabled)
    {
        using var preferences = Registry.CurrentUser.CreateSubKey(PreferencesKey, writable: true);
        preferences.SetValue(StartMinimizedValueName, enabled ? 1 : 0, RegistryValueKind.DWord);

        // Keep the sign-in command in sync with the user's launch preference.
        if (IsEnabled) SetEnabled(true);
    }
}
