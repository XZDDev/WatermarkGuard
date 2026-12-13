using System.Diagnostics;
using System.Runtime.InteropServices;

namespace WatermarkGuard;

/// <summary>Resolves the watermark routine from the installed shell32 PDB and patches only the live Explorer process.</summary>
internal static class WatermarkPatcher
{
    private static readonly object SymbolLock = new();

    public static string Apply(int processId)
    {
        if (RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64))
            return $"This build supports x64 and ARM64 only (current architecture: {RuntimeInformation.ProcessArchitecture}).";

        using var target = Process.GetProcessById(processId);
        if (target.HasExited) return "Explorer exited before the change could be applied.";
        var shell32 = target.Modules.Cast<ProcessModule>()
            .FirstOrDefault(m => string.Equals(m.ModuleName, "shell32.dll", StringComparison.OrdinalIgnoreCase));
        if (shell32 is null) return "Could not find shell32.dll in the Explorer process.";

        var (rva, resolution) = ResolveWatermarkRva();
        var address = new IntPtr(checked(shell32.BaseAddress.ToInt64() + (long)rva));
        var patch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? new byte[] { 0xC0, 0x03, 0x5F, 0xD6 } // ARM64 RET
            : new byte[] { 0xC3 };                 // x64 RET

        var handle = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_OPERATION |
                                        Native.PROCESS_VM_READ | Native.PROCESS_VM_WRITE, false, processId);
        if (handle == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Could not open Explorer for this user session.");
        try
        {
            var original = new byte[patch.Length];
            if (!Native.ReadProcessMemory(handle, address, original, (nuint)original.Length, out var read) || read != (nuint)original.Length)
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Could not read the watermark routine.");
            if (original.SequenceEqual(patch))
            {
                var refreshed = Native.RefreshDesktop();
                var refreshStatus = refreshed ? "desktop refresh requested" : "desktop refresh could not be requested";
                return $"The watermark routine is already disabled at RVA 0x{rva:X} for Explorer PID {processId} ({resolution}); {refreshStatus}.";
            }
            if (original.All(b => b == 0x00 || b == 0xCC)) return "The symbol resolved to an unexpected code region. No memory was changed.";

            if (!Native.VirtualProtectEx(handle, address, (nuint)patch.Length, Native.PAGE_EXECUTE_READWRITE, out var oldProtect))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Could not change the routine's memory protection.");
            try
            {
                if (!Native.WriteProcessMemory(handle, address, patch, (nuint)patch.Length, out var written) || written != (nuint)patch.Length)
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Could not write the return instruction.");
                Native.FlushInstructionCache(handle, address, (nuint)patch.Length);
            }
            finally { Native.VirtualProtectEx(handle, address, (nuint)patch.Length, oldProtect, out _); }
            var desktopRefreshed = Native.RefreshDesktop();
            var desktopStatus = desktopRefreshed ? "Desktop refresh requested." : "Desktop refresh could not be requested.";
            return $"Applied to Explorer (PID {processId}) using {resolution}. The change lasts until this Explorer process exits. {desktopStatus}";
        }
        finally { Native.CloseHandle(handle); }
    }

    private static (ulong Rva, string Method) ResolveWatermarkRva()
    {
        lock (SymbolLock)
        {
            var image = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "shell32.dll");
            // Resolve directly from shell32.dll's CodeView GUID+age PDB first,
            // following UWD2. The neighboring-build match is the only fallback.
            var bytes = File.ReadAllBytes(image);
            var resolved = WatermarkNeighborResolver.TryResolve(image, bytes,
                RuntimeInformation.ProcessArchitecture, out var diagnostic);
            if (resolved is { } match) return (match.Rva, match.Resolution);
            throw new InvalidOperationException($"No change was made. {diagnostic}");
        }
    }

    private static class Native
    {
        internal const uint PROCESS_VM_OPERATION = 0x0008;
        internal const uint PROCESS_VM_READ = 0x0010;
        internal const uint PROCESS_VM_WRITE = 0x0020;
        internal const uint PROCESS_QUERY_INFORMATION = 0x0400;
        internal const uint PAGE_EXECUTE_READWRITE = 0x40;
        private const uint SHCNE_ASSOCCHANGED = 0x08000000;
        private const uint SHCNF_IDLIST = 0x0000;
        private const uint GW_CHILD = 5;
        private const uint WM_COMMAND = 0x0111;
        private const int ShowDesktopIconsCommand = 0x7402;
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindowW(string className, string windowName);
        [DllImport("user32.dll")] private static extern IntPtr GetWindow(IntPtr hwnd, uint command);
        [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsWindowVisible(IntPtr hwnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessageW(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);
        [DllImport("shell32.dll")] private static extern void SHChangeNotify(uint eventId, uint flags, IntPtr item1, IntPtr item2);

        internal static bool RefreshDesktop()
        {
            var programManager = FindWindowW("Progman", "Program Manager");
            var workerWindow = GetWindow(programManager, GW_CHILD);
            var desktopIcons = GetWindow(workerWindow, GW_CHILD);
            if (programManager == IntPtr.Zero || workerWindow == IntPtr.Zero || desktopIcons == IntPtr.Zero) return false;

            if (IsWindowVisible(desktopIcons))
            {
                // UWD2 uses this shell notification to trigger a desktop repaint.
                SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, IntPtr.Zero, IntPtr.Zero);
                return true;
            }
            else
            {
                // With desktop icons hidden, the notification does not repaint
                // the watermark; toggle the desktop icons off and back on.
                var command = new IntPtr(ShowDesktopIconsCommand);
                _ = SendMessageW(workerWindow, WM_COMMAND, command, IntPtr.Zero);
                _ = SendMessageW(workerWindow, WM_COMMAND, command, IntPtr.Zero);
                return true;
            }
        }
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool ReadProcessMemory(IntPtr process, IntPtr address, [Out] byte[] buffer, nuint size, out nuint read);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool WriteProcessMemory(IntPtr process, IntPtr address, byte[] buffer, nuint size, out nuint written);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool VirtualProtectEx(IntPtr process, IntPtr address, nuint size, uint newProtect, out uint oldProtect);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool FlushInstructionCache(IntPtr process, IntPtr address, nuint size);

    }
}
