using System.Diagnostics;
using System.Runtime.InteropServices;

namespace WatermarkGuard;

/// <summary>Resolves the watermark routine from Microsoft's matching shell32 PDB and patches only the live Explorer process.</summary>
internal static class WatermarkPatcher
{
    private const string SymbolMask = "*CDesktopWatermark*";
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
                return $"The watermark routine is already disabled at RVA 0x{rva:X} ({resolution}); {refreshStatus}.";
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
            var cache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WatermarkGuard", "Symbols");
            Directory.CreateDirectory(cache);
            Environment.SetEnvironmentVariable("_NT_SYMBOL_PATH", $"srv*{cache}*https://msdl.microsoft.com/download/symbols");

            var current = Native.GetCurrentProcess();
            if (!Native.SymInitialize(current, null, false))
                throw new InvalidOperationException($"DbgHelp symbol initialization failed ({Marshal.GetLastWin32Error()}).");
            try
            {
                Native.SymSetOptions(Native.SYMOPT_UNDNAME | Native.SYMOPT_DEFERRED_LOADS | Native.SYMOPT_FAIL_CRITICAL_ERRORS);
                var moduleBase = Native.SymLoadModuleEx(current, IntPtr.Zero, image, null, 0, 0, IntPtr.Zero, 0);
                if (moduleBase == 0) throw new InvalidOperationException($"Could not load symbols for the installed shell32.dll ({Marshal.GetLastWin32Error()}).");

                ulong found = 0;
                Native.EnumSymbolsProc callback = (IntPtr symbolPtr, uint symbolSize, IntPtr _) =>
                {
                    var symbol = Marshal.PtrToStructure<Native.SymbolInfo>(symbolPtr);
                    if (symbol.Name?.Contains("s_DesktopBuildPaint", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        found = symbol.Address - symbol.ModBase;
                    }
                    return true;
                };
                _ = Native.SymEnumSymbols(current, moduleBase, SymbolMask, callback, IntPtr.Zero);
                GC.KeepAlive(callback);
                if (found != 0) return (found, "matching Microsoft symbols");

                // New Insider flights sometimes arrive before their matching PDB.
                // Architecture-specific fallbacks return a target only when
                // exactly one candidate is found.
                var bytes = File.ReadAllBytes(image);
                var candidate = RuntimeInformation.ProcessArchitecture == Architecture.X64
                    ? WatermarkStructuralScanner.FindUniqueX64PaintRoutine(bytes)
                    : WatermarkStructuralScanner.FindUniqueArm64PaintRoutine(bytes);
                if (candidate is uint rva) return (rva, "a unique shell32 GDI signature");
                throw new InvalidOperationException("Could not identify CDesktopWatermark::s_DesktopBuildPaint from matching symbols or a unique architecture-specific GDI signature. The PDB may not be published yet, or this build may use a different implementation. No memory was changed.");
            }
            finally { Native.SymCleanup(current); }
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
        internal const uint SYMOPT_UNDNAME = 0x00000002;
        internal const uint SYMOPT_DEFERRED_LOADS = 0x00000004;
        internal const uint SYMOPT_FAIL_CRITICAL_ERRORS = 0x00000200;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
        internal struct SymbolInfo
        {
            public uint SizeOfStruct;
            public uint TypeIndex;
            public ulong Reserved1;
            public ulong Reserved2;
            public uint Index;
            public uint Size;
            public ulong ModBase;
            public uint Flags;
            public ulong Value;
            public ulong Address;
            public uint Register;
            public uint Scope;
            public uint Tag;
            public uint NameLen;
            public uint MaxNameLen;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 512)] public string? Name;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        internal delegate bool EnumSymbolsProc(IntPtr symbolInfo, uint symbolSize, IntPtr userContext);

        [DllImport("kernel32.dll")] internal static extern IntPtr GetCurrentProcess();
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

        [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool SymInitialize(IntPtr process, string? searchPath, [MarshalAs(UnmanagedType.Bool)] bool invadeProcess);
        [DllImport("dbghelp.dll")] internal static extern uint SymSetOptions(uint options);
        [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern ulong SymLoadModuleEx(IntPtr process, IntPtr file, string imageName, string? moduleName, ulong baseOfDll, uint dllSize, IntPtr data, uint flags);
        [DllImport("dbghelp.dll", CharSet = CharSet.Ansi, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool SymEnumSymbols(IntPtr process, ulong baseOfDll, string mask, EnumSymbolsProc callback, IntPtr userContext);
        [DllImport("dbghelp.dll")] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool SymCleanup(IntPtr process);
    }
}
