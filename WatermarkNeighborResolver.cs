using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace WatermarkGuard;

/// <summary>
/// Resolves the painter from the installed shell32 PDB when available, then
/// from a nearby Insider PDB if Microsoft has not published the current one.
/// Neighboring bodies require anchor, entry-point, and exact-size validation.
/// </summary>
internal static class WatermarkNeighborResolver
{
    private const int AnchorLength = 24;
    private const int AnchorStep = 0x20;
    private const int MinimumVotes = 8;
    private const ulong MaxImageSizeDifference = 0x400000;
    private const ulong MaxFileSizeDifference = 8 * 1024 * 1024;
    private const uint ExecutableSection = 0x20000000;
    private const int DebugDirectoryIndex = 6;
    private const int ExceptionDirectoryIndex = 3;
    private const ulong SymOptUndname = 0x00000002;
    private const ulong SymOptDeferredLoads = 0x00000004;
    private const ulong SymOptNoPrompts = 0x00080000;
    private static long _nextSyntheticBase;
    private static readonly HttpClient Http = CreateHttpClient();

    private sealed record Section(uint Rva, uint VirtualSize, uint RawOffset, uint RawSize, uint Flags);
    private sealed record Reference(uint Build, uint Revision, uint Timestamp, uint ImageSize, uint FileSize);
    private sealed record Function(uint Rva, uint Size);
    private sealed record Match(uint Rva, int Votes, int RunnerUpVotes, uint FunctionSize);

    public static (uint Rva, string Resolution)? TryResolve(string imagePath, byte[] currentImage,
        Architecture architecture, out string diagnostic)
    {
        diagnostic = "No compatible PDB resolution was found.";
        var machine = architecture switch
        {
            Architecture.X64 => (ushort)0x8664,
            Architecture.Arm64 => (ushort)0xAA64,
            _ => (ushort)0
        };
        if (machine == 0)
        {
            diagnostic = $"Unsupported process architecture: {architecture}.";
            return null;
        }

        var current = ParseImage(currentImage);
        if (current.Machine != machine)
        {
            diagnostic = $"The installed shell32 architecture (0x{current.Machine:X4}) does not match this app (0x{machine:X4}).";
            return null;
        }

        // UWD2 reads the CodeView GUID+age from shell32.dll and downloads that
        // exact PDB. Do the same first; public PDB function symbols are the
        // supported record for this routine and may not carry a symbol size.
        var cache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WatermarkGuard", "Symbols", "references");
        Directory.CreateDirectory(cache);
        var exactPdbIssue = "The installed shell32.dll has no usable PDB identity.";
        try
        {
            var identity = ReadPdbIdentity(currentImage, current);
            if (identity is { } exactIdentity)
            {
                var exactPath = Path.Combine(cache, $"shell32-{exactIdentity.Index}-{machine:X4}.pdb");
                _ = DownloadCached(
                    $"https://msdl.microsoft.com/download/symbols/{exactIdentity.Name}/{exactIdentity.Index}/{exactIdentity.Name}", exactPath);
                var symbol = ReadPainterSymbol(exactPath);
                if (symbol is { } exactSymbol && FindFunction(current, exactSymbol.Rva) is { } exactFunction &&
                    exactFunction.Rva == exactSymbol.Rva)
                {
                    diagnostic = string.Empty;
                    return (exactFunction.Rva, $"matching Microsoft PDB public function (size 0x{exactFunction.Size:X})");
                }
                exactPdbIssue = symbol is null
                    ? "The installed shell32 PDB did not expose the watermark public function."
                    : $"The PDB symbol at RVA 0x{symbol.Value.Rva:X} was not a function entry in the installed shell32.dll.";
            }
            else
                exactPdbIssue = "The installed shell32.dll has no CodeView PDB identity.";
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or
                                       InvalidOperationException or ArgumentException or
                                       System.ComponentModel.Win32Exception)
        {
            exactPdbIssue = $"The installed PDB lookup failed ({ex.GetType().Name}: {ex.Message}).";
        }

        var version = FileVersionInfo.GetVersionInfo(imagePath);
        var currentBuild = checked((uint)version.FileBuildPart);
        var references = GetReferences(currentBuild, machine, current.ImageSize, (ulong)currentImage.Length);
        var neighborIssue = "No neighboring build passed the byte-anchor and function-size checks.";
        foreach (var reference in references.Take(12))
        {
            try
            {
                var label = $"{reference.Build}.{reference.Revision}";
                var dllIndex = $"{reference.Timestamp:X8}{reference.ImageSize:x}";
                var referencePath = Path.Combine(cache, $"shell32-{label}-{machine:X4}.dll");
                var referenceImage = DownloadCached(
                    $"https://msdl.microsoft.com/download/symbols/shell32.dll/{dllIndex}/shell32.dll", referencePath);
                var referencePe = ParseImage(referenceImage);

                // Winbindex metadata is used to select a nearby version, but
                // the downloaded signed-index image must also match its PE.
                if (referencePe.Machine != machine || referencePe.ImageSize != reference.ImageSize ||
                    referencePe.Timestamp != reference.Timestamp ||
                    Math.Abs((long)referencePe.ImageSize - current.ImageSize) > (long)MaxImageSizeDifference)
                    continue;

                var pdbIdentity = ReadPdbIdentity(referenceImage, referencePe);
                if (pdbIdentity is null) continue;
                var pdbPath = Path.Combine(cache, $"shell32-{label}-{machine:X4}.pdb");
                _ = DownloadCached(
                    $"https://msdl.microsoft.com/download/symbols/{pdbIdentity.Value.Name}/{pdbIdentity.Value.Index}/{pdbIdentity.Value.Name}", pdbPath);
                var symbol = ReadPainterSymbol(pdbPath);
                if (symbol is null) continue;

                var referenceSections = referencePe.Sections;
                var referenceFunction = FindFunction(referencePe, symbol.Value.Rva);
                if (referenceFunction is null || referenceFunction.Rva != symbol.Value.Rva) continue;
                var bodyOffset = RvaToOffset(referenceSections, referenceFunction.Rva);
                if (bodyOffset < 0 || (ulong)bodyOffset + referenceFunction.Size > (ulong)referenceImage.Length) continue;

                var match = FindValidatedMatch(referenceImage, bodyOffset, referenceFunction.Size, currentImage, current);
                if (match is { Votes: >= MinimumVotes } && match.Votes > match.RunnerUpVotes * 2 &&
                    match.FunctionSize == referenceFunction.Size)
                {
                    diagnostic = string.Empty;
                    return (match.Rva,
                        $"validated neighboring {label} PDB public function ({match.Votes} byte anchors; function size 0x{match.FunctionSize:X})");
                }
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or
                                           JsonException or InvalidOperationException or ArgumentException or
                                           OverflowException or System.ComponentModel.Win32Exception)
            {
                neighborIssue = $"Neighboring PDB lookup failed ({ex.GetType().Name}: {ex.Message}).";
            }
        }

        diagnostic = $"{exactPdbIssue} {neighborIssue}";
        return null;
    }

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(90) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("WatermarkGuard/1.0");
        return client;
    }

    private static List<Reference> GetReferences(uint currentBuild, ushort machine, uint currentImageSize, ulong currentFileSize)
    {
        var filenameHash = 5381u;
        foreach (var ch in "shell32.dll") filenameHash = unchecked((filenameHash * 33) + ch);
        var suffix = (filenameHash & 0xff).ToString("x2");
        var indexUrl = $"https://m417z.com/winbindex-data-insider/by_filename_compressed/{suffix}/shell32.dll.json.gz";
        using var response = Http.GetAsync(indexUrl).GetAwaiter().GetResult();
        response.EnsureSuccessStatusCode();
        using var compressed = response.Content.ReadAsStream();
        using var gzip = new GZipStream(compressed, CompressionMode.Decompress);
        using var document = JsonDocument.Parse(gzip);

        var references = new List<Reference>();
        foreach (var entry in document.RootElement.EnumerateObject())
        {
            if (!entry.Value.TryGetProperty("fileInfo", out var fileInfo)) continue;
            if (!fileInfo.TryGetProperty("machineType", out var machineElement) || machineElement.GetUInt16() != machine) continue;
            if (!fileInfo.TryGetProperty("version", out var versionElement)) continue;
            var versionMatch = Regex.Match(versionElement.GetString() ?? string.Empty, @"^10\.0\.(\d+)\.(\d+)");
            if (!versionMatch.Success || !uint.TryParse(versionMatch.Groups[1].Value, out var build) || build >= currentBuild ||
                !uint.TryParse(versionMatch.Groups[2].Value, out var revision)) continue;
            if (!fileInfo.TryGetProperty("timestamp", out var timestampElement) ||
                !fileInfo.TryGetProperty("virtualSize", out var imageSizeElement) ||
                !fileInfo.TryGetProperty("size", out var fileSizeElement)) continue;

            var imageSize = imageSizeElement.GetUInt32();
            var fileSize = fileSizeElement.GetUInt64();
            if (Math.Abs((long)imageSize - currentImageSize) > (long)MaxImageSizeDifference ||
                Math.Abs((long)fileSize - (long)currentFileSize) > (long)MaxFileSizeDifference) continue;

            references.Add(new Reference(build, revision, timestampElement.GetUInt32(), imageSize, checked((uint)fileSize)));
        }

        return references
            .OrderByDescending(r => r.Build)
            .ThenByDescending(r => r.Revision)
            .ThenBy(r => Math.Abs((long)r.ImageSize - currentImageSize))
            .ToList();
    }

    private static byte[] DownloadCached(string url, string path)
    {
        if (File.Exists(path))
        {
            var cached = File.ReadAllBytes(path);
            if (cached.Length > 4096) return cached;
        }

        var data = Http.GetByteArrayAsync(url).GetAwaiter().GetResult();
        if (data.Length <= 4096) throw new InvalidDataException("Reference file is unexpectedly small.");
        var temp = path + ".tmp";
        File.WriteAllBytes(temp, data);
        File.Move(temp, path, true);
        return data;
    }

    private static (uint Rva, uint Size)? ReadPainterSymbol(string pdbPath)
    {
        var process = Native.GetCurrentProcess();
        if (!Native.SymInitialize(process, null, false))
            throw new InvalidOperationException($"DbgHelp initialization failed ({Marshal.GetLastWin32Error()}).");

        var baseAddress = unchecked(0x10000000UL + (ulong)Interlocked.Increment(ref _nextSyntheticBase) * 0x10000000UL);
        try
        {
            Native.SymSetOptions((uint)(SymOptUndname | SymOptDeferredLoads | SymOptNoPrompts));
            var module = Native.SymLoadModuleEx(process, IntPtr.Zero, pdbPath, null, baseAddress, 0, IntPtr.Zero, 0);
            if (module == 0) return null;

            (uint Rva, uint Size)? found = null;
            Native.EnumSymbolsProc callback = (IntPtr symbolPtr, uint _, IntPtr __) =>
            {
                var symbol = Marshal.PtrToStructure<Native.SymbolInfo>(symbolPtr);
                // DbgHelp reports public PDB function records as Tag 10
                // (SymTagPublicSymbol); UWD2 likewise accepts Public(d)
                // records whose function flag is true. Tag 5 is an internal
                // function record and is not guaranteed to be present. Match
                // the exact painter name: its generated dtor$ helpers also
                // contain the painter name but are different functions.
                if (symbol.Tag is 5 or 10 &&
                    symbol.Name?.EndsWith("CDesktopWatermark::s_DesktopBuildPaint", StringComparison.OrdinalIgnoreCase) == true &&
                    symbol.Address >= symbol.ModBase && symbol.Address - symbol.ModBase <= uint.MaxValue)
                {
                    found = ((uint)(symbol.Address - symbol.ModBase), symbol.Size);
                    return false;
                }
                return true;
            };
            _ = Native.SymEnumSymbols(process, module, "*DesktopBuildPaint*", callback, IntPtr.Zero);
            GC.KeepAlive(callback);
            return found;
        }
        finally
        {
            Native.SymCleanup(process);
        }
    }

    private static Match? FindValidatedMatch(byte[] referenceImage, int referenceBodyOffset, uint referenceSize,
        byte[] currentImage, ParsedImage current)
    {
        var votes = new Dictionary<uint, int>();
        Span<bool> seen = stackalloc bool[256];
        foreach (var section in current.Sections.Where(s => (s.Flags & ExecutableSection) != 0))
        {
            var start = checked((int)section.RawOffset);
            var end = (int)Math.Min((ulong)currentImage.Length, (ulong)section.RawOffset + section.RawSize);
            for (var anchorOffset = 0; anchorOffset + AnchorLength <= referenceSize; anchorOffset += AnchorStep)
            {
                var anchor = referenceImage.AsSpan(referenceBodyOffset + anchorOffset, AnchorLength);
                var zeroCount = 0;
                seen.Clear();
                var distinct = 0;
                foreach (var value in anchor)
                {
                    if (value == 0) zeroCount++;
                    if (!seen[value]) { seen[value] = true; distinct++; }
                }
                if (zeroCount > 6 || distinct < 10) continue;

                var searchStart = start;
                while (searchStart + AnchorLength <= end)
                {
                    var foundAt = Array.IndexOf(currentImage, anchor[0], searchStart, end - searchStart);
                    if (foundAt < 0 || foundAt + AnchorLength > end) break;
                    if (currentImage.AsSpan(foundAt, AnchorLength).SequenceEqual(anchor))
                    {
                        var anchorRva = (long)section.Rva + foundAt - start;
                        var candidate = anchorRva - anchorOffset;
                        if (candidate >= 0 && candidate <= uint.MaxValue)
                        {
                            var key = (uint)candidate;
                            votes.TryGetValue(key, out var value);
                            votes[key] = value + 1;
                        }
                    }
                    searchStart = foundAt + 1;
                }
            }
        }

        if (votes.Count == 0) return null;
        var ranked = votes.OrderByDescending(pair => pair.Value).ToArray();
        var best = ranked[0];
        var runnerUp = ranked.Length > 1 ? ranked[1].Value : 0;
        var function = FindFunction(current, best.Key);
        if (function is null) return new Match(best.Key, best.Value, runnerUp, 0);
        return new Match(best.Key, best.Value, runnerUp, function.Size);
    }

    private static Function? FindFunction(ParsedImage image, uint rva)
    {
        var exceptionRva = image.ExceptionRva;
        var exceptionSize = image.ExceptionSize;
        var tableOffset = RvaToOffset(image.Sections, exceptionRva);
        if (tableOffset < 0) return null;
        var tableEnd = Math.Min((ulong)image.Bytes.Length, (ulong)tableOffset + exceptionSize);

        if (image.Machine == 0x8664)
        {
            for (var offset = tableOffset; offset + 12 <= (long)tableEnd; offset += 12)
            {
                var start = BitConverter.ToUInt32(image.Bytes, offset);
                var end = BitConverter.ToUInt32(image.Bytes, offset + 4);
                if (start == rva && end > start) return new Function(start, end - start);
            }
        }
        else if (image.Machine == 0xAA64)
        {
            for (var offset = tableOffset; offset + 8 <= (long)tableEnd; offset += 8)
            {
                var start = BitConverter.ToUInt32(image.Bytes, offset);
                var unwind = BitConverter.ToUInt32(image.Bytes, offset + 4);
                var flag = unwind & 3;
                uint size;
                if (flag is 1 or 2)
                {
                    size = ((unwind >> 2) & 0x7ff) * 4;
                }
                else if (flag == 0)
                {
                    var xdata = RvaToOffset(image.Sections, unwind);
                    if (xdata < 0 || (ulong)xdata + 4 > (ulong)image.Bytes.Length) continue;
                    size = (BitConverter.ToUInt32(image.Bytes, xdata) & 0x3ffff) * 4;
                }
                else continue;

                if (start == rva && size != 0) return new Function(start, size);
            }
        }

        return null;
    }

    private sealed record ParsedImage(byte[] Bytes, ushort Machine, uint Timestamp, uint ImageSize,
        uint ExceptionRva, uint ExceptionSize, List<Section> Sections);

    private static ParsedImage ParseImage(byte[] image)
    {
        if (image.Length < 0x40 || image[0] != (byte)'M' || image[1] != (byte)'Z')
            throw new InvalidDataException("The shell32 image is not a valid PE file.");
        var pe = BitConverter.ToInt32(image, 0x3c);
        if (pe < 0 || pe > image.Length - 24 || BitConverter.ToUInt32(image, pe) != 0x00004550)
            throw new InvalidDataException("The shell32 PE header is invalid.");
        var machine = BitConverter.ToUInt16(image, pe + 4);
        var sectionCount = BitConverter.ToUInt16(image, pe + 6);
        var timestamp = BitConverter.ToUInt32(image, pe + 8);
        var optionalSize = BitConverter.ToUInt16(image, pe + 20);
        var optional = pe + 24;
        if (optionalSize < 144 || optional + optionalSize > image.Length || BitConverter.ToUInt16(image, optional) != 0x20b)
            throw new InvalidDataException("The shell32 image is not a PE32+ image.");
        var sectionTable = optional + optionalSize;
        if ((long)sectionTable + sectionCount * 40L > image.Length)
            throw new InvalidDataException("The shell32 section table is invalid.");
        var sections = new List<Section>(sectionCount);
        for (var i = 0; i < sectionCount; i++)
        {
            var p = sectionTable + i * 40;
            sections.Add(new Section(BitConverter.ToUInt32(image, p + 12), BitConverter.ToUInt32(image, p + 8),
                BitConverter.ToUInt32(image, p + 20), BitConverter.ToUInt32(image, p + 16), BitConverter.ToUInt32(image, p + 36)));
        }
        return new ParsedImage(image, machine, timestamp, BitConverter.ToUInt32(image, optional + 56),
            BitConverter.ToUInt32(image, optional + 112 + ExceptionDirectoryIndex * 8),
            BitConverter.ToUInt32(image, optional + 112 + ExceptionDirectoryIndex * 8 + 4), sections);
    }

    private static (string Name, string Index)? ReadPdbIdentity(byte[] image, ParsedImage parsed)
    {
        var pe = BitConverter.ToInt32(image, 0x3c);
        var optional = pe + 24;
        var debugRva = BitConverter.ToUInt32(image, optional + 112 + DebugDirectoryIndex * 8);
        var debugSize = BitConverter.ToUInt32(image, optional + 112 + DebugDirectoryIndex * 8 + 4);
        var debugOffset = RvaToOffset(parsed.Sections, debugRva);
        if (debugOffset < 0) return null;

        for (var offset = debugOffset; offset + 28 <= Math.Min((long)image.Length, (long)debugOffset + debugSize); offset += 28)
        {
            if (BitConverter.ToUInt32(image, offset + 12) != 2) continue;
            var dataSize = BitConverter.ToUInt32(image, offset + 16);
            var dataOffset = BitConverter.ToUInt32(image, offset + 24);
            if (dataSize < 25 || (ulong)dataOffset + dataSize > (ulong)image.Length ||
                image[dataOffset] != (byte)'R' || image[dataOffset + 1] != (byte)'S' ||
                image[dataOffset + 2] != (byte)'D' || image[dataOffset + 3] != (byte)'S') continue;

            var guid = new Guid(image.AsSpan((int)dataOffset + 4, 16)).ToString("N").ToUpperInvariant();
            var age = BitConverter.ToUInt32(image, (int)dataOffset + 20);
            var nameStart = (int)dataOffset + 24;
            var nameEnd = Array.IndexOf(image, (byte)0, nameStart, (int)dataSize - 24);
            if (nameEnd < 0) continue;
            var name = System.Text.Encoding.ASCII.GetString(image, nameStart, nameEnd - nameStart);
            return (name, guid + age.ToString("X"));
        }

        return null;
    }

    private static int RvaToOffset(List<Section> sections, uint rva)
    {
        foreach (var section in sections)
        {
            if (rva >= section.Rva && (ulong)rva < (ulong)section.Rva + section.RawSize)
                return checked((int)(rva - section.Rva + section.RawOffset));
        }
        return -1;
    }

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
        internal struct SymbolInfo
        {
            public uint SizeOfStruct, TypeIndex;
            public ulong Reserved1, Reserved2;
            public uint Index, Size;
            public ulong ModBase;
            public uint Flags;
            public ulong Value, Address;
            public uint Register, Scope, Tag, NameLen, MaxNameLen;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 512)] public string? Name;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        internal delegate bool EnumSymbolsProc(IntPtr symbolInfo, uint symbolSize, IntPtr userContext);

        [DllImport("kernel32.dll")] internal static extern IntPtr GetCurrentProcess();
        [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool SymInitialize(IntPtr process, string? searchPath, [MarshalAs(UnmanagedType.Bool)] bool invadeProcess);
        [DllImport("dbghelp.dll")] internal static extern uint SymSetOptions(uint options);
        [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern ulong SymLoadModuleEx(IntPtr process, IntPtr file, string imageName, string? moduleName,
            ulong baseOfDll, uint dllSize, IntPtr data, uint flags);
        [DllImport("dbghelp.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool SymEnumSymbols(IntPtr process, ulong baseOfDll,
            string mask, EnumSymbolsProc callback, IntPtr userContext);
        [DllImport("dbghelp.dll")] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SymCleanup(IntPtr process);
    }
}
