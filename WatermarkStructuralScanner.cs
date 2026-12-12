namespace WatermarkGuard;

/// <summary>
/// Finds the x64 desktop watermark painter when Microsoft's matching PDB is not
/// available. The heuristic must produce one unique function or it fails closed.
/// </summary>
internal static class WatermarkStructuralScanner
{
    private const uint ExecutableSection = 0x20000000;
    private sealed record Section(uint Rva, uint RawOffset, uint RawSize, uint Flags);

    public static uint? FindUniqueX64PaintRoutine(byte[] image)
    {
        try
        {
            var sections = ReadSections(image);
            if (sections.Count == 0) return null;
            var iatSlot = FindImportSlot(image, sections, "GDI32.dll", "SetTextColor");
            if (iatSlot is null) return null;
            var iatSlot = FindImportSlot(image, sections, "GDI32.dll", "SetTextColor");
            if (iatSlot is null) return null;

            var candidates = new HashSet<uint>();
            foreach (var section in sections.Where(s => (s.Flags & ExecutableSection) != 0))
            {
                var start = (int)section.RawOffset;
                var end = (int)Math.Min((ulong)image.Length, (ulong)section.RawOffset + section.RawSize);
                for (var offset = start; offset + 6 <= end; offset++)
                {
                    // CALL qword ptr [RIP + disp32]
                    if (image[offset] != 0xFF || image[offset + 1] != 0x15) continue;
                    var displacement = BitConverter.ToInt32(image, offset + 2);
                    var callRva = section.Rva + (uint)(offset - start);
                    var target = (long)callRva + 6 + displacement;
                    if (target != iatSlot || !HasWhiteTextColorArgument(image, offset)) continue;

                    var functionRva = FindFunctionStart(image, sections, callRva);
                    if (functionRva is uint value) candidates.Add(value);
                }
            }
            return candidates.Count == 1 ? candidates.Single() : null;
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException or OverflowException)
        {
            return null;
        }
    }

    /// <summary>
    /// ARM64 fallback: locate the unique unwind-described function that loads
    /// COLORREF white into w1 and makes an indirect call. This is intentionally
    /// conservative; it does not attempt to decode or patch a guessed function.
    /// </summary>
    public static uint? FindUniqueArm64PaintRoutine(byte[] image)
    {
        try
        {
            var sections = ReadSections(image);
            if (sections.Count == 0) return null;
            var pe = BitConverter.ToInt32(image, 0x3c);
            var optional = pe + 24;
            var exceptionRva = BitConverter.ToUInt32(image, optional + 136);
            var exceptionSize = BitConverter.ToUInt32(image, optional + 140);
            var table = RvaToOffset(sections, exceptionRva);
            if (table is null || exceptionSize < 8) return null;

            var candidates = new HashSet<uint>();
            var limit = Math.Min((ulong)image.Length, (ulong)table.Value + exceptionSize);
            for (var entry = (int)table.Value; entry + 8 <= (long)limit; entry += 8)
            {
                var begin = BitConverter.ToUInt32(image, entry);
                var unwind = BitConverter.ToUInt32(image, entry + 4);
                var flag = unwind & 3;
                uint length;
                if (flag is 1 or 2)
                {
                    // Packed ARM64 unwind: FunctionLength is 11 instructions.
                    length = ((unwind >> 2) & 0x7ff) * 4;
                }
                else if (flag == 0)
                {
                    var xdataOffset = RvaToOffset(sections, unwind);
                    if (xdataOffset is null || xdataOffset.Value + 4 > image.Length) continue;
                    // Unpacked ARM64 xdata: low 18 bits are instruction count.
                    length = (BitConverter.ToUInt32(image, (int)xdataOffset.Value) & 0x3ffff) * 4;
                }
                else
                {
                    // Chained jump-island entries don't describe a function body.
                    continue;
                }

                if (length < 8 || (ulong)begin + length > uint.MaxValue) continue;
                var functionOffset = RvaToOffset(sections, begin);
                if (functionOffset is null || (ulong)functionOffset.Value + length > image.Length) continue;
                if (LooksLikeWhiteTextPainter(image, (int)functionOffset.Value, (int)length, begin, iatSlot.Value))
                    candidates.Add(begin);
            }
            return candidates.Count == 1 ? candidates.Single() : null;
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException or OverflowException)
        {
            return null;
        }
    }

    private static bool LooksLikeWhiteTextPainter(byte[] image, int start, int length, uint functionRva, uint iatSlotRva)
    {
        var hasWhiteArgument = false;
        var hasSetTextColorCall = false;
        var end = start + length;
        for (var offset = start; offset + 4 <= end; offset += 4)
        {
            var instruction = BitConverter.ToUInt32(image, offset);
            if (IsMoveWideToW1(instruction, moveKeep: false, out var imm, out var shift) &&
                shift == 0 && imm == 0xffff)
            {
                // COLORREF 0x00FFFFFF is commonly materialized as
                // MOVZ W1,#0xffff; MOVK W1,#0xff,LSL #16.
                var next = offset + 4;
                if (next + 4 <= end &&
                    IsMoveWideToW1(BitConverter.ToUInt32(image, next), moveKeep: true, out imm, out shift) &&
                    shift == 16 && imm == 0xff)
                    hasWhiteArgument = true;
            }
            if ((instruction & 0x9f000000) == 0x90000000 && offset + 12 <= end)
            {
                // Common imported-call sequence: ADRP Xn; LDR Xn,[Xn,#imm];
                // BLR Xn. Decode its page-relative slot and require SetTextColor.
                var adrpRva = functionRva + (uint)(offset - start);
                var adrpImm = ((long)((instruction >> 5) & 0x7ffff) << 2) | ((instruction >> 29) & 3);
                if ((adrpImm & (1 << 20)) != 0) adrpImm |= ~((1L << 21) - 1);
                var page = ((long)adrpRva & ~0xfffL) + (adrpImm << 12);
                var load = BitConverter.ToUInt32(image, offset + 4);
                var call = BitConverter.ToUInt32(image, offset + 8);
                var register = instruction & 0x1f;
                if ((load & 0xffc00000) == 0xf9400000 &&
                    ((load >> 5) & 0x1f) == register && (load & 0x1f) == register &&
                    (call & 0xfffffc1f) == 0xd63f0000 && ((call >> 5) & 0x1f) == register)
                {
                    var slot = page + (long)((load >> 10) & 0xfff) * 8;
                    if (slot == iatSlotRva) hasSetTextColorCall = true;
                }
            }
            if (hasWhiteArgument && hasSetTextColorCall) return true;
        }
        return false;
    }

    private static bool IsMoveWideToW1(uint instruction, bool moveKeep, out uint immediate, out int shift)
    {
        var opcode = instruction & 0x7f800000;
        var expected = moveKeep ? 0x72800000u : 0x52800000u;
        immediate = (instruction >> 5) & 0xffff;
        shift = (int)((instruction >> 21) & 3) * 16;
        return opcode == expected && (instruction & 0x1f) == 1 && shift <= 16;
    }

    private static List<Section> ReadSections(byte[] image)
    {
        if (image.Length < 0x40 || image[0] != (byte)'M' || image[1] != (byte)'Z') return [];
        var pe = BitConverter.ToInt32(image, 0x3c);
        if (pe < 0 || pe > image.Length - 24 || BitConverter.ToUInt32(image, pe) != 0x00004550) return [];
        var count = BitConverter.ToUInt16(image, pe + 6);
        var optionalSize = BitConverter.ToUInt16(image, pe + 20);
        var optional = pe + 24;
        if (optionalSize < 144 || optional + optionalSize > image.Length ||
            BitConverter.ToUInt16(image, optional) != 0x20b) return [];
        var sectionTable = optional + optionalSize;
        if ((long)sectionTable + count * 40L > image.Length) return [];
        var sections = new List<Section>(count);
        for (var i = 0; i < count; i++)
        {
            var p = sectionTable + i * 40;
            sections.Add(new Section(
                BitConverter.ToUInt32(image, p + 12),
                BitConverter.ToUInt32(image, p + 20),
                BitConverter.ToUInt32(image, p + 16),
                BitConverter.ToUInt32(image, p + 36)));
        }
        return sections;
    }

    private static uint? FindImportSlot(byte[] image, List<Section> sections, string dllName, string functionName)
    {
        var pe = BitConverter.ToInt32(image, 0x3c);
        var optional = pe + 24;
        var importRva = BitConverter.ToUInt32(image, optional + 120);
        var descriptor = RvaToOffset(sections, importRva);
        if (descriptor is null) return null;
        for (var p = (int)descriptor; p + 20 <= image.Length; p += 20)
        {
            var originalThunk = BitConverter.ToUInt32(image, p);
            var nameRva = BitConverter.ToUInt32(image, p + 12);
            var firstThunk = BitConverter.ToUInt32(image, p + 16);
            if (originalThunk == 0 && firstThunk == 0) break;
            var nameOffset = RvaToOffset(sections, nameRva);
            if (nameOffset is null || !ReadAsciiZ(image, (int)nameOffset).Equals(dllName, StringComparison.OrdinalIgnoreCase)) continue;
            var thunkOffset = RvaToOffset(sections, originalThunk);
            if (thunkOffset is null) return null;
            for (var index = 0; ; index++)
            {
                var pThunk = checked((int)thunkOffset + index * 8);
                if (pThunk + 8 > image.Length) return null;
                var value = BitConverter.ToUInt64(image, pThunk);
                if (value == 0) return null;
                if ((value & 0x8000000000000000UL) != 0) continue;
                var hintName = RvaToOffset(sections, checked((uint)value));
                if (hintName is null || (long)hintName + 2 >= image.Length) return null;
                if (ReadAsciiZ(image, (int)hintName + 2) == functionName)
                    return checked(firstThunk + (uint)index * 8);
            }
        }
        return null;
    }

    private static string ReadAsciiZ(byte[] image, int offset)
    {
        if (offset < 0 || offset >= image.Length) return string.Empty;
        var end = Array.IndexOf(image, (byte)0, offset);
        return end < 0 ? string.Empty : System.Text.Encoding.ASCII.GetString(image, offset, end - offset);
    }

    private static uint? RvaToOffset(List<Section> sections, uint rva)
    {
        foreach (var section in sections)
        {
            var span = section.RawSize;
            if (rva >= section.Rva && (ulong)rva < (ulong)section.Rva + span)
                return checked(rva - section.Rva + section.RawOffset);
        }
        return null;
    }

    private static bool HasWhiteTextColorArgument(byte[] image, int callOffset)
    {
        var start = Math.Max(0, callOffset - 40);
        ReadOnlySpan<byte> edx = [0xBA, 0xFF, 0xFF, 0xFF, 0x00];
        ReadOnlySpan<byte> r8d = [0x41, 0xB8, 0xFF, 0xFF, 0xFF, 0x00];
        var preceding = image.AsSpan(start, callOffset - start);
        return preceding.IndexOf(edx) >= 0 || preceding.IndexOf(r8d) >= 0;
    }

    private static uint? FindFunctionStart(byte[] image, List<Section> sections, uint callRva)
    {
        var pe = BitConverter.ToInt32(image, 0x3c);
        var optional = pe + 24;
        var exceptionRva = BitConverter.ToUInt32(image, optional + 136);
        var exceptionSize = BitConverter.ToUInt32(image, optional + 140);
        var exceptionOffset = RvaToOffset(sections, exceptionRva);
        if (exceptionOffset is uint table && exceptionSize >= 12)
        {
            var limit = Math.Min((ulong)image.Length, (ulong)table + exceptionSize);
            for (var p = (int)table; p + 12 <= (long)limit; p += 12)
            {
                var begin = BitConverter.ToUInt32(image, p);
                var end = BitConverter.ToUInt32(image, p + 4);
                if (begin <= callRva && callRva < end) return begin;
            }
        }
        return null;
    }
}
