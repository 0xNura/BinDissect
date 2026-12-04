using System.Buffers.Binary;
using System.Text;
using BinDissect.Models;

namespace BinDissect.Parsers;

public sealed class ManualPeParser
{
    private static readonly HashSet<string> SuspiciousSectionNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "UPX0", "UPX1", "UPX2", ".upx",
        ".aspack", ".adata",
        ".themida", "themida", ".winlice",
        ".vmp0", ".vmp1", ".vmp2",
        ".mpress1", ".mpress2",
        ".nsp0", ".nsp1", ".nsp2",
        ".enigma1", ".enigma2",
        ".petite", ".yP", ".y0da",
        ".obsidium", ".packed", ".perplex", ".pecompact"
    };

    public (PeHeaderInfo Header, List<PeSectionInfo> Sections, List<SecurityWarning> Warnings) Parse(ReadOnlySpan<byte> data)
    {
        var header = new PeHeaderInfo();
        var sections = new List<PeSectionInfo>();
        var warnings = new List<SecurityWarning>();

        if (data.Length < 64)
        {
            header.IsValidPe = false;
            header.ParseError = $"File is too small ({data.Length} bytes) to contain a valid DOS header.";
            warnings.Add(new SecurityWarning("Info", "Header", header.ParseError));
            return (header, sections, warnings);
        }

        // IMAGE_DOS_HEADER: e_magic (0x5A4D = "MZ") at offset 0x00, e_lfanew at offset 0x3C
        ushort dosMagic = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(0x00, 2));
        if (dosMagic != 0x5A4D)
        {
            header.IsValidPe = false;
            header.ParseError = $"Missing MZ DOS header signature (found 0x{dosMagic:X4}). Not a PE executable.";
            warnings.Add(new SecurityWarning("Info", "Header", header.ParseError));
            return (header, sections, warnings);
        }

        int eLfanew = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(0x3C, 4));
        header.ElfANewOffset = eLfanew;

        if (eLfanew < 0 || eLfanew > data.Length - 24)
        {
            header.IsValidPe = false;
            header.ParseError = $"Invalid or out-of-bounds e_lfanew offset (0x{eLfanew:X}).";
            warnings.Add(new SecurityWarning("Medium", "Header", header.ParseError));
            return (header, sections, warnings);
        }

        // NT Signature: "PE\0\0" (0x00004550)
        uint ntSignature = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(eLfanew, 4));
        if (ntSignature != 0x00004550)
        {
            header.IsValidPe = false;
            header.ParseError = $"Invalid NT signature at 0x{eLfanew:X} (expected 0x00004550, found 0x{ntSignature:X8}).";
            warnings.Add(new SecurityWarning("Medium", "Header", header.ParseError));
            return (header, sections, warnings);
        }

        header.IsValidPe = true;

        // Parse IMAGE_FILE_HEADER (20 bytes at e_lfanew + 4) using BinaryReader over the header slice
        int coffOffset = eLfanew + 4;
        using var ms = new MemoryStream(data.Slice(coffOffset).ToArray(), writable: false);
        using var reader = new BinaryReader(ms, Encoding.ASCII, leaveOpen: true);

        header.MachineRaw = reader.ReadUInt16();
        header.Architecture = MapArchitecture(header.MachineRaw);
        header.NumberOfSections = reader.ReadUInt16();
        header.TimeDateStampRaw = reader.ReadUInt32();
        _ = reader.ReadUInt32(); // PointerToSymbolTable
        _ = reader.ReadUInt32(); // NumberOfSymbols
        ushort sizeOfOptionalHeader = reader.ReadUInt16();
        header.CharacteristicsRaw = reader.ReadUInt16();
        header.CharacteristicsFlags = DecodeFileCharacteristics(header.CharacteristicsRaw);

        EvaluateTimestamp(header, warnings);

        // Parse IMAGE_OPTIONAL_HEADER
        int optOffset = coffOffset + 20;
        if (sizeOfOptionalHeader < 2 || optOffset + 2 > data.Length)
        {
            warnings.Add(new SecurityWarning("High", "Header", "Missing or truncated IMAGE_OPTIONAL_HEADER."));
            return (header, sections, warnings);
        }

        int availableOptBytes = Math.Min(sizeOfOptionalHeader, data.Length - optOffset);
        if (optOffset + sizeOfOptionalHeader > data.Length)
        {
            warnings.Add(new SecurityWarning("High", "Header", "IMAGE_OPTIONAL_HEADER extends beyond end of file (truncated PE)."));
        }

        ReadOnlySpan<byte> optSpan = data.Slice(optOffset, availableOptBytes);
        header.MagicRaw = BinaryPrimitives.ReadUInt16LittleEndian(optSpan.Slice(0, 2));

        bool isPe32Plus;
        if (header.MagicRaw == 0x010B)
        {
            header.PeFormat = "PE32";
            isPe32Plus = false;
        }
        else if (header.MagicRaw == 0x020B)
        {
            header.PeFormat = "PE32+";
            isPe32Plus = true;
        }
        else
        {
            header.PeFormat = $"Unknown (0x{header.MagicRaw:X4})";
            warnings.Add(new SecurityWarning("High", "Header", $"Unsupported Optional Header magic: 0x{header.MagicRaw:X4}."));
            return (header, sections, warnings);
        }

        if (availableOptBytes >= 20)
        {
            header.AddressOfEntryPoint = BinaryPrimitives.ReadUInt32LittleEndian(optSpan.Slice(16, 4));
        }

        if (isPe32Plus && availableOptBytes >= 32)
        {
            header.ImageBase = BinaryPrimitives.ReadUInt64LittleEndian(optSpan.Slice(24, 8));
        }
        else if (!isPe32Plus && availableOptBytes >= 32)
        {
            header.ImageBase = BinaryPrimitives.ReadUInt32LittleEndian(optSpan.Slice(28, 4));
        }

        if (availableOptBytes >= 72)
        {
            header.SubsystemRaw = BinaryPrimitives.ReadUInt16LittleEndian(optSpan.Slice(68, 2));
            header.Subsystem = MapSubsystem(header.SubsystemRaw);
            header.DllCharacteristicsRaw = BinaryPrimitives.ReadUInt16LittleEndian(optSpan.Slice(70, 2));

            header.HighEntropyVaEnabled = (header.DllCharacteristicsRaw & 0x0020) != 0;
            header.AslrEnabled = (header.DllCharacteristicsRaw & 0x0040) != 0;
            header.DepEnabled = (header.DllCharacteristicsRaw & 0x0100) != 0;
            header.CfgEnabled = (header.DllCharacteristicsRaw & 0x4000) != 0;

            bool isDriver = (header.CharacteristicsRaw & 0x1000) != 0 || header.SubsystemRaw == 1;
            if (!header.AslrEnabled)
            {
                warnings.Add(new SecurityWarning("Medium", "Mitigation", "ASLR (DYNAMIC_BASE) is disabled."));
            }
            if (!header.DepEnabled)
            {
                warnings.Add(new SecurityWarning("Medium", "Mitigation", "DEP/NX (NX_COMPAT) is disabled."));
            }
            if (!header.CfgEnabled && !isDriver)
            {
                warnings.Add(new SecurityWarning("Low", "Mitigation", "Control Flow Guard (GUARD_CF) is not enabled."));
            }
        }
        else
        {
            warnings.Add(new SecurityWarning("Medium", "Header", "Optional header too small to read Subsystem and DllCharacteristics."));
        }

        int numRvaOffset = isPe32Plus ? 108 : 92;
        int dataDirOffset = isPe32Plus ? 112 : 96;

        if (availableOptBytes >= numRvaOffset + 4)
        {
            header.NumberOfRvaAndSizes = BinaryPrimitives.ReadUInt32LittleEndian(optSpan.Slice(numRvaOffset, 4));

            // DataDirectory[1] = Import Directory (offset +8 from DataDirectory start)
            if (header.NumberOfRvaAndSizes > 1 && availableOptBytes >= dataDirOffset + 16)
            {
                header.ImportDirectoryRva = BinaryPrimitives.ReadUInt32LittleEndian(optSpan.Slice(dataDirOffset + 8, 4));
                header.ImportDirectorySize = BinaryPrimitives.ReadUInt32LittleEndian(optSpan.Slice(dataDirOffset + 12, 4));
            }
        }

        // Parse IMAGE_SECTION_HEADER entries (40 bytes each)
        int sectionTableOffset = optOffset + sizeOfOptionalHeader;
        if (sectionTableOffset >= data.Length)
        {
            if (header.NumberOfSections > 0)
            {
                warnings.Add(new SecurityWarning("High", "Section", "Section table offset is beyond end of file."));
            }
            return (header, sections, warnings);
        }

        for (int i = 0; i < header.NumberOfSections; i++)
        {
            int secOffset = sectionTableOffset + (i * 40);
            if (secOffset + 40 > data.Length)
            {
                warnings.Add(new SecurityWarning("High", "Section", $"Section table truncated at index {i} of {header.NumberOfSections}."));
                break;
            }

            ReadOnlySpan<byte> secSpan = data.Slice(secOffset, 40);
            string rawName = Encoding.ASCII.GetString(secSpan.Slice(0, 8));
            int nullIdx = rawName.IndexOf('\0');
            string secName = nullIdx >= 0 ? rawName[..nullIdx] : rawName;
            secName = secName.Trim();
            if (string.IsNullOrEmpty(secName))
            {
                secName = $"<unnamed_{i}>";
            }

            uint virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(secSpan.Slice(8, 4));
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(secSpan.Slice(12, 4));
            uint sizeOfRawData = BinaryPrimitives.ReadUInt32LittleEndian(secSpan.Slice(16, 4));
            uint pointerToRawData = BinaryPrimitives.ReadUInt32LittleEndian(secSpan.Slice(20, 4));
            uint secChars = BinaryPrimitives.ReadUInt32LittleEndian(secSpan.Slice(36, 4));

            bool isRead = (secChars & 0x40000000) != 0;
            bool isWrite = (secChars & 0x80000000) != 0;
            bool isExec = (secChars & 0x20000000) != 0;
            string perms = $"{(isRead ? 'R' : '-')}{(isWrite ? 'W' : '-')}{(isExec ? 'X' : '-')}";

            var section = new PeSectionInfo
            {
                Name = secName,
                VirtualSize = virtualSize,
                VirtualAddress = virtualAddress,
                SizeOfRawData = sizeOfRawData,
                PointerToRawData = pointerToRawData,
                CharacteristicsRaw = secChars,
                IsReadable = isRead,
                IsWritable = isWrite,
                IsExecutable = isExec,
                Permissions = perms,
                IsSuspiciousName = SuspiciousSectionNames.Contains(secName)
            };

            if (isWrite && isExec)
            {
                section.Notes.Add("RWX (Writable + Executable)");
                warnings.Add(new SecurityWarning("High", "Section", $"Section '{secName}' has RWX permissions (Writable and Executable)."));
            }

            if (section.IsSuspiciousName)
            {
                section.Notes.Add("Known packer/protector section name");
                warnings.Add(new SecurityWarning("Medium", "Section", $"Suspicious section name '{secName}' matches known packer/protector pattern."));
            }

            if (sizeOfRawData == 0 && virtualSize > 0)
            {
                section.Notes.Add("Zero raw size with non-zero virtual size");
                warnings.Add(new SecurityWarning("Medium", "Section", $"Section '{secName}' has SizeOfRawData=0 and VirtualSize=0x{virtualSize:X} (common in packed binaries)."));
            }

            if (sizeOfRawData > 0 && (ulong)pointerToRawData + sizeOfRawData > (ulong)data.Length)
            {
                section.Notes.Add("Raw data extends beyond EOF");
                warnings.Add(new SecurityWarning("Medium", "Section", $"Section '{secName}' raw bounds exceed file length."));
            }

            sections.Add(section);
        }

        if (header.NumberOfSections == 0)
        {
            warnings.Add(new SecurityWarning("Medium", "Section", "PE reports 0 sections."));
        }

        return (header, sections, warnings);
    }

    public static int? RvaToFileOffset(uint rva, IReadOnlyList<PeSectionInfo> sections, int fileLength)
    {
        if (rva == 0)
        {
            return null;
        }

        foreach (PeSectionInfo sec in sections)
        {
            if (sec.SizeOfRawData == 0)
            {
                continue;
            }

            uint spanSize = Math.Max(sec.VirtualSize, sec.SizeOfRawData);
            if (spanSize == 0)
            {
                continue;
            }

            ulong secStart = sec.VirtualAddress;
            ulong secEnd = secStart + spanSize;

            if (rva >= secStart && rva < secEnd)
            {
                ulong delta = rva - sec.VirtualAddress;
                if (sec.SizeOfRawData > 0 && delta >= sec.SizeOfRawData)
                {
                    return null;
                }

                ulong rawOffset = sec.PointerToRawData + delta;
                if (rawOffset < (ulong)fileLength)
                {
                    return (int)rawOffset;
                }
                return null;
            }
        }

        // Fallback for RVAs located inside PE headers before the first section
        if (sections.Count > 0)
        {
            uint minVa = sections.Where(s => s.VirtualAddress > 0).Select(s => s.VirtualAddress).DefaultIfEmpty(uint.MaxValue).Min();
            if (rva < minVa && rva < (uint)fileLength)
            {
                return (int)rva;
            }
        }

        return null;
    }

    public static string ReadNullTerminatedAscii(ReadOnlySpan<byte> data, int offset, int maxLength = 512)
    {
        if (offset < 0 || offset >= data.Length)
        {
            return string.Empty;
        }

        int limit = Math.Min(data.Length, offset + maxLength);
        int end = offset;
        while (end < limit && data[end] != 0)
        {
            end++;
        }

        return Encoding.ASCII.GetString(data.Slice(offset, end - offset));
    }

    private static void EvaluateTimestamp(PeHeaderInfo header, List<SecurityWarning> warnings)
    {
        if (header.TimeDateStampRaw == 0)
        {
            header.CompileTimestampUtc = null;
            warnings.Add(new SecurityWarning("Info", "Header", "TimeDateStamp is 0x00000000 (stripped or reproducible build)."));
            return;
        }

        DateTime compileUtc = DateTimeOffset.FromUnixTimeSeconds(header.TimeDateStampRaw).UtcDateTime;
        header.CompileTimestampUtc = compileUtc;

        if (compileUtc > DateTime.UtcNow.AddDays(1))
        {
            warnings.Add(new SecurityWarning("High", "Header", $"Possible Timestomping: compile timestamp ({compileUtc:yyyy-MM-dd HH:mm:ss} UTC) is in the future."));
        }
        else if (compileUtc.Year < 1995)
        {
            warnings.Add(new SecurityWarning("High", "Header", $"Possible Timestomping: compile timestamp ({compileUtc:yyyy-MM-dd HH:mm:ss} UTC) predates 1995."));
        }
    }

    private static string MapArchitecture(ushort machine) => machine switch
    {
        0x014C => "x86",
        0x8664 => "x64",
        0xAA64 => "ARM64",
        0x01C0 => "ARM",
        0x01C4 => "ARM Thumb-2",
        0x0200 => "IA64",
        _ => $"Unknown (0x{machine:X4})"
    };

    private static string MapSubsystem(ushort subsystem) => subsystem switch
    {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows Console",
        5 => "OS/2 Console",
        7 => "POSIX Console",
        9 => "Windows CE GUI",
        10 => "EFI Application",
        11 => "EFI Boot Service Driver",
        12 => "EFI Runtime Driver",
        14 => "Xbox",
        16 => "Windows Boot Application",
        _ => $"Unknown ({subsystem})"
    };

    private static List<string> DecodeFileCharacteristics(ushort chars)
    {
        var flags = new List<string>();
        if ((chars & 0x0001) != 0) flags.Add("Relocs Stripped");
        if ((chars & 0x0002) != 0) flags.Add("Executable");
        if ((chars & 0x0020) != 0) flags.Add("Large Address Aware");
        if ((chars & 0x0100) != 0) flags.Add("32-Bit Machine");
        if ((chars & 0x0200) != 0) flags.Add("Debug Stripped");
        if ((chars & 0x1000) != 0) flags.Add("System File");
        if ((chars & 0x2000) != 0) flags.Add("DLL");
        return flags;
    }
}
