using System.Buffers.Binary;
using System.Text;

namespace BinDissect.Tests;

internal static class SamplePeBuilder
{
    public static byte[] BuildSyntheticPe32Plus(
        bool benign,
        uint? overrideTimeDateStamp = null)
    {
        // Layout:
        // 0x0000 - 0x007F: DOS Header + Stub
        // 0x0080 - 0x0187: NT Headers (PE\0\0 + FileHeader(20) + OptionalHeader64(240) = 264 bytes -> ends 0x0188)
        // 0x0188 - 0x01FF: Section Headers (2 or 3 sections * 40 bytes)
        // 0x0200 - 0x03FF: .text (or UPX0/UPX1 if suspicious)
        // 0x0400 - 0x07FF: .rdata (Import Directory + ILT + Hint/Names + Strings/IOCs)
        // 0x0800 - 0x0FFF: .packed (only in suspicious mode: 2048 bytes of deterministic pseudo-random high-entropy data + syscall pattern)

        int sectionCount = benign ? 2 : 3;
        int totalSize = benign ? 0x0800 : 0x1000;
        byte[] buf = new byte[totalSize];
        Span<byte> s = buf;

        // DOS Header
        BinaryPrimitives.WriteUInt16LittleEndian(s.Slice(0x00, 2), 0x5A4D); // MZ
        BinaryPrimitives.WriteInt32LittleEndian(s.Slice(0x3C, 4), 0x0080);  // e_lfanew

        // NT Signature
        int ntOff = 0x0080;
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(ntOff, 4), 0x00004550); // PE\0\0

        // IMAGE_FILE_HEADER
        int coffOff = ntOff + 4;
        BinaryPrimitives.WriteUInt16LittleEndian(s.Slice(coffOff + 0, 2), 0x8664); // x64
        BinaryPrimitives.WriteUInt16LittleEndian(s.Slice(coffOff + 2, 2), (ushort)sectionCount);
        uint ts = overrideTimeDateStamp ?? (benign ? 1710000000u : 2500000000u); // benign ~2024, suspicious ~2049 (timestomped)
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(coffOff + 4, 4), ts);
        BinaryPrimitives.WriteUInt16LittleEndian(s.Slice(coffOff + 16, 2), 240); // SizeOfOptionalHeader (PE32+)
        BinaryPrimitives.WriteUInt16LittleEndian(s.Slice(coffOff + 18, 2), 0x0022); // Executable | LargeAddressAware

        // IMAGE_OPTIONAL_HEADER64
        int optOff = coffOff + 20;
        BinaryPrimitives.WriteUInt16LittleEndian(s.Slice(optOff + 0, 2), 0x020B); // PE32+
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(optOff + 16, 4), 0x1000); // AddressOfEntryPoint
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(optOff + 24, 8), 0x0000000140000000UL); // ImageBase
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(optOff + 32, 4), 0x1000); // SectionAlignment
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(optOff + 36, 4), 0x0200); // FileAlignment
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(optOff + 56, 4), (uint)(benign ? 0x3000 : 0x4000)); // SizeOfImage
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(optOff + 60, 4), 0x0200); // SizeOfHeaders
        BinaryPrimitives.WriteUInt16LittleEndian(s.Slice(optOff + 68, 2), 3); // Windows Console
        ushort dllChars = benign ? (ushort)0x4140 : (ushort)0x0000; // ASLR(0x40) | DEP(0x100) | CFG(0x4000)
        BinaryPrimitives.WriteUInt16LittleEndian(s.Slice(optOff + 70, 2), dllChars);
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(optOff + 108, 4), 16); // NumberOfRvaAndSizes

        // DataDirectory[1] (Import Directory) -> located at RVA 0x2000 in .rdata
        int importDirOffset = optOff + 112 + 8;
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(importDirOffset, 4), 0x2000);
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(importDirOffset + 4, 4), 40);

        // Section Headers
        int secOff = optOff + 240;
        WriteSectionHeader(
            s.Slice(secOff, 40),
            benign ? ".text" : "UPX1",
            virtualSize: 0x0200,
            virtualAddress: 0x1000,
            rawSize: 0x0200,
            rawPtr: 0x0200,
            characteristics: benign ? 0x60000020u : 0xE0000020u); // R-X vs RWX

        WriteSectionHeader(
            s.Slice(secOff + 40, 40),
            ".rdata",
            virtualSize: 0x0400,
            virtualAddress: 0x2000,
            rawSize: 0x0400,
            rawPtr: 0x0400,
            characteristics: 0x40000040u); // R--

        if (!benign)
        {
            WriteSectionHeader(
                s.Slice(secOff + 80, 40),
                ".packed",
                virtualSize: 0x0800,
                virtualAddress: 0x3000,
                rawSize: 0x0800,
                rawPtr: 0x0800,
                characteristics: 0xE0000040u); // RWX
        }

        // Populate .text (x64 ret + benign message)
        buf[0x0200] = 0xC3; // ret
        Encoding.ASCII.GetBytes("BinDissect Benign Sample Executable").CopyTo(buf, 0x0210);

        if (benign)
        {
            BuildBenignImports(buf);
        }
        else
        {
            BuildSuspiciousImportsAndArtifacts(buf);
        }

        return buf;
    }

    private static void BuildBenignImports(byte[] buf)
    {
        // .rdata starts at file offset 0x0400 -> RVA 0x2000 (delta = RVA - 0x2000 + 0x0400)
        // Import descriptor 0 at RVA 0x2000 (file 0x0400), null descriptor at 0x2014 (file 0x0414)
        // ILT at RVA 0x2040 (file 0x0440): 3 functions + null (32 bytes)
        // DLL name "KERNEL32.dll" at RVA 0x2080 (file 0x0480)
        // Hint/Name 1 "ExitProcess" at RVA 0x20A0 (file 0x04A0)
        // Hint/Name 2 "GetStdHandle" at RVA 0x20B0 (file 0x04B0)
        // Hint/Name 3 "WriteFile" at RVA 0x20C4 (file 0x04C4)

        Span<byte> s = buf;
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0400 + 0, 4), 0x2040); // OriginalFirstThunk
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0400 + 12, 4), 0x2080); // Name RVA
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0400 + 16, 4), 0x2040); // FirstThunk

        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(0x0440, 8), 0x20A0);
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(0x0448, 8), 0x20B0);
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(0x0450, 8), 0x20C4);

        WriteAsciiZ(buf, 0x0480, "KERNEL32.dll");
        WriteHintName(buf, 0x04A0, "ExitProcess");
        WriteHintName(buf, 0x04B0, "GetStdHandle");
        WriteHintName(buf, 0x04C4, "WriteFile");
    }

    private static void BuildSuspiciousImportsAndArtifacts(byte[] buf)
    {
        Span<byte> s = buf;

        // Descriptor 0: KERNEL32.dll
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0400 + 0, 4), 0x2050);
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0400 + 12, 4), 0x20B0);
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0400 + 16, 4), 0x2050);

        // Descriptor 1: WININET.dll
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0414 + 0, 4), 0x2080);
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0414 + 12, 4), 0x20C0);
        BinaryPrimitives.WriteUInt32LittleEndian(s.Slice(0x0414 + 16, 4), 0x2080);

        // KERNEL32 ILT (4 functions)
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(0x0450, 8), 0x20D0);
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(0x0458, 8), 0x20E4);
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(0x0460, 8), 0x20FC);
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(0x0468, 8), 0x2114);

        // WININET ILT (1 function)
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(0x0480, 8), 0x2130);

        WriteAsciiZ(buf, 0x04B0, "KERNEL32.dll");
        WriteAsciiZ(buf, 0x04C0, "WININET.dll");

        WriteHintName(buf, 0x04D0, "VirtualAllocEx");
        WriteHintName(buf, 0x04E4, "WriteProcessMemory");
        WriteHintName(buf, 0x04FC, "CreateRemoteThread");
        WriteHintName(buf, 0x0514, "IsDebuggerPresent");
        WriteHintName(buf, 0x0530, "InternetOpenUrlA");

        // Embedded IOCs & strings in .rdata
        int cursor = 0x0560;
        cursor = WriteAsciiZ(buf, cursor, "http://c2-example-node.org/payload.bin") + 2;
        cursor = WriteAsciiZ(buf, cursor, "185.220.101.42") + 2;
        cursor = WriteAsciiZ(buf, cursor, @"Software\Microsoft\Windows\CurrentVersion\Run") + 2;
        cursor = WriteAsciiZ(buf, cursor, "powershell.exe -EncodedCommand SQBFAFgA") + 2;
        cursor = WriteAsciiZ(buf, cursor, @"C:\Users\analyst\source\implant.pdb") + 2;

        // UTF-16LE wide string
        byte[] wideBytes = Encoding.Unicode.GetBytes("cmd.exe /c certutil -urlcache\0");
        wideBytes.CopyTo(buf, cursor);

        // Populate .packed (0x0800..0x0FFF) with deterministic pseudo-random bytes (>7.0 entropy) + direct syscall stub
        var rng = new Random(1337);
        byte[] highEntropy = new byte[0x0800];
        rng.NextBytes(highEntropy);
        highEntropy.CopyTo(buf, 0x0800);

        // Inject x64 syscall stub signature: 4C 8B D1 B8 18 00 00 00 0F 05 C3
        byte[] syscallStub = { 0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
        syscallStub.CopyTo(buf, 0x0810);
    }

    private static void WriteSectionHeader(
        Span<byte> dest,
        string name,
        uint virtualSize,
        uint virtualAddress,
        uint rawSize,
        uint rawPtr,
        uint characteristics)
    {
        byte[] nameBytes = Encoding.ASCII.GetBytes(name);
        nameBytes.AsSpan(0, Math.Min(8, nameBytes.Length)).CopyTo(dest.Slice(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(dest.Slice(8, 4), virtualSize);
        BinaryPrimitives.WriteUInt32LittleEndian(dest.Slice(12, 4), virtualAddress);
        BinaryPrimitives.WriteUInt32LittleEndian(dest.Slice(16, 4), rawSize);
        BinaryPrimitives.WriteUInt32LittleEndian(dest.Slice(20, 4), rawPtr);
        BinaryPrimitives.WriteUInt32LittleEndian(dest.Slice(36, 4), characteristics);
    }

    private static int WriteAsciiZ(byte[] buf, int offset, string text)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(text);
        bytes.CopyTo(buf, offset);
        buf[offset + bytes.Length] = 0;
        return offset + bytes.Length + 1;
    }

    private static void WriteHintName(byte[] buf, int offset, string name)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(offset, 2), 0);
        WriteAsciiZ(buf, offset + 2, name);
    }
}
