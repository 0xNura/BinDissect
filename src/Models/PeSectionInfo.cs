namespace BinDissect.Models;

public sealed class PeSectionInfo
{
    public string Name { get; set; } = string.Empty;
    public uint VirtualSize { get; set; }
    public uint VirtualAddress { get; set; }
    public uint SizeOfRawData { get; set; }
    public uint PointerToRawData { get; set; }
    public uint CharacteristicsRaw { get; set; }
    public bool IsReadable { get; set; }
    public bool IsWritable { get; set; }
    public bool IsExecutable { get; set; }
    public string Permissions { get; set; } = "---";
    public double Entropy { get; set; }
    public bool IsSuspiciousName { get; set; }
    public List<string> Notes { get; set; } = new();
}
