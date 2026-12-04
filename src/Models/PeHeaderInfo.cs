namespace BinDissect.Models;

public sealed class PeHeaderInfo
{
    public bool IsValidPe { get; set; }
    public string? ParseError { get; set; }
    public int ElfANewOffset { get; set; }
    public ushort MachineRaw { get; set; }
    public string Architecture { get; set; } = "Unknown";
    public string PeFormat { get; set; } = "Unknown";
    public ushort MagicRaw { get; set; }
    public ushort NumberOfSections { get; set; }
    public uint TimeDateStampRaw { get; set; }
    public DateTime? CompileTimestampUtc { get; set; }
    public ushort CharacteristicsRaw { get; set; }
    public List<string> CharacteristicsFlags { get; set; } = new();
    public uint AddressOfEntryPoint { get; set; }
    public ulong ImageBase { get; set; }
    public ushort SubsystemRaw { get; set; }
    public string Subsystem { get; set; } = "Unknown";
    public ushort DllCharacteristicsRaw { get; set; }
    public bool AslrEnabled { get; set; }
    public bool DepEnabled { get; set; }
    public bool CfgEnabled { get; set; }
    public bool HighEntropyVaEnabled { get; set; }
    public uint NumberOfRvaAndSizes { get; set; }
    public uint ImportDirectoryRva { get; set; }
    public uint ImportDirectorySize { get; set; }
}
