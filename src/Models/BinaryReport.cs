namespace BinDissect.Models;

public sealed class BinaryReport
{
    public string FilePath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string FileExtension { get; set; } = string.Empty;
    public bool IsQuarantineFile { get; set; }
    public long FileSizeBytes { get; set; }
    public string Md5 { get; set; } = string.Empty;
    public string Sha1 { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public double OverallEntropy { get; set; }
    public DateTime AnalyzedAtUtc { get; set; } = DateTime.UtcNow;

    public PeHeaderInfo PeHeader { get; set; } = new();
    public List<PeSectionInfo> Sections { get; set; } = new();

    public string? ImpHash { get; set; }
    public int ImportedDllCount { get; set; }
    public int ImportedFunctionCount { get; set; }
    public Dictionary<string, List<string>> ImportTable { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<ImportedApiFinding> FlaggedApis { get; set; } = new();

    public IocSummary Iocs { get; set; } = new();
    public List<ExtractedStringItem> ExtractedStrings { get; set; } = new();
    public List<SignatureMatch> SignatureMatches { get; set; } = new();
    public List<SecurityWarning> Warnings { get; set; } = new();
    public VirusTotalLookupResult? VirusTotal { get; set; }
    public string TriageVerdict { get; set; } = "Clean / Low";
}

public sealed class ExtractedStringItem
{
    public string Encoding { get; set; } = "ASCII";
    public long Offset { get; set; }
    public string Value { get; set; } = string.Empty;
}

public sealed class IocSummary
{
    public List<string> DefangedIpAddresses { get; set; } = new();
    public List<string> DefangedUrls { get; set; } = new();
    public List<string> DefangedDomains { get; set; } = new();
    public List<string> RegistryPaths { get; set; } = new();
    public List<string> SuspiciousCommands { get; set; } = new();
    public List<string> PdbPaths { get; set; } = new();
}

public sealed class SignatureMatch
{
    public string RuleId { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Severity { get; set; } = "Medium";
    public string Description { get; set; } = string.Empty;
    public string MatchedCondition { get; set; } = string.Empty;
    public long? MatchOffset { get; set; }
}

public sealed class VirusTotalLookupResult
{
    public bool Queried { get; set; }
    public bool Found { get; set; }
    public string StatusMessage { get; set; } = string.Empty;
    public int MaliciousCount { get; set; }
    public int SuspiciousCount { get; set; }
    public int HarmlessCount { get; set; }
    public int UndetectedCount { get; set; }
    public int TotalEngines { get; set; }
    public string? PopularThreatLabel { get; set; }
    public string? Permalink { get; set; }
}
