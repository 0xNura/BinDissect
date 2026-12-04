using System.Globalization;
using System.Text;
using System.Text.Json;
using BinDissect.Models;

namespace BinDissect.Services;

public sealed class ReportExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public void ExportJson(string outputPath, IReadOnlyList<BinaryReport> reports, bool isBatch)
    {
        string fullPath = Path.GetFullPath(outputPath);
        EnsureParentDirectory(fullPath);

        string json = isBatch || reports.Count != 1
            ? JsonSerializer.Serialize(reports, JsonOptions)
            : JsonSerializer.Serialize(reports[0], JsonOptions);

        File.WriteAllText(fullPath, json, Encoding.UTF8);
    }

    public void ExportCsv(string outputPath, IReadOnlyList<BinaryReport> reports)
    {
        string fullPath = Path.GetFullPath(outputPath);
        EnsureParentDirectory(fullPath);

        var sb = new StringBuilder();
        sb.AppendLine(string.Join(",",
            "FileName",
            "FilePath",
            "IsQuarantine",
            "FileSizeBytes",
            "Md5",
            "Sha1",
            "Sha256",
            "ImpHash",
            "OverallEntropy",
            "IsValidPe",
            "Architecture",
            "PeFormat",
            "Subsystem",
            "CompileTimestampUtc",
            "Aslr",
            "Dep",
            "Cfg",
            "SectionCount",
            "RwxSections",
            "HighEntropySections",
            "ImportedDllCount",
            "ImportedFunctionCount",
            "FlaggedApiCount",
            "SignatureMatchCount",
            "WarningCount",
            "VtMalicious",
            "VtTotal",
            "TriageVerdict"));

        foreach (BinaryReport r in reports)
        {
            int rwxCount = r.Sections.Count(s => s.IsWritable && s.IsExecutable);
            int highEntCount = r.Sections.Count(s => s.Entropy > 7.0);
            string compileTime = r.PeHeader.CompileTimestampUtc.HasValue
                ? r.PeHeader.CompileTimestampUtc.Value.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
                : string.Empty;

            string vtMalicious = r.VirusTotal is { Found: true } ? r.VirusTotal.MaliciousCount.ToString(CultureInfo.InvariantCulture) : string.Empty;
            string vtTotal = r.VirusTotal is { Found: true } ? r.VirusTotal.TotalEngines.ToString(CultureInfo.InvariantCulture) : string.Empty;

            string[] fields =
            {
                r.FileName,
                r.FilePath,
                r.IsQuarantineFile.ToString(),
                r.FileSizeBytes.ToString(CultureInfo.InvariantCulture),
                r.Md5,
                r.Sha1,
                r.Sha256,
                r.ImpHash ?? string.Empty,
                r.OverallEntropy.ToString("F4", CultureInfo.InvariantCulture),
                r.PeHeader.IsValidPe.ToString(),
                r.PeHeader.Architecture,
                r.PeHeader.PeFormat,
                r.PeHeader.Subsystem,
                compileTime,
                r.PeHeader.AslrEnabled.ToString(),
                r.PeHeader.DepEnabled.ToString(),
                r.PeHeader.CfgEnabled.ToString(),
                r.Sections.Count.ToString(CultureInfo.InvariantCulture),
                rwxCount.ToString(CultureInfo.InvariantCulture),
                highEntCount.ToString(CultureInfo.InvariantCulture),
                r.ImportedDllCount.ToString(CultureInfo.InvariantCulture),
                r.ImportedFunctionCount.ToString(CultureInfo.InvariantCulture),
                r.FlaggedApis.Count.ToString(CultureInfo.InvariantCulture),
                r.SignatureMatches.Count.ToString(CultureInfo.InvariantCulture),
                r.Warnings.Count.ToString(CultureInfo.InvariantCulture),
                vtMalicious,
                vtTotal,
                r.TriageVerdict
            };

            sb.AppendLine(string.Join(",", fields.Select(EscapeCsv)));
        }

        File.WriteAllText(fullPath, sb.ToString(), Encoding.UTF8);
    }

    private static string EscapeCsv(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
        {
            return $"\"{value.Replace("\"", "\"\"")}\"";
        }

        return value;
    }

    private static void EnsureParentDirectory(string fullPath)
    {
        string? dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }
    }
}
