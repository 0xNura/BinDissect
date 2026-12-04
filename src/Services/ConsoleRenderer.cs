using BinDissect.Models;

namespace BinDissect.Services;

public sealed class ConsoleRenderer
{
    public void RenderSingleReport(BinaryReport report, bool showStrings)
    {
        WriteSectionHeader("File Metadata");
        WriteField("Path", report.FilePath);
        WriteField("File Name", report.FileName + (report.IsQuarantineFile ? " [EmlDissect Quarantine]" : string.Empty));
        WriteField("Size", $"{report.FileSizeBytes:N0} bytes");
        WriteField("MD5", report.Md5);
        WriteField("SHA-1", report.Sha1);
        WriteField("SHA-256", report.Sha256);
        WriteField("ImpHash", report.ImpHash ?? "N/A");
        WriteField("File Entropy", $"{report.OverallEntropy:F4} bits/byte");
        WriteField("Verdict", report.TriageVerdict, VerdictColor(report.TriageVerdict));

        Console.WriteLine();
        WriteSectionHeader("PE Header");
        if (!report.PeHeader.IsValidPe)
        {
            WriteField("Valid PE", $"No ({report.PeHeader.ParseError ?? "Invalid format"})", ConsoleColor.Yellow);
        }
        else
        {
            PeHeaderInfo h = report.PeHeader;
            WriteField("Format", $"{h.PeFormat} ({h.Architecture})");
            WriteField("Subsystem", h.Subsystem);
            WriteField("Compile Time", h.CompileTimestampUtc.HasValue
                ? $"{h.CompileTimestampUtc.Value:yyyy-MM-dd HH:mm:ss} UTC (0x{h.TimeDateStampRaw:X8})"
                : "0x00000000 (Stripped / Zero)");
            WriteField("Entry Point", $"0x{h.AddressOfEntryPoint:X8}");
            WriteField("Image Base", $"0x{h.ImageBase:X}");
            WriteField("Characteristics", h.CharacteristicsFlags.Count > 0 ? string.Join(", ", h.CharacteristicsFlags) : "None");
            WriteField("Mitigations",
                $"ASLR={(h.AslrEnabled ? "Enabled" : "Missing")}, " +
                $"DEP/NX={(h.DepEnabled ? "Enabled" : "Missing")}, " +
                $"CFG={(h.CfgEnabled ? "Enabled" : "Missing")}");
        }

        if (report.Sections.Count > 0)
        {
            Console.WriteLine();
            WriteSectionHeader($"PE Sections ({report.Sections.Count})");
            Console.WriteLine($"  {"Name",-10} {"VAddr",-10} {"VSize",-10} {"RawOff",-10} {"RawSize",-10} {"Perms",-6} {"Entropy",-8} Notes");
            Console.WriteLine($"  {new string('-', 86)}");
            foreach (PeSectionInfo sec in report.Sections)
            {
                string notes = sec.Notes.Count > 0 ? string.Join("; ", sec.Notes) : "-";
                ConsoleColor? color = (sec.IsWritable && sec.IsExecutable) || sec.Entropy > 7.0
                    ? ConsoleColor.Red
                    : sec.IsSuspiciousName ? ConsoleColor.Yellow : null;

                WriteColoredLine(
                    $"  {Truncate(sec.Name, 10),-10} 0x{sec.VirtualAddress:X8} 0x{sec.VirtualSize:X8} 0x{sec.PointerToRawData:X8} 0x{sec.SizeOfRawData:X8} {sec.Permissions,-6} {sec.Entropy,-8:F3} {notes}",
                    color);
            }
        }

        if (report.PeHeader.IsValidPe)
        {
            Console.WriteLine();
            WriteSectionHeader($"Imports ({report.ImportedDllCount} DLLs, {report.ImportedFunctionCount} Functions)");
            if (report.ImportTable.Count == 0)
            {
                Console.WriteLine("  No static imports found.");
            }
            else
            {
                foreach (KeyValuePair<string, List<string>> kvp in report.ImportTable)
                {
                    string preview = kvp.Value.Count <= 8
                        ? string.Join(", ", kvp.Value)
                        : $"{string.Join(", ", kvp.Value.Take(8))}, ... (+{kvp.Value.Count - 8} more)";
                    Console.WriteLine($"  {kvp.Key} ({kvp.Value.Count}): {preview}");
                }
            }
        }

        if (report.FlaggedApis.Count > 0)
        {
            Console.WriteLine();
            WriteSectionHeader($"Suspicious APIs ({report.FlaggedApis.Count})");
            foreach (ImportedApiFinding api in report.FlaggedApis)
            {
                ConsoleColor? color = api.RiskLevel switch
                {
                    "High" => ConsoleColor.Red,
                    "Medium" => ConsoleColor.Yellow,
                    _ => null
                };
                WriteColoredLine(
                    $"  [{api.RiskLevel}] {api.DllName}!{api.FunctionName} -> {api.Category} ({api.MitreTechniqueId})",
                    color);
            }
        }

        if (report.SignatureMatches.Count > 0)
        {
            Console.WriteLine();
            WriteSectionHeader($"Signature Matches ({report.SignatureMatches.Count})");
            foreach (SignatureMatch match in report.SignatureMatches)
            {
                string offsetStr = match.MatchOffset.HasValue ? $" @ 0x{match.MatchOffset.Value:X}" : string.Empty;
                ConsoleColor? color = match.Severity.Equals("High", StringComparison.OrdinalIgnoreCase)
                    ? ConsoleColor.Red
                    : ConsoleColor.Yellow;
                WriteColoredLine(
                    $"  [{match.Severity}] {match.RuleId} ({match.RuleName}) - {match.MatchedCondition}{offsetStr}",
                    color);
            }
        }

        bool hasIocs = report.Iocs.DefangedIpAddresses.Count > 0 ||
                       report.Iocs.DefangedUrls.Count > 0 ||
                       report.Iocs.DefangedDomains.Count > 0 ||
                       report.Iocs.RegistryPaths.Count > 0 ||
                       report.Iocs.SuspiciousCommands.Count > 0 ||
                       report.Iocs.PdbPaths.Count > 0;

        if (hasIocs)
        {
            Console.WriteLine();
            WriteSectionHeader("Extracted IOCs and Artifacts");
            PrintIocGroup("Public IPv4", report.Iocs.DefangedIpAddresses);
            PrintIocGroup("URLs", report.Iocs.DefangedUrls);
            PrintIocGroup("Domains", report.Iocs.DefangedDomains);
            PrintIocGroup("Registry Paths", report.Iocs.RegistryPaths);
            PrintIocGroup("Commands", report.Iocs.SuspiciousCommands);
            PrintIocGroup("PDB Paths", report.Iocs.PdbPaths);
        }

        if (report.VirusTotal is not null)
        {
            Console.WriteLine();
            WriteSectionHeader("VirusTotal Lookup");
            Console.WriteLine($"  {report.VirusTotal.StatusMessage}");
            if (report.VirusTotal.Found && !string.IsNullOrWhiteSpace(report.VirusTotal.PopularThreatLabel))
            {
                WriteField("Threat Label", report.VirusTotal.PopularThreatLabel);
            }
            if (report.VirusTotal.Found && !string.IsNullOrWhiteSpace(report.VirusTotal.Permalink))
            {
                WriteField("Link", report.VirusTotal.Permalink);
            }
        }

        if (report.Warnings.Count > 0)
        {
            Console.WriteLine();
            WriteSectionHeader($"Security Warnings ({report.Warnings.Count})");
            foreach (SecurityWarning warning in report.Warnings)
            {
                ConsoleColor? color = warning.Severity switch
                {
                    "Critical" or "High" => ConsoleColor.Red,
                    "Medium" => ConsoleColor.Yellow,
                    "Low" => ConsoleColor.DarkYellow,
                    _ => ConsoleColor.Gray
                };
                WriteColoredLine($"  [{warning.Severity,-6}] [{warning.Category}] {warning.Message}", color);
            }
        }

        if (showStrings)
        {
            Console.WriteLine();
            WriteSectionHeader($"Extracted Strings ({report.ExtractedStrings.Count})");
            foreach (ExtractedStringItem item in report.ExtractedStrings)
            {
                Console.WriteLine($"  0x{item.Offset:X8} [{item.Encoding,-8}] {item.Value}");
            }
        }

        Console.WriteLine();
    }

    public void RenderBatchSummary(IReadOnlyList<BinaryReport> reports)
    {
        WriteSectionHeader($"Batch Triage Summary ({reports.Count} file(s))");
        Console.WriteLine($"  {"File",-30} {"Format",-12} {"Entropy",-8} {"FlaggedAPIs",-12} {"Sigs",-6} {"Warnings",-9} Verdict");
        Console.WriteLine($"  {new string('-', 96)}");

        foreach (BinaryReport r in reports)
        {
            string fmt = r.PeHeader.IsValidPe ? $"{r.PeHeader.PeFormat}/{r.PeHeader.Architecture}" : "Non-PE";
            WriteColoredLine(
                $"  {Truncate(r.FileName, 30),-30} {fmt,-12} {r.OverallEntropy,-8:F3} {r.FlaggedApis.Count,-12} {r.SignatureMatches.Count,-6} {r.Warnings.Count,-9} {r.TriageVerdict}",
                VerdictColor(r.TriageVerdict));
        }

        Console.WriteLine();
    }

    private static void PrintIocGroup(string label, IReadOnlyList<string> items)
    {
        if (items.Count == 0)
        {
            return;
        }

        Console.WriteLine($"  {label} ({items.Count}):");
        foreach (string item in items.Take(25))
        {
            Console.WriteLine($"    - {item}");
        }
        if (items.Count > 25)
        {
            Console.WriteLine($"    ... (+{items.Count - 25} more)");
        }
    }

    private static void WriteSectionHeader(string title)
    {
        Console.WriteLine(title);
        Console.WriteLine(new string('-', title.Length));
    }

    private static void WriteField(string label, string value, ConsoleColor? valueColor = null)
    {
        Console.Write($"  {label,-16}: ");
        WriteColoredLine(value, valueColor);
    }

    private static void WriteColoredLine(string text, ConsoleColor? color)
    {
        if (color.HasValue)
        {
            ConsoleColor previous = Console.ForegroundColor;
            Console.ForegroundColor = color.Value;
            Console.WriteLine(text);
            Console.ForegroundColor = previous;
        }
        else
        {
            Console.WriteLine(text);
        }
    }

    private static ConsoleColor? VerdictColor(string verdict) => verdict switch
    {
        "Critical" or "High" => ConsoleColor.Red,
        "Medium" => ConsoleColor.Yellow,
        _ => ConsoleColor.Green
    };

    private static string Truncate(string value, int maxLen)
    {
        if (value.Length <= maxLen)
        {
            return value;
        }
        return value[..(maxLen - 3)] + "...";
    }
}
