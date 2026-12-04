using System.Reflection;
using System.Security.Cryptography;
using BinDissect.Analysis;
using BinDissect.Models;
using BinDissect.Parsers;
using BinDissect.Services;

namespace BinDissect;

public static class Program
{
    private static readonly HashSet<string> SupportedBatchExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".sys", ".quarantine"
    };

    public static async Task<int> Main(string[] args)
    {
        if (!TryParseArguments(args, out CliOptions options, out string? parseError))
        {
            if (options.ShowHelp)
            {
                PrintHelp();
                return 0;
            }

            if (options.ShowVersion)
            {
                PrintVersion();
                return 0;
            }

            Console.Error.WriteLine($"Error: {parseError}");
            Console.Error.WriteLine("Run 'bindissect --help' for usage.");
            return 1;
        }

        if (options.ShowHelp)
        {
            PrintHelp();
            return 0;
        }

        if (options.ShowVersion)
        {
            PrintVersion();
            return 0;
        }

        List<string> targetFiles;
        bool isBatch = !string.IsNullOrWhiteSpace(options.DirectoryPath);

        if (isBatch)
        {
            string dirPath = Path.GetFullPath(options.DirectoryPath!);
            if (!Directory.Exists(dirPath))
            {
                Console.Error.WriteLine($"Error: Directory not found: {dirPath}");
                return 1;
            }

            targetFiles = Directory.EnumerateFiles(dirPath, "*", SearchOption.TopDirectoryOnly)
                .Where(f => SupportedBatchExtensions.Contains(Path.GetExtension(f)))
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (targetFiles.Count == 0)
            {
                Console.Error.WriteLine($"No supported binary files (.exe, .dll, .scr, .sys, .quarantine) found in: {dirPath}");
                return 1;
            }
        }
        else
        {
            string filePath = Path.GetFullPath(options.FilePath!);
            if (!File.Exists(filePath))
            {
                Console.Error.WriteLine($"Error: File not found: {filePath}");
                return 1;
            }

            targetFiles = new List<string> { filePath };
        }

        var signatureScanner = new SignatureScanner();
        List<SignatureRule> rules = signatureScanner.LoadRules(options.RulesPath, out _, out string? ruleLoadWarning);
        if (!string.IsNullOrWhiteSpace(ruleLoadWarning))
        {
            Console.Error.WriteLine($"Warning: {ruleLoadWarning}");
        }

        var peParser = new ManualPeParser();
        var entropyCalculator = new EntropyCalculator();
        var apiDetector = new ApiThreatDetector();
        var stringExtractor = new StringAndIocExtractor();
        var renderer = new ConsoleRenderer();
        var exporter = new ReportExporter();
        using var vtClient = new VirusTotalClient();

        var reports = new List<BinaryReport>(targetFiles.Count);

        foreach (string filePath in targetFiles)
        {
            BinaryReport report = await AnalyzeFileAsync(
                filePath,
                options,
                rules,
                peParser,
                entropyCalculator,
                apiDetector,
                stringExtractor,
                signatureScanner,
                vtClient);

            reports.Add(report);

            if (!isBatch)
            {
                renderer.RenderSingleReport(report, options.IncludeStrings);
            }
        }

        if (isBatch)
        {
            renderer.RenderBatchSummary(reports);
            foreach (BinaryReport report in reports)
            {
                renderer.RenderSingleReport(report, options.IncludeStrings);
            }
        }

        if (!string.IsNullOrWhiteSpace(options.ExportJsonPath))
        {
            exporter.ExportJson(options.ExportJsonPath, reports, isBatch);
            Console.WriteLine($"JSON report exported to: {Path.GetFullPath(options.ExportJsonPath)}");
        }

        if (!string.IsNullOrWhiteSpace(options.ExportCsvPath))
        {
            exporter.ExportCsv(options.ExportCsvPath, reports);
            Console.WriteLine($"CSV report exported to: {Path.GetFullPath(options.ExportCsvPath)}");
        }

        return 0;
    }

    public static async Task<BinaryReport> AnalyzeFileAsync(
        string filePath,
        CliOptions options,
        IReadOnlyList<SignatureRule> rules,
        ManualPeParser peParser,
        EntropyCalculator entropyCalculator,
        ApiThreatDetector apiDetector,
        StringAndIocExtractor stringExtractor,
        SignatureScanner signatureScanner,
        VirusTotalClient vtClient)
    {
        var report = new BinaryReport
        {
            FilePath = filePath,
            FileName = Path.GetFileName(filePath),
            FileExtension = Path.GetExtension(filePath),
            IsQuarantineFile = Path.GetExtension(filePath).Equals(".quarantine", StringComparison.OrdinalIgnoreCase),
            AnalyzedAtUtc = DateTime.UtcNow
        };

        byte[] fileBytes;
        try
        {
            fileBytes = await File.ReadAllBytesAsync(filePath);
        }
        catch (Exception ex)
        {
            report.Warnings.Add(new SecurityWarning("High", "IO", $"Failed to read file: {ex.Message}"));
            report.TriageVerdict = "Error";
            return report;
        }

        report.FileSizeBytes = fileBytes.LongLength;
        report.Md5 = Convert.ToHexString(MD5.HashData(fileBytes)).ToLowerInvariant();
        report.Sha1 = Convert.ToHexString(SHA1.HashData(fileBytes)).ToLowerInvariant();
        report.Sha256 = Convert.ToHexString(SHA256.HashData(fileBytes)).ToLowerInvariant();
        report.OverallEntropy = entropyCalculator.Calculate(fileBytes);

        // Manual PE Header & Section parsing
        var (peHeader, sections, warnings) = peParser.Parse(fileBytes);
        report.PeHeader = peHeader;
        report.Sections = sections;
        report.Warnings.AddRange(warnings);

        if (peHeader.IsValidPe)
        {
            entropyCalculator.EvaluateSections(fileBytes, report.Sections, report.Warnings);

            var (importTable, flaggedApis, impHash, dllCount, funcCount) =
                apiDetector.AnalyzeImports(fileBytes, peHeader, report.Sections, report.Warnings);

            report.ImportTable = importTable;
            report.FlaggedApis = flaggedApis;
            report.ImpHash = impHash;
            report.ImportedDllCount = dllCount;
            report.ImportedFunctionCount = funcCount;
        }

        // String & IOC extraction
        var (strings, iocs) = stringExtractor.Extract(fileBytes, report.Warnings);
        report.Iocs = iocs;
        if (options.IncludeStrings)
        {
            report.ExtractedStrings = strings;
        }

        // JSON signature scanning
        if (rules.Count > 0)
        {
            report.SignatureMatches = signatureScanner.Scan(fileBytes, rules, report.Warnings);
        }

        // Optional VirusTotal API v3 hash lookup
        if (!options.NoIntel)
        {
            report.VirusTotal = await vtClient.LookupHashAsync(report.Sha256);
            if (report.VirusTotal.Found && report.VirusTotal.MaliciousCount > 0)
            {
                report.Warnings.Add(new SecurityWarning(
                    report.VirusTotal.MaliciousCount >= 5 ? "Critical" : "High",
                    "ThreatIntel",
                    report.VirusTotal.StatusMessage));
            }
        }

        report.TriageVerdict = ComputeVerdict(report);
        return report;
    }

    private static string ComputeVerdict(BinaryReport report)
    {
        if (report.VirusTotal is { Found: true, MaliciousCount: >= 5 })
        {
            return "Critical";
        }

        int highWarnings = report.Warnings.Count(w => w.Severity.Equals("High", StringComparison.OrdinalIgnoreCase));
        int criticalWarnings = report.Warnings.Count(w => w.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        int mediumWarnings = report.Warnings.Count(w => w.Severity.Equals("Medium", StringComparison.OrdinalIgnoreCase));

        bool hasHighSig = report.SignatureMatches.Any(s => s.Severity.Equals("High", StringComparison.OrdinalIgnoreCase));

        if (criticalWarnings > 0 || (hasHighSig && highWarnings >= 2))
        {
            return "Critical";
        }

        if (highWarnings > 0)
        {
            return "High";
        }

        if (mediumWarnings > 0)
        {
            return "Medium";
        }

        return "Low / Clean";
    }

    public static bool TryParseArguments(string[] args, out CliOptions options, out string? error)
    {
        options = new CliOptions();
        error = null;

        if (args.Length == 0)
        {
            options.ShowHelp = true;
            return false;
        }

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    options.ShowHelp = true;
                    return false;

                case "-v":
                case "--version":
                    options.ShowVersion = true;
                    return false;

                case "--no-intel":
                    options.NoIntel = true;
                    break;

                case "--strings":
                    options.IncludeStrings = true;
                    break;

                case "--dir":
                    if (i + 1 >= args.Length)
                    {
                        error = "--dir requires a folder path.";
                        return false;
                    }
                    options.DirectoryPath = args[++i];
                    break;

                case "--rules":
                    if (i + 1 >= args.Length)
                    {
                        error = "--rules requires a JSON file path.";
                        return false;
                    }
                    options.RulesPath = args[++i];
                    break;

                case "--export-json":
                    if (i + 1 >= args.Length)
                    {
                        error = "--export-json requires an output file path.";
                        return false;
                    }
                    options.ExportJsonPath = args[++i];
                    break;

                case "--export-csv":
                    if (i + 1 >= args.Length)
                    {
                        error = "--export-csv requires an output file path.";
                        return false;
                    }
                    options.ExportCsvPath = args[++i];
                    break;

                default:
                    if (arg.StartsWith('-'))
                    {
                        error = $"Unknown option: {arg}";
                        return false;
                    }
                    if (options.FilePath is not null)
                    {
                        error = $"Unexpected positional argument: {arg}";
                        return false;
                    }
                    options.FilePath = arg;
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(options.FilePath) && string.IsNullOrWhiteSpace(options.DirectoryPath))
        {
            error = "Specify a target file path or --dir <folder_path>.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(options.FilePath) && !string.IsNullOrWhiteSpace(options.DirectoryPath))
        {
            error = "Cannot specify both a single file path and --dir.";
            return false;
        }

        return true;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("BinDissect 1.0.0 - Static PE32/PE32+ Binary Triage CLI");
        Console.WriteLine();
        Console.WriteLine("Usage:");
        Console.WriteLine("  bindissect <file_path> [options]");
        Console.WriteLine("  bindissect --dir <folder_path> [options]");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  --dir <folder_path>       Batch triage .exe, .dll, .scr, .sys, and .quarantine files");
        Console.WriteLine("  --no-intel                Skip VirusTotal API v3 hash lookup (even if VT_API_KEY is set)");
        Console.WriteLine("  --strings                 Include extracted ASCII and UTF-16LE strings in output");
        Console.WriteLine("  --rules <rules.json>      Override default signature rules file");
        Console.WriteLine("  --export-json <out.json>  Export analysis report(s) to JSON");
        Console.WriteLine("  --export-csv <out.csv>    Export summary report(s) to CSV");
        Console.WriteLine("  -h, --help                Show help information");
        Console.WriteLine("  -v, --version             Show version information");
        Console.WriteLine();
        Console.WriteLine("Environment:");
        Console.WriteLine("  VT_API_KEY                Optional VirusTotal v3 API key for SHA-256 hash lookup");
    }

    private static void PrintVersion()
    {
        string version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";
        Console.WriteLine($"bindissect {version}");
    }
}

public sealed class CliOptions
{
    public string? FilePath { get; set; }
    public string? DirectoryPath { get; set; }
    public bool NoIntel { get; set; }
    public bool IncludeStrings { get; set; }
    public string? RulesPath { get; set; }
    public string? ExportJsonPath { get; set; }
    public string? ExportCsvPath { get; set; }
    public bool ShowHelp { get; set; }
    public bool ShowVersion { get; set; }
}
