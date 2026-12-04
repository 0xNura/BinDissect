using System.Text;
using BinDissect.Analysis;
using BinDissect.Models;
using BinDissect.Parsers;
using BinDissect.Services;

namespace BinDissect.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    public static async Task<int> Main(string[] args)
    {
        if (args.Length >= 2 && args[0] == "--emit-samples")
        {
            string outDir = Path.GetFullPath(args[1]);
            Directory.CreateDirectory(outDir);

            byte[] benignBytes = SamplePeBuilder.BuildSyntheticPe32Plus(benign: true);
            byte[] triageBytes = SamplePeBuilder.BuildSyntheticPe32Plus(benign: false);

            await File.WriteAllBytesAsync(Path.Combine(outDir, "benign_sample.exe"), benignBytes);
            await File.WriteAllBytesAsync(Path.Combine(outDir, "suspicious_sample.quarantine"), triageBytes);

            Console.WriteLine($"Generated sample binaries in: {outDir}");
            return 0;
        }

        Console.WriteLine("Running BinDissect test suite...");

        await TestBenignPeAnalysis();
        await TestSuspiciousQuarantineAnalysis();
        await TestCorruptedAndNonPeGracefulHandling();
        TestEntropyBounds();
        await TestExporters();

        Console.WriteLine();
        Console.WriteLine($"Test summary: {_passed} passed, {_failed} failed.");
        return _failed == 0 ? 0 : 1;
    }

    private static async Task TestBenignPeAnalysis()
    {
        string tempFile = Path.Combine(Path.GetTempPath(), $"bindissect_benign_{Guid.NewGuid():N}.exe");
        try
        {
            byte[] peBytes = SamplePeBuilder.BuildSyntheticPe32Plus(benign: true);
            await File.WriteAllBytesAsync(tempFile, peBytes);

            BinaryReport report = await RunAnalyzer(tempFile);

            Assert(report.PeHeader.IsValidPe, "Benign sample should be parsed as valid PE");
            Assert(report.PeHeader.PeFormat == "PE32+", "Benign sample should be PE32+");
            Assert(report.PeHeader.Architecture == "x64", "Benign sample architecture should be x64");
            Assert(report.PeHeader.AslrEnabled && report.PeHeader.DepEnabled && report.PeHeader.CfgEnabled,
                "Benign sample should have ASLR, DEP, and CFG enabled");
            Assert(report.Sections.Count == 2, "Benign sample should have 2 sections");
            Assert(report.ImportedDllCount == 1 && report.ImportedFunctionCount == 3,
                "Benign sample should import 1 DLL and 3 functions");
            Assert(!string.IsNullOrWhiteSpace(report.ImpHash), "ImpHash should be computed");
            Assert(report.FlaggedApis.Count == 0, "Benign sample should have 0 flagged APIs");
            Assert(report.TriageVerdict == "Low / Clean", $"Expected Low / Clean verdict, got {report.TriageVerdict}");
        }
        finally
        {
            TryDelete(tempFile);
        }
    }

    private static async Task TestSuspiciousQuarantineAnalysis()
    {
        string tempFile = Path.Combine(Path.GetTempPath(), $"bindissect_suspect_{Guid.NewGuid():N}.quarantine");
        try
        {
            byte[] peBytes = SamplePeBuilder.BuildSyntheticPe32Plus(benign: false);
            await File.WriteAllBytesAsync(tempFile, peBytes);

            BinaryReport report = await RunAnalyzer(tempFile, includeStrings: true);

            Assert(report.IsQuarantineFile, "File with .quarantine extension should be marked IsQuarantineFile");
            Assert(report.PeHeader.IsValidPe, "Quarantined PE should parse successfully");
            Assert(report.Sections.Any(s => s.IsWritable && s.IsExecutable), "Should detect RWX section");
            Assert(report.Sections.Any(s => s.IsSuspiciousName && s.Name == "UPX1"), "Should flag UPX1 section name");
            Assert(report.Sections.Any(s => s.Entropy > 7.0), "Should detect high-entropy (>7.0) section");
            Assert(report.Warnings.Any(w => w.Message.Contains("Timestomping", StringComparison.OrdinalIgnoreCase)),
                "Should flag future compile timestamp as timestomping");
            Assert(report.FlaggedApis.Any(a => a.FunctionName == "VirtualAllocEx" && a.MitreTechniqueId == "T1055"),
                "Should detect VirtualAllocEx with MITRE T1055");
            Assert(report.FlaggedApis.Any(a => a.FunctionName == "IsDebuggerPresent"),
                "Should detect IsDebuggerPresent");
            Assert(report.FlaggedApis.Any(a => a.FunctionName == "InternetOpenUrlA"),
                "Should detect InternetOpenUrlA");
            Assert(report.Iocs.DefangedIpAddresses.Contains("185[.]220[.]101[.]42"),
                "Should extract and defang public IPv4");
            Assert(report.Iocs.DefangedUrls.Any(u => u.StartsWith("hxxp://c2-example-node[.]org/")),
                "Should extract and defang URL");
            Assert(report.Iocs.RegistryPaths.Any(r => r.Contains(@"CurrentVersion\Run")),
                "Should extract registry persistence path");
            Assert(report.Iocs.PdbPaths.Any(p => p.EndsWith("implant.pdb", StringComparison.OrdinalIgnoreCase)),
                "Should extract PDB path");
            Assert(report.ExtractedStrings.Any(s => s.Encoding == "UTF-16LE" && s.Value.Contains("certutil")),
                "Should extract UTF-16LE wide string");
            Assert(report.SignatureMatches.Any(m => m.RuleId == "SHELL-SYSCALL-001"),
                "Should match hex wildcard rule SHELL-SYSCALL-001");
            Assert(report.SignatureMatches.Any(m => m.RuleId == "EXEC-PS-ENC-001"),
                "Should match PowerShell encoded command rule");
            Assert(report.TriageVerdict is "High" or "Critical", $"Expected High or Critical verdict, got {report.TriageVerdict}");
        }
        finally
        {
            TryDelete(tempFile);
        }
    }

    private static async Task TestCorruptedAndNonPeGracefulHandling()
    {
        string truncatedFile = Path.Combine(Path.GetTempPath(), $"bindissect_trunc_{Guid.NewGuid():N}.exe");
        string textFile = Path.Combine(Path.GetTempPath(), $"bindissect_text_{Guid.NewGuid():N}.bin");

        try
        {
            byte[] truncated = new byte[70];
            truncated[0] = (byte)'M';
            truncated[1] = (byte)'Z';
            truncated[0x3C] = 0x80; // points out of bounds
            await File.WriteAllBytesAsync(truncatedFile, truncated);

            BinaryReport truncReport = await RunAnalyzer(truncatedFile);
            Assert(!truncReport.PeHeader.IsValidPe, "Truncated PE should cleanly report IsValidPe=false");
            Assert(!string.IsNullOrEmpty(truncReport.Sha256), "Hashes should still compute on truncated file");

            await File.WriteAllTextAsync(textFile, "Plain text artifact with http://example.org/test.txt");
            BinaryReport textReport = await RunAnalyzer(textFile);
            Assert(!textReport.PeHeader.IsValidPe, "Plain text file should cleanly report IsValidPe=false");
            Assert(textReport.Iocs.DefangedUrls.Count == 1, "IOC extraction should still run on non-PE files");
        }
        finally
        {
            TryDelete(truncatedFile);
            TryDelete(textFile);
        }
    }

    private static void TestEntropyBounds()
    {
        var calc = new EntropyCalculator();
        double zeroEntropy = calc.Calculate(new byte[1024]);
        Assert(zeroEntropy == 0.0, $"All-zero buffer entropy should be 0.0, got {zeroEntropy}");

        byte[] uniform = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        double maxEntropy = calc.Calculate(uniform);
        Assert(Math.Abs(maxEntropy - 8.0) < 0.0001, $"Uniform 256-byte buffer entropy should be 8.0, got {maxEntropy}");
    }

    private static async Task TestExporters()
    {
        string tempBin = Path.Combine(Path.GetTempPath(), $"bindissect_exp_{Guid.NewGuid():N}.exe");
        string jsonOut = Path.Combine(Path.GetTempPath(), $"bindissect_out_{Guid.NewGuid():N}.json");
        string csvOut = Path.Combine(Path.GetTempPath(), $"bindissect_out_{Guid.NewGuid():N}.csv");

        try
        {
            await File.WriteAllBytesAsync(tempBin, SamplePeBuilder.BuildSyntheticPe32Plus(benign: true));
            BinaryReport report = await RunAnalyzer(tempBin);

            var exporter = new ReportExporter();
            exporter.ExportJson(jsonOut, new[] { report }, isBatch: false);
            exporter.ExportCsv(csvOut, new[] { report });

            string jsonText = await File.ReadAllTextAsync(jsonOut);
            string csvText = await File.ReadAllTextAsync(csvOut);

            Assert(jsonText.Contains(report.Sha256, StringComparison.OrdinalIgnoreCase), "JSON export should contain SHA-256");
            Assert(csvText.Contains("FileName,FilePath,IsQuarantine", StringComparison.Ordinal), "CSV export should contain headers");
            Assert(csvText.Contains(report.Sha256, StringComparison.OrdinalIgnoreCase), "CSV export should contain SHA-256 row");
        }
        finally
        {
            TryDelete(tempBin);
            TryDelete(jsonOut);
            TryDelete(csvOut);
        }
    }

    private static async Task<BinaryReport> RunAnalyzer(string filePath, bool includeStrings = false)
    {
        var scanner = new SignatureScanner();
        List<SignatureRule> rules = scanner.LoadRules(null, out _, out _);

        using var vt = new VirusTotalClient(apiKey: string.Empty);
        return await BinDissect.Program.AnalyzeFileAsync(
            filePath,
            new CliOptions { FilePath = filePath, NoIntel = true, IncludeStrings = includeStrings },
            rules,
            new ManualPeParser(),
            new EntropyCalculator(),
            new ApiThreatDetector(),
            new StringAndIocExtractor(),
            scanner,
            vt);
    }

    private static void Assert(bool condition, string message)
    {
        if (condition)
        {
            _passed++;
            Console.WriteLine($"  [PASS] {message}");
        }
        else
        {
            _failed++;
            Console.WriteLine($"  [FAIL] {message}");
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // ignore cleanup errors
        }
    }
}
