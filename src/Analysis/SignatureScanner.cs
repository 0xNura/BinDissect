using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BinDissect.Models;

namespace BinDissect.Analysis;

public sealed class SignatureRule
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("category")]
    public string Category { get; set; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = "Medium";

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("hexPattern")]
    public string? HexPattern { get; set; }

    [JsonPropertyName("strings")]
    public List<string>? Strings { get; set; }

    [JsonPropertyName("matchAll")]
    public bool MatchAll { get; set; }

    [JsonPropertyName("minOffset")]
    public int MinOffset { get; set; }

}

public sealed class SignatureScanner
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    public List<SignatureRule> LoadRules(string? explicitRulesPath, out string? resolvedPath, out string? loadWarning)
    {
        resolvedPath = ResolveRulesPath(explicitRulesPath);
        loadWarning = null;

        if (resolvedPath is null || !File.Exists(resolvedPath))
        {
            if (!string.IsNullOrWhiteSpace(explicitRulesPath))
            {
                loadWarning = $"Specified rules file not found: {explicitRulesPath}";
            }
            return new List<SignatureRule>();
        }

        try
        {
            string json = File.ReadAllText(resolvedPath);
            List<SignatureRule>? rules = JsonSerializer.Deserialize<List<SignatureRule>>(json, JsonOptions);
            return rules ?? new List<SignatureRule>();
        }
        catch (Exception ex)
        {
            loadWarning = $"Failed to parse rules file '{resolvedPath}': {ex.Message}";
            return new List<SignatureRule>();
        }
    }

    public List<SignatureMatch> Scan(
        ReadOnlySpan<byte> data,
        IReadOnlyList<SignatureRule> rules,
        List<SecurityWarning> warnings)
    {
        var matches = new List<SignatureMatch>();

        foreach (SignatureRule rule in rules)
        {
            if (string.IsNullOrWhiteSpace(rule.Id) && string.IsNullOrWhiteSpace(rule.Name))
            {
                continue;
            }

            bool hasHex = !string.IsNullOrWhiteSpace(rule.HexPattern);
            bool hasStrings = rule.Strings is { Count: > 0 };

            if (!hasHex && !hasStrings)
            {
                continue;
            }

            long? hexOffset = null;
            bool hexMatched = false;
            if (hasHex && TryParseHexPattern(rule.HexPattern!, out short[]? pattern) && pattern is not null)
            {
                int idx = IndexOfWildcardPattern(data, pattern, rule.MinOffset);
                if (idx >= 0)
                {
                    hexMatched = true;
                    hexOffset = idx;
                }
            }

            string? matchedStringCondition = null;
            long? stringOffset = null;
            bool allStringsMatched = true;
            bool anyStringMatched = false;

            if (hasStrings)
            {
                foreach (string candidate in rule.Strings!)
                {
                    if (string.IsNullOrEmpty(candidate))
                    {
                        continue;
                    }

                    int offset = FindAsciiOrUtf16Le(data, candidate, out string encodingMatched);
                    if (offset >= 0)
                    {
                        anyStringMatched = true;
                        if (matchedStringCondition is null)
                        {
                            matchedStringCondition = $"{encodingMatched} string \"{candidate}\"";
                            stringOffset = offset;
                        }
                    }
                    else
                    {
                        allStringsMatched = false;
                    }
                }
            }

            bool ruleTriggered = rule.MatchAll
                ? (!hasHex || hexMatched) && (!hasStrings || allStringsMatched)
                : hexMatched || anyStringMatched;

            if (!ruleTriggered)
            {
                continue;
            }

            string conditionDesc = hexMatched
                ? $"Hex pattern ({rule.HexPattern})"
                : matchedStringCondition ?? "Rule condition";

            long? offsetResult = hexMatched ? hexOffset : stringOffset;

            matches.Add(new SignatureMatch
            {
                RuleId = rule.Id,
                RuleName = rule.Name,
                Category = rule.Category,
                Severity = string.IsNullOrWhiteSpace(rule.Severity) ? "Medium" : rule.Severity,
                Description = rule.Description,
                MatchedCondition = conditionDesc,
                MatchOffset = offsetResult
            });

            warnings.Add(new SecurityWarning(
                string.IsNullOrWhiteSpace(rule.Severity) ? "Medium" : rule.Severity,
                "Signature",
                $"Matched rule [{rule.Id}] {rule.Name} via {conditionDesc}" +
                (offsetResult.HasValue ? $" at offset 0x{offsetResult.Value:X}" : string.Empty)));
        }

        return matches;
    }

    public static string? ResolveRulesPath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return Path.GetFullPath(explicitPath);
        }

        string cwdRules = Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "rules", "default_signatures.json"));
        if (File.Exists(cwdRules))
        {
            return cwdRules;
        }

        string baseDirRules = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "rules", "default_signatures.json"));
        if (File.Exists(baseDirRules))
        {
            return baseDirRules;
        }

        // Walk up from current directory (useful when running from src/ or tests/)
        DirectoryInfo? dir = new DirectoryInfo(Directory.GetCurrentDirectory());
        for (int depth = 0; depth < 4 && dir is not null; depth++)
        {
            string probe = Path.Combine(dir.FullName, "rules", "default_signatures.json");
            if (File.Exists(probe))
            {
                return probe;
            }
            dir = dir.Parent;
        }

        return null;
    }

    private static bool TryParseHexPattern(string hexPattern, out short[]? pattern)
    {
        string[] tokens = hexPattern.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
        {
            pattern = null;
            return false;
        }

        short[] parsed = new short[tokens.Length];
        for (int i = 0; i < tokens.Length; i++)
        {
            string tok = tokens[i];
            if (tok is "?" or "??")
            {
                parsed[i] = -1;
            }
            else if (byte.TryParse(tok, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte b))
            {
                parsed[i] = b;
            }
            else
            {
                pattern = null;
                return false;
            }
        }

        pattern = parsed;
        return true;
    }

    private static int IndexOfWildcardPattern(ReadOnlySpan<byte> data, short[] pattern, int startOffset = 0)
    {
        int start = Math.Max(0, startOffset);
        if (pattern.Length == 0 || data.Length - start < pattern.Length)
        {
            return -1;
        }
        int limit = data.Length - pattern.Length;
        for (int i = start; i <= limit; i++)
        {
            bool match = true;
            for (int j = 0; j < pattern.Length; j++)
            {
                short expected = pattern[j];
                if (expected != -1 && data[i + j] != (byte)expected)
                {
                    match = false;
                    break;
                }
            }
            if (match)
            {
                return i;
            }
        }

        return -1;
    }

    private static int FindAsciiOrUtf16Le(ReadOnlySpan<byte> data, string needle, out string matchedEncoding)
    {
        byte[] asciiBytes = Encoding.ASCII.GetBytes(needle);
        int asciiIdx = IndexOfCaseInsensitiveAscii(data, asciiBytes);
        if (asciiIdx >= 0)
        {
            matchedEncoding = "ASCII";
            return asciiIdx;
        }

        int utf16Idx = IndexOfCaseInsensitiveUtf16Le(data, asciiBytes);
        if (utf16Idx >= 0)
        {
            matchedEncoding = "UTF-16LE";
            return utf16Idx;
        }

        matchedEncoding = string.Empty;
        return -1;
    }

    private static int IndexOfCaseInsensitiveAscii(ReadOnlySpan<byte> data, byte[] needle)
    {
        if (needle.Length == 0 || data.Length < needle.Length)
        {
            return -1;
        }

        int limit = data.Length - needle.Length;
        for (int i = 0; i <= limit; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length; j++)
            {
                if (ToLowerAscii(data[i + j]) != ToLowerAscii(needle[j]))
                {
                    match = false;
                    break;
                }
            }
            if (match)
            {
                return i;
            }
        }

        return -1;
    }

    private static int IndexOfCaseInsensitiveUtf16Le(ReadOnlySpan<byte> data, byte[] asciiNeedle)
    {
        int byteLen = asciiNeedle.Length * 2;
        if (byteLen == 0 || data.Length < byteLen)
        {
            return -1;
        }

        int limit = data.Length - byteLen;
        for (int i = 0; i <= limit; i++)
        {
            bool match = true;
            for (int j = 0; j < asciiNeedle.Length; j++)
            {
                int pos = i + (j * 2);
                if (data[pos + 1] != 0x00 || ToLowerAscii(data[pos]) != ToLowerAscii(asciiNeedle[j]))
                {
                    match = false;
                    break;
                }
            }
            if (match)
            {
                return i;
            }
        }

        return -1;
    }

    private static byte ToLowerAscii(byte b) => (b >= (byte)'A' && b <= (byte)'Z') ? (byte)(b + 32) : b;
}
