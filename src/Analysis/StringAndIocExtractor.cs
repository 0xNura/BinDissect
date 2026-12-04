using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using BinDissect.Models;

namespace BinDissect.Analysis;

public sealed partial class StringAndIocExtractor
{
    public const int DefaultMinStringLength = 5;
    private const int MaxSingleStringLength = 2048;

    private static readonly HashSet<string> ValidDomainTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "com", "net", "org", "io", "info", "biz", "co", "me", "cc", "tv", "us", "uk", "de", "fr",
        "ru", "cn", "su", "pw", "tk", "top", "xyz", "site", "online", "cloud", "app", "dev",
        "club", "icu", "vip", "pro", "live", "store", "work", "tech", "onion", "bit", "link",
        "space", "click", "fun", "world", "in", "au", "ca", "jp", "br", "nl", "es", "it", "pl"
    };

    private static readonly string[] RegistryIndicators =
    {
        @"CurrentVersion\Run",
        @"CurrentVersion\RunOnce",
        @"CurrentVersion\Policies\Explorer\Run",
        @"Winlogon\Shell",
        @"Winlogon\Userinit",
        @"ControlSet001\Services",
        @"CurrentControlSet\Services",
        @"Software\Microsoft\Windows\CurrentVersion"
    };

    private static readonly string[] SuspiciousCommandKeywords =
    {
        "powershell",
        "cmd.exe",
        "certutil",
        "rundll32",
        "regsvr32",
        "mshta",
        "wscript",
        "cscript",
        "bitsadmin",
        "schtasks",
        "vssadmin",
        "bcdedit"
    };

    public (List<ExtractedStringItem> Strings, IocSummary Iocs) Extract(
        ReadOnlySpan<byte> data,
        List<SecurityWarning> warnings,
        int minLength = DefaultMinStringLength)
    {
        var extracted = new List<ExtractedStringItem>();
        ExtractAsciiStrings(data, minLength, extracted);
        ExtractUtf16LeStrings(data, minLength, extracted);

        var ipSet = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var urlSet = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var domainSet = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var regSet = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var cmdSet = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var pdbSet = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (ExtractedStringItem item in extracted)
        {
            string s = item.Value;

            // URLs
            foreach (Match m in UrlRegex().Matches(s))
            {
                string rawUrl = m.Value.TrimEnd('.', ',', ';', ')', ']', '"', '\'');
                if (rawUrl.Length >= 10)
                {
                    urlSet.Add(DefangUrl(rawUrl));
                }
            }

            // IPv4 addresses
            foreach (Match m in Ipv4Regex().Matches(s))
            {
                string ipStr = m.Value;
                if (IsPublicRoutableIpv4(ipStr))
                {
                    ipSet.Add(DefangDots(ipStr));
                }
            }

            // Domains
            foreach (Match m in DomainRegex().Matches(s))
            {
                string domain = m.Value.ToLowerInvariant();
                if (IsPlausibleDomain(domain))
                {
                    domainSet.Add(DefangDots(domain));
                }
            }

            // Registry persistence paths
            foreach (string indicator in RegistryIndicators)
            {
                if (s.Contains(indicator, StringComparison.OrdinalIgnoreCase))
                {
                    regSet.Add(s.Length > 220 ? s[..220] : s);
                    break;
                }
            }

            // Suspicious commands
            foreach (string cmd in SuspiciousCommandKeywords)
            {
                if (ContainsWordOrBinary(s, cmd))
                {
                    cmdSet.Add(s.Length > 220 ? s[..220] : s);
                    break;
                }
            }

            // PDB debug paths
            foreach (Match m in PdbRegex().Matches(s))
            {
                pdbSet.Add(m.Value);
            }
        }

        var iocs = new IocSummary
        {
            DefangedIpAddresses = ipSet.ToList(),
            DefangedUrls = urlSet.ToList(),
            DefangedDomains = domainSet.ToList(),
            RegistryPaths = regSet.ToList(),
            SuspiciousCommands = cmdSet.ToList(),
            PdbPaths = pdbSet.ToList()
        };

        if (iocs.DefangedUrls.Count > 0 || iocs.DefangedIpAddresses.Count > 0)
        {
            warnings.Add(new SecurityWarning(
                "Medium",
                "IOC",
                $"Extracted {iocs.DefangedIpAddresses.Count} public IPv4(s) and {iocs.DefangedUrls.Count} URL(s) from binary strings."));
        }

        if (iocs.RegistryPaths.Count > 0)
        {
            warnings.Add(new SecurityWarning(
                "Medium",
                "IOC",
                $"Found {iocs.RegistryPaths.Count} Windows Registry persistence path reference(s)."));
        }

        if (iocs.SuspiciousCommands.Count > 0)
        {
            warnings.Add(new SecurityWarning(
                "High",
                "IOC",
                $"Found {iocs.SuspiciousCommands.Count} suspicious command/LOLBin string reference(s)."));
        }

        if (iocs.PdbPaths.Count > 0)
        {
            warnings.Add(new SecurityWarning(
                "Info",
                "IOC",
                $"PDB debug path disclosed: {iocs.PdbPaths[0]}"));
        }

        return (extracted, iocs);
    }

    private static void ExtractAsciiStrings(ReadOnlySpan<byte> data, int minLength, List<ExtractedStringItem> output)
    {
        int i = 0;
        while (i < data.Length)
        {
            if (!IsPrintableAscii(data[i]))
            {
                i++;
                continue;
            }

            int start = i;
            while (i < data.Length && IsPrintableAscii(data[i]) && (i - start) < MaxSingleStringLength)
            {
                i++;
            }

            int len = i - start;
            if (len >= minLength)
            {
                string val = Encoding.ASCII.GetString(data.Slice(start, len)).Trim();
                if (val.Length >= minLength)
                {
                    output.Add(new ExtractedStringItem
                    {
                        Encoding = "ASCII",
                        Offset = start,
                        Value = val
                    });
                }
            }
        }
    }

    private static void ExtractUtf16LeStrings(ReadOnlySpan<byte> data, int minLength, List<ExtractedStringItem> output)
    {
        var sb = new StringBuilder();
        int i = 0;

        while (i + 1 < data.Length)
        {
            if (IsPrintableAscii(data[i]) && data[i + 1] == 0x00)
            {
                int start = i;
                sb.Clear();

                while (i + 1 < data.Length && IsPrintableAscii(data[i]) && data[i + 1] == 0x00 && sb.Length < MaxSingleStringLength)
                {
                    sb.Append((char)data[i]);
                    i += 2;
                }

                if (sb.Length >= minLength)
                {
                    string val = sb.ToString().Trim();
                    if (val.Length >= minLength)
                    {
                        output.Add(new ExtractedStringItem
                        {
                            Encoding = "UTF-16LE",
                            Offset = start,
                            Value = val
                        });
                    }
                }
            }
            else
            {
                i++;
            }
        }
    }

    private static bool IsPrintableAscii(byte b) => (b >= 0x20 && b <= 0x7E) || b == 0x09;

    private static bool IsPublicRoutableIpv4(string ipStr)
    {
        if (!IPAddress.TryParse(ipStr, out IPAddress? ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        byte[] bytes = ip.GetAddressBytes();
        byte b0 = bytes[0];
        byte b1 = bytes[1];

        // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
        if (b0 is 0 or 10 or 127)
        {
            return false;
        }

        // 169.254.0.0/16 (link-local)
        if (b0 == 169 && b1 == 254)
        {
            return false;
        }

        // 172.16.0.0/12
        if (b0 == 172 && b1 >= 16 && b1 <= 31)
        {
            return false;
        }

        // 192.168.0.0/16
        if (b0 == 192 && b1 == 168)
        {
            return false;
        }

        // 100.64.0.0/10 (CGNAT)
        if (b0 == 100 && b1 >= 64 && b1 <= 127)
        {
            return false;
        }

        // 224.0.0.0/4 (multicast & reserved 240+)
        if (b0 >= 224)
        {
            return false;
        }

        return true;
    }

    private static bool IsPlausibleDomain(string domain)
    {
        if (domain.Length < 4 || domain.Length > 253)
        {
            return false;
        }

        int lastDot = domain.LastIndexOf('.');
        if (lastDot <= 0 || lastDot >= domain.Length - 1)
        {
            return false;
        }

        string tld = domain[(lastDot + 1)..];
        if (!ValidDomainTlds.Contains(tld))
        {
            return false;
        }

        // Reject common non-domain code/resource patterns like "schemas.microsoft" when partial or numeric-only labels
        string[] labels = domain.Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        // Require at least one alphabetic character in the registrable label
        string secondLevel = labels[^2];
        if (secondLevel.Length < 2 || !secondLevel.Any(char.IsLetter))
        {
            return false;
        }

        return true;
    }

    private static bool ContainsWordOrBinary(string haystack, string needle)
    {
        int idx = haystack.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return false;
        }

        // Avoid matching random substrings inside unrelated identifiers
        bool leftOk = idx == 0 || !char.IsLetterOrDigit(haystack[idx - 1]);
        int after = idx + needle.Length;
        bool rightOk = after >= haystack.Length || !char.IsLetterOrDigit(haystack[after]) || needle.Contains('.');
        return leftOk && rightOk;
    }

    private static string DefangDots(string input) => input.Replace(".", "[.]");

    private static string DefangUrl(string url)
    {
        string defangedScheme = url;
        if (defangedScheme.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            defangedScheme = "hxxps://" + defangedScheme[8..];
        }
        else if (defangedScheme.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            defangedScheme = "hxxp://" + defangedScheme[7..];
        }

        int schemeEnd = defangedScheme.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return DefangDots(defangedScheme);
        }

        int hostStart = schemeEnd + 3;
        int pathStart = defangedScheme.IndexOf('/', hostStart);
        if (pathStart < 0)
        {
            return defangedScheme[..hostStart] + DefangDots(defangedScheme[hostStart..]);
        }

        string hostPart = DefangDots(defangedScheme[hostStart..pathStart]);
        return defangedScheme[..hostStart] + hostPart + defangedScheme[pathStart..];
    }

    [GeneratedRegex(@"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", RegexOptions.IgnoreCase)]
    private static partial Regex UrlRegex();

    [GeneratedRegex(@"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(@"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,10}\b")]
    private static partial Regex DomainRegex();

    [GeneratedRegex(@"[A-Za-z]:\\[^\r\n\t""*?<>|]{1,240}\.pdb", RegexOptions.IgnoreCase)]
    private static partial Regex PdbRegex();
}
