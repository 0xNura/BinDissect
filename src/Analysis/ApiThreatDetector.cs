using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using BinDissect.Models;
using BinDissect.Parsers;

namespace BinDissect.Analysis;

public sealed class ApiThreatDetector
{
    private sealed record ApiRule(string Category, string MitreId, string RiskLevel, string Description);

    private static readonly Dictionary<string, ApiRule> SuspiciousApiCatalog = new(StringComparer.OrdinalIgnoreCase)
    {
        // Process Injection / Memory Manipulation (T1055 / T1106)
        ["VirtualAlloc"] = new("Process Injection / Memory", "T1055", "High", "Allocates executable or private virtual memory regions."),
        ["VirtualAllocEx"] = new("Process Injection / Memory", "T1055", "High", "Allocates memory inside a remote target process."),
        ["WriteProcessMemory"] = new("Process Injection / Memory", "T1055", "High", "Writes payload bytes into another process address space."),
        ["CreateRemoteThread"] = new("Process Injection / Memory", "T1055", "High", "Spawns a thread inside a remote process."),
        ["CreateRemoteThreadEx"] = new("Process Injection / Memory", "T1055", "High", "Spawns a thread inside a remote process with extended attributes."),
        ["NtUnmapViewOfSection"] = new("Process Injection / Memory", "T1055.012", "High", "Unmaps memory sections, commonly used in process hollowing."),
        ["ZwUnmapViewOfSection"] = new("Process Injection / Memory", "T1055.012", "High", "Native unmap call commonly used in process hollowing."),
        ["QueueUserAPC"] = new("Process Injection / Memory", "T1055.004", "High", "Queues an asynchronous procedure call for APC injection."),
        ["SetThreadContext"] = new("Process Injection / Memory", "T1055.003", "High", "Modifies thread execution context for thread hijacking."),
        ["VirtualProtect"] = new("Process Injection / Memory", "T1055", "Medium", "Changes memory page protections (e.g., RW to RX/RWX)."),
        ["VirtualProtectEx"] = new("Process Injection / Memory", "T1055", "High", "Changes memory page protections in a remote process."),
        ["OpenProcess"] = new("Process Injection / Memory", "T1055", "Medium", "Opens a handle to an existing process."),
        ["NtWriteVirtualMemory"] = new("Process Injection / Memory", "T1055", "High", "Native API for writing memory into a target process."),

        // Anti-Debugging / Evasion (T1622 / T1497)
        ["IsDebuggerPresent"] = new("Anti-Debugging / Evasion", "T1622", "Medium", "Checks PEB BeingDebugged flag to detect user-mode debuggers."),
        ["CheckRemoteDebuggerPresent"] = new("Anti-Debugging / Evasion", "T1622", "High", "Queries whether the process is being debugged remotely."),
        ["NtQueryInformationProcess"] = new("Anti-Debugging / Evasion", "T1622", "High", "Queries debug port/object flags or process internals."),
        ["GetTickCount"] = new("Anti-Debugging / Evasion", "T1497.003", "Low", "Reads system uptime; often used for timing-based anti-analysis checks."),
        ["GetTickCount64"] = new("Anti-Debugging / Evasion", "T1497.003", "Low", "Reads 64-bit system uptime; often used for timing-based sandbox evasion."),
        ["Sleep"] = new("Anti-Debugging / Evasion", "T1497.003", "Low", "Delays execution; extended sleeps are frequently used for sandbox evasion."),

        // Credential Access / Spying (T1056 / T1003 / T1555)
        ["SetWindowsHookEx"] = new("Credential Access / Spying", "T1056.001", "High", "Installs a hook procedure to monitor input events (keylogging)."),
        ["GetAsyncKeyState"] = new("Credential Access / Spying", "T1056.001", "High", "Polls asynchronous key states for keystroke capture."),
        ["CredEnumerate"] = new("Credential Access / Spying", "T1555.004", "High", "Enumerates stored Windows Credential Manager credentials."),
        ["MiniDumpWriteDump"] = new("Credential Access / Spying", "T1003.001", "High", "Dumps process memory, commonly used against lsass.exe."),
        ["CryptUnprotectData"] = new("Credential Access / Spying", "T1555", "High", "Decrypts DPAPI-protected blobs such as browser credentials or tokens."),
        ["GetClipboardData"] = new("Credential Access / Spying", "T1115", "Medium", "Reads clipboard contents for sensitive data theft."),

        // Network / C2 / Execution (T1071 / T1105 / T1059)
        ["InternetOpen"] = new("Network / C2 / Execution", "T1071.001", "Medium", "Initializes WinINet session for outbound HTTP/FTP C2 traffic."),
        ["InternetOpenUrl"] = new("Network / C2 / Execution", "T1071.001", "High", "Opens a remote URL via WinINet."),
        ["HttpSendRequest"] = new("Network / C2 / Execution", "T1071.001", "Medium", "Sends an HTTP request over WinINet."),
        ["URLDownloadToFile"] = new("Network / C2 / Execution", "T1105", "High", "Downloads a remote payload directly to disk."),
        ["WinHttpOpen"] = new("Network / C2 / Execution", "T1071.001", "Medium", "Initializes WinHTTP session for network communication."),
        ["WinHttpSendRequest"] = new("Network / C2 / Execution", "T1071.001", "Medium", "Sends an HTTP request via WinHTTP."),
        ["WinExec"] = new("Network / C2 / Execution", "T1059", "High", "Launches an external command or executable."),
        ["ShellExecute"] = new("Network / C2 / Execution", "T1059", "High", "Executes a file, script, or shell command."),
        ["ShellExecuteEx"] = new("Network / C2 / Execution", "T1059", "High", "Executes a file or command with extended options."),
        ["CreateProcess"] = new("Network / C2 / Execution", "T1106", "Medium", "Creates a new child process."),
        ["CreateProcessAsUser"] = new("Network / C2 / Execution", "T1134", "High", "Spawns a process under a specified security token.")
    };

    public (
        Dictionary<string, List<string>> ImportTable,
        List<ImportedApiFinding> FlaggedApis,
        string? ImpHash,
        int DllCount,
        int FunctionCount) AnalyzeImports(
        ReadOnlySpan<byte> data,
        PeHeaderInfo header,
        IReadOnlyList<PeSectionInfo> sections,
        List<SecurityWarning> warnings)
    {
        var importTable = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var flaggedApis = new List<ImportedApiFinding>();

        if (!header.IsValidPe || header.ImportDirectoryRva == 0)
        {
            return (importTable, flaggedApis, null, 0, 0);
        }

        int? importDescOffset = ManualPeParser.RvaToFileOffset(header.ImportDirectoryRva, sections, data.Length);
        if (importDescOffset is null)
        {
            warnings.Add(new SecurityWarning(
                "Medium",
                "IAT",
                $"Import Directory RVA 0x{header.ImportDirectoryRva:X} could not be mapped to a valid file offset."));
            return (importTable, flaggedApis, null, 0, 0);
        }

        bool isPe32Plus = header.MagicRaw == 0x020B;
        int thunkSize = isPe32Plus ? 8 : 4;
        var impHashEntries = new List<string>();
        int totalFunctions = 0;

        const int maxDescriptors = 2048;
        const int maxThunksPerDll = 16384;

        for (int i = 0; i < maxDescriptors; i++)
        {
            int descPos = importDescOffset.Value + (i * 20);
            if (descPos + 20 > data.Length)
            {
                warnings.Add(new SecurityWarning("Medium", "IAT", "Import descriptor table truncated before null terminator."));
                break;
            }

            ReadOnlySpan<byte> desc = data.Slice(descPos, 20);
            uint originalFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(desc.Slice(0, 4));
            uint timeDateStamp = BinaryPrimitives.ReadUInt32LittleEndian(desc.Slice(4, 4));
            uint forwarderChain = BinaryPrimitives.ReadUInt32LittleEndian(desc.Slice(8, 4));
            uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(desc.Slice(12, 4));
            uint firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(desc.Slice(16, 4));

            if (originalFirstThunk == 0 && timeDateStamp == 0 && forwarderChain == 0 && nameRva == 0 && firstThunk == 0)
            {
                break;
            }

            if (nameRva == 0)
            {
                break;
            }

            int? dllNameOffset = ManualPeParser.RvaToFileOffset(nameRva, sections, data.Length);
            if (dllNameOffset is null)
            {
                warnings.Add(new SecurityWarning("Low", "IAT", $"Could not resolve DLL name RVA 0x{nameRva:X} at import descriptor {i}."));
                continue;
            }

            string dllName = ManualPeParser.ReadNullTerminatedAscii(data, dllNameOffset.Value, 260);
            if (string.IsNullOrWhiteSpace(dllName))
            {
                continue;
            }

            if (!importTable.TryGetValue(dllName, out List<string>? funcList))
            {
                funcList = new List<string>();
                importTable[dllName] = funcList;
            }

            uint iltRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
            int? iltOffset = ManualPeParser.RvaToFileOffset(iltRva, sections, data.Length);
            if (iltOffset is null)
            {
                warnings.Add(new SecurityWarning("Low", "IAT", $"Could not resolve thunk table RVA 0x{iltRva:X} for '{dllName}'."));
                continue;
            }

            string normalizedDll = NormalizeDllForImpHash(dllName);

            for (int t = 0; t < maxThunksPerDll; t++)
            {
                int thunkPos = iltOffset.Value + (t * thunkSize);
                if (thunkPos + thunkSize > data.Length)
                {
                    break;
                }

                ulong thunkValue = isPe32Plus
                    ? BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(thunkPos, 8))
                    : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(thunkPos, 4));

                if (thunkValue == 0)
                {
                    break;
                }

                bool isOrdinal = isPe32Plus
                    ? (thunkValue & 0x8000_0000_0000_0000UL) != 0
                    : (thunkValue & 0x8000_0000UL) != 0;

                if (isOrdinal)
                {
                    ushort ordinal = (ushort)(thunkValue & 0xFFFF);
                    string ordLabel = $"ord{ordinal}";
                    funcList.Add(ordLabel);
                    impHashEntries.Add($"{normalizedDll}.{ordLabel}");
                    totalFunctions++;
                }
                else
                {
                    uint hintNameRva = (uint)(thunkValue & 0x7FFF_FFFFUL);
                    int? hintNameOffset = ManualPeParser.RvaToFileOffset(hintNameRva, sections, data.Length);
                    if (hintNameOffset is null || hintNameOffset.Value + 2 >= data.Length)
                    {
                        continue;
                    }

                    string funcName = ManualPeParser.ReadNullTerminatedAscii(data, hintNameOffset.Value + 2, 512);
                    if (string.IsNullOrWhiteSpace(funcName))
                    {
                        continue;
                    }

                    funcList.Add(funcName);
                    impHashEntries.Add($"{normalizedDll}.{funcName.ToLowerInvariant()}");
                    totalFunctions++;

                    if (TryMatchSuspiciousApi(funcName, out ApiRule? rule) && rule is not null)
                    {
                        flaggedApis.Add(new ImportedApiFinding
                        {
                            DllName = dllName,
                            FunctionName = funcName,
                            IsOrdinal = false,
                            Category = rule.Category,
                            MitreTechniqueId = rule.MitreId,
                            RiskLevel = rule.RiskLevel,
                            Description = rule.Description
                        });
                    }
                }
            }
        }

        string? impHash = null;
        if (impHashEntries.Count > 0)
        {
            byte[] impBytes = Encoding.ASCII.GetBytes(string.Join(",", impHashEntries));
            impHash = Convert.ToHexString(MD5.HashData(impBytes)).ToLowerInvariant();
        }

        // Summarize high/medium flagged API categories into warnings
        foreach (IGrouping<string, ImportedApiFinding> group in flaggedApis
                     .Where(a => a.RiskLevel is "High" or "Medium")
                     .GroupBy(a => a.Category))
        {
            string maxRisk = group.Any(x => x.RiskLevel == "High") ? "High" : "Medium";
            string apiNames = string.Join(", ", group.Select(x => x.FunctionName).Distinct().Take(8));
            warnings.Add(new SecurityWarning(
                maxRisk,
                "IAT",
                $"{group.Key} APIs imported: {apiNames}"));
        }

        return (importTable, flaggedApis, impHash, importTable.Count, totalFunctions);
    }

    private static bool TryMatchSuspiciousApi(string functionName, out ApiRule? rule)
    {
        if (SuspiciousApiCatalog.TryGetValue(functionName, out rule))
        {
            return true;
        }

        // Strip trailing ANSI/Unicode suffix ('A' or 'W') if length > 3
        if (functionName.Length > 3 && (functionName.EndsWith('A') || functionName.EndsWith('W')))
        {
            string trimmed = functionName[..^1];
            if (SuspiciousApiCatalog.TryGetValue(trimmed, out rule))
            {
                return true;
            }
        }

        rule = null;
        return false;
    }

    private static string NormalizeDllForImpHash(string dllName)
    {
        string lower = dllName.Trim().ToLowerInvariant();
        if (lower.EndsWith(".dll", StringComparison.Ordinal))
        {
            return lower[..^4];
        }
        if (lower.EndsWith(".ocx", StringComparison.Ordinal))
        {
            return lower[..^4];
        }
        if (lower.EndsWith(".sys", StringComparison.Ordinal))
        {
            return lower[..^4];
        }
        return lower;
    }
}
