# BinDissect

> .NET 8.0+ | C# | DFIR - Blue Team | GNU GPLv3

---

## Overview

**BinDissect** is a command-line static binary parser, PE header analyzer, and IOC extraction utility written in pure C# (.NET 8.0) with zero external NuGet dependencies. It dissects Windows executables (`.exe`, `.dll`, `.scr`, `.sys`) and `.quarantine` artifacts exported via [EmlDissect](https://github.com/0xNura/EmlDissect) purely in memory without executing payloads, extracts structural metadata and imports, calculates Shannon entropy, scans custom signatures, and optionally enriches file hashes via Threat Intelligence APIs.

## Features

### Static Binary Forensics & Batch Triage
- **File Hashes & Quarantine Support:** Computes **MD5**, **SHA-1**, and **SHA-256** hashes alongside exact file sizes for Windows PE binaries and `.quarantine` dumps.
- **Manual PE32 / PE32+ Header Parser:** Validates DOS (`MZ`) and NT (`PE\0\0`) signatures, extracts target architecture (`x86`, `x64`, `ARM64`), subsystem, entry point, image base, and flags potential **timestomping** on anomalous `TimeDateStamp` values.
- **Mitigation & Section Inspection:** Audits `DllCharacteristics` security flags (**ASLR**, **DEP/NX**, **CFG**), parses section permissions, highlights dangerous **`RWX`** (writable + executable) sections, and flags known packer section names (`UPX0`, `UPX1`, `.themida`, `.vmp0`).
- **Shannon Entropy Analysis:** Computes byte-level Shannon entropy (`0.0` to `8.0` bits/byte) across the whole file and per PE section to detect packed or encrypted payloads (`> 7.0`) and null-byte padding (`< 1.0`).
- **IAT Parsing & MITRE ATT&CK Mapping:** Walks `IMAGE_IMPORT_DESCRIPTOR` and 32/64-bit thunk tables from scratch, computes Mandiant-style **ImpHash**, and maps high-risk Windows APIs to MITRE ATT&CK techniques (Process Injection, Anti-Debugging, Credential Access, Network/C2).
- **ASCII & UTF-16LE String + IOC Extraction:** Extracts printable strings (`>= 5` chars) and defangs public IPv4 addresses, URLs, and domains, alongside Windows Registry persistence keys, LOLBin/command references, and leaked `.pdb` debug paths.
- **Bulk Folder Analysis (`--dir`):** Scans a directory of binaries sequentially and prints a consolidated triage summary table.

### Signature Scanning & Threat Intelligence
- **JSON Signature Scanner (`--rules`):** Evaluates custom hex wildcard patterns (`??` with configurable `minOffset`) and ASCII/UTF-16LE string rules from `rules/default_signatures.json` or an external rules file.
- **VirusTotal API v3 Lookup:** Optional hash reputation lookup via `VT_API_KEY` environment variable.
- **Offline Mode (`--no-intel`):** Runs purely local static analysis with zero external network requests.
- **Exports:** Saves single or batch reports to **JSON** (`--export-json`) and **CSV** (`--export-csv`).

## Prerequisites (Building from Source)

- [.NET 8.0 SDK](https://dotnet.microsoft.com/en-us/download/dotnet) or higher.
- Zero third-party NuGet dependencies (uses standard .NET 8.0 APIs only).
- *(Optional)* A **VirusTotal API v3** key (`VT_API_KEY`) for online hash lookups.

## Installation & Build

```bash
git clone https://github.com
cd BinDissect

dotnet build src/BinDissect.csproj -c Release
```

## Environment Variables (Optional)

API keys are read from environment variables. Set `VT_API_KEY` in your shell before running online lookups:

**Windows (PowerShell):**
```powershell
\$env:VT_API_KEY="your_virustotal_api_key"
```

**Windows (CMD):**
```cmd
set VT_API_KEY=your_virustotal_api_key
```

**Linux / macOS (Bash):**
```bash
export VT_API_KEY="your_virustotal_api_key"
```

## Usage

### Option A: Pre-compiled Windows Binary (Release)
1. Download `BinDissect-win-x64.zip` from the [Releases](https://github.com/0xNura/BinDissect/releases/tag/V.1.0.0) page and extract it (keep the `rules/` folder next to `bindissect.exe`).
2. Double-click **`Start_CLI.bat`** to open a terminal in the extracted folder.
3. Run `bindissect.exe`:

```cmd
# Single-file offline analysis
bindissect.exe sample.exe --no-intel

# Analyze an EmlDissect quarantine dump and print extracted strings
bindissect.exe attachment_01.quarantine --no-intel --strings --export-json report.json

# Single-file online analysis with VirusTotal v3 lookup
bindissect.exe "%USERPROFILE%\Downloads\suspect.dll"

# Bulk analysis on an entire folder of binaries
bindissect.exe --dir ".\quarantine_dumps" --no-intel --export-csv triage_summary.csv

# Use custom JSON signature rules
bindissect.exe sample.exe --rules ".\rules\custom_rules.json" --no-intel
```

### Option B: Running from Source

```bash
# Single-file offline analysis
dotnet run --project src/BinDissect.csproj -- sample.exe --no-intel

# Bulk folder triage
dotnet run --project src/BinDissect.csproj -- --dir ./quarantine_dumps --no-intel

# Run built-in unit test suite
dotnet run --project tests/BinDissect.Tests/BinDissect.Tests.csproj

# Generate synthetic test samples (Windows PowerShell)
powershell -ExecutionPolicy Bypass -File .\tests\generate_samples.ps1
```

## MITRE ATT&CK API Categories

| Category | MITRE ATT&CK | Representative APIs |
| --- | --- | --- |
| Process Injection / Memory | `T1055`, `T1055.003`, `T1055.004`, `T1055.012` | `VirtualAlloc`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtUnmapViewOfSection`, `QueueUserAPC`, `SetThreadContext`, `VirtualProtect` |
| Anti-Debugging / Evasion | `T1622`, `T1497.003` | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `GetTickCount`, `Sleep` |
| Credential Access / Spying | `T1056.001`, `T1003.001`, `T1555`, `T1115` | `SetWindowsHookEx`, `GetAsyncKeyState`, `CredEnumerate`, `MiniDumpWriteDump`, `CryptUnprotectData`, `GetClipboardData` |
| Network / C2 / Execution | `T1071.001`, `T1105`, `T1059`, `T1106` | `InternetOpen`, `InternetOpenUrl`, `HttpSendRequest`, `URLDownloadToFile`, `WinHttpOpen`, `WinExec`, `ShellExecute`, `CreateProcess` |

## Disclaimer

For educational, defensive, and authorized forensic analysis only. Always inspect untrusted binaries inside an isolated sandbox environment.

## License

Licensed under the **GNU General Public License v3.0 (GPLv3)**. See [LICENSE](LICENSE) for details.
