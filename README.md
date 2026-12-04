# BinDissect

BinDissect is an open-source command-line static binary triage tool written in pure C# (.NET 8.0) with zero external NuGet dependencies. It is designed as the direct companion to [EmlDissect](https://github.com/0xNura/EmlDissect) for rapid, offline-first triage of Windows executables (`.exe`, `.dll`, `.scr`, `.sys`) and `.quarantine` artifacts exported via `EmlDissect --dump-part`.

## Features

- **Zero External Dependencies**: PE32/PE32+ header parsing, section analysis, Import Address Table (IAT) resolution, ImpHash calculation, Shannon entropy, string/IOC extraction, and JSON signature matching are implemented from scratch using standard .NET 8.0 APIs (`BinaryReader`, `ReadOnlySpan<byte>`, `System.Text.Json`).
- **File Hashing & Quarantine Support**: Computes MD5, SHA-1, SHA-256, and exact file sizes for Windows PE binaries and `.quarantine` exports.
- **Manual PE32 / PE32+ Parser**:
  - Validates DOS (`MZ`) and NT (`PE\0\0`) headers.
  - Extracts architecture (`x86`, `x64`, `ARM64`), section count, characteristics, subsystem, entry point, and image base.
  - Converts COFF `TimeDateStamp` to UTC and flags potential timestomping (future dates or timestamps prior to 1995).
  - Audits `DllCharacteristics` security mitigations (ASLR, DEP/NX, CFG).
  - Parses section headers, flags suspicious packer section names (`UPX0`, `UPX1`, `.themida`, `.vmp0`, etc.), and highlights `RWX` (writable + executable) sections.
- **Shannon Entropy Analysis**: Computes byte-level Shannon entropy (`0.0` to `8.0` bits/byte) for the full file and each PE section, flagging packed/encrypted sections (`> 7.0`) and sparse/padded sections (`< 1.0`).
- **IAT Parsing & ImpHash**: Walks `IMAGE_IMPORT_DESCRIPTOR` and 32/64-bit thunk tables (including ordinal imports) and computes Mandiant-style ImpHash.
- **Suspicious API Detection (MITRE ATT&CK)**: Maps imported Windows APIs to high-risk techniques.
- **ASCII & UTF-16LE String + IOC Extraction**: Extracts printable strings (`>= 5` chars) and defangs public IPv4 addresses, URLs, and domains, alongside Windows Registry persistence keys, LOLBin/command references, and PDB debug paths.
- **JSON Signature Scanner**: Evaluates custom hex wildcard patterns (`??`) and ASCII/UTF-16LE string rules from `rules/default_signatures.json` or a user-supplied `--rules` file.
- **Optional Threat Intelligence & Reporting**: Supports VirusTotal API v3 SHA-256 lookups via `VT_API_KEY` (skipped when unset or `--no-intel` is passed), single-file or `--dir` batch triage, and `--export-json` / `--export-csv`.

## Project Structure

```text
BinDissect/
├── src/
│   ├── BinDissect.csproj
│   ├── Program.cs
│   ├── Models/
│   │   ├── BinaryReport.cs
│   │   ├── PeHeaderInfo.cs
│   │   ├── PeSectionInfo.cs
│   │   ├── ImportedApiFinding.cs
│   │   └── SecurityWarning.cs
│   ├── Parsers/
│   │   └── ManualPeParser.cs
│   ├── Analysis/
│   │   ├── EntropyCalculator.cs
│   │   ├── ApiThreatDetector.cs
│   │   ├── StringAndIocExtractor.cs
│   │   └── SignatureScanner.cs
│   └── Services/
│       ├── VirusTotalClient.cs
│       ├── ConsoleRenderer.cs
│       └── ReportExporter.cs
├── rules/
│   └── default_signatures.json
├── tests/
│   ├── BinDissect.Tests/
│   └── generate_samples.ps1
├── LICENSE
└── README.md
```

## Build Instructions

Requires the [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (or newer SDK with `net8.0` targeting support).

```powershell
git clone https://github.com/0xNura/BinDissect.git
cd BinDissect
dotnet build src/BinDissect.csproj -c Release
```

To publish a standalone executable:

```powershell
dotnet publish src/BinDissect.csproj -c Release -r win-x64 --self-contained false
```

## CLI Usage & Examples

```text
bindissect <file_path> [--no-intel] [--strings] [--rules <rules.json>] [--export-json <out.json>] [--export-csv <out.csv>]
bindissect --dir <folder_path> [--no-intel] [--strings] [--rules <rules.json>] [--export-json <out.json>] [--export-csv <out.csv>]
```

### Triage a single binary or EmlDissect quarantine dump

```powershell
dotnet run --project src/BinDissect.csproj -- sample.exe --no-intel
dotnet run --project src/BinDissect.csproj -- attachment_01.quarantine --strings --export-json report.json
```

### Batch triage a directory and export CSV

```powershell
dotnet run --project src/BinDissect.csproj -- --dir .\quarantine_dumps --no-intel --export-csv triage_summary.csv
```

### Enable VirusTotal v3 hash lookup

```powershell
$env:VT_API_KEY = "your_virustotal_api_key"
dotnet run --project src/BinDissect.csproj -- suspect.dll
```

### Use custom signature rules

```powershell
dotnet run --project src/BinDissect.csproj -- suspect.exe --rules .\rules\custom_rules.json --no-intel
```

## MITRE ATT&CK API Categories

BinDissect maps imported Windows APIs across four primary triage categories:

| Category | MITRE ATT&CK | Representative APIs |
| --- | --- | --- |
| Process Injection / Memory Manipulation | `T1055`, `T1055.003`, `T1055.004`, `T1055.012` | `VirtualAlloc`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtUnmapViewOfSection`, `QueueUserAPC`, `SetThreadContext`, `VirtualProtect` |
| Anti-Debugging / Evasion | `T1622`, `T1497.003` | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `GetTickCount`, `Sleep` |
| Credential Access / Spying | `T1056.001`, `T1003.001`, `T1555`, `T1115` | `SetWindowsHookEx`, `GetAsyncKeyState`, `CredEnumerate`, `MiniDumpWriteDump`, `CryptUnprotectData`, `GetClipboardData` |
| Network / C2 / Execution | `T1071.001`, `T1105`, `T1059`, `T1106` | `InternetOpen`, `InternetOpenUrl`, `HttpSendRequest`, `URLDownloadToFile`, `WinHttpOpen`, `WinExec`, `ShellExecute`, `CreateProcess` |

## Testing & Sample Generator

Run the built-in test suite (zero external test framework dependencies):

```powershell
dotnet run --project tests/BinDissect.Tests/BinDissect.Tests.csproj
```

Generate synthetic benign and suspicious PE32+ test samples in `tests/samples/` for immediate CLI testing:

```powershell
.\tests\generate_samples.ps1
```

## License

This project is licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE) for details.
