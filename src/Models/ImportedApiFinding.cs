namespace BinDissect.Models;

public sealed class ImportedApiFinding
{
    public string DllName { get; set; } = string.Empty;
    public string FunctionName { get; set; } = string.Empty;
    public bool IsOrdinal { get; set; }
    public ushort? Ordinal { get; set; }
    public string Category { get; set; } = string.Empty;
    public string MitreTechniqueId { get; set; } = string.Empty;
    public string RiskLevel { get; set; } = "Info";
    public string Description { get; set; } = string.Empty;
}
