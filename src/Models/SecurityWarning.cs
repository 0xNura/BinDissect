namespace BinDissect.Models;

public sealed class SecurityWarning
{
    public string Severity { get; set; } = "Info";
    public string Category { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;

    public SecurityWarning() { }

    public SecurityWarning(string severity, string category, string message)
    {
        Severity = severity;
        Category = category;
        Message = message;
    }
}
