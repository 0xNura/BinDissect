using System.Net;
using System.Text.Json;
using BinDissect.Models;

namespace BinDissect.Services;

public sealed class VirusTotalClient : IDisposable
{
    private readonly HttpClient _httpClient;
    private readonly string? _apiKey;

    public VirusTotalClient(string? apiKey = null, HttpClient? httpClient = null)
    {
        _apiKey = apiKey ?? Environment.GetEnvironmentVariable("VT_API_KEY");
        _httpClient = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
    }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(_apiKey);

    public async Task<VirusTotalLookupResult> LookupHashAsync(string sha256, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(_apiKey))
        {
            return new VirusTotalLookupResult
            {
                Queried = false,
                Found = false,
                StatusMessage = "Skipped (VT_API_KEY environment variable not set)."
            };
        }

        string url = $"https://www.virustotal.com/api/v3/files/{sha256.ToLowerInvariant()}";
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Add("x-apikey", _apiKey.Trim());
        request.Headers.Add("Accept", "application/json");

        try
        {
            using HttpResponseMessage response = await _httpClient.SendAsync(request, cancellationToken);

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return new VirusTotalLookupResult
                {
                    Queried = true,
                    Found = false,
                    StatusMessage = "Hash not found in VirusTotal database."
                };
            }

            if (response.StatusCode == HttpStatusCode.Unauthorized || response.StatusCode == HttpStatusCode.Forbidden)
            {
                return new VirusTotalLookupResult
                {
                    Queried = true,
                    Found = false,
                    StatusMessage = $"VirusTotal authentication failed (HTTP {(int)response.StatusCode})."
                };
            }

            if ((int)response.StatusCode == 429)
            {
                return new VirusTotalLookupResult
                {
                    Queried = true,
                    Found = false,
                    StatusMessage = "VirusTotal API rate limit exceeded (HTTP 429)."
                };
            }

            if (!response.IsSuccessStatusCode)
            {
                return new VirusTotalLookupResult
                {
                    Queried = true,
                    Found = false,
                    StatusMessage = $"VirusTotal lookup returned HTTP {(int)response.StatusCode}."
                };
            }

            string json = await response.Content.ReadAsStringAsync(cancellationToken);
            using JsonDocument doc = JsonDocument.Parse(json);

            JsonElement root = doc.RootElement;
            if (!root.TryGetProperty("data", out JsonElement data) ||
                !data.TryGetProperty("attributes", out JsonElement attrs))
            {
                return new VirusTotalLookupResult
                {
                    Queried = true,
                    Found = false,
                    StatusMessage = "Unexpected VirusTotal response structure."
                };
            }

            int malicious = 0, suspicious = 0, harmless = 0, undetected = 0;
            if (attrs.TryGetProperty("last_analysis_stats", out JsonElement stats))
            {
                malicious = ReadInt(stats, "malicious");
                suspicious = ReadInt(stats, "suspicious");
                harmless = ReadInt(stats, "harmless");
                undetected = ReadInt(stats, "undetected");
            }

            string? threatLabel = null;
            if (attrs.TryGetProperty("popular_threat_classification", out JsonElement threatClass) &&
                threatClass.TryGetProperty("suggested_threat_label", out JsonElement labelElem) &&
                labelElem.ValueKind == JsonValueKind.String)
            {
                threatLabel = labelElem.GetString();
            }

            int total = malicious + suspicious + harmless + undetected;

            return new VirusTotalLookupResult
            {
                Queried = true,
                Found = true,
                MaliciousCount = malicious,
                SuspiciousCount = suspicious,
                HarmlessCount = harmless,
                UndetectedCount = undetected,
                TotalEngines = total,
                PopularThreatLabel = threatLabel,
                Permalink = $"https://www.virustotal.com/gui/file/{sha256.ToLowerInvariant()}",
                StatusMessage = $"{malicious}/{total} security vendors flagged this hash as malicious."
            };
        }
        catch (TaskCanceledException)
        {
            return new VirusTotalLookupResult
            {
                Queried = true,
                Found = false,
                StatusMessage = "VirusTotal request timed out."
            };
        }
        catch (Exception ex)
        {
            return new VirusTotalLookupResult
            {
                Queried = true,
                Found = false,
                StatusMessage = $"VirusTotal lookup failed: {ex.Message}"
            };
        }
    }

    private static int ReadInt(JsonElement element, string propertyName)
    {
        return element.TryGetProperty(propertyName, out JsonElement prop) && prop.TryGetInt32(out int val)
            ? val
            : 0;
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }
}
