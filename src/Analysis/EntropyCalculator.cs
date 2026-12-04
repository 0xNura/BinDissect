using BinDissect.Models;

namespace BinDissect.Analysis;

public sealed class EntropyCalculator
{
    public const double HighEntropyThreshold = 7.0;
    public const double LowEntropyThreshold = 1.0;

    public double Calculate(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
        {
            return 0.0;
        }

        Span<int> histogram = stackalloc int[256];
        for (int i = 0; i < data.Length; i++)
        {
            histogram[data[i]]++;
        }

        double entropy = 0.0;
        double length = data.Length;

        for (int i = 0; i < 256; i++)
        {
            int count = histogram[i];
            if (count == 0)
            {
                continue;
            }

            double probability = count / length;
            entropy -= probability * Math.Log2(probability);
        }

        return Math.Round(Math.Clamp(entropy, 0.0, 8.0), 4);
    }

    public void EvaluateSections(
        ReadOnlySpan<byte> fileData,
        IList<PeSectionInfo> sections,
        List<SecurityWarning> warnings)
    {
        foreach (PeSectionInfo section in sections)
        {
            if (section.SizeOfRawData == 0 || section.PointerToRawData >= (uint)fileData.Length)
            {
                section.Entropy = 0.0;
                continue;
            }

            int rawOffset = (int)section.PointerToRawData;
            int available = (int)Math.Min(section.SizeOfRawData, (uint)(fileData.Length - rawOffset));
            if (available <= 0)
            {
                section.Entropy = 0.0;
                continue;
            }

            double entropy = Calculate(fileData.Slice(rawOffset, available));
            section.Entropy = entropy;

            if (entropy > HighEntropyThreshold)
            {
                section.Notes.Add($"High entropy ({entropy:F3})");
                warnings.Add(new SecurityWarning(
                    "High",
                    "Entropy",
                    $"Section '{section.Name}' has high entropy ({entropy:F3} bits/byte), suggesting packing, encryption, or embedded shellcode."));
            }
            else if (entropy < LowEntropyThreshold)
            {
                section.Notes.Add($"Low entropy ({entropy:F3})");
                warnings.Add(new SecurityWarning(
                    "Info",
                    "Entropy",
                    $"Section '{section.Name}' has very low entropy ({entropy:F3} bits/byte), indicating heavy null-byte padding or sparse data."));
            }
        }
    }
}
