using System.Globalization;
using System.Text;

namespace KeelMatrix.SecurityDescriptors;

/// <summary>A decoded numeric Windows security identifier.</summary>
public sealed class SidRecord
{
    internal SidRecord(ulong identifierAuthority, uint[] subAuthorities)
    {
        IdentifierAuthority = identifierAuthority;
        SubAuthorities = Array.AsReadOnly(subAuthorities);
    }

    /// <summary>Gets the SID revision, currently 1.</summary>
    public byte Revision => 1;

    /// <summary>Gets the numeric 48-bit identifier authority.</summary>
    public ulong IdentifierAuthority { get; }

    /// <summary>Gets the subauthorities in their original order.</summary>
    public IReadOnlyList<uint> SubAuthorities { get; }

    /// <summary>Formats the SID in invariant decimal form, for example S-1-5-18.</summary>
    public override string ToString()
    {
        var text = new StringBuilder("S-1-").Append(IdentifierAuthority.ToString(CultureInfo.InvariantCulture));
        foreach (var subAuthority in SubAuthorities)
            text.Append('-').Append(subAuthority.ToString(CultureInfo.InvariantCulture));
        return text.ToString();
    }
}
