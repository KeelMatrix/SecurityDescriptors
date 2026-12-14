namespace KeelMatrix.SecurityDescriptors;

/// <summary>Immutable admission limits for descriptor reads.</summary>
public sealed class SecurityDescriptorReadOptions
{
    internal const int DescriptorByteLimit = 1_048_576;
    internal const int AceCountLimit = 4_096;

    /// <summary>Sets the maximum supplied slice length and total ACL entry count.</summary>
    /// <param name="maximumDescriptorBytes">A byte limit from 20 through 1,048,576.</param>
    /// <param name="maximumAceCount">A combined DACL and SACL entry limit from 0 through 4,096.</param>
    /// <exception cref="ArgumentOutOfRangeException">A limit is outside its allowed range.</exception>
    public SecurityDescriptorReadOptions(int maximumDescriptorBytes = DescriptorByteLimit, int maximumAceCount = AceCountLimit)
    {
        if (maximumDescriptorBytes is < DescriptorDecoder.HeaderSize or > DescriptorByteLimit)
            throw new ArgumentOutOfRangeException(nameof(maximumDescriptorBytes));
        if (maximumAceCount is < 0 or > AceCountLimit)
            throw new ArgumentOutOfRangeException(nameof(maximumAceCount));

        MaximumDescriptorBytes = maximumDescriptorBytes;
        MaximumAceCount = maximumAceCount;
    }

    /// <summary>Gets the maximum number of bytes supplied in one read.</summary>
    public int MaximumDescriptorBytes { get; }

    /// <summary>Gets the maximum number of entries traversed across both ACLs.</summary>
    public int MaximumAceCount { get; }
}
