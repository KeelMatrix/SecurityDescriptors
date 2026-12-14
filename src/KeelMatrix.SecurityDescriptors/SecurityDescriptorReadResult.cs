namespace KeelMatrix.SecurityDescriptors;

/// <summary>The outcome of reading one descriptor.</summary>
public sealed class SecurityDescriptorReadResult
{
    private readonly SecurityDescriptorRecord? value;

    internal SecurityDescriptorReadResult(SecurityDescriptorRecord value) => this.value = value;
    internal SecurityDescriptorReadResult(SecurityDescriptorReadError error) => Error = error;

    /// <summary>Gets whether a complete descriptor was decoded.</summary>
    public bool IsSuccess => value is not null;

    /// <summary>Gets the complete decoded descriptor.</summary>
    /// <exception cref="InvalidOperationException">The read failed.</exception>
    public SecurityDescriptorRecord Value => value ?? throw new InvalidOperationException("The security descriptor could not be read.");

    /// <summary>Gets the data error, or null after a successful read.</summary>
    public SecurityDescriptorReadError? Error { get; }
}

/// <summary>A data error with a location relative to the supplied slice.</summary>
public sealed class SecurityDescriptorReadError
{
    internal SecurityDescriptorReadError(SecurityDescriptorReadErrorCode code, int byteOffset, int? aceIndex = null)
    {
        Code = code;
        ByteOffset = byteOffset;
        AceIndex = aceIndex;
    }

    /// <summary>Gets the stable error code.</summary>
    public SecurityDescriptorReadErrorCode Code { get; }

    /// <summary>Gets the byte offset of the offending field or start of the incomplete structure.</summary>
    public int ByteOffset { get; }

    /// <summary>Gets the zero-based entry index within the affected ACL when the error concerns an entry.</summary>
    public int? AceIndex { get; }
}

/// <summary>Reasons a supplied descriptor could not be decoded.</summary>
public enum SecurityDescriptorReadErrorCode
{
    /// <summary>The supplied slice exceeds the byte limit.</summary>
    TooLarge = 1,
    /// <summary>The fixed descriptor header is incomplete.</summary>
    HeaderTruncated = 2,
    /// <summary>The descriptor revision is unsupported.</summary>
    UnsupportedRevision = 3,
    /// <summary>The self-relative control bit is clear.</summary>
    NotSelfRelative = 4,
    /// <summary>An ACL offset is nonzero when its present bit is clear.</summary>
    InvalidControlOffset = 5,
    /// <summary>A component offset is outside the permitted slice region.</summary>
    ComponentOffsetOutOfRange = 6,
    /// <summary>The ACL revision is unsupported.</summary>
    UnsupportedAclRevision = 7,
    /// <summary>The header or declared size of the ACL is invalid.</summary>
    InvalidAclSize = 8,
    /// <summary>The declared total exceeds the entry limit.</summary>
    AceLimitExceeded = 9,
    /// <summary>An entry declares a size smaller than its header.</summary>
    InvalidAceSize = 10,
    /// <summary>An entry or required field extends beyond its allowed range.</summary>
    TruncatedAce = 11,
    /// <summary>A SID header or subauthority list is incomplete.</summary>
    TruncatedSid = 12,
    /// <summary>The SID revision is unsupported.</summary>
    UnsupportedSidRevision = 13,
    /// <summary>The SID declares more than 15 subauthorities.</summary>
    SidLimitExceeded = 14,
    /// <summary>A recognized object-specific entry appears in a revision-2 ACL, or a decoded object field is incomplete.</summary>
    InvalidObjectAce = 15,
}
