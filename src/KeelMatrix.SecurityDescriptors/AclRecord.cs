namespace KeelMatrix.SecurityDescriptors;

/// <summary>The presence state encoded by a control bit and its ACL offset.</summary>
public enum AclPresence
{
    /// <summary>The descriptor does not mark the ACL as present.</summary>
    Absent = 0,
    /// <summary>The ACL is marked present with a zero offset.</summary>
    Null = 1,
    /// <summary>The descriptor contains an ACL at a nonzero offset, possibly with zero entries.</summary>
    Present = 2,
}

/// <summary>An ACL's presence, header metadata and ordered entries.</summary>
public sealed class AclRecord
{
    internal AclRecord(AclPresence presence, byte? revision = null, ushort? declaredSize = null, AceRecord[]? entries = null)
    {
        Presence = presence;
        Revision = revision;
        DeclaredSize = declaredSize;
        Entries = Array.AsReadOnly(entries ?? Array.Empty<AceRecord>());
    }

    /// <summary>Gets the presence encoded in the descriptor.</summary>
    public AclPresence Presence { get; }

    /// <summary>Gets the ACL revision when an ACL is supplied.</summary>
    public byte? Revision { get; }

    /// <summary>Gets the declared ACL size in bytes, including any unused tail, when an ACL is supplied.</summary>
    public ushort? DeclaredSize { get; }

    /// <summary>Gets the entries in their original order.</summary>
    public IReadOnlyList<AceRecord> Entries { get; }
}
