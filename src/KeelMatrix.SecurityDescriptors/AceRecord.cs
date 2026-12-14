namespace KeelMatrix.SecurityDescriptors;

/// <summary>An access-control entry with its exact body and any decoded fields.</summary>
public sealed class AceRecord
{
    private readonly byte[] body;

    internal AceRecord(byte type, byte flags, byte[] body, uint? accessMask = null, SidRecord? trustee = null,
        uint? objectFlags = null, Guid? objectType = null, Guid? inheritedObjectType = null)
    {
        Type = type;
        Flags = flags;
        this.body = body;
        AccessMask = accessMask;
        Trustee = trustee;
        ObjectFlags = objectFlags;
        ObjectType = objectType;
        InheritedObjectType = inheritedObjectType;
    }

    /// <summary>Gets the raw ACE type.</summary>
    public byte Type { get; }

    /// <summary>Gets the raw ACE header flags.</summary>
    public byte Flags { get; }

    /// <summary>Gets the original ACE size in bytes, including its four-byte header.</summary>
    public ushort Size => (ushort)(DescriptorDecoder.AceHeaderSize + body.Length);

    /// <summary>Gets whether the entry is preserved as opaque bytes.</summary>
    /// <remarks>Recognized object-specific entries require ACL revision 4 even when their bodies are opaque.</remarks>
    public bool IsOpaque => Trustee is null;

    /// <summary>Gets the raw access mask when the entry's layout is decoded.</summary>
    public uint? AccessMask { get; }

    /// <summary>Gets the trustee SID when the entry's layout is decoded.</summary>
    public SidRecord? Trustee { get; }

    /// <summary>Gets the object flags for a decoded object entry.</summary>
    public uint? ObjectFlags { get; }

    /// <summary>Gets the object-type GUID when present in a decoded object entry.</summary>
    public Guid? ObjectType { get; }

    /// <summary>Gets the inherited-object-type GUID when present in a decoded object entry.</summary>
    public Guid? InheritedObjectType { get; }

    /// <summary>Returns a fresh copy of all bytes after the ACE header, including uninterpreted bytes.</summary>
    public byte[] CopyBody() => (byte[])body.Clone();
}
