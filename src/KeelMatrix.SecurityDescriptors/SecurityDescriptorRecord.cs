namespace KeelMatrix.SecurityDescriptors;

/// <summary>A decoded self-relative Windows security descriptor.</summary>
public sealed class SecurityDescriptorRecord
{
    internal SecurityDescriptorRecord(ushort rawControl, byte sbz1, SidRecord? owner, SidRecord? group,
        AclRecord dacl, AclRecord sacl)
    {
        RawControl = rawControl;
        Sbz1 = sbz1;
        Owner = owner;
        Group = group;
        Dacl = dacl;
        Sacl = sacl;
    }

    /// <summary>Gets the descriptor revision, currently 1.</summary>
    public byte Revision => 1;

    /// <summary>Gets all sixteen descriptor control bits.</summary>
    public ushort RawControl { get; }

    /// <summary>Gets the raw second byte of the descriptor header.</summary>
    public byte Sbz1 { get; }

    /// <summary>Gets the resource-manager control byte when the valid control bit is set.</summary>
    public byte? ResourceManagerControl => (RawControl & DescriptorDecoder.ResourceManagerControlValid) != 0 ? Sbz1 : null;

    /// <summary>Gets the owner SID when the descriptor supplies an owner offset.</summary>
    public SidRecord? Owner { get; }

    /// <summary>Gets the group SID when the descriptor supplies a group offset.</summary>
    public SidRecord? Group { get; }

    /// <summary>Gets the discretionary ACL record, including its presence state.</summary>
    public AclRecord Dacl { get; }

    /// <summary>Gets the system ACL record, including its presence state.</summary>
    public AclRecord Sacl { get; }
}
