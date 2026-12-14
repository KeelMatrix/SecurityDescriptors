using static KeelMatrix.SecurityDescriptors.SecurityDescriptorReadErrorCode;

namespace KeelMatrix.SecurityDescriptors;

internal sealed class DescriptorDecoder(byte[] input, int origin, int length, int maximumAceCount)
{
    internal const int HeaderSize = 20;
    internal const int AceHeaderSize = 4;
    internal const ushort ResourceManagerControlValid = 0x4000;

    private const int AclHeaderSize = 8;
    private const int SidHeaderSize = 8;
    private const int GuidSize = 16;
    private const ushort SelfRelative = 0x8000;
    private const ushort DaclPresent = 0x0004;
    private const ushort SaclPresent = 0x0010;
    private const int OwnerField = 4;
    private const int GroupField = 8;
    private const int SaclField = 12;
    private const int DaclField = 16;

    private int remainingAces = maximumAceCount;

    internal SecurityDescriptorReadError? Error { get; private set; }

    internal SecurityDescriptorRecord? Read()
    {
        if (length < HeaderSize)
            return Fail<SecurityDescriptorRecord>(HeaderTruncated, 0);
        if (ByteAt(0) != 1)
            return Fail<SecurityDescriptorRecord>(UnsupportedRevision, 0);
        ushort control = ReadUInt16(2);
        if ((control & SelfRelative) == 0)
            return Fail<SecurityDescriptorRecord>(NotSelfRelative, 2);

        bool saclPresent = (control & SaclPresent) != 0;
        bool daclPresent = (control & DaclPresent) != 0;
        if (!saclPresent && ReadUInt32(SaclField) != 0)
            return Fail<SecurityDescriptorRecord>(InvalidControlOffset, SaclField);
        if (!daclPresent && ReadUInt32(DaclField) != 0)
            return Fail<SecurityDescriptorRecord>(InvalidControlOffset, DaclField);

        var owner = ReadOptionalSid(OwnerField);
        if (Error is not null)
            return null;
        var group = ReadOptionalSid(GroupField);
        if (Error is not null)
            return null;

        var sacl = ReadAcl(SaclField, saclPresent);
        if (sacl is null)
            return null;
        var dacl = ReadAcl(DaclField, daclPresent);
        if (dacl is null)
            return null;

        return new SecurityDescriptorRecord(control, ByteAt(1), owner, group, dacl, sacl);
    }

    private SidRecord? ReadOptionalSid(int field)
    {
        uint offset = ReadUInt32(field);
        if (offset == 0)
            return null;
        if (!IsComponentOffset(offset))
            return Fail<SidRecord>(ComponentOffsetOutOfRange, field);

        return ReadSid((int)offset, length);
    }

    private AclRecord? ReadAcl(int field, bool present)
    {
        if (!present)
            return new AclRecord(AclPresence.Absent);

        uint relative = ReadUInt32(field);
        if (relative == 0)
            return new AclRecord(AclPresence.Null);
        if (!IsComponentOffset(relative))
            return Fail<AclRecord>(ComponentOffsetOutOfRange, field);

        int offset = (int)relative;
        if (!Fits(offset, AclHeaderSize, length))
            return Fail<AclRecord>(InvalidAclSize, offset);
        byte revision = ByteAt(offset);
        if (revision is not (2 or 4))
            return Fail<AclRecord>(UnsupportedAclRevision, offset);

        ushort size = ReadUInt16(offset + 2);
        if (size < AclHeaderSize || !Fits(offset, size, length))
            return Fail<AclRecord>(InvalidAclSize, offset + 2);

        ushort count = ReadUInt16(offset + 4);
        if (count > remainingAces)
            return Fail<AclRecord>(AceLimitExceeded, offset + 4);
        remainingAces -= count;

        int cursor = offset + AclHeaderSize;
        int end = offset + size;
        var entries = count == 0 ? Array.Empty<AceRecord>() : new AceRecord[count];
        for (int index = 0; index < entries.Length; index++)
        {
            var entry = ReadAce(cursor, end, revision, index);
            if (entry is null)
                return null;
            entries[index] = entry;
            cursor += entry.Size;
        }

        return new AclRecord(AclPresence.Present, revision, size, entries);
    }

    private AceRecord? ReadAce(int offset, int aclEnd, byte aclRevision, int index)
    {
        if (!Fits(offset, AceHeaderSize, aclEnd))
            return Fail<AceRecord>(TruncatedAce, offset, index);

        byte type = ByteAt(offset);
        byte flags = ByteAt(offset + 1);
        ushort size = ReadUInt16(offset + 2);
        if (size < AceHeaderSize)
            return Fail<AceRecord>(InvalidAceSize, offset + 2, index);
        if (!Fits(offset, size, aclEnd))
            return Fail<AceRecord>(TruncatedAce, offset, index);

        bool decodedObjectAce = type is 0x05 or 0x06 or 0x07;
        bool callbackObjectAce = type is 0x0B or 0x0C or 0x0F;
        if (aclRevision != 4 && (decodedObjectAce || callbackObjectAce))
            return Fail<AceRecord>(InvalidObjectAce, offset, index);

        int bodyStart = offset + AceHeaderSize;
        int end = offset + size;
        if (!decodedObjectAce && type is not (0 or 1 or 2))
            return new AceRecord(type, flags, CopyBytes(bodyStart, end));

        int sidStart = bodyStart + sizeof(uint);
        uint? objectFlags = null;
        Guid? objectType = null;
        Guid? inheritedObjectType = null;
        if (decodedObjectAce)
        {
            if (!Fits(bodyStart, sizeof(uint), end))
                return Fail<AceRecord>(InvalidObjectAce, bodyStart, index);
            if (!Fits(sidStart, sizeof(uint), end))
                return Fail<AceRecord>(InvalidObjectAce, sidStart, index);

            objectFlags = ReadUInt32(sidStart);
            if ((objectFlags.Value & ~3u) != 0)
                return new AceRecord(type, flags, CopyBytes(bodyStart, end));

            sidStart += sizeof(uint);
            if ((objectFlags.Value & 1u) != 0)
            {
                if (!Fits(sidStart, GuidSize, end))
                    return Fail<AceRecord>(InvalidObjectAce, sidStart, index);
                objectType = ReadGuid(sidStart);
                sidStart += GuidSize;
            }
            if ((objectFlags.Value & 2u) != 0)
            {
                if (!Fits(sidStart, GuidSize, end))
                    return Fail<AceRecord>(InvalidObjectAce, sidStart, index);
                inheritedObjectType = ReadGuid(sidStart);
                sidStart += GuidSize;
            }
        }
        else if (!Fits(bodyStart, sizeof(uint), end))
        {
            return Fail<AceRecord>(TruncatedAce, bodyStart, index);
        }

        var trustee = ReadSid(sidStart, end, index);
        if (trustee is null)
            return null;

        return new AceRecord(type, flags, CopyBytes(bodyStart, end), ReadUInt32(bodyStart), trustee,
            objectFlags, objectType, inheritedObjectType);
    }

    private SidRecord? ReadSid(int offset, int end, int? aceIndex = null)
    {
        if (!Fits(offset, SidHeaderSize, end))
            return Fail<SidRecord>(TruncatedSid, offset, aceIndex);
        if (ByteAt(offset) != 1)
            return Fail<SidRecord>(UnsupportedSidRevision, offset, aceIndex);
        byte count = ByteAt(offset + 1);
        if (count > 15)
            return Fail<SidRecord>(SidLimitExceeded, offset + 1, aceIndex);

        int subAuthorityStart = offset + SidHeaderSize;
        if (!Fits(subAuthorityStart, count * sizeof(uint), end))
            return Fail<SidRecord>(TruncatedSid, offset, aceIndex);

        ulong authority = 0;
        for (int index = 2; index < SidHeaderSize; index++)
            authority = (authority << 8) | ByteAt(offset + index);

        var subAuthorities = count == 0 ? Array.Empty<uint>() : new uint[count];
        for (int index = 0; index < subAuthorities.Length; index++)
            subAuthorities[index] = ReadUInt32(subAuthorityStart + index * sizeof(uint));

        return new SidRecord(authority, subAuthorities);
    }

    private bool IsComponentOffset(uint offset) => offset >= HeaderSize && offset < (uint)length;

    // Offsets are nonnegative. Subtract from the enclosing end before adding an untrusted size.
    private static bool Fits(int offset, int size, int end) => offset <= end - size;

    private byte ByteAt(int offset) => input[origin + offset];

    private ushort ReadUInt16(int offset) => (ushort)(ByteAt(offset) | ByteAt(offset + 1) << 8);

    private uint ReadUInt32(int offset) => ReadUInt16(offset) | (uint)ReadUInt16(offset + 2) << 16;

    private Guid ReadGuid(int offset) => new(unchecked((int)ReadUInt32(offset)),
        unchecked((short)ReadUInt16(offset + 4)), unchecked((short)ReadUInt16(offset + 6)),
        ByteAt(offset + 8), ByteAt(offset + 9), ByteAt(offset + 10), ByteAt(offset + 11),
        ByteAt(offset + 12), ByteAt(offset + 13), ByteAt(offset + 14), ByteAt(offset + 15));

    private byte[] CopyBytes(int start, int end)
    {
        var bytes = new byte[end - start];
        Buffer.BlockCopy(input, origin + start, bytes, 0, bytes.Length);
        return bytes;
    }

    private T? Fail<T>(SecurityDescriptorReadErrorCode code, int offset, int? aceIndex = null) where T : class
    {
        Error = new SecurityDescriptorReadError(code, offset, aceIndex);
        return null;
    }
}
