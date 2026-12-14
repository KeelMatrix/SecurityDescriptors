using System.Buffers.Binary;

namespace KeelMatrix.SecurityDescriptors.Tests;

internal static class DescriptorFixtures
{
    internal const uint Mask = 0x00120089;
    internal static readonly Guid ObjectId = new("00112233-4455-6677-8899-aabbccddeeff");
    internal static readonly Guid InheritedId = new("fedcba98-7654-3210-89ab-cdef01234567");

    internal static byte[] Sid(ulong authority, params uint[] subAuthorities)
    {
        var bytes = new byte[8 + 4 * subAuthorities.Length];
        bytes[0] = 1;
        bytes[1] = (byte)subAuthorities.Length;
        for (int index = 7; index >= 2; index--)
        {
            bytes[index] = (byte)authority;
            authority >>= 8;
        }
        for (int index = 0; index < subAuthorities.Length; index++)
            Write32(bytes, 8 + 4 * index, subAuthorities[index]);
        return bytes;
    }

    internal static byte[] TypedAce(byte type, uint objectFlags = 0, byte[]? tail = null, byte flags = 0x41)
    {
        var body = new List<byte>();
        byte[] value = new byte[4];
        Write32(value, 0, Mask);
        body.AddRange(value);
        if (type is 5 or 6 or 7)
        {
            Write32(value, 0, objectFlags);
            body.AddRange(value);
            if ((objectFlags & 1) != 0)
                body.AddRange(ObjectId.ToByteArray());
            if ((objectFlags & 2) != 0)
                body.AddRange(InheritedId.ToByteArray());
        }
        body.AddRange(Sid(5, 18));
        body.AddRange(tail ?? []);
        return Ace(type, flags, body.ToArray());
    }

    internal static byte[] Ace(byte type, byte flags, byte[] body)
    {
        byte[] bytes = [type, flags, 0, 0, .. body];
        Write16(bytes, 2, bytes.Length);
        return bytes;
    }

    internal static byte[] Acl(byte revision, byte[][] entries, byte[]? tail = null)
    {
        var bytes = new List<byte> { revision, 0, 0, 0, 0, 0, 0, 0 };
        foreach (byte[] entry in entries)
            bytes.AddRange(entry);
        bytes.AddRange(tail ?? []);
        byte[] acl = bytes.ToArray();
        Write16(acl, 2, acl.Length);
        Write16(acl, 4, entries.Length);
        return acl;
    }

    internal static byte[] Descriptor(ushort control, byte sbz1 = 0, params (int OffsetField, byte[] Data)[] components)
    {
        var bytes = new byte[20 + components.Sum(component => component.Data.Length)];
        bytes[0] = 1;
        bytes[1] = sbz1;
        Write16(bytes, 2, control);
        int offset = 20;
        foreach (var (field, data) in components)
        {
            Write32(bytes, field, (uint)offset);
            data.CopyTo(bytes, offset);
            offset += data.Length;
        }
        return bytes;
    }

    internal static byte[][] ResearchCases() =>
    [
        Descriptor(0x8004, 0, (16, Acl(2, [TypedAce(0, flags: 0)])), (4, Sid(5, 18)), (8, Sid(5, 19))),
        Descriptor(0x8005, 0, (16, Acl(2, [TypedAce(0, flags: 0)])), (4, Sid(5, 18)), (8, Sid(5, 19))),
        Descriptor(0x8010, 0, (12, Acl(4, [TypedAce(7, 1, flags: 0x40)])), (4, Sid(5, 18)), (8, Sid(5, 19))),
        Descriptor(0x8004, 0, (4, Sid(5, 18)), (16, Acl(2, [TypedAce(0, flags: 0)])), (8, Sid(5, 19))),
    ];

    internal static void Write16(byte[] bytes, int offset, int value) =>
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(offset), checked((ushort)value));

    internal static void Write32(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), value);
}
