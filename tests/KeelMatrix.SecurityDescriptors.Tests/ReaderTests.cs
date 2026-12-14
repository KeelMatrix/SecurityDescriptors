using System.Globalization;
using static KeelMatrix.SecurityDescriptors.SecurityDescriptorReadErrorCode;
using static KeelMatrix.SecurityDescriptors.Tests.DescriptorFixtures;

namespace KeelMatrix.SecurityDescriptors.Tests;

public sealed class ReaderTests
{
    [Theory]
    [InlineData(0, 0x8004, false)]
    [InlineData(1, 0x8005, false)]
    [InlineData(2, 0x8010, true)]
    [InlineData(3, 0x8004, false)]
    public void DecodesResearchCasesFromBothBufferAndSlice(int index, ushort control, bool audit)
    {
        byte[] bytes = ResearchCases()[index];
        byte[] padded = [0xff, 0xc1, 0x01, .. bytes, 0xff];
        foreach (var result in new[] { SecurityDescriptorReader.Read(bytes), SecurityDescriptorReader.Read(padded, 3, bytes.Length) })
        {
            Assert.True(result.IsSuccess);
            Assert.Null(result.Error);
            var value = result.Value;
            Assert.Equal(1, value.Revision);
            Assert.Equal(control, value.RawControl);
            Assert.Equal(0, value.Sbz1);
            Assert.Null(value.ResourceManagerControl);
            AssertSid(value.Owner, 5, 18);
            AssertSid(value.Group, 5, 19);
            var acl = audit ? value.Sacl : value.Dacl;
            Assert.Equal(AclPresence.Present, acl.Presence);
            Assert.Equal<byte?>(audit ? (byte)4 : (byte)2, acl.Revision);
            var entry = Assert.Single(acl.Entries);
            Assert.Equal(audit ? 7 : 0, entry.Type);
            Assert.Equal(audit ? 0x40 : 0, entry.Flags);
            Assert.Equal(Mask, entry.AccessMask);
            Assert.Equal(audit ? ObjectId : null, entry.ObjectType);
            Assert.Null(entry.InheritedObjectType);
            AssertSid(entry.Trustee, 5, 18);
        }
    }

    [Fact]
    public void PreservesControlAndAllComponentOrders()
    {
        (int, byte[])[] parts = [(4, Sid(5, 18)), (8, Sid(5, 19)), (12, Acl(4, [TypedAce(7)])), (16, Acl(2, [TypedAce(0)]))];
        foreach (var first in parts)
            foreach (var second in parts.Where(part => part.Item1 != first.Item1))
                foreach (var third in parts.Where(part => part.Item1 != first.Item1 && part.Item1 != second.Item1))
                {
                    var fourth = parts.Single(part => part.Item1 != first.Item1 && part.Item1 != second.Item1 && part.Item1 != third.Item1);
                    foreach (ushort control in new ushort[] { 0xffff, 0xbfff })
                        foreach (byte sbz1 in new byte[] { 0, 0x6a })
                        {
                            var result = SecurityDescriptorReader.Read(Descriptor(control, sbz1, first, second, third, fourth)).Value;
                            Assert.Equal(control, result.RawControl);
                            Assert.Equal(sbz1, result.Sbz1);
                            Assert.Equal(control == 0xffff ? sbz1 : null, result.ResourceManagerControl);
                            AssertSid(result.Owner, 5, 18);
                            AssertSid(result.Group, 5, 19);
                            Assert.Equal(0, Assert.Single(result.Dacl.Entries).Type);
                            Assert.Equal(7, Assert.Single(result.Sacl.Entries).Type);
                        }
                }
    }

    [Theory]
    [InlineData(12, 0x10)]
    [InlineData(16, 0x04)]
    public void DistinguishesAclStates(int field, ushort flag)
    {
        var absent = ReadAcl(field, Descriptor(0x8000));
        var nil = ReadAcl(field, Descriptor((ushort)(0x8000 | flag)));
        var empty = ReadAcl(field, Descriptor((ushort)(0x8000 | flag), 0, (field, Acl(2, [], [0x9f]))));
        var populated = ReadAcl(field, Descriptor((ushort)(0x8000 | flag), 0, (field, Acl(4, [TypedAce(0)]))));

        Assert.Equal(AclPresence.Absent, absent.Presence);
        Assert.Equal(AclPresence.Null, nil.Presence);
        foreach (var acl in new[] { absent, nil })
        {
            Assert.Null(acl.Revision);
            Assert.Null(acl.DeclaredSize);
            Assert.Empty(acl.Entries);
        }
        Assert.Equal(AclPresence.Present, empty.Presence);
        Assert.Equal<byte?>(2, empty.Revision);
        Assert.Equal<ushort?>(9, empty.DeclaredSize);
        Assert.Empty(empty.Entries);
        Assert.Equal(AclPresence.Present, populated.Presence);
        Assert.Equal<byte?>(4, populated.Revision);
        Assert.Single(populated.Entries);
    }

    [Theory]
    [InlineData(12, 0x8010)]
    [InlineData(16, 0x8004)]
    public void PreservesTypedAndOpaqueEntriesInOrder(int field, ushort control)
    {
        byte[] tail = [0xee, 0xf1, 0x4d];
        var aceBytes = new List<byte[]> { TypedAce(0, tail: tail), TypedAce(1), TypedAce(2) };
        foreach (byte type in new byte[] { 5, 6, 7 })
            for (uint objectFlags = 0; objectFlags < 4; objectFlags++)
                aceBytes.Add(TypedAce(type, objectFlags, tail));

        aceBytes.AddRange([Ace(9, 0x80, [0xff]), Ace(0xfe, 0xfd, []), TypedAce(7, 0x80000003, tail), aceBytes[0]]);
        var acl = ReadAcl(field, Descriptor(control, 0, (field, Acl(4, aceBytes.ToArray(), [0xff, 0x31]))));
        Assert.Equal(aceBytes.Count, acl.Entries.Count);
        for (int index = 0; index < aceBytes.Count; index++)
        {
            var entry = acl.Entries[index];
            byte[] bytes = aceBytes[index];
            Assert.Equal(bytes[0], entry.Type);
            Assert.Equal(bytes[1], entry.Flags);
            Assert.Equal(bytes.Length, entry.Size);
            Assert.Equal(bytes[4..], entry.CopyBody());
            if (index is >= 15 and <= 17)
            {
                Assert.True(entry.IsOpaque);
                Assert.Null(entry.AccessMask);
                Assert.Null(entry.Trustee);
                Assert.Null(entry.ObjectFlags);
                Assert.Null(entry.ObjectType);
                Assert.Null(entry.InheritedObjectType);
                continue;
            }
            Assert.False(entry.IsOpaque);
            Assert.Equal(Mask, entry.AccessMask);
            AssertSid(entry.Trustee, 5, 18);
            uint? expectedFlags = index is >= 3 and < 15 ? (uint)((index - 3) % 4) : null;
            Assert.Equal(expectedFlags, entry.ObjectFlags);
            Assert.Equal((expectedFlags.GetValueOrDefault() & 1) == 0 ? null : ObjectId, entry.ObjectType);
            Assert.Equal((expectedFlags.GetValueOrDefault() & 2) == 0 ? null : InheritedId, entry.InheritedObjectType);
        }
    }

    [Fact]
    public void ResultAndCollectionsOwnTheirData()
    {
        var values = Enumerable.Repeat(uint.MaxValue, 15).ToArray();
        byte[] bytes = Descriptor(0x8004, 0, (4, Sid(0xffffffffffff, values)), (16, Acl(2, [TypedAce(0), Ace(42, 0, [])])));
        var result = SecurityDescriptorReader.Read(bytes).Value;
        Array.Fill<byte>(bytes, 0xff);

        var owner = Assert.IsType<SidRecord>(result.Owner);
        Assert.Equal(0xfffffffffffful, owner.IdentifierAuthority);
        Assert.Equal(values, owner.SubAuthorities);
        Assert.True(Assert.IsAssignableFrom<IList<uint>>(owner.SubAuthorities).IsReadOnly);
        Assert.Throws<NotSupportedException>(() => Assert.IsAssignableFrom<IList<uint>>(owner.SubAuthorities)[0] = 0);
        Assert.True(Assert.IsAssignableFrom<IList<AceRecord>>(result.Dacl.Entries).IsReadOnly);
        var entry = result.Dacl.Entries[0];
        byte[] copy = entry.CopyBody();
        copy[0] = 0;
        Assert.Equal(TypedAce(0)[4..], entry.CopyBody());
        Assert.NotSame(result.Dacl.Entries[1].CopyBody(), result.Dacl.Entries[1].CopyBody());

        var prior = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("ar-SA");
            Assert.Equal("S-1-281474976710655" + string.Concat(Enumerable.Repeat("-4294967295", 15)), owner.ToString());
            Assert.Equal("S-1-5", SecurityDescriptorReader.Read(Descriptor(0x8000, 0, (4, Sid(5)))).Value.Owner!.ToString());
        }
        finally
        {
            CultureInfo.CurrentCulture = prior;
        }
    }

    [Fact]
    public void ReadsUnalignedOverlappingAndAliasedComponentsIndependently()
    {
        byte[] overlap = Descriptor(0x8014, 0, (4, Sid(5, 0x080002, 0)));
        Write32(overlap, 8, 20);
        Write32(overlap, 12, 28);
        Write32(overlap, 16, 28);
        var read = SecurityDescriptorReader.Read(overlap).Value;
        Assert.Equal("S-1-5-524290-0", read.Owner!.ToString());
        Assert.Equal(read.Owner.ToString(), read.Group!.ToString());
        Assert.Empty(read.Sacl.Entries);
        Assert.Empty(read.Dacl.Entries);

        byte[] unaligned = Descriptor(0x8004, 0, (16, Acl(2, [], [0])), (4, Sid(5, 18)));
        AssertSid(SecurityDescriptorReader.Read(unaligned).Value.Owner, 5, 18);
    }

    [Fact]
    public async Task ReadsConcurrently()
    {
        await Task.WhenAll(Enumerable.Range(0, 256).Select(index => Task.Run(() =>
        {
            byte[] input = Descriptor(0x8000, 0, (4, Sid(5, (uint)index)));
            AssertSid(SecurityDescriptorReader.Read(input).Value.Owner, 5, (uint)index);
        })));
    }

    internal static void ExpectError(byte[] bytes, SecurityDescriptorReadErrorCode code, int offset,
        int? aceIndex = null, SecurityDescriptorReadOptions? options = null)
    {
        byte[] padded = [0xcc, .. bytes, 0xdd];
        var result = SecurityDescriptorReader.Read(padded, 1, bytes.Length, options);
        Assert.False(result.IsSuccess);
        Assert.Throws<InvalidOperationException>(() => result.Value);
        Assert.NotNull(result.Error);
        Assert.Equal(code, result.Error.Code);
        Assert.Equal(offset, result.Error.ByteOffset);
        Assert.Equal(aceIndex, result.Error.AceIndex);
    }

    private static AclRecord ReadAcl(int field, byte[] bytes)
    {
        var read = SecurityDescriptorReader.Read(bytes).Value;
        return field == 12 ? read.Sacl : read.Dacl;
    }

    private static void AssertSid(SidRecord? sid, ulong authority, params uint[] subAuthorities)
    {
        Assert.NotNull(sid);
        Assert.Equal(1, sid.Revision);
        Assert.Equal(authority, sid.IdentifierAuthority);
        Assert.Equal(subAuthorities, sid.SubAuthorities);
    }
}
