using static KeelMatrix.SecurityDescriptors.SecurityDescriptorReadErrorCode;
using static KeelMatrix.SecurityDescriptors.Tests.DescriptorFixtures;
using static KeelMatrix.SecurityDescriptors.Tests.ReaderTests;

namespace KeelMatrix.SecurityDescriptors.Tests;

public sealed class BoundsTests
{
    [Fact]
    public void ValidatesArgumentsAndCapsBeforeContent()
    {
        byte[] empty = [];
        Assert.Throws<ArgumentNullException>("input", () => SecurityDescriptorReader.Read(null!));
        Assert.Throws<ArgumentNullException>("input", () => SecurityDescriptorReader.Read(null!, -1, -1));
        Assert.Throws<ArgumentOutOfRangeException>("offset", () => SecurityDescriptorReader.Read(empty, -1, 1));
        Assert.Throws<ArgumentOutOfRangeException>("offset", () => SecurityDescriptorReader.Read(empty, int.MaxValue, -1));
        Assert.Throws<ArgumentOutOfRangeException>("count", () => SecurityDescriptorReader.Read(empty, 0, -1));
        Assert.Throws<ArgumentOutOfRangeException>("count", () => SecurityDescriptorReader.Read(empty, 0, int.MaxValue));
        Assert.Throws<ArgumentOutOfRangeException>("maximumDescriptorBytes", () => new SecurityDescriptorReadOptions(19));
        Assert.Throws<ArgumentOutOfRangeException>("maximumDescriptorBytes", () => new SecurityDescriptorReadOptions(1_048_577));
        Assert.Throws<ArgumentOutOfRangeException>("maximumAceCount", () => new SecurityDescriptorReadOptions(maximumAceCount: -1));
        Assert.Throws<ArgumentOutOfRangeException>("maximumAceCount", () => new SecurityDescriptorReadOptions(maximumAceCount: 4_097));
        Assert.Equal(HeaderTruncated, SecurityDescriptorReader.Read([0xff], 1, 0).Error!.Code);

        byte[] atLimit = new byte[1_048_576];
        Descriptor(0x8000).CopyTo(atLimit, 0);
        Assert.True(SecurityDescriptorReader.Read(atLimit).IsSuccess);
        byte[] tooLarge = new byte[1_048_577];
        Assert.Equal(TooLarge, SecurityDescriptorReader.Read(tooLarge).Error!.Code);
        Assert.True(SecurityDescriptorReader.Read(atLimit, 0, 20, new SecurityDescriptorReadOptions(20, 0)).IsSuccess);
        ExpectError(atLimit[..21], TooLarge, 0, options: new SecurityDescriptorReadOptions(20));
    }

    [Fact]
    public void CountsBothAclsAndEachTraversalOfAnAlias()
    {
        byte[] opaque = Ace(0xff, 0, []);
        byte[] AtCount(int count) => Acl(2, Enumerable.Repeat(opaque, count).ToArray());

        byte[] exact = Descriptor(0x8014, 0, (12, AtCount(2048)), (16, AtCount(2048)));
        Assert.Equal(2048, SecurityDescriptorReader.Read(exact).Value.Dacl.Entries.Count);
        byte[] extra = Descriptor(0x8014, 0, (12, AtCount(2048)), (16, AtCount(2049)));
        ExpectError(extra, AceLimitExceeded, 20 + AtCount(2048).Length + 4);
        Assert.True(SecurityDescriptorReader.Read(Descriptor(0x8004, 0, (16, AtCount(0))), new SecurityDescriptorReadOptions(28, 0)).IsSuccess);
        ExpectError(Descriptor(0x8004, 0, (16, AtCount(1))), AceLimitExceeded, 24, options: new SecurityDescriptorReadOptions(maximumAceCount: 0));

        byte[] alias = Descriptor(0x8014, 0, (12, AtCount(2048)));
        Write32(alias, 16, 20);
        var read = SecurityDescriptorReader.Read(alias).Value;
        Assert.Equal(2048, read.Sacl.Entries.Count);
        Assert.Equal(2048, read.Dacl.Entries.Count);
        Assert.NotSame(read.Sacl, read.Dacl);
        ExpectError(alias, AceLimitExceeded, 24, options: new SecurityDescriptorReadOptions(maximumAceCount: 4095));
    }

    [Fact]
    public void RejectsEveryTruncationOfTheCompactFixtures()
    {
        foreach (byte[] full in ResearchCases())
            for (int count = 0; count < full.Length; count++)
            {
                // The last complete required structure is the group SID in all four fixtures.
                int group = full[8];
                int owner = full[4];
                if (count < 20)
                    ExpectError(full[..count], HeaderTruncated, 0);
                else if (count <= owner)
                    ExpectError(full[..count], ComponentOffsetOutOfRange, 4);
                else if (count < owner + 12)
                    ExpectError(full[..count], TruncatedSid, owner);
                else if (count <= group)
                    ExpectError(full[..count], ComponentOffsetOutOfRange, 8);
                else
                    ExpectError(full[..count], TruncatedSid, group);
            }
    }

    [Theory]
    [InlineData(12, 0x8010)]
    [InlineData(16, 0x8004)]
    public void EveryTruncationOfTheFinalAclStaysWithinTheSlice(int field, ushort control)
    {
        byte[] bytes = Descriptor(control, 0, (4, Sid(5, 18)), (8, Sid(5, 19)), (field, Acl(4, [TypedAce(7, 3)])));
        const int aclStart = 44;
        ExpectError(bytes[..aclStart], ComponentOffsetOutOfRange, field);
        for (int length = aclStart + 1; length < bytes.Length; length++)
        {
            int errorOffset = length < aclStart + 8 ? aclStart : aclStart + 2;
            ExpectError(bytes[..length], InvalidAclSize, errorOffset);
        }
    }

    [Fact]
    public void SelectsErrorsInTheDocumentedOrder()
    {
        byte[] bytes = Descriptor(0x0000, 0, (4, Sid(5, 18)), (8, Sid(5, 19)), (12, Acl(2, [TypedAce(0)])), (16, Acl(2, [TypedAce(1)])));
        bytes[0] = 2;
        bytes[20] = 2;
        bytes[32] = 2;
        bytes[44] = 3;
        bytes[72] = 3;
        ExpectError(bytes, UnsupportedRevision, 0);
        bytes[0] = 1;
        ExpectError(bytes, NotSelfRelative, 2);
        Write16(bytes, 2, 0x8000);
        ExpectError(bytes, InvalidControlOffset, 12);
        Write16(bytes, 2, 0x8010);
        ExpectError(bytes, InvalidControlOffset, 16);
        Write16(bytes, 2, 0x8014);
        ExpectError(bytes, UnsupportedSidRevision, 20);
        bytes[20] = 1;
        ExpectError(bytes, UnsupportedSidRevision, 32);
        bytes[32] = 1;
        ExpectError(bytes, UnsupportedAclRevision, 44);
        bytes[44] = 2;
        ExpectError(bytes, UnsupportedAclRevision, 72);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(12)]
    [InlineData(16)]
    public void RejectsOutOfRangeOffsetsBeforeNarrowing(int field)
    {
        byte[] bytes = Descriptor(0x8014, 0, (field, Sid(5, 18)));
        foreach (uint offset in new uint[] { 1, 19, 32, 33, 0x80000000, 0xffffffff })
        {
            Write32(bytes, field, offset);
            ExpectError(bytes, ComponentOffsetOutOfRange, field);
        }
    }

    [Theory]
    [InlineData(12, 0x8010)]
    [InlineData(16, 0x8004)]
    public void RejectsInconsistentAclAndAceLengths(int field, ushort control)
    {
        byte[] Valid(byte[]? after = null) => Descriptor(control, 0, (field, Acl(2, [TypedAce(0), TypedAce(1)])), (4, after ?? Sid(5, 18)));
        byte[] bytes = Valid();
        for (int count = 21; count < 28; count++)
            ExpectError(Descriptor(control, 0, (field, new byte[count - 20])), InvalidAclSize, 20);

        foreach (int size in new[] { 0, 7, ushort.MaxValue })
        {
            bytes = Valid();
            Write16(bytes, 22, size);
            ExpectError(bytes, InvalidAclSize, 22);
        }
        bytes = Valid();
        Write16(bytes, 22, 8);
        ExpectError(bytes, TruncatedAce, 28, 0);
        bytes = Valid();
        Write16(bytes, 24, 3);
        ExpectError(bytes, TruncatedAce, 68, 2);

        for (int size = 0; size < 4; size++)
        {
            bytes = Valid();
            Write16(bytes, 50, size);
            ExpectError(bytes, InvalidAceSize, 50, 1);
        }
        bytes = Valid();
        Write16(bytes, 50, 21);
        ExpectError(bytes, TruncatedAce, 48, 1);
        bytes = Valid();
        Write16(bytes, 50, 7);
        ExpectError(bytes, TruncatedAce, 52, 1);
        bytes = Valid();
        Write16(bytes, 50, 19);
        ExpectError(bytes, TruncatedSid, 56, 1);
        bytes = Valid();
        bytes[57] = 16;
        ExpectError(bytes, SidLimitExceeded, 57, 1);
        bytes[56] = 2;
        ExpectError(bytes, UnsupportedSidRevision, 56, 1);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public void BoundsEveryDecodedObjectField(byte type)
    {
        byte[] Body(byte[] entry) => Descriptor(0x8010, 0, (12, Acl(4, [entry])));
        foreach (int bodySize in Enumerable.Range(0, 8))
        {
            byte[] body = TypedAce(type, 3).Skip(4).Take(bodySize).ToArray();
            ExpectError(Body(Ace(type, 0, body)), InvalidObjectAce, bodySize < 4 ? 32 : 36, 0);
        }
        foreach (uint flags in new uint[] { 1, 2, 3 })
        {
            byte[] body = TypedAce(type, flags)[4..];
            ExpectError(Body(Ace(type, 0, body[..23])), InvalidObjectAce, 40, 0);
            if (flags == 3)
                ExpectError(Body(Ace(type, 0, body[..39])), InvalidObjectAce, 56, 0);
        }
    }

    [Theory]
    [InlineData(0x00, false, false)]
    [InlineData(0x05, true, false)]
    [InlineData(0x06, true, false)]
    [InlineData(0x07, true, false)]
    [InlineData(0x08, false, true)] // Reserved system-alarm object type
    [InlineData(0x09, false, true)]
    [InlineData(0x0A, false, true)]
    [InlineData(0x0B, true, true)]
    [InlineData(0x0C, true, true)]
    [InlineData(0x0D, false, true)]
    [InlineData(0x0F, true, true)]
    [InlineData(0x10, false, true)] // Reserved system-alarm callback object type
    [InlineData(0x11, false, true)] // Mandatory label
    [InlineData(0xFE, false, true)] // Unassigned type
    public void ChecksObjectRevisionBeforeDecodingOrPreservingTheBody(byte type, bool requiresRevision4, bool opaque)
    {
        byte[] entry = opaque ? Ace(type, 0x41, [0xA5, 0x5A, 0x00, 0xFF]) : TypedAce(type, 3);
        AssertRevisionAcrossAcls(entry, requiresRevision4, opaque);
    }

    [Theory]
    [InlineData(0x05)]
    [InlineData(0x06)]
    [InlineData(0x07)]
    public void UnknownObjectFlagsPreserveTheBodyButStillRequireRevision4(byte type)
    {
        AssertRevisionAcrossAcls(TypedAce(type, 0x80000001u), requiresRevision4: true, opaque: true);
    }

    private static void AssertRevisionAcrossAcls(byte[] entry, bool requiresRevision4, bool opaque)
    {
        byte[] precedingEntry = TypedAce(0);
        int entryOffset = 28 + precedingEntry.Length;
        foreach (bool systemAcl in new[] { true, false })
        {
            foreach (byte revision in new byte[] { 2, 4 })
            {
                var acl = Acl(revision, [precedingEntry, entry]);
                var result = ReadAclFromSlice(systemAcl, acl);
                if (requiresRevision4 && revision == 2)
                {
                    AssertReadError(result, InvalidObjectAce, entryOffset, 1);
                    continue;
                }

                Assert.True(result.IsSuccess);
                Assert.Null(result.Error);
                var parsedAcl = systemAcl ? result.Value.Sacl : result.Value.Dacl;
                Assert.Equal(revision, parsedAcl.Revision);
                Assert.Equal(2, parsedAcl.Entries.Count);
                var parsed = parsedAcl.Entries[1];
                Assert.Equal(entry[0], parsed.Type);
                Assert.Equal(entry[1], parsed.Flags);
                Assert.Equal(entry.Length, parsed.Size);
                Assert.Equal(entry[4..], parsed.CopyBody());
                Assert.Equal(opaque, parsed.IsOpaque);
                if (opaque)
                {
                    Assert.Null(parsed.AccessMask);
                    Assert.Null(parsed.Trustee);
                    Assert.Null(parsed.ObjectFlags);
                    Assert.Null(parsed.ObjectType);
                    Assert.Null(parsed.InheritedObjectType);
                }
            }
        }
    }

    [Theory]
    [InlineData(0x05)]
    [InlineData(0x06)]
    [InlineData(0x07)]
    [InlineData(0x0B)]
    [InlineData(0x0C)]
    [InlineData(0x0F)]
    public void ChecksCommonAceFramingBeforeObjectRevision(byte type)
    {
        byte[] precedingEntry = TypedAce(0);
        int entryOffset = 28 + precedingEntry.Length;
        foreach (bool systemAcl in new[] { true, false })
        {
            byte[] entry = Ace(type, 0, []);
            byte[] incompleteHeader = Acl(2, [precedingEntry, entry[..3]]);
            AssertReadError(ReadAclFromSlice(systemAcl, incompleteHeader), TruncatedAce, entryOffset, 1);

            Write16(entry, 2, 3);
            AssertReadError(ReadAclFromSlice(systemAcl, Acl(2, [precedingEntry, entry])), InvalidAceSize, entryOffset + 2, 1);

            Write16(entry, 2, 5);
            AssertReadError(ReadAclFromSlice(systemAcl, Acl(2, [precedingEntry, entry])), TruncatedAce, entryOffset, 1);

            Write16(entry, 2, 4);
            AssertReadError(ReadAclFromSlice(systemAcl, Acl(2, [precedingEntry, entry])), InvalidObjectAce, entryOffset, 1);
        }
    }

    private static SecurityDescriptorReadResult ReadAclFromSlice(bool systemAcl, byte[] acl)
    {
        byte[] descriptor = systemAcl ? Descriptor(0x8010, 0, (12, acl)) : Descriptor(0x8004, 0, (16, acl));
        byte[] padded = [0xFF, 0xFF, 0xFF, .. descriptor, 0xFF];
        return SecurityDescriptorReader.Read(padded, 3, descriptor.Length);
    }

    private static void AssertReadError(SecurityDescriptorReadResult result, SecurityDescriptorReadErrorCode code,
        int offset, int aceIndex)
    {
        Assert.False(result.IsSuccess);
        var error = Assert.IsType<SecurityDescriptorReadError>(result.Error);
        Assert.Equal((code, offset, (int?)aceIndex), (error.Code, error.ByteOffset, error.AceIndex));
        Assert.Throws<InvalidOperationException>(() => result.Value);
    }

    [Fact]
    public void HandlesTenThousandFixedSeedMutationsDeterministically()
    {
        const int iterations = 10_000;
        var random = new Random(0x7abc123);
        byte[][] corpus = ResearchCases();
        for (int iteration = 0; iteration < iterations; iteration++)
        {
            byte[] bytes = (byte[])corpus[iteration % corpus.Length].Clone();
            int changes = random.Next(1, 5);
            for (int change = 0; change < changes; change++)
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);

            int length = iteration % 3 == 0 ? random.Next(bytes.Length + 1) : bytes.Length;
            var first = SecurityDescriptorReader.Read(bytes, 0, length);
            var again = SecurityDescriptorReader.Read(bytes[..length]);
            Assert.Equal(first.IsSuccess, again.IsSuccess);
            if (first.IsSuccess)
                Assert.Equal(first.Value.RawControl, again.Value.RawControl);
            else
            {
                Assert.NotNull(first.Error);
                Assert.InRange(first.Error.ByteOffset, 0, length);
                Assert.Equal((first.Error.Code, first.Error.ByteOffset, first.Error.AceIndex),
                    (again.Error!.Code, again.Error.ByteOffset, again.Error.AceIndex));
            }
        }
    }
}
