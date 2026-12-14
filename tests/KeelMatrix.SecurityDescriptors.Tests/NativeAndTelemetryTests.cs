using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using static KeelMatrix.SecurityDescriptors.Tests.DescriptorFixtures;

namespace KeelMatrix.SecurityDescriptors.Tests;

public sealed class NativeAndTelemetryTests
{
    [Fact]
    public void ReportsBothUsageSignalsOnlyAfterCompleteSuccess()
    {
        Assert.Equal("1", Environment.GetEnvironmentVariable("KEELMATRIX_NO_TELEMETRY"));
        int creates = 0;
        int activations = 0;
        int heartbeats = 0;
        var usage = new UsageReporter(() =>
        {
            Interlocked.Increment(ref creates);
            return (() => Interlocked.Increment(ref activations), () => Interlocked.Increment(ref heartbeats));
        });
        byte[] valid = ResearchCases()[0];
        SecurityDescriptorReadResult Decode(byte[] bytes, SecurityDescriptorReadOptions? options = null) =>
            SecurityDescriptorReader.Decode(bytes, 0, bytes.Length, options, usage);

        Assert.False(Decode([]).IsSuccess);
        Assert.False(Decode([.. valid[..^1]]).IsSuccess);
        Assert.False(Decode(valid, new SecurityDescriptorReadOptions(20)).IsSuccess);
        byte[] incompleteDacl = (byte[])valid.Clone();
        Write16(incompleteDacl, 22, 8);
        Assert.False(Decode(incompleteDacl).IsSuccess);
        Assert.Equal(0, creates);
        Assert.Equal(0, activations);
        Assert.Equal(0, heartbeats);
        byte[] padded = [0, 0, .. valid];
        Parallel.For(0, 127, _ =>
            Assert.True(SecurityDescriptorReader.Decode(padded, 2, valid.Length, null, usage).IsSuccess));
        Assert.True(Decode(valid).IsSuccess);
        Assert.False(Decode([]).IsSuccess);
        Assert.Equal(1, creates);
        Assert.Equal(128, activations);
        Assert.Equal(128, heartbeats);

        var off = SecurityDescriptorReader.Decode(valid, 0, valid.Length, null, new UsageReporter(() => (() => { }, () => { })));
        Assert.Throws<ArgumentNullException>(() => SecurityDescriptorReader.Read(null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => SecurityDescriptorReader.Read(padded, -1, valid.Length));
        Assert.False(SecurityDescriptorReader.Read([]).IsSuccess);
        Assert.False(SecurityDescriptorReader.Read(padded, 2, valid.Length - 1).IsSuccess);
        foreach (var processOptedOut in new[] { SecurityDescriptorReader.Read(valid),
                     SecurityDescriptorReader.Read(padded, 2, valid.Length) })
        {
            Assert.Equal(off.Value.RawControl, processOptedOut.Value.RawControl);
            Assert.Equal(off.Value.Owner!.ToString(), processOptedOut.Value.Owner!.ToString());
            Assert.Equal(off.Value.Dacl.Entries[0].CopyBody(), processOptedOut.Value.Dacl.Entries[0].CopyBody());
        }
    }

    [Fact]
    public void UsesTheSelectedRuntimeAndAsset()
    {
        var expectedRuntime = Environment.GetEnvironmentVariable("SECURITY_DESCRIPTORS_EXPECT_RUNTIME");
        if (expectedRuntime is not null)
            Assert.Equal(expectedRuntime, Environment.Version.ToString());

        var expectedAsset = Environment.GetEnvironmentVariable("SECURITY_DESCRIPTORS_EXPECT_ASSET");
        var target = typeof(SecurityDescriptorReader).Assembly.GetCustomAttribute<TargetFrameworkAttribute>()!.FrameworkName;
        if (expectedAsset is not null)
            Assert.Equal(expectedAsset == "net8.0" ? ".NETCoreApp,Version=v8.0" : ".NETStandard,Version=v2.0", target);
    }

    [Fact]
    public void MatchesWindowsGeneratedDescriptors()
    {
        if (!OperatingSystem.IsWindows())
            return;

        CompareWindowsDescriptor("O:SYG:LSD:(A;;0x00120089;;;SY)(D;;0x02;;;WD)S:(AU;SA;0x01;;;SY)");
        CompareWindowsDescriptor("O:SYG:LS"
            + $"D:(OA;;0x01;{ObjectId};{InheritedId};SY)(OD;;0x02;;{InheritedId};WD)"
            + $"S:(OU;SA;0x08;{ObjectId};;SY)");
        CompareWindowsDescriptor("O:SYG:LSD:NO_ACCESS_CONTROL");
        CompareWindowsDescriptor("O:SYG:LSD:");
    }

    [SupportedOSPlatform("windows")]
    private static void CompareWindowsDescriptor(string sddl)
    {
        Assert.True(ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out nint pointer, out int byteCount),
            $"Windows conversion failed with {Marshal.GetLastWin32Error()}.");
        byte[] bytes = new byte[byteCount];
        try
        {
            Marshal.Copy(pointer, bytes, 0, byteCount);
        }
        finally
        {
            LocalFree(pointer);
        }

        var native = new RawSecurityDescriptor(bytes, 0);
        var actual = SecurityDescriptorReader.Read(bytes).Value;
        Assert.Equal((ushort)native.ControlFlags, actual.RawControl);
        Assert.Equal(native.Owner?.Value, actual.Owner?.ToString());
        Assert.Equal(native.Group?.Value, actual.Group?.ToString());
        CompareAcl(native.DiscretionaryAcl, actual.Dacl, native.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent));
        CompareAcl(native.SystemAcl, actual.Sacl, native.ControlFlags.HasFlag(ControlFlags.SystemAclPresent));
    }

    [SupportedOSPlatform("windows")]
    private static void CompareAcl(RawAcl? native, AclRecord actual, bool present)
    {
        if (native is null)
        {
            Assert.Equal(present ? AclPresence.Null : AclPresence.Absent, actual.Presence);
            return;
        }

        Assert.Equal(AclPresence.Present, actual.Presence);
        Assert.Equal(native.Revision, actual.Revision);
        Assert.Equal(native.Count, actual.Entries.Count);
        for (int i = 0; i < native.Count; i++)
        {
            var expected = Assert.IsAssignableFrom<QualifiedAce>(native[i]);
            var entry = actual.Entries[i];
            Assert.Equal((byte)expected.AceType, entry.Type);
            Assert.Equal((byte)expected.AceFlags, entry.Flags);
            Assert.Equal(unchecked((uint)expected.AccessMask), entry.AccessMask);
            Assert.Equal(expected.SecurityIdentifier.Value, entry.Trustee!.ToString());
            if (expected is ObjectAce obj)
            {
                Assert.Equal((uint)obj.ObjectAceFlags, entry.ObjectFlags);
                Assert.Equal(obj.ObjectAceFlags.HasFlag(ObjectAceFlags.ObjectAceTypePresent) ? obj.ObjectAceType : null, entry.ObjectType);
                Assert.Equal(obj.ObjectAceFlags.HasFlag(ObjectAceFlags.InheritedObjectAceTypePresent) ? obj.InheritedObjectAceType : null, entry.InheritedObjectType);
            }
        }
    }

    [DllImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string descriptor, uint revision, out nint securityDescriptor, out int size);

    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint memory);
}
