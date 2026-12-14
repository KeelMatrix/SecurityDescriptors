# KeelMatrix.SecurityDescriptors

![Status: Unreleased](https://img.shields.io/badge/Status-Unreleased-yellow)

Decode self-relative Windows security descriptors into owner, group and ordered access-control records on .NET without Windows APIs.

> [!IMPORTANT]
> This project is currently under active development and has not yet
> been released. The NuGet package is not available at this time.
> Installation instructions are provided in anticipation of the first
> public release.

## Installation (Coming Soon)

```console
dotnet add package KeelMatrix.SecurityDescriptors --version 0.1.0
```

## Quick start

Pass the bytes your application already has. This synthetic descriptor has owner `S-1-5-18` and absent ACLs.

```csharp
using KeelMatrix.SecurityDescriptors;

byte[] bytes = {
    1, 0, 0, 128, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0
};
var result = SecurityDescriptorReader.Read(bytes);
Console.WriteLine(result.Value.Owner); // S-1-5-18
Console.WriteLine(result.Value.Dacl.Presence); // Absent
```

For real input, check `IsSuccess` before accessing `Value`. Truncating the example inside the owner SID returns `TruncatedSid`. `Read(bytes, offset, count)` reads a slice with component and error offsets relative to that slice. The error includes a stable code, byte offset and, for an entry error, its zero-based index in the affected ACL.

## Format and limits

The reader accepts revision-1 self-relative descriptors and ACL revisions 2 and 4. It preserves raw control bits and `Sbz1`, reads owner and group SIDs even when marked defaulted, and exposes resource-manager control when its valid bit is set. A SACL or DACL can be absent, present with a null offset, or present with zero or more ordered entries.

The reader decodes allow, deny and audit entries and their object variants. Those object types and their object-specific callback counterparts require ACL revision 4. The callback bodies and standard object entries with unknown object flags stay opaque. Reserved system-alarm codes `0x08` and `0x10` and unrecognized types stay opaque in either revision. `CopyBody()` returns a fresh copy of the exact entry body, including uninterpreted bytes. A recognized object-specific type in revision 2 returns `InvalidObjectAce` at the entry start after its common header and declared size are checked.

By default each read accepts up to 1,048,576 bytes and 4,096 entries across both ACLs. Use `SecurityDescriptorReadOptions` to lower either limit. Entry counts include both traversals of an aliased ACL. Reads check the byte cap, header and control fields first, then owner, group, SACL and DACL in that order. Invalid arguments throw. Data errors contain locations and codes and expose no partial descriptor.

Calls are synchronous and safe to use concurrently. Keep the input unchanged during a call. Results are immutable and own their data. Parsing uses local bytes. It does not acquire descriptors, resolve names, evaluate access or inheritance, execute opaque entries, or certify that Windows would accept the bytes.

## Compatibility

The package includes `net8.0` and `netstandard2.0` assets. The support matrix covers current patched .NET 10 and 11 on Windows x64, Linux x64 and macOS arm64. Target framework names identify the shipped assets. Legacy runtimes, .NET Framework, NativeAOT, trimming, mobile, browser and Unity are outside the support matrix.

## Telemetry

A complete successful read requests best-effort activation and heartbeat through KeelMatrix.Telemetry. Set `KEELMATRIX_NO_TELEMETRY=1` before the first successful read to opt out. Descriptor bytes and decoded fields stay local.

See the [privacy policy](PRIVACY.md) and [vulnerability reporting instructions](SECURITY.md).
