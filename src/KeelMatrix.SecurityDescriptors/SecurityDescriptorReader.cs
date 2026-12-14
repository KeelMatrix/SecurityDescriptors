using KeelMatrix.Telemetry;

namespace KeelMatrix.SecurityDescriptors;

/// <summary>Reads self-relative Windows security descriptors from caller-supplied bytes.</summary>
/// <remarks>
/// Calls are synchronous and safe to run concurrently. Keep the input unchanged during a call.
/// Results own their data. The reader decodes records without performing access checks.
/// Recognized object-specific entries require ACL revision 4, including opaque object callbacks.
/// A complete successful read requests best-effort usage telemetry. Set
/// <c>KEELMATRIX_NO_TELEMETRY=1</c> before the first successful read to opt out.
/// See the <see href="https://github.com/KeelMatrix/SecurityDescriptors/blob/main/PRIVACY.md">privacy policy</see>.
/// </remarks>
public static class SecurityDescriptorReader
{
    private static readonly UsageReporter Usage = new(() =>
    {
        var client = new Client("securitydescriptors", typeof(SecurityDescriptorReader));
        return (client.TrackActivation, client.TrackHeartbeat);
    });

    // The slice overload requires two additional arguments, so the calls are unambiguous.
#pragma warning disable RS0026
    /// <summary>Reads a complete input buffer.</summary>
    /// <param name="input">The buffer to read.</param>
    /// <param name="options">Optional lower byte and entry limits.</param>
    /// <returns>A complete descriptor or a typed data error.</returns>
    /// <remarks>
    /// Only complete successful reads request best-effort usage telemetry, without descriptor data.
    /// Set <c>KEELMATRIX_NO_TELEMETRY=1</c> before the first successful read to opt out.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="input"/> is null.</exception>
    public static SecurityDescriptorReadResult Read(byte[] input, SecurityDescriptorReadOptions? options = null)
    {
        if (input is null)
            throw new ArgumentNullException(nameof(input));

        return Decode(input, 0, input.Length, options, Usage);
    }

    /// <summary>Reads a slice of an input buffer.</summary>
    /// <param name="input">The buffer containing the descriptor.</param>
    /// <param name="offset">The start of the slice in the buffer.</param>
    /// <param name="count">The length of the slice in bytes.</param>
    /// <param name="options">Optional lower byte and entry limits.</param>
    /// <returns>A complete descriptor or a typed data error whose offset is relative to the slice.</returns>
    /// <remarks>
    /// Only complete successful reads request best-effort usage telemetry, without descriptor data.
    /// Set <c>KEELMATRIX_NO_TELEMETRY=1</c> before the first successful read to opt out.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="input"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The offset or count is outside the buffer.</exception>
    public static SecurityDescriptorReadResult Read(byte[] input, int offset, int count,
        SecurityDescriptorReadOptions? options = null)
    {
        if (input is null)
            throw new ArgumentNullException(nameof(input));
        if (offset < 0 || offset > input.Length)
            throw new ArgumentOutOfRangeException(nameof(offset));
        if (count < 0 || count > input.Length - offset)
            throw new ArgumentOutOfRangeException(nameof(count));

        return Decode(input, offset, count, options, Usage);
    }

#pragma warning restore RS0026

    internal static SecurityDescriptorReadResult Decode(byte[] input, int offset, int count,
        SecurityDescriptorReadOptions? options, UsageReporter usage)
    {
        if (count > (options?.MaximumDescriptorBytes ?? SecurityDescriptorReadOptions.DescriptorByteLimit))
            return new SecurityDescriptorReadResult(new SecurityDescriptorReadError(SecurityDescriptorReadErrorCode.TooLarge, 0));

        var decoder = new DescriptorDecoder(input, offset, count, options?.MaximumAceCount ?? SecurityDescriptorReadOptions.AceCountLimit);
        var descriptor = decoder.Read();
        if (descriptor is null)
            return new SecurityDescriptorReadResult(decoder.Error!);

        usage.ReportSuccess();
        return new SecurityDescriptorReadResult(descriptor);
    }
}

internal sealed class UsageReporter(Func<(Action Activation, Action Heartbeat)> create)
{
    private readonly Lazy<(Action Activation, Action Heartbeat)> calls = new(create);

    internal void ReportSuccess()
    {
        var (activation, heartbeat) = calls.Value;
        activation();
        heartbeat();
    }
}
