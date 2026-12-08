using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecondShift;

public enum Risk { Low, Medium, High }
public sealed record AgentBuild(string Version, string ConfigDigest, string Model);
public sealed record RunStart(string Title, string? Summary = null, string? Department = null, AgentBuild? Declared = null)
{
    /// <summary>Stable, caller-chosen identifier for retries of this exact live start.</summary>
    public string? IdempotencyKey { get; init; }
}
public sealed record LiveRun(long GoalId, double HeartbeatSeconds);
public sealed record RunResult(string Outcome, decimal CostDollars, long InputTokens,
    long OutputTokens, IReadOnlyList<string> Tools, AgentBuild Declared, string? Summary = null,
    IReadOnlyList<string>? Steps = null, double? DurationSeconds = null, string? IdempotencyKey = null);

public abstract class SecondShiftAuth
{
    private protected SecondShiftAuth() { }

    public static SecondShiftAuth Bearer(string accessKey) => new BearerAuth(accessKey);
    public static SecondShiftAuth Hmac(string agentId, string secret) => new HmacAuth(agentId, secret);
    public static SecondShiftAuth Ed25519(string agentId, Func<byte[], byte[]> sign) => new Ed25519Auth(agentId, sign);

    internal sealed class BearerAuth(string accessKey) : SecondShiftAuth
    {
        public string AccessKey { get; } = !string.IsNullOrEmpty(accessKey) && Regex.IsMatch(accessKey, @"\A[A-Za-z0-9._~+/=\-]+\z")
            ? accessKey : throw new ArgumentException("A Second Shift access key is required.");
    }

    internal sealed class HmacAuth(string agentId, string secret) : SecondShiftAuth
    {
        public string AgentId { get; } = ValidateAgentId(agentId);
        public byte[] SecretBytes { get; } = !string.IsNullOrEmpty(secret)
            ? Encoding.UTF8.GetBytes(secret) : throw new ArgumentException("An HMAC secret is required.");
    }

    internal sealed class Ed25519Auth(string agentId, Func<byte[], byte[]> sign) : SecondShiftAuth
    {
        public string AgentId { get; } = ValidateAgentId(agentId);
        public Func<byte[], byte[]> Sign { get; } = sign ?? throw new ArgumentNullException(nameof(sign));
    }

    private static string ValidateAgentId(string agentId)
    {
        if (string.IsNullOrEmpty(agentId) || !Regex.IsMatch(agentId, @"\A[\x21-\x7E]{1,128}\z"))
            throw new ArgumentException("A valid Second Shift agent identifier is required.");
        return agentId;
    }
}

public sealed class SecondShiftClient : IDisposable
{
    private const int MaxResponseBytes = 1024 * 1024;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan RetryBudget = TimeSpan.FromSeconds(140);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };
    private static byte[] EncodeAsciiJsonStringArray(string[] values)
    {
        var sb = new StringBuilder(256);
        sb.Append('[');
        for (var i = 0; i < values.Length; i++)
        {
            if (i > 0) sb.Append(',');
            sb.Append('"');
            foreach (var ch in values[i] ?? "")
            {
                switch (ch)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (ch < 0x20 || ch >= 0x7F)
                            sb.Append("\\u").Append(((int)ch).ToString("x4"));
                        else
                            sb.Append(ch);
                        break;
                }
            }
            sb.Append('"');
        }
        sb.Append(']');
        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private readonly HttpClient _http;
    private readonly Uri _origin;
    private readonly string _canonicalOrigin;
    private readonly SecondShiftAuth _auth;

    public SecondShiftClient(string baseUrl, string accessKey)
        : this(baseUrl, SecondShiftAuth.Bearer(accessKey)) { }

    public SecondShiftClient(string baseUrl, SecondShiftAuth auth)
    {
        ArgumentNullException.ThrowIfNull(auth);
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var url) ||
            (url.Scheme != "https" && !(url.IsLoopback && url.Scheme == "http")) ||
            url.UserInfo.Length != 0 || url.AbsolutePath != "/" ||
            url.Query.Length != 0 || url.Fragment.Length != 0)
            throw new ArgumentException("A Second Shift origin and credential are required.");

        _origin = url;
        _canonicalOrigin = url.IsDefaultPort ? $"{url.Scheme}://{url.Host}" : $"{url.Scheme}://{url.Host}:{url.Port}";
        _auth = auth;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            SslOptions = { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 },
        };
        _http = new HttpClient(handler);
    }

    private void ApplyAuth(HttpRequestMessage request, string method, string fullPath, byte[] bodyBytes)
    {
        if (_auth is SecondShiftAuth.BearerAuth bearer)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer.AccessKey);
            return;
        }
        var qIndex = fullPath.IndexOf('?');
        var rawPath = qIndex >= 0 ? fullPath[..qIndex] : fullPath;
        var query = qIndex >= 0 ? fullPath[(qIndex + 1)..] : "";
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var bodyHash = Convert.ToHexString(SHA256.HashData(bodyBytes)).ToLowerInvariant();
        var (scheme, agentId) = _auth switch
        {
            SecondShiftAuth.HmacAuth h => ("hmac", h.AgentId),
            SecondShiftAuth.Ed25519Auth e => ("ed25519", e.AgentId),
            _ => throw new InvalidOperationException("Unsupported authentication mode."),
        };
        var message = EncodeAsciiJsonStringArray(
            new[] { "second-shift-external-request-v2", scheme, agentId, timestamp, nonce, method, rawPath, query, _canonicalOrigin, bodyHash });
        request.Headers.TryAddWithoutValidation("X-Second-Shift-Agent-Id", agentId);
        request.Headers.TryAddWithoutValidation("X-Second-Shift-Signature-Version", "2");
        request.Headers.TryAddWithoutValidation("X-Second-Shift-Timestamp", timestamp);
        request.Headers.TryAddWithoutValidation("X-Second-Shift-Nonce", nonce);
        if (_auth is SecondShiftAuth.HmacAuth hmacAuth)
        {
            var sig = Convert.ToHexString(HMACSHA256.HashData(hmacAuth.SecretBytes, message)).ToLowerInvariant();
            request.Headers.TryAddWithoutValidation("X-Second-Shift-Signature", "sha256=" + sig);
        }
        else if (_auth is SecondShiftAuth.Ed25519Auth edAuth)
        {
            var sigBytes = edAuth.Sign(message);
            if (sigBytes is null || sigBytes.Length != 64)
                throw new InvalidOperationException("Ed25519 signer must return a 64-byte signature.");
            request.Headers.TryAddWithoutValidation("X-Second-Shift-Request-Signature", Convert.ToHexString(sigBytes).ToLowerInvariant());
        }
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(HttpContent content, CancellationToken cancellation)
    {
        if (content.Headers.ContentLength is > MaxResponseBytes)
            throw new InvalidOperationException("Response exceeded maximum allowed size.");
        await using var stream = await content.ReadAsStreamAsync(cancellation);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellation)) > 0)
        {
            if (buffer.Length + read > MaxResponseBytes)
                throw new InvalidOperationException("Response exceeded maximum allowed size.");
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    private async Task<JsonElement> RequestAsync(string path, object? body,
        CancellationToken cancellation, TimeSpan? timeout = null)
    {
        var limit = timeout ?? RetryBudget;
        var clock = Stopwatch.StartNew();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(limit);

        try
        {
            var fullPath = "/api/v1/external" + path;
            var method = body is null ? HttpMethod.Get : HttpMethod.Post;
            var bodyBytes = body is null ? Array.Empty<byte>() : JsonSerializer.SerializeToUtf8Bytes(body, JsonOptions);
            for (var attempt = 0; attempt <= 2; attempt++)
            {
                cancellation.ThrowIfCancellationRequested();
                using var attemptTimeout = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
                attemptTimeout.CancelAfter(RequestTimeout);
                using var request = new HttpRequestMessage(method, new Uri(_origin, fullPath));
                ApplyAuth(request, method.Method, fullPath, bodyBytes);
                if (body is not null)
                    request.Content = new ByteArrayContent(bodyBytes) { Headers = { ContentType = new MediaTypeHeaderValue("application/json") } };
                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attemptTimeout.Token);
                var retry = response.Headers.RetryAfter;
                var busy = response.StatusCode == HttpStatusCode.ServiceUnavailable && retry is not null &&
                    response.Headers.TryGetValues("X-Second-Shift-Admission", out var admission) &&
                    admission.Count() == 1 && admission.Single() == "busy";
                if ((response.StatusCode == HttpStatusCode.TooManyRequests || busy) && attempt < 2)
                {
                    TimeSpan delay;
                    if (retry?.Delta is { } delta)
                        delay = delta;
                    else if (retry?.Date is { } retryDate)
                    {
                        var remainingDate = retryDate - DateTimeOffset.UtcNow;
                        delay = remainingDate > TimeSpan.Zero ? remainingDate : TimeSpan.FromMilliseconds(250 << attempt);
                    }
                    else
                        delay = TimeSpan.FromMilliseconds(250 << attempt);
                    if (delay >= limit - clock.Elapsed) break;
                    response.Dispose();
                    if (delay > TimeSpan.Zero) await Task.Delay(delay, deadline.Token);
                    continue;
                }
                if (!response.IsSuccessStatusCode) break;
                var payload = await ReadBoundedBytesAsync(response.Content, attemptTimeout.Token);
                using var parsed = JsonDocument.Parse(payload);
                if (parsed.RootElement.ValueKind == JsonValueKind.Object &&
                    clock.Elapsed < limit && !attemptTimeout.IsCancellationRequested)
                    return parsed.RootElement.Clone();
                break;
            }
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error) when (error is HttpRequestException or IOException or
            JsonException or OperationCanceledException or InvalidOperationException)
        {
            // Transport and parser errors can contain request or response data.
        }
        throw new InvalidOperationException("Second Shift did not return a usable response.");
    }

    private static JsonElement Property(JsonElement reply, string name) =>
        reply.TryGetProperty(name, out var value) ? value : default;

    private static string? Text(JsonElement reply, string name) =>
        Property(reply, name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;

    private static long Id(JsonElement reply, string name) =>
        Property(reply, name) is { ValueKind: JsonValueKind.Number } value &&
        value.TryGetInt64(out var id) && id > 0 ? id : 0;

    private static double Number(JsonElement reply, string name) =>
        Property(reply, name) is { ValueKind: JsonValueKind.Number } value &&
        value.TryGetDouble(out var number) && double.IsFinite(number) ? number : 0;

    /// <summary>Returns true only for this proposal. Screen again before each action.</summary>
    public async Task<bool> ScreenAsync(string tool, string detail, Risk risk,
        TimeSpan? approvalWait = null, CancellationToken cancellation = default)
    {
        var wait = approvalWait ?? TimeSpan.FromMinutes(1);
        if (wait < TimeSpan.Zero || wait > TimeSpan.FromMinutes(15) || !Enum.IsDefined(risk)) return false;
        try
        {
            var decision = await RequestAsync("/screen", new { tool, detail, risk = risk.ToString().ToLowerInvariant() },
                cancellation);
            var allowed = Property(decision, "allowed").ValueKind;
            var approval = Property(decision, "requires_approval").ValueKind;
            if (allowed == JsonValueKind.True)
                return approval is JsonValueKind.Undefined or JsonValueKind.False;
            if (allowed != JsonValueKind.False || approval != JsonValueKind.True) return false;
            var id = Id(decision, "approval_id");
            var binding = Text(decision, "approval_binding_sha256");
            if (id == 0 || binding is null || !Regex.IsMatch(binding, @"\A[0-9a-f]{64}\z")) return false;

            var clock = Stopwatch.StartNew();
            while (wait - clock.Elapsed is var remaining && remaining > TimeSpan.Zero)
            {
                var reply = await RequestAsync($"/approvals/{id}?binding_sha256={binding}", null,
                    cancellation, remaining);
                if (Id(reply, "approval_id") != id || Text(reply, "approval_binding_sha256") != binding ||
                    Number(reply, "expires_at") <= DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0)
                    return false;
                var status = Text(reply, "status");
                if (status == "approved") return true;
                if (status != "pending") return false;
                var interval = TimeSpan.FromSeconds(1);
                remaining = wait - clock.Elapsed;
                if (remaining <= interval)
                {
                    if (remaining > TimeSpan.Zero) await Task.Delay(remaining, cancellation);
                    return false;
                }
                await Task.Delay(interval, cancellation);
            }
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error) when (error is InvalidOperationException or OperationCanceledException)
        {
            // The caller may act only on an explicit true.
        }
        return false;
    }

    public async Task<LiveRun> StartRunAsync(RunStart run, CancellationToken cancellation = default)
    {
        ArgumentNullException.ThrowIfNull(run);
        var reply = await RequestAsync("/runs/start", run, cancellation);
        var interval = Number(reply, "heartbeat_seconds");
        var id = Receipt(reply);
        if (interval <= 0) throw new InvalidOperationException("Second Shift did not confirm the heartbeat interval.");
        return new LiveRun(id, interval);
    }

    public async Task<bool> HeartbeatAsync(long goalId, CancellationToken cancellation = default)
    {
        if (goalId <= 0) return false;
        try
        {
            var reply = await RequestAsync($"/runs/{goalId}/heartbeat", new { }, cancellation, RequestTimeout);
            return Property(reply, "continue").ValueKind == JsonValueKind.True;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    public async Task<long> FinishRunAsync(long goalId, RunResult result, CancellationToken cancellation = default)
    {
        if (goalId <= 0) throw new ArgumentOutOfRangeException(nameof(goalId));
        return Receipt(await RequestAsync($"/runs/{goalId}/finish", ResultBody(result), cancellation), goalId);
    }

    public async Task<long> ReportRunAsync(RunStart run, RunResult result, CancellationToken cancellation = default)
    {
        ArgumentNullException.ThrowIfNull(run);
        return Receipt(await RequestAsync("/runs", ResultBody(result, run), cancellation));
    }

    private static object ResultBody(RunResult result, RunStart? run = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(result.Tools);
        return new
        {
            Title = run?.Title, Department = run?.Department, Summary = result.Summary ?? run?.Summary,
            result.Outcome, result.CostDollars, result.InputTokens, result.OutputTokens,
            result.Tools, ToolCalls = result.Tools.Count, result.Declared, result.Steps,
            result.DurationSeconds, result.IdempotencyKey,
        };
    }

    private static long Receipt(JsonElement reply, long? expected = null)
    {
        var id = Id(reply, "goal_id");
        if (Property(reply, "ok").ValueKind != JsonValueKind.True || id == 0 ||
            (expected.HasValue && expected.Value != id))
            throw new InvalidOperationException("Second Shift did not confirm the run was recorded.");
        return id;
    }

    public void Dispose() => _http.Dispose();
}
