using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using SecondShift;

const string key = "test-agent-key";
const string root = "/api/v1/external";
var binding = new string('a', 64);
var parked = Json(new { allowed = false, requires_approval = true, approval_id = 7, approval_binding_sha256 = binding });
var receipt = Json(new { ok = true, goal_id = 42 });
var run = new RunStart("Check item");
var result = new RunResult("success", 0.12m, 100, 25, ["lookup", "lookup"],
    new AgentBuild("1.2", "sha256:abc", "model-a"));
var replies = new ConcurrentQueue<(int Status, string Body, string? RetryAfter, bool Busy)>();
var requests = new ConcurrentQueue<(string Method, string Path, string Bearer, string Body)>();

var builder = WebApplication.CreateBuilder();
builder.Logging.ClearProviders();
builder.WebHost.UseUrls("http://127.0.0.1:0");
await using var server = builder.Build();
server.Run(async context =>
{
    var request = context.Request;
    using var reader = new StreamReader(request.Body);
    requests.Enqueue((request.Method, request.Path + request.QueryString, request.Headers.Authorization.ToString(),
        await reader.ReadToEndAsync()));
    if (!replies.TryDequeue(out var reply))
    {
        context.Response.StatusCode = 500;
        return;
    }
    context.Response.StatusCode = reply.Status;
    context.Response.ContentType = "application/json";
    if (reply.RetryAfter is not null) context.Response.Headers.RetryAfter = reply.RetryAfter;
    if (reply.Busy) context.Response.Headers["X-Second-Shift-Admission"] = "busy";
    if (reply.Status == 302) context.Response.Headers.Location = "/other";
    await context.Response.WriteAsync(reply.Body);
});
await server.StartAsync();
var origin = server.Urls.Single();
using var client = new SecondShiftClient(origin, key);

Reply(200, """{"allowed":true}""");
Reply(200, """{"allowed":false}""");
Check(await Screen(), "explicit allow");
Check(!await Screen(), "explicit deny");
var screen = Take("POST", "/screen");
using (var body = JsonDocument.Parse(screen))
{
    Check(body.RootElement.GetProperty("tool").GetString() == "lookup", "screen tool");
    Check(body.RootElement.GetProperty("detail").GetString() == "Read item", "screen detail");
    Check(body.RootElement.GetProperty("risk").GetString() == "high", "screen risk");
}
Take("POST", "/screen");

Reply(200, parked);
Reply(200, Approval("pending"));
Reply(200, Approval("approved"));
Check(await Screen(), "pending then matching approval");
Take("POST", "/screen");
Take("GET", "/approvals/7?binding_sha256=" + binding);
Take("GET", "/approvals/7?binding_sha256=" + binding);

foreach (var invalid in new[] { Approval("denied"), Approval("approved", expires: 1),
    Approval("approved", hash: new string('b', 64)), Approval("approved", id: 8), Approval("pending") })
{
    Reply(200, parked);
    Reply(200, invalid);
    Check(!await Screen(TimeSpan.FromMilliseconds(200)), "denied, stale, mismatched or pending at deadline");
    Take("POST", "/screen");
    Take("GET", "/approvals/7?binding_sha256=" + binding);
}

foreach (var body in new[] { "<html>", """{"allowed":"true"}""", """{"allowed":false,"requires_approval":true,"approval_id":7}""" })
{
    Reply(200, body);
    Check(!await Screen(), "malformed response or missing binding");
    Take("POST", "/screen");
}
Reply(302, "{}");
Check(!await Screen(), "redirect fails closed");
Take("POST", "/screen");

Reply(429, "{}", "1");
Reply(200, """{"allowed":true}""");
var timer = Stopwatch.StartNew();
Check(await Screen() && timer.ElapsedMilliseconds >= 950, "delay by Retry-After");
Take("POST", "/screen");
Take("POST", "/screen");
for (var i = 0; i < 3; i++) Reply(429, "{}", "0");
Check(!await Screen(), "bounded retries");
for (var i = 0; i < 3; i++) Take("POST", "/screen");
Reply(429, "{}", "300");
Check(!await Screen(), "Retry-After exceeds request budget");
Take("POST", "/screen");

Reply(503, "{}", "0", busy: true);
Reply(200, """{"allowed":true}""");
Check(await Screen(), "marked gateway capacity refusal is retried");
Take("POST", "/screen");
Take("POST", "/screen");
Reply(503, "{}", "0");
Check(!await Screen(), "other service failures fail closed");
Take("POST", "/screen");

Reply(201, """{"ok":true,"goal_id":42,"heartbeat_seconds":5}""");
Reply(200, """{"continue":true}""");
Reply(200, """{"continue":false}""");
Reply(200, """{"continue":"true"}""");
Reply(200, receipt);
Reply(201, receipt);
Check(await client.StartRunAsync(run) == new LiveRun(42, 5), "start run");
Check(await client.HeartbeatAsync(42), "heartbeat continues");
Check(!await client.HeartbeatAsync(42), "heartbeat stops");
Check(!await client.HeartbeatAsync(42), "heartbeat malformed fails closed");
Check(await client.FinishRunAsync(42, result) == 42, "finish receipt");
Check(await client.ReportRunAsync(run, result) == 42, "report receipt");
CheckKey(Take("POST", "/runs/start"), null);
for (var i = 0; i < 3; i++) Take("POST", "/runs/42/heartbeat");
CheckResult(Take("POST", "/runs/42/finish"), false);
CheckResult(Take("POST", "/runs"), true);

var keyedStart = new RunStart(run.Title, Summary: "Waiting for admission", Department: "Support", Declared: result.Declared)
    { IdempotencyKey = "start.Key-42_~" };
var startReceipt = """{"ok":true,"goal_id":42,"heartbeat_seconds":5}""";
Reply(503, startReceipt, "0");
Reply(201, startReceipt);
await StartMustFailClosed(keyedStart);
var firstAttempt = Take("POST", "/runs/start");
CheckKey(firstAttempt, keyedStart.IdempotencyKey);
Check(requests.IsEmpty && replies.Count == 1, "unmarked service failure is not retried automatically");
Check(await client.StartRunAsync(keyedStart) == new LiveRun(42, 5), "explicit exact start retry succeeds");
Check(Take("POST", "/runs/start") == firstAttempt, "retry preserves the exact body");
Reply(409, startReceipt);
await StartMustFailClosed(keyedStart with { Title = "Changed work" });
CheckKey(Take("POST", "/runs/start"), keyedStart.IdempotencyKey);

Reply(200, receipt);
Check(await client.FinishRunAsync(42, result with { IdempotencyKey = "finish-key" }) == 42, "keyed finish receipt");
CheckKey(Take("POST", "/runs/42/finish"), "finish-key");
Reply(201, receipt);
Check(await client.ReportRunAsync(keyedStart, result with { IdempotencyKey = "report-key" }) == 42, "keyed report receipt");
CheckKey(Take("POST", "/runs"), "report-key");
Reply(201, receipt);
Check(await client.ReportRunAsync(keyedStart, result) == 42, "unkeyed report receipt");
CheckKey(Take("POST", "/runs"), null);

Check(requests.IsEmpty && replies.IsEmpty, "no unexpected requests");

// Verify v2 HMAC-SHA256 signing, Ed25519 signing, 1 MiB cap, and caller cancellation
{
    var signedHeaders = new ConcurrentQueue<(IHeaderDictionary Headers, string Body)>();
    var sigBuilder = WebApplication.CreateBuilder();
    sigBuilder.Logging.ClearProviders();
    sigBuilder.WebHost.UseUrls("http://127.0.0.1:0");
    await using var sigServer = sigBuilder.Build();
    var bigMode = false;
    sigServer.Run(async context =>
    {
        using var r = new StreamReader(context.Request.Body);
        var b = await r.ReadToEndAsync();
        signedHeaders.Enqueue((new HeaderDictionary(context.Request.Headers.ToDictionary(kv => kv.Key, kv => kv.Value)), b));
        context.Response.StatusCode = 200;
        context.Response.ContentType = "application/json";
        if (bigMode)
        {
            await context.Response.WriteAsync("{\"allowed\":true,\"pad\":\"" + new string('x', 1024 * 1024 + 64) + "\"}");
            return;
        }
        await context.Response.WriteAsync("""{"allowed":true}""");
    });
    await sigServer.StartAsync();
    var sigOrigin = sigServer.Urls.Single();

    using var hmacClient = new SecondShiftClient(sigOrigin, SecondShiftAuth.Hmac("agent-dotnet", "hmac-secret-value"));
    Check(await hmacClient.ScreenAsync("lookup", "Read", Risk.Low), "v2 hmac screen allowed");
    Check(signedHeaders.TryDequeue(out var seenHmac), "v2 hmac request recorded");
    Check(seenHmac.Headers["X-Second-Shift-Agent-Id"] == "agent-dotnet", "v2 hmac agent id");
    Check(seenHmac.Headers["X-Second-Shift-Signature-Version"] == "2", "v2 hmac version");
    var bodyHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(seenHmac.Body))).ToLowerInvariant();
    var canonical = JsonSerializer.Serialize(new[] {
        "second-shift-external-request-v2", "hmac", "agent-dotnet",
        seenHmac.Headers["X-Second-Shift-Timestamp"].ToString(), seenHmac.Headers["X-Second-Shift-Nonce"].ToString(),
        "POST", "/api/v1/external/screen", "", sigOrigin, bodyHash
    });
    var expectedSig = "sha256=" + Convert.ToHexString(
        System.Security.Cryptography.HMACSHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes("hmac-secret-value"),
            System.Text.Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    Check(seenHmac.Headers["X-Second-Shift-Signature"] == expectedSig, "v2 hmac signature exact match");

    byte[]? capturedMsg = null;
    using var edClient = new SecondShiftClient(sigOrigin, SecondShiftAuth.Ed25519("agent-ed-net", msg => {
        capturedMsg = msg;
        return Enumerable.Repeat((byte)0xab, 64).ToArray();
    }));
    Check(await edClient.ScreenAsync("lookup", "Read", Risk.Low), "v2 ed25519 screen allowed");
    Check(signedHeaders.TryDequeue(out var seenEd), "v2 ed25519 request recorded");
    Check(seenEd.Headers["X-Second-Shift-Request-Signature"] == string.Concat(Enumerable.Repeat("ab", 64)), "v2 ed25519 hex signature");
    Check(capturedMsg is not null && System.Text.Encoding.ASCII.GetString(capturedMsg).Contains("\"ed25519\""), "v2 ed25519 canonical payload");

    bigMode = true;
    Check(!await hmacClient.ScreenAsync("lookup", "Read", Risk.Low), "oversized >1MiB response fails closed");
    bigMode = false;

    // Verify special ASCII characters (&, +, ') are NOT escaped as \u0026/\u002B in v2 canonical JSON
    byte[]? capturedSpecialMsg = null;
    using var plusClient = new SecondShiftClient(sigOrigin, SecondShiftAuth.Ed25519("agent+1&v2", msg => {
        capturedSpecialMsg = msg;
        return Enumerable.Repeat((byte)0xcd, 64).ToArray();
    }));
    Check(await plusClient.ScreenAsync("lookup", "Read&Check+1", Risk.Low), "v2 special chars screen allowed");
    Check(signedHeaders.TryDequeue(out _), "v2 special chars request recorded");
    var specialStr = System.Text.Encoding.ASCII.GetString(capturedSpecialMsg!);
    Check(specialStr.Contains("\"agent+1&v2\"") && !specialStr.Contains("\\u002b") && !specialStr.Contains("\\u0026"),
        "v2 canonical JSON preserves literal + and &");

    using var cts = new CancellationTokenSource();
    cts.Cancel();
    var cancelled = false;
    try { await hmacClient.ScreenAsync("lookup", "Read", Risk.Low, cancellation: cts.Token); }
    catch (OperationCanceledException) { cancelled = true; }
    Check(cancelled, "caller cancellation propagates");
    await sigServer.StopAsync();
}

await server.StopAsync();
Check(!await Screen() && !await client.HeartbeatAsync(42), "unreachable service fails closed");
await StartMustFailClosed(run);

Console.WriteLine("All mock gateway checks passed.");

static string Json(object value) => JsonSerializer.Serialize(value);
string Approval(string status, long? expires = null, string? hash = null, int id = 7) =>
    Json(new { status, approval_id = id, approval_binding_sha256 = hash ?? binding,
        expires_at = expires ?? DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeSeconds() });
void Reply(int status, string body, string? retry = null, bool busy = false) => replies.Enqueue((status, body, retry, busy));
Task<bool> Screen(TimeSpan? wait = null) => client.ScreenAsync("lookup", "Read item", Risk.High, wait);

async Task StartMustFailClosed(RunStart request)
{
    try
    {
        await client.StartRunAsync(request);
        throw new Exception("An unconfirmed or refused run start must fail");
    }
    catch (InvalidOperationException e)
    {
        Check(e.Message == "Second Shift did not return a usable response." && e.InnerException is null,
            "start errors omit credentials and response content");
    }
}

string Take(string method, string path)
{
    Check(requests.TryDequeue(out var request), "expected a gateway request");
    Check(request.Method == method && request.Path == root + path && request.Bearer == "Bearer " + key,
        "method, path and bearer");
    return request.Body;
}

static void CheckKey(string text, string? expected)
{
    using var doc = JsonDocument.Parse(text);
    var body = doc.RootElement;
    Check(!body.TryGetProperty("idempotencyKey", out _), "no camel-case start key on the wire");
    Check(body.TryGetProperty("idempotency_key", out var actual) == (expected is not null) &&
        (expected is null || actual.GetString() == expected), "exact optional wire key");
}

void CheckResult(string text, bool withTitle)
{
    using var doc = JsonDocument.Parse(text);
    var body = doc.RootElement;
    Check(body.TryGetProperty("title", out var title) == withTitle &&
        (!withTitle || title.GetString() == run.Title), "report title");
    Check(body.GetProperty("outcome").GetString() == result.Outcome, "outcome");
    Check(body.GetProperty("cost_dollars").GetDecimal() == result.CostDollars, "cost");
    Check(body.GetProperty("input_tokens").GetInt64() == result.InputTokens &&
        body.GetProperty("output_tokens").GetInt64() == result.OutputTokens, "tokens");
    Check(body.GetProperty("tool_calls").GetInt32() == 2 &&
        body.GetProperty("tools").EnumerateArray().Select(x => x.GetString()).SequenceEqual(result.Tools), "tools");
    var declared = body.GetProperty("declared");
    Check(declared.GetProperty("version").GetString() == result.Declared.Version &&
        declared.GetProperty("config_digest").GetString() == result.Declared.ConfigDigest &&
        declared.GetProperty("model").GetString() == result.Declared.Model, "declared build");
}

static void Check(bool condition, string expectation)
{
    if (!condition) throw new Exception("Failed check: " + expectation);
}
