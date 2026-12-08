export type Risk = "low" | "medium" | "high";
export interface RunStart {
  title: string;
  summary?: string;
  department?: string;
  /** Your build, told to Second Shift before the first action so drift knows it. */
  declared?: { version: string; config_digest: string; model: string };
  /** Stable, caller-chosen identifier for retries of this exact live start. */
  idempotencyKey?: string;
}
export interface RunResult {
  outcome: "success" | "failure";
  cost_dollars: number;
  input_tokens: number;
  output_tokens: number;
  tools: readonly string[];
  declared: { version: string; config_digest: string; model: string };
  summary?: string;
  steps?: readonly string[];
  duration_seconds?: number;
  idempotency_key?: string;
}

export type SecondShiftAuth =
  | { type: "bearer"; accessKey: string }
  | { type: "hmac"; agentId: string; secret: string }
  | { type: "ed25519"; agentId: string; privateKey: CryptoKey };

type Json = Record<string, unknown>;
const requestTimeout = 10_000;
const retryBudget = 140_000;
const maxResponseBytes = 1024 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const now = () => performance.now();
const sleep = (ms: number, signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
  if (signal?.aborted) {
    reject(signal.reason ?? new Error("Aborted"));
    return;
  }
  const timer = setTimeout(() => {
    signal?.removeEventListener("abort", onAbort);
    resolve();
  }, ms);
  function onAbort() {
    clearTimeout(timer);
    reject(signal?.reason ?? new Error("Aborted"));
  }
  signal?.addEventListener("abort", onAbort, { once: true });
});
const positiveId = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0;

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function asciiJson(values: readonly string[]): Uint8Array {
  const escaped = JSON.stringify(values).replace(/[^\x20-\x7e]/g, ch =>
    "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  return encoder.encode(escaped);
}

function randomNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

function retryDelay(header: string | null, attempt: number): number {
  if (header && /^\d+$/.test(header)) return Number(header) * 1_000;
  if (header) {
    const date = Date.parse(header);
    if (Number.isFinite(date)) {
      const delta = date - Date.now();
      return delta > 0 ? delta : 250 * 2 ** attempt;
    }
  }
  return 250 * 2 ** attempt;
}

async function readBoundedJson(response: Response): Promise<unknown> {
  const contentLength = response.headers.get("content-length");
  if (contentLength && /^\d+$/.test(contentLength) && Number(contentLength) > maxResponseBytes) {
    await response.body?.cancel();
    throw new Error("Response exceeded maximum allowed size.");
  }
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxResponseBytes) {
      await reader.cancel();
      throw new Error("Response exceeded maximum allowed size.");
    }
    chunks.push(value);
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(decoder.decode(combined));
}

export class SecondShiftClient {
  #origin: string;
  #auth: SecondShiftAuth;
  #hmacKeyPromise?: Promise<CryptoKey>;

  constructor(baseUrl: string, credential: string | SecondShiftAuth) {
    let url: URL;
    try {
      url = new URL(baseUrl);
    } catch {
      throw new Error("A Second Shift origin and credential are required.");
    }
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if ((url.protocol !== "https:" && !(local && url.protocol === "http:")) ||
        url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
      throw new Error("A Second Shift origin and credential are required.");
    }
    const auth: SecondShiftAuth = typeof credential === "string"
      ? { type: "bearer", accessKey: credential }
      : credential;
    if (auth.type === "bearer") {
      if (!/^[A-Za-z0-9._~+/=-]+$/.test(auth.accessKey)) {
        throw new Error("A Second Shift origin and access key are required.");
      }
    } else if (auth.type === "hmac") {
      if (!auth.agentId || !/^[\x21-\x7e]{1,128}$/.test(auth.agentId) || !auth.secret) {
        throw new Error("A Second Shift agent identifier and HMAC secret are required.");
      }
    } else if (auth.type === "ed25519") {
      if (!auth.agentId || !/^[\x21-\x7e]{1,128}$/.test(auth.agentId) || !auth.privateKey) {
        throw new Error("A Second Shift agent identifier and Ed25519 private key are required.");
      }
    } else {
      throw new Error("Unsupported Second Shift credential type.");
    }
    this.#origin = url.origin;
    this.#auth = auth;
  }

  async #authHeaders(method: string, fullPath: string, bodyBytes: Uint8Array): Promise<Record<string, string>> {
    if (this.#auth.type === "bearer") {
      return { Authorization: "Bearer " + this.#auth.accessKey };
    }
    const qIndex = fullPath.indexOf("?");
    const rawPath = qIndex >= 0 ? fullPath.slice(0, qIndex) : fullPath;
    const query = qIndex >= 0 ? fullPath.slice(qIndex + 1) : "";
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = randomNonce();
    const bodyHash = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bodyBytes as BufferSource)));
    const scheme = this.#auth.type === "hmac" ? "hmac" : "ed25519";
    const message = asciiJson([
      "second-shift-external-request-v2", scheme, this.#auth.agentId, timestamp, nonce,
      method, rawPath, query, this.#origin, bodyHash,
    ]);
    const base: Record<string, string> = {
      "X-Second-Shift-Agent-Id": this.#auth.agentId,
      "X-Second-Shift-Signature-Version": "2",
      "X-Second-Shift-Timestamp": timestamp,
      "X-Second-Shift-Nonce": nonce,
    };
    if (this.#auth.type === "hmac") {
      this.#hmacKeyPromise ??= crypto.subtle.importKey(
        "raw", encoder.encode(this.#auth.secret) as BufferSource,
        { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
      );
      const key = await this.#hmacKeyPromise;
      const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message as BufferSource));
      return { ...base, "X-Second-Shift-Signature": "sha256=" + toHex(mac) };
    }
    const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", this.#auth.privateKey, message as BufferSource));
    return { ...base, "X-Second-Shift-Request-Signature": toHex(sig) };
  }

  async #request(path: string, body?: object, deadline = now() + retryBudget, signal?: AbortSignal): Promise<Json> {
    try {
      const method = body === undefined ? "GET" : "POST";
      const fullPath = "/api/v1/external" + path;
      const serialized = body === undefined ? undefined : JSON.stringify(body);
      const bodyBytes = serialized === undefined ? new Uint8Array(0) : encoder.encode(serialized);
      for (let attempt = 0; attempt <= 2; attempt++) {
        if (signal?.aborted) break;
        const remaining = Math.floor(deadline - now());
        if (remaining < 1) break;
        const timeoutSignal = AbortSignal.timeout(Math.min(remaining, requestTimeout));
        const combinedSignal = signal ? AbortSignal.any([timeoutSignal, signal]) : timeoutSignal;
        const authHeaders = await this.#authHeaders(method, fullPath, bodyBytes);
        const response = await fetch(this.#origin + fullPath, {
          method,
          headers: {
            ...authHeaders,
            ...(serialized === undefined ? {} : { "Content-Type": "application/json" }),
          },
          body: serialized,
          redirect: "error",
          signal: combinedSignal,
        });
        const retryAfter = response.headers.get("Retry-After");
        const busy = response.status === 503 && retryAfter !== null
          && response.headers.get("X-Second-Shift-Admission") === "busy";
        if ((response.status === 429 || busy) && attempt < 2) {
          const delay = retryDelay(retryAfter, attempt);
          await response.body?.cancel();
          if (delay >= deadline - now()) break;
          await sleep(delay, signal);
          continue;
        }
        if (!response.ok) {
          await response.body?.cancel();
          break;
        }
        const result: unknown = await readBoundedJson(response);
        if (now() < deadline && result && typeof result === "object" && !Array.isArray(result)) {
          return result as Json;
        }
        break;
      }
    } catch {
      // Transport and parser errors can contain request or response data.
    }
    throw new Error("Second Shift did not return a usable response.");
  }

  /** Returns true only for this proposal. Screen again before each action. */
  async screen(tool: string, detail: string, risk: Risk, approvalWaitMs = 60_000, signal?: AbortSignal): Promise<boolean> {
    try {
      if (!["low", "medium", "high"].includes(risk)) return false;
      if (!Number.isFinite(approvalWaitMs) || approvalWaitMs < 0 || approvalWaitMs > 900_000) return false;
      const decision = await this.#request("/screen", { tool, detail, risk }, now() + retryBudget, signal);
      if (decision.allowed === true) {
        return decision.requires_approval === undefined || decision.requires_approval === false;
      }
      if (decision.allowed !== false || decision.requires_approval !== true) return false;
      const id = decision.approval_id;
      const binding = decision.approval_binding_sha256;
      if (!positiveId(id) || typeof binding !== "string" || !/^[0-9a-f]{64}$/.test(binding)) return false;
      const deadline = now() + approvalWaitMs;
      while (now() < deadline && !signal?.aborted) {
        const reply = await this.#request(
          `/approvals/${id}?binding_sha256=${binding}`, undefined, deadline, signal,
        );
        if (reply.approval_id !== id || reply.approval_binding_sha256 !== binding ||
            typeof reply.expires_at !== "number" || !(reply.expires_at > Date.now() / 1000)) return false;
        if (reply.status === "approved") return true;
        if (reply.status !== "pending") return false;
        await sleep(Math.min(1_000, Math.max(0, deadline - now())), signal);
      }
    } catch {
      // The caller may act only on an explicit true.
    }
    return false;
  }

  async startRun(run: RunStart, signal?: AbortSignal): Promise<{ goalId: number; heartbeatSeconds: number }> {
    const { title, summary, department, declared, idempotencyKey } = run;
    const reply = await this.#request("/runs/start", {
      title, summary, department,
      declared: declared === undefined ? undefined : {
        version: declared.version, config_digest: declared.config_digest, model: declared.model,
      },
      idempotency_key: idempotencyKey,
    }, now() + retryBudget, signal);
    const interval = reply.heartbeat_seconds;
    if (reply.ok !== true || !positiveId(reply.goal_id) ||
        typeof interval !== "number" || !Number.isFinite(interval) || interval <= 0) {
      throw new Error("Second Shift did not confirm the run started.");
    }
    return { goalId: reply.goal_id, heartbeatSeconds: interval };
  }

  async heartbeat(goalId: number, signal?: AbortSignal): Promise<boolean> {
    if (!positiveId(goalId)) return false;
    try {
      return (await this.#request(`/runs/${goalId}/heartbeat`, {}, now() + requestTimeout, signal)).continue === true;
    } catch {
      return false;
    }
  }

  async finishRun(goalId: number, result: RunResult, signal?: AbortSignal): Promise<number> {
    if (!positiveId(goalId)) throw new Error("A valid run identifier is required.");
    const reply = await this.#request(`/runs/${goalId}/finish`, this.#result(result), now() + retryBudget, signal);
    return this.#receipt(reply, goalId);
  }

  async reportRun(run: RunStart & RunResult, signal?: AbortSignal): Promise<number> {
    return this.#receipt(await this.#request("/runs", this.#result(run, run), now() + retryBudget, signal));
  }

  #result(result: RunResult, run?: RunStart) {
    const body: Json = {
      outcome: result.outcome,
      cost_dollars: result.cost_dollars,
      input_tokens: result.input_tokens,
      output_tokens: result.output_tokens,
      tools: [...result.tools],
      tool_calls: result.tools.length,
      declared: {
        version: result.declared.version,
        config_digest: result.declared.config_digest,
        model: result.declared.model,
      },
    };
    if (run?.title !== undefined) body.title = run.title;
    if (run?.department !== undefined) body.department = run.department;
    const summary = result.summary ?? run?.summary;
    if (summary !== undefined) body.summary = summary;
    if (result.steps !== undefined) body.steps = [...result.steps];
    if (result.duration_seconds !== undefined) body.duration_seconds = result.duration_seconds;
    if (result.idempotency_key !== undefined) body.idempotency_key = result.idempotency_key;
    return body;
  }

  #receipt(reply: Json, expected?: number): number {
    if (reply.ok !== true || !positiveId(reply.goal_id) ||
        (expected !== undefined && reply.goal_id !== expected)) {
      throw new Error("Second Shift did not confirm the run was recorded.");
    }
    return reply.goal_id;
  }
}
