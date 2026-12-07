// Free AI Gateway — OpenAI-compatible (/v1/chat/completions) على Cloudflare Workers
// المزوّدون: Google AI Studio, Groq, OpenRouter, NVIDIA, Workers AI
// أي مزوّد ما إله مفتاح (Secret) يتم تجاهله تلقائياً.

const SSE_HEADERS = {
  "content-type": "text/event-stream; charset=utf-8",
  "cache-control": "no-cache",
  connection: "keep-alive",
};

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "authorization, content-type, x-api-key",
  "access-control-expose-headers": "x-provider, x-model-used, x-fallback-chain",
};

// ---------- إعدادات المزوّدين ----------
const PROVIDERS = {
  google: {
    secret: "GOOGLE_API_KEY",
    url: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
  },
  groq: {
    secret: "GROQ_API_KEY",
    url: "https://api.groq.com/openai/v1/chat/completions",
  },
  openrouter: {
    secret: "OPENROUTER_API_KEY",
    url: "https://openrouter.ai/api/v1/chat/completions",
  },
  nvidia: {
    secret: "NVIDIA_API_KEY",
    url: "https://integrate.api.nvidia.com/v1/chat/completions",
  },
  workers_ai: { binding: "AI" },
};

// أسماء النماذج قابلة للتعديل من wrangler.toml [vars] بدون لمس الكود
function modelFor(env, provider, task) {
  const d = {
    google_chat: env.GOOGLE_CHAT_MODEL || "gemma-4-27b-it",
    google_vision: env.GOOGLE_VISION_MODEL || "gemini-2.5-flash-lite",
    groq_chat: env.GROQ_MODEL || "openai/gpt-oss-120b",
    openrouter_code: env.OPENROUTER_CODE_MODEL || "nvidia/nemotron-3-super-120b-a12b:free",
    nvidia_chat: env.NVIDIA_MODEL || "nvidia/nemotron-3.5-lightning",
    workers_ai_chat: env.WORKERS_AI_MODEL || "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
  };
  if (provider === "google") return task === "vision" ? d.google_vision : d.google_chat;
  if (provider === "groq") return d.groq_chat;
  if (provider === "openrouter") return d.openrouter_code;
  if (provider === "nvidia") return d.nvidia_chat;
  if (provider === "workers_ai") return d.workers_ai_chat;
}

// ترتيب المحاولة لكل نوع مهمة (fallback تلقائي)
const ROUTES = {
  vision: ["google"],
  code: ["openrouter", "nvidia", "groq", "google", "workers_ai"],
  chat: ["google", "groq", "nvidia", "openrouter", "workers_ai"],
};

// الأسماء الافتراضية التي يعرضها /v1/models
const VIRTUAL_MODELS = ["auto", "chat", "code", "vision"];

// ---------- أدوات مساعدة ----------
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", ...CORS, ...extra },
  });

const errorRes = (status, message, type = "invalid_request_error") =>
  json({ error: { message, type, code: status } }, status);

function isAvailable(env, name) {
  const p = PROVIDERS[name];
  if (p.binding) return !!env[p.binding];
  return !!env[p.secret];
}

function hasImages(messages) {
  return messages.some(
    (m) =>
      Array.isArray(m.content) &&
      m.content.some((p) => p.type === "image_url" || p.type === "input_image")
  );
}

const CODE_RE =
  /```|\b(function|class|def|import|const|let|var|bug|debug|compile|regex|sql|api|code|script|refactor|stack ?trace|exception)\b|كود|برمج|سكربت|دالة|خطأ برمجي|اكتب لي (برنامج|سكريبت)/i;

function lastUserText(messages) {
  for (let i = messages.length - 1; i >= 0; i--) {
    if (messages[i].role === "user") {
      const c = messages[i].content;
      if (typeof c === "string") return c;
      if (Array.isArray(c)) return c.filter((p) => p.type === "text").map((p) => p.text).join("\n");
    }
  }
  return "";
}

function detectTask(body) {
  const alias = String(body.model || "auto").toLowerCase();
  if (hasImages(body.messages)) return "vision";
  if (alias === "code") return "code";
  if (alias === "chat") return "chat";
  if (alias === "vision") return "vision";
  return CODE_RE.test(lastUserText(body.messages)) ? "code" : "chat";
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------- المصادقة (اختيارية) ----------
// 1) إذا ما في API_AUTH_KEY ولا جدول api_keys فيه مفاتيح → الوصول مفتوح.
// 2) المفتاح الرئيسي: Secret اسمه API_AUTH_KEY
// 3) مفاتيح العملاء: جدول api_keys (نخزن SHA-256 فقط)
async function authenticate(request, env) {
  const header = request.headers.get("authorization") || "";
  const token = header.replace(/^Bearer\s+/i, "") || request.headers.get("x-api-key") || "";

  let dbHasKeys = false;
  if (env.DB) {
    try {
      const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM api_keys WHERE active = 1").first();
      dbHasKeys = (row?.n || 0) > 0;
    } catch {}
  }
  if (!env.API_AUTH_KEY && !dbHasKeys) return { ok: true, client: "anonymous" };

  if (env.API_AUTH_KEY && token === env.API_AUTH_KEY) return { ok: true, client: "master" };

  if (env.DB && token) {
    try {
      const hash = await sha256Hex(token);
      const row = await env.DB
        .prepare("SELECT id, name FROM api_keys WHERE key_hash = ? AND active = 1")
        .bind(hash)
        .first();
      if (row) {
        return { ok: true, client: row.name || `key:${row.id}`, keyId: row.id };
      }
    } catch {}
  }
  return { ok: false };
}

// ---------- Cooldown للمزوّدين (يحتاج D1، اختياري) ----------
async function getCooldowns(env) {
  const out = new Set();
  if (!env.DB) return out;
  try {
    const now = Math.floor(Date.now() / 1000);
    const { results } = await env.DB
      .prepare("SELECT provider FROM provider_state WHERE cooldown_until > ?")
      .bind(now)
      .all();
    results.forEach((r) => out.add(r.provider));
  } catch {}
  return out;
}

async function markFailure(env, provider, status, seconds) {
  if (!env.DB) return;
  const now = Math.floor(Date.now() / 1000);
  try {
    await env.DB
      .prepare(
        `INSERT INTO provider_state (provider, cooldown_until, last_status, fail_count, updated_at)
         VALUES (?1, ?2, ?3, 1, ?4)
         ON CONFLICT(provider) DO UPDATE SET
           cooldown_until = ?2, last_status = ?3,
           fail_count = fail_count + 1, updated_at = ?4`
      )
      .bind(provider, now + seconds, status, now)
      .run();
  } catch {}
}

async function markSuccess(env, provider) {
  if (!env.DB) return;
  const now = Math.floor(Date.now() / 1000);
  try {
    await env.DB
      .prepare(
        `INSERT INTO provider_state (provider, cooldown_until, last_status, fail_count, updated_at)
         VALUES (?1, 0, 200, 0, ?2)
         ON CONFLICT(provider) DO UPDATE SET
           cooldown_until = 0, last_status = 200, fail_count = 0, updated_at = ?2`
      )
      .bind(provider, now)
      .run();
  } catch {}
}

async function logRequest(env, row) {
  if (!env.DB) return;
  try {
    await env.DB
      .prepare(
        `INSERT INTO request_logs
         (client, task, provider, model, status, stream, latency_ms, fallback_chain, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`
      )
      .bind(
        row.client, row.task, row.provider, row.model, row.status,
        row.stream ? 1 : 0, row.latency, row.chain, row.error || null
      )
      .run();
  } catch {}
}

// ---------- استدعاء مزوّد متوافق مع OpenAI ----------
async function callOpenAICompatible(env, name, model, body) {
  const p = PROVIDERS[name];
  const headers = {
    "content-type": "application/json",
    authorization: `Bearer ${env[p.secret]}`,
  };
  if (name === "openrouter") {
    headers["HTTP-Referer"] = env.SITE_URL || "https://workers.dev";
    headers["X-Title"] = env.SITE_NAME || "Free AI Gateway";
  }
  const payload = { ...body, model };
  if (body.stream && name !== "google") {
    payload.stream_options = body.stream_options || { include_usage: true };
  }
  return fetch(p.url, { method: "POST", headers, body: JSON.stringify(payload) });
}

// ---------- Workers AI (عبر AI binding) ----------
function flattenMessages(messages) {
  return messages.map((m) => ({
    role: m.role === "developer" ? "system" : m.role,
    content: Array.isArray(m.content)
      ? m.content.filter((p) => p.type === "text").map((p) => p.text).join("\n")
      : m.content ?? "",
  }));
}

function toOpenAIStream(src, model) {
  const dec = new TextDecoder();
  const enc = new TextEncoder();
  const id = "chatcmpl-" + crypto.randomUUID();
  const created = Math.floor(Date.now() / 1000);
  let buf = "";
  const chunk = (delta, finish = null) =>
    enc.encode(
      `data: ${JSON.stringify({
        id, object: "chat.completion.chunk", created, model,
        choices: [{ index: 0, delta, finish_reason: finish }],
      })}\n\n`
    );

  return src.pipeThrough(
    new TransformStream({
      start(c) { c.enqueue(chunk({ role: "assistant", content: "" })); },
      transform(raw, c) {
        buf += dec.decode(raw, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop();
        for (const l of lines) {
          if (!l.startsWith("data:")) continue;
          const d = l.slice(5).trim();
          if (!d || d === "[DONE]") continue;
          try {
            const j = JSON.parse(d);
            if (j.response) c.enqueue(chunk({ content: j.response }));
          } catch {}
        }
      },
      flush(c) {
        c.enqueue(chunk({}, "stop"));
        c.enqueue(enc.encode("data: [DONE]\n\n"));
      },
    })
  );
}

async function callWorkersAI(env, model, body) {
  const params = {
    messages: flattenMessages(body.messages),
    stream: !!body.stream,
  };
  if (body.max_tokens ?? body.max_completion_tokens) params.max_tokens = body.max_tokens ?? body.max_completion_tokens;
  if (body.temperature != null) params.temperature = body.temperature;
  if (body.top_p != null) params.top_p = body.top_p;

  const out = await env.AI.run(model, params);

  if (body.stream) {
    return new Response(toOpenAIStream(out, model), { status: 200, headers: SSE_HEADERS });
  }
  return new Response(
    JSON.stringify({
      id: "chatcmpl-" + crypto.randomUUID(),
      object: "chat.completion",
      created: Math.floor(Date.now() / 1000),
      model,
      choices: [
        {
          index: 0,
          message: { role: "assistant", content: out.response ?? "" },
          finish_reason: "stop",
        },
      ],
      usage: out.usage || { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
    }),
    { status: 200, headers: { "content-type": "application/json" } }
  );
}

// ---------- المعالج الرئيسي لـ chat/completions ----------
async function handleChat(request, env, ctx) {
  const auth = await authenticate(request, env);
  if (!auth.ok) return errorRes(401, "Invalid or missing API key.", "authentication_error");

  let body;
  try {
    body = await request.json();
  } catch {
    return errorRes(400, "Body must be valid JSON.");
  }
  if (!Array.isArray(body.messages) || body.messages.length === 0) {
    return errorRes(400, "`messages` must be a non-empty array.");
  }

  const started = Date.now();
  const task = detectTask(body);
  const cooldowns = await getCooldowns(env);

  let candidates = ROUTES[task].filter((n) => isAvailable(env, n));
  // المزوّدات اللي بحالة cooldown تروح لآخر القائمة بدل ما تنحذف
  candidates = [
    ...candidates.filter((n) => !cooldowns.has(n)),
    ...candidates.filter((n) => cooldowns.has(n)),
  ];

  if (candidates.length === 0) {
    return errorRes(
      503,
      task === "vision"
        ? "Image input needs GOOGLE_API_KEY (Gemini Flash-Lite) to be configured."
        : "No provider is configured. Add at least one API key secret.",
      "service_unavailable"
    );
  }

  const chain = [];
  let lastErr = "";

  for (const name of candidates) {
    const model = modelFor(env, name, task);
    chain.push(name);
    try {
      const res =
        name === "workers_ai"
          ? await callWorkersAI(env, model, body)
          : await callOpenAICompatible(env, name, model, body);

      if (res.ok) {
        ctx.waitUntil(markSuccess(env, name));
        ctx.waitUntil(
          logRequest(env, {
            client: auth.client, task, provider: name, model, status: res.status,
            stream: body.stream, latency: Date.now() - started, chain: chain.join(">"),
          })
        );
        const headers = new Headers(res.headers);
        Object.entries(CORS).forEach(([k, v]) => headers.set(k, v));
        headers.set("x-provider", name);
        headers.set("x-model-used", model);
        headers.set("x-fallback-chain", chain.join(">"));
        return new Response(res.body, { status: res.status, headers });
      }

      const text = await res.text().catch(() => "");
      lastErr = `${name} ${res.status}: ${text.slice(0, 300)}`;
      // 429 → استراحة أطول؛ 5xx → استراحة قصيرة؛ 400/401/403/404 → نجرّب التالي
      if (res.status === 429) ctx.waitUntil(markFailure(env, name, res.status, 120));
      else if (res.status >= 500) ctx.waitUntil(markFailure(env, name, res.status, 30));
      else ctx.waitUntil(markFailure(env, name, res.status, 10));
    } catch (e) {
      lastErr = `${name} exception: ${e.message}`;
      ctx.waitUntil(markFailure(env, name, 0, 30));
    }
  }

  ctx.waitUntil(
    logRequest(env, {
      client: auth.client, task, provider: null, model: null, status: 502,
      stream: body.stream, latency: Date.now() - started, chain: chain.join(">"), error: lastErr,
    })
  );
  return errorRes(502, `All providers failed. Last error: ${lastErr}`, "upstream_error");
}

// ---------- إحصائيات للوحة المراقبة ----------
async function handleStats(request, env) {
  const auth = await authenticate(request, env);
  if (!auth.ok) return errorRes(401, "Invalid or missing API key.", "authentication_error");
  const available = Object.keys(PROVIDERS).filter((n) => isAvailable(env, n));
  if (!env.DB) return json({ d1: false, available });
  try {
    const since = Math.floor(Date.now() / 1000) - 86400;
    const [stats, recent, state] = await Promise.all([
      env.DB
        .prepare(
          `SELECT provider, COUNT(*) AS requests,
                  SUM(CASE WHEN status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS ok,
                  ROUND(AVG(latency_ms)) AS avg_latency_ms
           FROM request_logs WHERE created_at >= ? AND provider IS NOT NULL GROUP BY provider`
        )
        .bind(since)
        .all(),
      env.DB
        .prepare(
          `SELECT created_at, client, task, provider, model, status, latency_ms, fallback_chain
           FROM request_logs ORDER BY id DESC LIMIT 25`
        )
        .all(),
      env.DB.prepare("SELECT provider, cooldown_until, last_status, fail_count FROM provider_state").all(),
    ]);
    return json({
      d1: true,
      available,
      stats: stats.results,
      recent: recent.results,
      state: state.results,
    });
  } catch (e) {
    return json({ d1: false, available, error: e.message });
  }
}

// ---------- Router ----------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    if (path === "/" || path === "/health") {
      const available = Object.keys(PROVIDERS).filter((n) => isAvailable(env, n));
      return json({ status: "ok", providers: available, d1: !!env.DB });
    }

    if (path === "/v1/models" && request.method === "GET") {
      return json({
        object: "list",
        data: VIRTUAL_MODELS.map((id) => ({
          id, object: "model", created: 0, owned_by: "free-ai-gateway",
        })),
      });
    }

    if (path === "/v1/chat/completions" && request.method === "POST") {
      return handleChat(request, env, ctx);
    }

    if (path === "/api/stats" && request.method === "GET") {
      return handleStats(request, env);
    }

    return errorRes(404, `Route not found: ${request.method} ${path}`, "not_found");
  },
};
