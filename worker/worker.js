/**
 * افحصها — بروكسي سمعة اللينك (Cloudflare Worker)
 *
 * بياخد GET ?url=<لينك> ويرجع تقرير VirusTotal للينك ده.
 * مفتاح VirusTotal متخزن كـ secret اسمه VT_API_KEY في إعدادات الـ Worker،
 * مش في الكود ده ولا في ريبو الصفحة العامة.
 *
 * حدود VirusTotal public API: 4 طلبات/دقيقة و500/يوم، وممنوع الاستخدام التجاري.
 * الـ Worker بيحترم الحد ده: كاش 6 ساعات لكل لينك + عدّاد داخلي.
 * العدّاد داخل نسخة التشغيل الواحدة (isolate) تقريبي، والضمان الحقيقي هو
 * إن VirusTotal نفسه بيرد 429 لو تخطينا، والـ Worker بيمرر الرسالة دي للصفحة.
 */

const ALLOWED_ORIGINS = [
  "https://minasar326-rgb.github.io",
  "http://localhost:8787",
  "http://127.0.0.1:8787"
];

const LIMIT_PER_MINUTE = 4;
const LIMIT_PER_DAY = 500;
const CACHE_TTL_SECONDS = 6 * 60 * 60;

let minuteBucket = { start: 0, count: 0 };
let dayBucket = { start: 0, count: 0 };

function takeToken() {
  const minute = Math.floor(Date.now() / 60000);
  const day = Math.floor(Date.now() / 86400000);
  if (minuteBucket.start !== minute) minuteBucket = { start: minute, count: 0 };
  if (dayBucket.start !== day) dayBucket = { start: day, count: 0 };
  if (minuteBucket.count >= LIMIT_PER_MINUTE) {
    return { ok: false, scope: "minute", retryAfter: 60 - (Math.floor(Date.now() / 1000) % 60) };
  }
  if (dayBucket.count >= LIMIT_PER_DAY) {
    return { ok: false, scope: "day", retryAfter: 3600 };
  }
  minuteBucket.count += 1;
  dayBucket.count += 1;
  return { ok: true };
}

function corsHeaders(origin) {
  const allowed = ALLOWED_ORIGINS.indexOf(origin) !== -1 ? origin : ALLOWED_ORIGINS[0];
  return {
    "access-control-allow-origin": allowed,
    "access-control-allow-methods": "GET, OPTIONS",
    "access-control-allow-headers": "content-type",
    "access-control-max-age": "86400",
    vary: "origin"
  };
}

function jsonResponse(body, status, headers) {
  const h = Object.assign(
    { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    headers || {}
  );
  return new Response(JSON.stringify(body), { status: status || 200, headers: h });
}

function base64url(input) {
  const bytes = new TextEncoder().encode(input);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}


/* ---------- التحقق من وجود الدومين ---------- */
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)([a-z0-9\u00a1-\uffff-]{1,63}(?<!-)\.)+([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;

let domainBucket = { start: 0, count: 0 };
const DOMAIN_LIMIT_PER_MINUTE = 30;

function takeDomainToken() {
  const minute = Math.floor(Date.now() / 60000);
  if (domainBucket.start !== minute) domainBucket = { start: minute, count: 0 };
  if (domainBucket.count >= DOMAIN_LIMIT_PER_MINUTE) return false;
  domainBucket.count += 1;
  return true;
}

function registrarOf(j) {
  try {
    const ents = (j && j.entities) || [];
    for (const e of ents) {
      if ((e.roles || []).indexOf("registrar") === -1) continue;
      const v = e.vcardArray;
      if (v && v[1]) for (const f of v[1]) if (f[0] === "fn") return f[3];
    }
  } catch (e) {}
  return null;
}

function createdOf(j) {
  try {
    for (const ev of (j && j.events) || []) if (ev.eventAction === "registration") return ev.eventDate;
  } catch (e) {}
  return null;
}

async function domainCheck(domain, cors) {
  if (!DOMAIN_RE.test(domain) || domain.length > 253) {
    return jsonResponse({ ok: false, error: "bad_domain", message: "اسم الدومين مش صالح." }, 400, cors);
  }
  if (!takeDomainToken()) {
    return jsonResponse({ ok: false, error: "rate_limited", retry_after_seconds: 60 }, 429, Object.assign({}, cors, { "retry-after": "60" }));
  }

  const cache = caches.default;
  const cacheKey = new Request("https://efhas-vt.internal/domain/" + encodeURIComponent(domain), { method: "GET" });
  const cached = await cache.match(cacheKey);
  if (cached) {
    const body = await cached.text();
    return new Response(body, {
      status: 200,
      headers: Object.assign({}, cors, { "content-type": "application/json; charset=utf-8", "x-efhas-cache": "hit" })
    });
  }

  // DNS عبر Cloudflare DoH (مجاني، بدون مفتاح)
  let dns = null;
  try {
    const r = await fetch("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(domain) + "&type=A", {
      headers: { accept: "application/dns-json" }
    });
    if (r.ok) {
      const j = await r.json();
      dns = { status: j.Status, answers: (j.Answer || []).map((a) => a.data).slice(0, 4) };
    }
  } catch (e) { dns = null; }

  // RDAP للتأكيد (مجاني، بدون مفتاح). 404 = مش مسجل.
  let registered = null, rdap = null;
  try {
    const r2 = await fetch("https://rdap.org/domain/" + encodeURIComponent(domain), {
      headers: { accept: "application/rdap+json" },
      redirect: "follow"
    });
    if (r2.status === 404) { registered = false; rdap = { status: 404 }; }
    else if (r2.ok) {
      let j2 = null;
      try { j2 = await r2.json(); } catch (e) { j2 = null; }
      registered = true;
      rdap = { status: r2.status, registrar: registrarOf(j2), created: createdOf(j2) };
    } else { rdap = { status: r2.status }; }
  } catch (e) { rdap = null; }

  const body = { ok: true, domain, registered, dns, rdap, checked_at: new Date().toISOString() };
  const res = jsonResponse(body, 200, Object.assign({}, cors, { "cache-control": "public, max-age=21600" }));
  try { await cache.put(cacheKey, res.clone()); } catch (e) {}
  return res;
}

export default {
  async fetch(request, env, ctx) {
    const reqUrl = new URL(request.url);
    const origin = request.headers.get("Origin") || "";
    const cors = corsHeaders(origin);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }
    if (request.method !== "GET") {
      return jsonResponse({ ok: false, error: "method_not_allowed" }, 405, cors);
    }
    if (origin && ALLOWED_ORIGINS.indexOf(origin) === -1) {
      return jsonResponse({ ok: false, error: "origin_not_allowed" }, 403, cors);
    }
    if (reqUrl.pathname !== "/" && reqUrl.pathname !== "/check" && reqUrl.pathname !== "/domain") {
      return jsonResponse({ ok: false, error: "not_found" }, 404, cors);
    }

    // ===== التحقق من وجود الدومين (DNS + RDAP) =====
    const wantDomain = (reqUrl.searchParams.get("domain") || "").trim().toLowerCase();
    if (wantDomain) {
      return domainCheck(wantDomain, cors);
    }

    const target = (reqUrl.searchParams.get("url") || "").trim();
    if (!target) {
      return jsonResponse(
        { ok: false, error: "missing_url", message: "محتاج ?url=<لينك كامل يبدأ بـ http أو https>" },
        400,
        cors
      );
    }
    if (target.length > 2048) {
      return jsonResponse({ ok: false, error: "url_too_long" }, 400, cors);
    }
    let parsed;
    try {
      parsed = new URL(target);
    } catch (e) {
      return jsonResponse({ ok: false, error: "bad_url" }, 400, cors);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return jsonResponse({ ok: false, error: "bad_scheme" }, 400, cors);
    }
    if (!env.VT_API_KEY) {
      return jsonResponse({ ok: false, error: "not_configured" }, 500, cors);
    }

    const cache = caches.default;
    const cacheKey = new Request("https://efhas-vt.internal/vt/" + base64url(target), { method: "GET" });
    const cached = await cache.match(cacheKey);
    if (cached) {
      const cachedBody = await cached.text();
      return new Response(cachedBody, {
        status: 200,
        headers: Object.assign({}, cors, {
          "content-type": "application/json; charset=utf-8",
          "x-efhas-cache": "hit"
        })
      });
    }

    const token = takeToken();
    if (!token.ok) {
      return jsonResponse(
        {
          ok: false,
          error: "rate_limited",
          scope: token.scope,
          retry_after_seconds: token.retryAfter,
          message: "الحد المسموح للفحص خلص دلوقتي (VirusTotal public API: 4 في الدقيقة و500 في اليوم). جرّب بعد شوية."
        },
        429,
        Object.assign({}, cors, { "retry-after": String(token.retryAfter) })
      );
    }

    let upstream;
    try {
      upstream = await fetch("https://www.virustotal.com/api/v3/urls/" + base64url(target), {
        headers: { "x-apikey": env.VT_API_KEY, accept: "application/json" }
      });
    } catch (e) {
      return jsonResponse({ ok: false, error: "upstream_unreachable" }, 502, cors);
    }

    if (upstream.status === 404) {
      return jsonResponse(
        {
          ok: false,
          error: "not_analyzed",
          message: "VirusTotal معندهوش تحليل سابق للينك ده. مش معناه إنه آمن — معناه إن محدش فحصه قبل كده."
        },
        200,
        cors
      );
    }
    if (upstream.status === 429) {
      return jsonResponse(
        { ok: false, error: "rate_limited", scope: "upstream", retry_after_seconds: 60, message: "VirusTotal رفض الطلب لأن الحد اليومي/الدقيقي اتعدى." },
        429,
        Object.assign({}, cors, { "retry-after": "60" })
      );
    }
    if (upstream.status === 401 || upstream.status === 403) {
      return jsonResponse({ ok: false, error: "upstream_auth" }, 502, cors);
    }
    if (!upstream.ok) {
      return jsonResponse({ ok: false, error: "upstream_error", status: upstream.status }, 502, cors);
    }

    let data;
    try {
      data = await upstream.json();
    } catch (e) {
      return jsonResponse({ ok: false, error: "upstream_shape" }, 502, cors);
    }
    const attrs = data && data.data && data.data.attributes ? data.data.attributes : null;
    if (!attrs) {
      return jsonResponse({ ok: false, error: "upstream_shape" }, 502, cors);
    }

    const stats = attrs.last_analysis_stats || {};
    const num = function (v) { return Number(v) || 0; };
    const total = num(stats.malicious) + num(stats.suspicious) + num(stats.harmless) + num(stats.undetected) + num(stats.timeout);

    const payload = {
      ok: true,
      source: "virustotal",
      url: target,
      stats: {
        malicious: num(stats.malicious),
        suspicious: num(stats.suspicious),
        harmless: num(stats.harmless),
        undetected: num(stats.undetected),
        timeout: num(stats.timeout)
      },
      total: total,
      reputation: attrs.reputation === undefined ? null : attrs.reputation,
      last_analysis_date: attrs.last_analysis_date ? new Date(attrs.last_analysis_date * 1000).toISOString() : null,
      last_submission_date: attrs.last_submission_date ? new Date(attrs.last_submission_date * 1000).toISOString() : null,
      permalink: "https://www.virustotal.com/gui/url/" + base64url(target),
      generated_at: new Date().toISOString(),
      limits: {
        per_minute: LIMIT_PER_MINUTE,
        per_day: LIMIT_PER_DAY,
        cache_hours: CACHE_TTL_SECONDS / 3600,
        source: "VirusTotal public API v3"
      }
    };

    const body = JSON.stringify(payload);
    ctx.waitUntil(
      cache.put(
        cacheKey,
        new Response(body, {
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "max-age=" + CACHE_TTL_SECONDS
          }
        })
      )
    );
    return new Response(body, {
      status: 200,
      headers: Object.assign({}, cors, {
        "content-type": "application/json; charset=utf-8",
        "x-efhas-cache": "miss"
      })
    });
  }
};
