/* افحصها — التحقق من وجود الدومين (DNS + RDAP).
   اللي بيتبعت: اسم الدومين بس، ومش اللينك كامل ولا أي بيانات عن المستخدم.
   الطلب بيتبعت مع ضغط «افحص» (أو زرار «اتأكد من الدومين» لو الصفحة مفتوحة من السجل).
   الطريق الأساسي: سيرفر المشروع (Cloudflare Worker). لو مش متاح: Cloudflare DoH + RDAP مباشرة. */
(function () {
  "use strict";

  var WORKER = "https://efhas-vt.sareanymina.workers.dev";
  // الـendpoint بتاع الدومين موجود في worker/worker.js، لكن لسه مش منشور.
  // لما يتنشر، خلّي القيمة دي true عشان الدومين يتبعت عن طريق سيرفر المشروع بدل المباشر.
  var PREFER_WORKER = false;
  var DOH = "https://cloudflare-dns.com/dns-query";
  var RDAP = "https://rdap.org/domain/";
  var TIMEOUT_MS = 9000;

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function withTimeout(promise, ms) {
    var timer;
    var t = new Promise(function (resolve) { timer = setTimeout(function () { resolve({ error: "timeout" }); }, ms || TIMEOUT_MS); });
    return Promise.race([promise, t]).then(function (v) { clearTimeout(timer); return v; }, function () { clearTimeout(timer); return { error: "network" }; });
  }

  function getJson(url, headers) {
    return withTimeout(fetch(url, { method: "GET", mode: "cors", cache: "no-store", headers: headers || { accept: "application/json" } })
      .then(function (res) {
        return res.json().catch(function () { return null; }).then(function (body) { return { status: res.status, body: body }; });
      }));
  }

  /* ---------- الطريق الأساسي: سيرفر المشروع ---------- */
  function viaWorker(domain) {
    return getJson(WORKER + "/?domain=" + encodeURIComponent(domain)).then(function (r) {
      if (!r || r.error || !r.body || typeof r.body !== "object") return null;
      if (!r.body.ok) return null;                 // الـendpoint مش موجود أو فيه مشكلة → نجرّب المباشر
      return {
        registered: r.body.registered,             // true / false / null
        dns: r.body.dns || null,
        rdap: r.body.rdap || null,
        source: "worker"
      };
    });
  }

  /* ---------- الطريق المباشر (لو السيرفر مش متاح) ---------- */
  function viaDirect(domain) {
    var dnsP = getJson(DOH + "?name=" + encodeURIComponent(domain) + "&type=A", { accept: "application/dns-json" });
    var rdapP = withTimeout(fetch(RDAP + encodeURIComponent(domain), { method: "GET", mode: "cors", cache: "no-store", headers: { accept: "application/rdap+json" } })
      .then(function (res) {
        if (res.status === 404) return { registered: false, status: 404 };
        if (!res.ok) return { registered: null, status: res.status };
        return res.json().catch(function () { return {}; }).then(function (j) {
          return { registered: true, status: res.status, registrar: registrarOf(j), created: createdOf(j) };
        });
      }));
    return Promise.all([dnsP, rdapP]).then(function (out) {
      var dns = out[0], rdap = out[1] || {};
      var dnsInfo = null;
      if (dns && dns.body && typeof dns.body.Status === "number") {
        dnsInfo = { status: dns.body.Status, answers: (dns.body.Answer || []).map(function (a) { return a.data; }).slice(0, 4) };
      }
      return {
        registered: typeof rdap.registered === "boolean" ? rdap.registered : null,
        dns: dnsInfo,
        rdap: { status: rdap.status, registrar: rdap.registrar, created: rdap.created },
        source: "direct"
      };
    });
  }

  function registrarOf(j) {
    try {
      var ents = j.entities || [];
      for (var i = 0; i < ents.length; i++) {
        var roles = ents[i].roles || [];
        if (roles.indexOf("registrar") !== -1) {
          var v = ents[i].vcardArray;
          if (v && v[1]) {
            for (var k = 0; k < v[1].length; k++) if (v[1][k][0] === "fn") return v[1][k][3];
          }
        }
      }
    } catch (e) {}
    return null;
  }
  function createdOf(j) {
    try {
      var ev = j.events || [];
      for (var i = 0; i < ev.length; i++) if (ev[i].eventAction === "registration") return ev[i].eventDate;
    } catch (e) {}
    return null;
  }

  /* ---------- الحكم ---------- */
  function verdictOf(r) {
    if (!r) return { tone: "unknown", title: "مش قادر أتأكد من الدومين", detail: "مفيش رد من خدمة التحقق." };
    var dnsStatus = r.dns && typeof r.dns.status === "number" ? r.dns.status : null;
    var hasAnswer = !!(r.dns && r.dns.answers && r.dns.answers.length);
    if (r.registered === false) {
      return {
        tone: "bad",
        title: "الدومين ده مش مسجل أصلاً",
        detail: "سجل الـRDAP بيقول إن الاسم ده مش متسجل. يعني مفيش موقع ممكن يكون وراه — لينك مش مسجل مش ممكن يكون خدمة حقيقية."
      };
    }
    if (r.registered === true && dnsStatus === 3) {
      return {
        tone: "warn",
        title: "الدومين مسجل، بس مش بيرد على DNS",
        detail: "الاسم متسجل عند " + (r.rdap && r.rdap.registrar ? r.rdap.registrar : "مسجل") + "، لكن مفيش سجل A دلوقتي (NXDOMAIN). ممكن يكون جديد أو متوقف."
      };
    }
    if (r.registered === true && (hasAnswer || dnsStatus === 0)) {
      return {
        tone: "good",
        title: "الدومين مسجل وشغال",
        detail: "الاسم متسجل" + (r.rdap && r.rdap.registrar ? " عند " + r.rdap.registrar : "") + "، وفيه سجل DNS بيرد" + (hasAnswer ? " (" + r.dns.answers[0] + ")" : "") + "."
      };
    }
    if (r.registered === null && dnsStatus === 3) {
      return { tone: "warn", title: "مش قادر أتأكد من التسجيل", detail: "الـDNS بيرد بـNXDOMAIN، لكن سجل التسجيل مش متاح دلوقتي." };
    }
    if (r.registered === null) {
      return { tone: "unknown", title: "مش قادر أتأكد من الدومين", detail: "خدمة التحقق مش رادة. ده مش معناه إن الدومين سليم ولا إنه خطر." };
    }
    return { tone: "warn", title: "الدومين مسجل", detail: "الاسم متسجل، لكن مفيش تأكيد إنه بيرد على DNS." };
  }

  /* ---------- العرض ---------- */
  function cardHtml(inner, tone) {
    return '<div class="card domain-card ' + (tone || "") + '" id="domainCard">' +
      '<div class="eyebrow">التحقق من الدومين · DNS + RDAP</div>' + inner + "</div>";
  }

  function idleHtml(host) {
    return cardHtml('<p class="small" style="margin:4px 0 12px">بنقدر نتأكد إذا كان الدومين <span class="mono">' + esc(host) + "</span> متسجل وشغال. " +
      "ده بيسأل عن <strong>الدومين بس</strong> — مش اللينك كامل.</p>" +
      '<button class="btn ghost small" type="button" data-domain-go>اتأكد من الدومين</button>');
  }

  function loadingHtml(host) {
    return cardHtml('<p class="small" style="margin:4px 0 0"><span class="spinner" style="border-color:rgba(12,97,87,.25);border-top-color:var(--brand)"></span> ' +
      "بنسأل عن الدومين " + '<span class="mono">' + esc(host) + "</span>…</p>");
  }

  function resultHtml(host, r) {
    var v = verdictOf(r);
    var extra = "";
    if (r && r.rdap && r.rdap.created) {
      try {
        extra = '<p class="small" style="margin:6px 0 0">تاريخ التسجيل: ' + esc(String(r.rdap.created).slice(0, 10)) + "</p>";
      } catch (e) {}
    }
    var srcNote = r && r.source === "worker"
      ? "التحقق اتعمل عن طريق سيرفر المشروع: اسم الدومين بس اللي اتبعت."
      : "التحقق اتعمل من متصفحك مباشرة: اسم الدومين بس اتبعت لـCloudflare DNS ولسجل RDAP العام — زي أي زيارة موقع.";
    return cardHtml('<p class="domain-head ' + v.tone + '">' + esc(v.title) + "</p>" +
      '<p class="small" style="margin:6px 0 0">' + esc(v.detail) + "</p>" + extra +
      '<p class="small" style="margin:10px 0 0">' + esc(srcNote) + "</p>", v.tone);
  }

  /* ---------- التركيب ---------- */
  function run(host, box, onResult) {
    box.innerHTML = loadingHtml(host);
    (PREFER_WORKER ? viaWorker(host) : Promise.resolve(null)).then(function (res) {
      if (res) return res;
      return viaDirect(host).then(function (r) {
        // محاولة تانية سريعة لو الخدمة مردتش خالص (مش تغيير في القواعد، بس صبر أكتر)
        var dead = !r || ((r.registered === null || typeof r.registered === "undefined") && !r.dns);
        if (!dead) return r;
        return viaDirect(host).catch(function () { return r; });
      });
    }).then(function (r) {
      box.innerHTML = resultHtml(host, r);
      if (typeof onResult === "function") { try { onResult(r); } catch (e) {} }
      var retry = box.querySelector("[data-domain-go]");
      if (retry) retry.addEventListener("click", function () { run(host, box, onResult); });
    }).catch(function () {
      box.innerHTML = resultHtml(host, null);
    });
  }

  function mount(host, opts) {
    var box = document.getElementById("domainBox");
    if (!box || !host) return;
    opts = opts || {};
    if (opts.auto) { run(host, box, opts.onResult); return; }
    box.innerHTML = idleHtml(host);
    var go = box.querySelector("[data-domain-go]");
    if (go) go.addEventListener("click", function () { run(host, box, opts.onResult); });
  }

  window.EfhasDomain = { mount: mount, verdictOf: verdictOf, WORKER: WORKER };
})();
