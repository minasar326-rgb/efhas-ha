/* افحصها — فحص سمعة اللينك (VirusTotal عن طريق Cloudflare Worker بتاع المشروع).
   قاعدة أساسية: مفيش أي طلب شبكة بيتعمل أوتوماتيك.
   الصفحة بتعرض كارت فيه زرار صريح، والطلب بيتبعت بس لما المستخدم يدوس عليه. */
(function () {
  "use strict";

  var WORKER = "https://efhas-vt.sareanymina.workers.dev";
  var TIMEOUT_MS = 12000;
  var memo = {};

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function fmtDate(iso) {
    if (!iso) return "";
    try {
      return new Date(iso).toLocaleDateString("ar-EG", { day: "2-digit", month: "long", year: "numeric" });
    } catch (e) { return String(iso).slice(0, 10); }
  }
  function ageDays(iso) {
    try { return Math.floor((Date.now() - new Date(iso).getTime()) / 86400000); } catch (e) { return null; }
  }

  /* ---------- الطلب: بيتنادى من زرار بس ---------- */
  function request(url) {
    if (memo[url]) return Promise.resolve(memo[url]);
    var ctl = null, timer = null;
    var opts = { method: "GET", mode: "cors", cache: "no-store", headers: { accept: "application/json" } };
    if (typeof AbortController === "function") {
      ctl = new AbortController();
      opts.signal = ctl.signal;
    }
    // اللينك بيتبعت زي ما هو (encodeURIComponent ترميز نقل في الـquery بس، مش تعديل على اللينك)
    var net = fetch(WORKER + "/?url=" + encodeURIComponent(url), opts).then(function (res) {
      return res.json().catch(function () {
        return { ok: false, error: "bad_response", _status: res.status };
      }).then(function (body) {
        if (body && typeof body === "object") body._status = res.status;
        return body;
      });
    });
    var timeout = new Promise(function (resolve) {
      timer = setTimeout(function () {
        if (ctl) { try { ctl.abort(); } catch (e) {} }
        resolve({ ok: false, error: "timeout" });
      }, TIMEOUT_MS);
    });
    return Promise.race([net, timeout]).then(function (r) {
      clearTimeout(timer);
      if (!r || typeof r !== "object") r = { ok: false, error: "network" };
      if (r.ok) memo[url] = r;
      return r;
    }, function () {
      clearTimeout(timer);
      return { ok: false, error: "network" };
    });
  }

  /* ---------- العرض ---------- */
  function shell(inner, extraClass) {
    return '<div class="card rep-card ' + (extraClass || "") + '" id="repCard">' +
      '<div class="eyebrow">سمعة اللينك · VirusTotal</div>' + inner + "</div>";
  }

  function idleHtml() {
    return shell(
      '<p class="small" style="margin:4px 0 12px">تحليل شكل اللينك فوق اتعمل في متصفحك من غير أي طلب شبكة. ' +
      "لو عايز تسأل كمان عن <strong>سمعة اللينك</strong> عند VirusTotal، ده طلب شبكة صريح: " +
      "<strong>اللينك هيتبعت لسيرفر المشروع (Cloudflare Worker) ومنه لـVirusTotal</strong>.</p>" +
      '<div class="row"><button class="btn" type="button" data-rep-go>افحص السمعة على VirusTotal</button>' +
      '<a class="btn ghost" href="#/privacy">إيه اللي بيتبعت بالظبط؟</a></div>' +
      '<p class="small" style="margin:12px 0 0">مفيش أي حاجة بتتبعت أوتوماتيك — الطلب بيحصل بس لما تدوس الزرار ده.</p>' +
      '<p class="small" style="margin:8px 0 0;color:var(--high)"><strong>تحذير:</strong> الزرار ده بيبعت <strong>اللينك كامل</strong> لـVirusTotal. متبعتهوش لو فيه باسورد أو توكن أو لينك استرجاع حساب — الجزء الحساس ده مش محتاجينه عشان نحلل شكل اللينك.</p>'
    );
  }

  function loadingHtml() {
    return shell('<p class="small" style="margin:4px 0 0"><span class="spinner" style="border-color:rgba(12,97,87,.25);border-top-color:var(--brand)"></span> ' +
      "بنسأل VirusTotal عن اللينك ده…</p>");
  }

  function statBox(label, value, tone) {
    return '<div class="rep-stat ' + (tone || "") + '"><span class="rep-num">' + esc(value) + '</span><span class="rep-lbl">' + esc(label) + "</span></div>";
  }

  function resultHtml(url, r) {
    var perma = r.permalink || ("https://www.virustotal.com/gui/search/" + encodeURIComponent(url));
    var sentNote = '<p class="small" style="margin:10px 0 0">اللينك اتبعت لسيرفر المشروع ومنه لـVirusTotal عشان السؤال ده. ' +
      "مفيش أي حاجة تانية بتتبعت، وإحنا مش بنضمن إيه اللي VirusTotal بتحتفظ بيه بعد الطلب — " +
      '<a href="https://docs.virustotal.com/docs/privacy-policy" target="_blank" rel="noopener noreferrer">سياسة خصوصية VirusTotal</a> هي المرجع. ' +
      '<a href="#/privacy">تفاصيل الخصوصية هنا</a>.</p>';

    if (r.error === "not_analyzed") {
      return shell('<p class="small" style="margin:4px 0 10px"><strong>VirusTotal معندهوش تحليل سابق للينك ده.</strong> ده مش معناه إنه آمن — معناه إن محدش فحصه قبل كده.</p>' +
        '<p class="small">لو عايز تفحصه بنفسك على موقعهم، ده بيعمل فحص جديد عندهم — وفحص VirusTotal الجديد بيبقى علني. القرار ليك:</p>' +
        '<div class="row"><a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">افحصه على VirusTotal</a></div>' +
        sentNote);
    }

    if (r.error === "rate_limited") {
      var wait = Number(r.retry_after_seconds) || 60;
      return shell('<p class="small" style="margin:4px 0 0"><strong>الحد المسموح للفحص خلص دلوقتي.</strong> VirusTotal public API مسموح له ٤ طلبات في الدقيقة و٥٠٠ في اليوم، وإحنا ملتزمين بالحد. جرّب تاني بعد ' +
        Math.max(1, Math.round(wait)) + " ثانية، أو افحص على موقعهم مباشرة.</p>" +
        '<div class="row" style="margin-top:10px"><a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">VirusTotal</a></div>', "warn");
    }

    if (r.error === "timeout" || r.error === "network") {
      return shell('<p class="small" style="margin:4px 0 0"><strong>مش قادرين نوصل لخدمة السمعة دلوقتي.</strong> ممكن النت عندك، أو الخدمة واقفة. تحليل شكل اللينك فوق شغال عادي ومتأثرش.</p>' +
        '<div class="row" style="margin-top:10px"><button class="btn ghost small" type="button" data-rep-retry>جرّب تاني</button>' +
        '<a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">VirusTotal</a></div>', "warn");
    }

    if (!r.ok) {
      return shell('<p class="small" style="margin:4px 0 0"><strong>خدمة السمعة رجّعت خطأ.</strong> (' + esc(r.error || "unknown") + ")" +
        " — تحليل شكل اللينك فوق متأثرش.</p>" +
        '<div class="row" style="margin-top:10px"><a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">VirusTotal</a></div>', "warn");
    }

    var s = r.stats || {};
    var detections = (Number(s.malicious) || 0) + (Number(s.suspicious) || 0);
    var total = Number(r.total) || 0;
    var age = r.last_analysis_date ? ageDays(r.last_analysis_date) : null;
    var tone = detections > 0 ? "bad" : (total > 0 ? "good" : "warn");
    var headline;
    if (detections > 0) headline = "محركات كشفته: " + detections + " من " + total;
    else if (total > 0) headline = "مفيش محرك كشفه من " + total;
    else headline = "مفيش نتيجة واضحة";

    var body = '<p class="rep-headline ' + tone + '">' + esc(headline) + "</p>" +
      '<div class="rep-stats">' +
      statBox("كشفوه كخطر", Number(s.malicious) || 0, (Number(s.malicious) || 0) ? "bad" : "") +
      statBox("مشبوه", Number(s.suspicious) || 0, (Number(s.suspicious) || 0) ? "warn" : "") +
      statBox("قالوا سليم", Number(s.harmless) || 0, "") +
      statBox("مفيش رأي", Number(s.undetected) || 0, "") +
      "</div>";

    if (r.last_analysis_date) {
      body += '<p class="small" style="margin:12px 0 0">آخر تحليل: <strong>' + esc(fmtDate(r.last_analysis_date)) + "</strong>" +
        (age != null && age > 90 ? ' <span class="rep-stale">— قديم، النتيجة ممكن تكون مش محدثة</span>' : "") + "</p>";
    }

    body += '<p class="small" style="margin:8px 0 0">' + (detections > 0
      ? "النتيجة دي من محركات فيروسات حقيقية، لكنها مش حكم نهائي — ومش معناها إن الموقع سليم لو الرقم صفر."
      : "صفر كشف مش شهادة أمان: ممكن يكون لينك جديد محدش شافه، أو نصب لسه مش معروف للمحركات.") + "</p>";

    body += sentNote;

    body += '<div class="row" style="margin-top:12px"><a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">التقرير الكامل على VirusTotal</a></div>';

    return shell(body, tone);
  }

  /* ---------- التركيب: عرض بس، من غير أي طلب ---------- */
  function mount(url) {
    var box = document.getElementById("repBox");
    if (!box) return;
    if (!/^https?:\/\//i.test(url)) {
      box.innerHTML = shell('<p class="small" style="margin:4px 0 0">اللينك ده مش http/https، فمفيش فحص سمعة ليه.</p>');
      return;
    }
    box.innerHTML = idleHtml();
    var go = box.querySelector("[data-rep-go]");
    if (go) go.addEventListener("click", function () {
      box.innerHTML = loadingHtml();
      request(url).then(function (r) {
        box.innerHTML = resultHtml(url, r);
        bindRetry(box, url);
      });
    });
  }

  function bindRetry(box, url) {
    var retry = box.querySelector("[data-rep-retry]");
    if (retry) retry.addEventListener("click", function () {
      delete memo[url];
      box.innerHTML = loadingHtml();
      request(url).then(function (r) { box.innerHTML = resultHtml(url, r); bindRetry(box, url); });
    });
  }

  window.EfhasReputation = { WORKER: WORKER, mount: mount };
})();
