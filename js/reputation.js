/* افحصها — فحص سمعة اللينك (VirusTotal عن طريق Cloudflare Worker بتاع المشروع).
   مفتاح VirusTotal مش في الملف ده ولا في أي ملف في الصفحة: متخزن كـ secret في الـWorker.
   اللي بيتبعت هو اللينك اللي المستخدم بيفحصه، وبس. */
(function () {
  "use strict";

  var WORKER = "https://efhas-vt.sareanymina.workers.dev";
  var TIMEOUT_MS = 12000;
  var OFF_KEY = "efhas.rep.off.v1";
  var memo = {};

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function isOff() {
    try { return localStorage.getItem(OFF_KEY) === "1"; } catch (e) { return false; }
  }
  function setOff(v) {
    try {
      if (v) localStorage.setItem(OFF_KEY, "1");
      else localStorage.removeItem(OFF_KEY);
    } catch (e) {}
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

  /* ---------- الطلب ---------- */
  function request(url) {
    if (memo[url]) return Promise.resolve(memo[url]);
    var ctl = null, timer = null;
    var opts = { method: "GET", mode: "cors", cache: "no-store", headers: { accept: "application/json" } };
    if (typeof AbortController === "function") {
      ctl = new AbortController();
      opts.signal = ctl.signal;
    }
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

  function loadingHtml() {
    return shell('<p class="small" style="margin:6px 0 0">بنسأل VirusTotal عن اللينك ده… ثانية واحدة.</p>');
  }

  function offHtml() {
    return shell('<p class="small" style="margin:6px 0 8px">فحص السمعة متوقف من عندك. شكل اللينك اتحلل في المتصفح بس، ومفيش حاجة اتبعتت لأي سيرفر.</p>' +
      '<button class="btn ghost small" type="button" data-rep-on>شغّل فحص السمعة تاني</button>');
  }

  function statBox(label, value, tone) {
    return '<div class="rep-stat ' + (tone || "") + '"><span class="rep-num">' + esc(value) + "</span><span class=\"rep-lbl\">" + esc(label) + "</span></div>";
  }

  function resultHtml(url, r) {
    var perma = r.permalink || ("https://www.virustotal.com/gui/search/" + encodeURIComponent(url));

    if (r.error === "not_analyzed") {
      return shell('<p class="small" style="margin:6px 0 10px"><strong>VirusTotal معندهوش تحليل سابق للينك ده.</strong> ده مش معناه إنه آمن — معناه إن محدش فحصه قبل كده.</p>' +
        '<p class="small">لو عايز تفحصه بنفسك على VirusTotal، اللينك هيتسجل عندهم ويبقى ظاهر للمجتمع (فحص VirusTotal علني). القرار ليك:</p>' +
        '<div class="row"><a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">افحصه على VirusTotal</a></div>');
    }

    if (r.error === "rate_limited") {
      var wait = Number(r.retry_after_seconds) || 60;
      return shell('<p class="small" style="margin:6px 0 0"><strong>الحد المسموح للفحص خلص دلوقتي.</strong> VirusTotal public API مسموح له ٤ طلبات في الدقيقة و٥٠٠ في اليوم، وإحنا ملتزمين بالحد. جرّب تاني بعد ' +
        Math.max(1, Math.round(wait)) + " ثانية، أو افحص على موقعهم مباشرة.</p>" +
        '<div class="row" style="margin-top:10px"><a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">VirusTotal</a></div>', "warn");
    }

    if (r.error === "timeout" || r.error === "network") {
      return shell('<p class="small" style="margin:6px 0 0"><strong>مش قادرين نوصل لخدمة السمعة دلوقتي.</strong> ممكن النت عندك، أو الخدمة واقفة. فحص شكل اللينك فوق شغال عادي ومتأثرش.</p>' +
        '<div class="row" style="margin-top:10px"><button class="btn ghost small" type="button" data-rep-retry>جرّب تاني</button>' +
        '<a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">VirusTotal</a></div>', "warn");
    }

    if (!r.ok) {
      return shell('<p class="small" style="margin:6px 0 0"><strong>خدمة السمعة رجّعت خطأ.</strong> (' + esc(r.error || "unknown") + ')' +
        ' — فحص شكل اللينك فوق متأثرش.</p>' +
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

    body += '<p class="small" style="margin:8px 0 0">اللينك ده اتبعت لسيرفر المشروع ومنه لـVirusTotal عشان الفحص. ' +
      'مفيش أي حاجة تانية بتتبعت. <a href="#/privacy">التفاصيل</a> · <a href="#" data-rep-off>إيقاف فحص السمعة</a></p>';

    body += '<div class="row" style="margin-top:12px"><a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="' + esc(perma) + '">التقرير الكامل على VirusTotal</a></div>';

    return shell(body, tone);
  }

  /* ---------- التركيب في الصفحة ---------- */
  function mount(url) {
    var box = document.getElementById("repBox");
    if (!box) return;
    if (!/^https?:\/\//i.test(url)) {
      box.innerHTML = shell('<p class="small" style="margin:6px 0 0">اللينك ده مش http/https، فمفيش فحص سمعة ليه.</p>');
      return;
    }
    if (isOff()) {
      box.innerHTML = offHtml();
      bind(box, url);
      return;
    }
    box.innerHTML = loadingHtml();
    request(url).then(function (r) {
      box.innerHTML = resultHtml(url, r);
      bind(box, url);
    });
  }

  function bind(box, url) {
    var off = box.querySelector("[data-rep-off]");
    if (off) off.addEventListener("click", function (e) {
      e.preventDefault();
      setOff(true);
      mount(url);
    });
    var on = box.querySelector("[data-rep-on]");
    if (on) on.addEventListener("click", function () {
      setOff(false);
      mount(url);
    });
    var retry = box.querySelector("[data-rep-retry]");
    if (retry) retry.addEventListener("click", function () {
      delete memo[url];
      mount(url);
    });
  }

  window.EfhasReputation = { WORKER: WORKER, mount: mount, isOff: isOff, setOff: setOff };
})();
