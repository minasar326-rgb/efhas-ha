/* افحصها — الواجهة والراوتر. كل حاجة في المتصفح، مفيش أي طلب شبكة. */
(function () {
  "use strict";
  var E = window.EfhasEngine;
  var HISTORY_KEY = "efhas.history.v1";
  var MAX_HISTORY = 40;
  var state = { lastResult: null, qrPayload: null, qrImage: null, camera: null };

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function $(sel, root) { return (root || document).querySelector(sel); }
  function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function fmtDate(iso) {
    try {
      var d = new Date(iso);
      return d.toLocaleString("ar-EG", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
    } catch (e) { return ""; }
  }
  function uid() { return "h" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6); }

  /* ---------- السجل (محلي) ---------- */
  function loadHistory() {
    try { var v = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]"); return Array.isArray(v) ? v : []; }
    catch (e) { return []; }
  }
  function saveHistory(list) {
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, MAX_HISTORY))); } catch (e) {}
  }
  function addHistory(res) {
    var list = loadHistory();
    var item = { id: uid(), url: res.analyzedUrl, level: res.level, score: res.score, ts: res.scannedAt };
    list.unshift(item);
    saveHistory(list);
    return item.id;
  }

  /* ---------- التنقل ---------- */
  function go(path) { location.hash = "#" + path; }
  function currentRoute() {
    var h = location.hash.replace(/^#/, "") || "/";
    var qs = "", qi = h.indexOf("?");
    if (qi !== -1) { qs = h.slice(qi + 1); h = h.slice(0, qi); }
    if (h.charAt(0) !== "/") h = "/" + h;
    var parts = h.split("/").filter(Boolean);
    return { path: "/" + (parts[0] || ""), sub: parts[1] || "", query: qs };
  }

  /* ---------- الأداة ---------- */
  function runScan(raw, source) {
    var res = E.analyze(raw);
    if (!res.ok && !res.invalid) return { error: res.error };
    res.source = source || "لينك";
    res.fresh = true;
    state.lastResult = res;
    if (!res.invalid) res.historyId = addHistory(res);
    return { result: res };
  }
  function showResult(res, replace) {
    state.lastResult = res;
    if (replace) history.replaceState(null, "", "#/result"); else go("/result");
  }

  /* ---------- عناصر مشتركة ---------- */
  function levelClass(l) { return l === "high" ? "high" : (l === "mid" ? "mid" : "low"); }
  function reasonsHtml(res) {
    if (!res.reasons.length) {
      return '<div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M20 6 9 17l-5-5"/></svg></div>' +
        "<b>مفيش أي مؤشر خطر في شكل اللينك</b>" +
        '<span class="small">وده مش معناه إنه آمن — الفحص على الشكل بس.</span></div>';
    }
    var order = { high: 0, mid: 1, low: 2 };
    var list = res.reasons.slice().sort(function (a, b) { return order[a.sev] - order[b.sev]; });
    return list.map(function (r) {
      var tagText = r.sev === "high" ? "مؤشر قوي" : (r.sev === "mid" ? "مؤشر متوسط" : "ملاحظة");
      var src = (r.sources && r.sources.length)
        ? r.sources.map(function (x) {
            return '<a href="' + esc(x.url) + '" target="_blank" rel="noopener noreferrer">' + esc(x.label) + "</a>";
          }).join(" · ")
        : "مفيش مصدر مباشر للقاعدة دي — اجتهاد فريق المشروع";
      return '<div class="reason sev-' + r.sev + '"><div class="reason-head"><span class="tag ' + r.sev + '">' + tagText + "</span>" +
        "<div><h3>" + esc(r.title) + "</h3><p>" + esc(r.detail) + "</p>" +
        (r.fix ? '<p class="fix">إيه اللي تعمله: ' + esc(r.fix) + "</p>" : "") +
        '<p class="src">المصدر: ' + src + " · الوزن: " + r.weight + " (اجتهادي)</p>" +
        "</div></div></div>";
    }).join("");
  }

  function verdictHtml(res) {
    if (res.invalid) {
      return '<div class="verdict invalid"><div class="verdict-inner">' +
        '<span class="verdict-label">مش لينك صالح</span>' +
        "<h1>اللينك ده مش صالح</h1>" +
        '<p class="summary">سبب المشكلة: <strong>' + esc(res.hostDetail || res.error || "") + "</strong></p>" +
        '<p class="small" style="margin:10px 0 0">اسم الدومين مكتوب بشكل مش ممكن يكون موجود أصلًا، فمفيش تحليل ولا فحص سمعة اتعمل عليه — ' +
        "الدرجة 0 من 100 لأن اللينك نفسه مش صالح، مش لأنه آمن.</p>" +
        '<div class="url-box mono" style="margin-top:14px">' + esc(res.analyzedUrl || res.input) + "</div>" +
        '<div class="row" style="margin-top:18px">' +
        '<button class="btn" type="button" id="againBtn">افحص لينك تاني</button>' +
        '<a class="btn ghost" href="#/how">ليه اللينك ده مش صالح؟</a>' +
        "</div></div></div>";
    }
    var lc = levelClass(res.level);
    return '<div class="verdict ' + lc + '"><div class="verdict-inner">' +
      '<div class="verdict-top">' +
      '<div class="gauge" style="--v:' + res.score + '"><span>' + res.score + "<small>من 100</small></span></div>" +
      '<div class="verdict-copy">' +
      '<span class="verdict-label">' + esc(res.levelLabel) + "</span>" +
      "<h1>" + esc(res.headline) + "</h1>" +
      '<p class="score-line">الدرجة = مجموع أوزان القواعد اللي ظهرت، مش احتمال.</p>' +
      "</div></div>" +
      '<p class="summary">' + esc(res.summary) + "</p>" +
      "</div></div>";
  }

  function limitsHtml() {
    return '<div class="note"><p><strong>اللي الفحص المحلي ده ما شافهوش:</strong> إحنا ما فتحناش اللينك، ما تبعناش التحويلات، وما فحصنا الملفات. ' +
      "التحقق من وجود الدومين بيسأل Cloudflare DNS وسجل RDAP عن اسم الدومين بس. " +
      "سمعة اللينك (لو دوست عليها) بتيجي من VirusTotal، وهي رأي محركات فيروسات في اللينك — مش شكل الموقع ولا نيته. " +
      "يعني ممكن يكون لينك شكله عادي وموقعه نفسه مخترق، أو لينك مختصر مخبّي وجهة وحشة.</p>" +
      '<p class="small">التفاصيل الكاملة: <a href="#/how">إزاي بنفحص</a></p></div>';
  }
  function externalChecksHtml(res) {
    var u = encodeURIComponent(res.analyzedUrl);
    return '<div class="card"><h3 style="margin-top:0">تحب تشوف تقارير تانية بنفسك؟</h3>' +
      '<p class="small">الأدوات دي بتفتح اللينك على سيرفرات طرف تالت (مش عندنا). أول ما تدوس، اللينك بيتبعتلهم — القرار ليك. تقرير VirusTotal اللي فوق إحنا اللي جبناه.</p>' +
      '<div class="row">' +
      '<a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/gui/search/' + u + '">VirusTotal</a>' +
      '<a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="https://urlscan.io/livescan/?url=' + u + '">urlscan.io</a>' +
      '<a class="btn ghost small" target="_blank" rel="noopener noreferrer" href="https://transparencyreport.google.com/safe-browsing/search?url=' + u + '">Google Safe Browsing</a>' +
      "</div></div>";
  }

  /* ---------- 1) الرئيسية ---------- */
  function viewHome() {
    return '<section class="hero">' +
      '<div class="eyebrow">هاكاثون صناع المستقبل الرقمي</div>' +
      "<h1>قبل ما تدوس على لينك، افحصه</h1>" +
      '<p class="lead">الصق لينك أو امسح كود QR، والأداة تقرا شكل اللينك وتقولك مؤشرات الخطر اللي فيه وليه. ' +
      "وبتضيف رأي محركات VirusTotal في اللينك نفسه. تحليل الشكل بيحصل في متصفحك.</p>" +
      '<form id="homeForm" novalidate>' +
      '<div class="scanbar">' +
      '<label for="homeUrl" style="position:absolute;inset-inline-start:-9999px">اللينك</label>' +
      '<input class="input" id="homeUrl" name="url" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="https://example.com" />' +
      '<button class="btn" type="submit">افحص اللينك</button>' +
      '<button class="btn ghost" type="button" id="homeQr">كود QR</button>' +
      "</div></form>" +
      '<div class="form-msg err" id="homeMsg"></div>' +
      '<div class="quick"><span class="lbl">جرّب:</span>' +
      '<button type="button" data-try="https://www.fawry.com">fawry.com</button>' +
      '<button type="button" data-try="https://fawry-verify.top/login">fawry-verify.top</button>' +
      '<button type="button" data-try="http://arnazon.com/account">arnazon.com</button>' +
      '<button type="button" data-try="https://bit.ly/3xample">bit.ly</button>' +
      "</div>" +
      '<p class="trustline"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 20 6v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10V6l8-3Z"/><path d="m9 12 2 2 4-4"/></svg>' +
      "اللصق وفك الكود محليين تمامًا. لما تدوس «افحص اللينك»: اسم الدومين بس بيتبعت لـCloudflare DNS وسجل RDAP — مش اللينك كامل.</p>" +
      '<div class="steps-strip">' +
      "<div><b>١. بنقرا اللينك</b><span>بنستخرج الدومين الحقيقي من غير ما نفتح اللينك، وبنفك أي ترميز مخفي زي punycode.</span></div>" +
      "<div><b>٢. بنطبّق قواعد موثقة</b><span>تقليد خدمات مصرية، حروف متشابهة، IP بدل دومين، اختصارات، امتدادات مشبوهة — كل قاعدة بمصدرها.</span></div>" +
      "<div><b>٣. بنقولك ليه</b><span>كل مؤشر بيظهر بالمصري مع مصدره ووزنه، وجنبه اللي الأداة ما بتعرفوش.</span></div>" +
      "</div></section>" +

      '<div class="grid two" style="margin-top:16px">' +
      '<a class="tile" href="#/qr"><b>عندك كود QR؟</b><span>ارفع صورة الكود أو استخدم الكاميرا، وهنعرض اللينك اللي جواه قبل أي تحليل.</span></a>' +
      '<a class="tile" href="#/history"><b>آخر اللي فحصته</b><span>سجل محلي على جهازك بس — بيتحذف في أي وقت.</span></a>' +
      "</div>" +

      '<div class="note" style="margin-top:16px"><p><strong>بصراحة:</strong> القواعد ثابتة (rules) — مش ذكاء اصطناعي، ومش بتكشف كل النصب. ' +
      'بتحلل شكل اللينك، وبتضيف سمعة من VirusTotal، والحكم النهائي ليك. <a href="#/how">المنهجية والمصادر كاملة</a>.</p></div>';
  }

  /* ---------- 2) الفحص ---------- */
  function viewScan() {
    return "<h1>الفحص</h1>" +
      '<p class="lead">اكتب اللينك زي ما هو (بمسافات أو من غير https — مش مشكلة). الأداة مش بتفتحه.</p>' +
      '<div class="card"><form id="scanForm" novalidate>' +
      '<label class="field" for="scanUrl">اللينك أو النص اللي عايز تفحصه</label>' +
      '<textarea class="input" id="scanUrl" name="url" spellcheck="false" placeholder="https://example.com/path?x=1"></textarea>' +
      '<p class="hint" style="margin:12px 0 0">اللصق لوحده محلي تمامًا. لما تدوس «افحص اللينك»: اسم الدومين بس بيتبعت لـCloudflare DNS وسجل RDAP عشان نتأكد إنه مسجل — مش اللينك كامل ولا المسار.</p>' +
      '<div class="row" style="margin-top:12px"><button class="btn" type="submit">افحص اللينك</button>' +
      '<button class="btn ghost" type="button" id="scanPaste">الصق من الحافظة</button>' +
      '<a class="btn ghost" href="#/qr">امسح QR بدل كده</a></div>' +
      '<div class="form-msg err" id="scanMsg"></div></form></div>' +

      '<h2>الخطوات اللي بتحصل بالترتيب</h2>' +
      '<ol class="steps">' +
      "<li><strong>تنضيف النص:</strong> بنشيل المسافات والحروف المخفية اللي بتتستخدم لتضليل العين.</li>" +
      "<li><strong>قراءة الدومين الحقيقي:</strong> بنفصل البروتوكول والـsubdomains والمسار، وبنحدد الدومين الأساسي (مش اللي مكتوب في النص).</li>" +
      "<li><strong>فك الترميز:</strong> لو الدومين فيه <span class=\"mono\">xn--</span> بنفك الـpunycode ونعرض الشكل الحقيقي.</li>" +
      "<li><strong>كشف الحيل:</strong> علامة <span class=\"mono\">@</span>، عنوان IP بدل الدومين، حروف متشابهة من لغات مختلفة، بورت غريب.</li>" +
      "<li><strong>المقارنة بخدمات معروفة:</strong> بنقارن الدومين بقائمة خدمات مصرية (بنوك، محافظ، فوري، إنستاباي، شحن) وبنكشف التقليد بحرف زيادة أو ناقص.</li>" +
      "<li><strong>قواعد إضافية:</strong> امتدادات مشبوهة، اختصارات اللينك، وجود https، طول اللينك، عدد الـsubdomains، ملفات للتحميل.</li>" +
      "<li><strong>الجمع:</strong> كل مؤشر له وزن، والمجموع بيتحوّل لدرجة من 100 وتصنيف: مفيش مؤشرات / متوسط / عالي.</li>" +
      "<li><strong>سمعة اللينك:</strong> بعد كده الصفحة بتسأل سيرفر المشروع (Cloudflare Worker) عن تقرير VirusTotal للينك، وبتعرض عدد المحركات اللي كشفته وتاريخ آخر تحليل. لو الخدمة مش متاحة أو الحد خلص، الصفحة بتقول كده وبتكمل بتحليل الشكل.</li>" +
      "</ol>" +
      limitsHtml() +
      '<p class="small">قائمة الخدمات اللي بنقارن بيها ظاهرة كلها في <a href="#/brands">صفحة الخدمات</a>.</p>';
  }

  /* ---------- 3) النتيجة ---------- */
  function viewResult(route) {
    var res = state.lastResult;
    if (route.sub) {
      var item = loadHistory().filter(function (x) { return x.id === route.sub; })[0];
      if (item) {
        var again = E.analyze(item.url);
        if (again.ok) { res = again; res.historyId = item.id; }
      }
    }
    if (!res) {
      return "<h1>مفيش نتيجة</h1>" +
        '<div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg></div>' +
        "<b>لسه مفيش لينك اتفحص</b><span class=\"small\">اكتب لينك في الرئيسية أو افحص كود QR، والنتيجة هتظهر هنا.</span>" +
        '<div style="margin-top:14px"><a class="btn small" href="#/">افحص لينك</a></div></div>';
    }
    if (res.invalid) return verdictHtml(res);
    var lc = levelClass(res.level);
    return verdictHtml(res) +
      '<div id="domainBox" style="margin-top:16px"></div>' +
      '<div id="repBox" style="margin-top:16px"></div>' +
      '<div class="card" style="margin-top:16px">' +
      '<div class="eyebrow">اللينك اللي اتحلل حرفيًا</div>' +
      '<div class="url-box mono">' + esc(res.analyzedUrl) + "</div>" +
      '<dl class="kv" style="margin-top:14px">' +
      "<dt>الدومين الأساسي</dt><dd class=\"mono\">" + esc(res.registrable) + "</dd>" +
      "<dt>المضيف (host)</dt><dd class=\"mono\">" + esc(res.host) + "</dd>" +
      (res.decodedHost !== res.host ? "<dt>بعد فك الترميز</dt><dd class=\"mono\">" + esc(res.decodedHost) + "</dd>" : "") +
      "<dt>البروتوكول</dt><dd class=\"mono\">" + esc(res.scheme) + (res.schemeAssumed ? " (افتراضي — اللينك مكتوب من غير بروتوكول)" : "") + "</dd>" +
      "<dt>الامتداد</dt><dd class=\"mono\">." + esc(res.tld) + "</dd>" +
      "<dt>عدد الـsubdomains</dt><dd>" + res.subCount + "</dd>" +
      "<dt>طول اللينك</dt><dd>" + res.length + " حرف</dd>" +
      (res.officialBrand ? "<dt>الخدمة</dt><dd>" + esc(res.officialBrand) + " (دومين رسمي في قائمتنا)</dd>" : "") +
      (res.source ? "<dt>طريقة الإدخال</dt><dd>" + esc(res.source) + "</dd>" : "") +
      "</dl></div>" +

      "<h2>الأسباب (" + res.reasons.length + ")</h2>" +
      '<p class="small" style="margin:-4px 0 12px">كل سبب مكتوب جنبه مصدره. القواعد والمصادر والأوزان كلها في <a href="#/how">إزاي بنفحص</a> — والأوزان اجتهاد فريق المشروع، مش معيار صناعي.</p>' +
      reasonsHtml(res) +

      (res.positives.length ? '<div class="card"><h3 style="margin-top:0">حاجات شكلها طبيعي</h3><ul class="checklist">' +
        res.positives.map(function (p) { return "<li>" + esc(p) + "</li>"; }).join("") +
        "</ul><p class=\"small\" style=\"margin-bottom:0\">دي ملاحظات على الشكل برضه، مش شهادة أمان.</p></div>" : "") +

      limitsHtml() +
      externalChecksHtml(res) +

      '<div class="row" style="margin-top:18px">' +
      '<button class="btn" type="button" id="againBtn">افحص لينك تاني</button>' +
      '<button class="btn ghost" type="button" id="copyBtn">انسخ النتيجة</button>' +
      '<a class="btn ghost" href="#/history">السجل</a>' +
      (res.historyId ? '<button class="btn ghost" type="button" id="delBtn" data-id="' + esc(res.historyId) + '">احذف من السجل</button>' : "") +
      "</div>";
  }

  function applyDomainVerdict(r) {
    var v = document.querySelector(".verdict");
    if (!v || !r) return;
    var lbl = v.querySelector(".verdict-label");
    var h1 = v.querySelector("h1");
    var sum = v.querySelector(".summary");
    var gauge = v.querySelector(".gauge");
    var gspan = gauge ? gauge.querySelector("span") : null;
    if (r.registered === false) {
      v.classList.remove("low", "mid");
      v.classList.add("high");
      if (lbl) lbl.textContent = "الدومين مش مسجل";
      if (h1) h1.textContent = "الدومين ده مش مسجل — متفتحش اللينك";
      if (sum) sum.textContent = "سجل التسجيل (RDAP) بيقول إن اسم الدومين ده مش متسجل خالص، فمفيش موقع حقيقي ممكن يكون وراه. الفحص المحلي لشكل اللينك مبقاش هو المهم هنا.";
      if (gauge) gauge.style.setProperty("--v", "100");
      if (gspan) gspan.innerHTML = "100<small>من 100</small>";
    } else if (r.registered === true && r.dns && (r.dns.status === 3 || r.dns.status === 2)) {
      v.classList.remove("low");
      v.classList.add("mid");
      if (lbl) lbl.textContent = "الدومين مش بيرد";
      if (h1) h1.textContent = "الدومين مسجل بس مش شغال دلوقتي";
      if (sum) sum.textContent = "الاسم متسجل، لكن مفيش سجل DNS بيرد عليه دلوقتي. لينك على دومين مش شغال مش هيفتحلك حاجة حقيقية — وممكن يكون جديد أو متوقف.";
    }
  }

  /* ---------- الراوتر ---------- */
  var ROUTES = {
    "/": { title: "افحصها — فاحص اللينكات وأكواد QR", view: viewHome },
    "/scan": { title: "الفحص — افحصها", view: viewScan },
    "/result": { title: "النتيجة — افحصها", view: viewResult },
    "/qr": { title: "فحص كود QR — افحصها", view: function () { return window.EfhasViews.qr(state); } },
    "/history": { title: "السجل — افحصها", view: function () { return window.EfhasViews.history(state); } },
    "/how": { title: "إزاي بنفحص — افحصها", view: function () { return window.EfhasViews.how(state); } },
    "/learn": { title: "تعلّم — افحصها", view: function () { return window.EfhasViews.learn(state); } },
    "/faq": { title: "الأسئلة الشائعة — افحصها", view: function () { return window.EfhasViews.faq(state); } },
    "/brands": { title: "الخدمات اللي بنقارن بيها — افحصها", view: function () { return window.EfhasViews.brands(state); } },
    "/privacy": { title: "الخصوصية — افحصها", view: function () { return window.EfhasViews.privacy(state); } },
    "/about": { title: "عن المشروع — افحصها", view: function () { return window.EfhasViews.about(state); } }
  };

  function setNav(path) {
    $$(".site-nav a").forEach(function (a) {
      if (a.getAttribute("data-route") === path) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    var nav = $("#siteNav"); if (nav) nav.classList.remove("open");
    var t = $("#navToggle"); if (t) t.setAttribute("aria-expanded", "false");
  }

  function render() {
    var route = currentRoute();
    var def = ROUTES[route.path] || ROUTES["/"];
    var app = $("#app");
    app.innerHTML = def.view(route);
    document.title = def.title;
    setNav(ROUTES[route.path] ? route.path : "/");
    window.scrollTo({ top: 0, behavior: "instant" in document.documentElement.style ? "instant" : "auto" });
    bind(route);
  }

  function showMsg(id, text) {
    var el = $("#" + id);
    if (!el) return;
    el.textContent = text;
    el.classList.add("show");
  }

  function bind(route) {
    var homeForm = $("#homeForm");
    if (homeForm) {
      homeForm.addEventListener("submit", function (e) {
        e.preventDefault();
        var val = $("#homeUrl").value;
        var out = runScan(val, "لينك");
        if (out.error) { showMsg("homeMsg", out.error); return; }
        showResult(out.result);
      });
      $$("[data-try]").forEach(function (b) {
        b.addEventListener("click", function () {
          $("#homeUrl").value = b.getAttribute("data-try");
          homeForm.dispatchEvent(new Event("submit"));
        });
      });
      var qb = $("#homeQr"); if (qb) qb.addEventListener("click", function () { go("/qr"); });
    }
    var scanForm = $("#scanForm");
    if (scanForm) {
      scanForm.addEventListener("submit", function (e) {
        e.preventDefault();
        var out = runScan($("#scanUrl").value, "لينك");
        if (out.error) { showMsg("scanMsg", out.error); return; }
        showResult(out.result);
      });
      var paste = $("#scanPaste");
      if (paste) paste.addEventListener("click", function () {
        if (navigator.clipboard && navigator.clipboard.readText) {
          navigator.clipboard.readText().then(function (t) { $("#scanUrl").value = t; }).catch(function () {
            showMsg("scanMsg", "المتصفح منع القراءة من الحافظة. الصق بـCtrl+V.");
          });
        } else showMsg("scanMsg", "الصق بـCtrl+V.");
      });
    }
    var again = $("#againBtn");
    if (again) again.addEventListener("click", function () { go("/scan"); });
    var copy = $("#copyBtn");
    if (copy) copy.addEventListener("click", function () {
      var r = state.lastResult; if (!r) return;
      var text = "افحصها — " + r.levelLabel + " (" + r.score + "/100)\n" + r.analyzedUrl + "\n" +
        r.reasons.map(function (x) { return "- " + x.title; }).join("\n");
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { copy.textContent = "اتنسخت ✓"; }, function () { copy.textContent = "مش قادر أنسخ"; });
      }
    });
    var del = $("#delBtn");
    if (del) del.addEventListener("click", function () {
      var id = del.getAttribute("data-id");
      saveHistory(loadHistory().filter(function (x) { return x.id !== id; }));
      del.textContent = "اتحذف ✓";
      del.disabled = true;
    });
    if (route.path === "/result" && state.lastResult) {
      var r0 = state.lastResult;
      if (!r0.invalid) {
        var autoDomain = !!r0.fresh && !r0.isIp;
        if (window.EfhasDomain) window.EfhasDomain.mount(r0.registrable, { auto: autoDomain, onResult: applyDomainVerdict });
        r0.fresh = false;
        if (window.EfhasReputation) window.EfhasReputation.mount(r0.analyzedUrl);
      }
    }
    if (route.path === "/qr") window.EfhasViews.bindQr(state, runScan, showResult, showMsg);
    if (route.path === "/history") window.EfhasViews.bindHistory(state, render);
  }

  window.addEventListener("hashchange", render);
  document.addEventListener("DOMContentLoaded", function () {
    var t = $("#navToggle");
    if (t) t.addEventListener("click", function () {
      var nav = $("#siteNav");
      var open = nav.classList.toggle("open");
      t.setAttribute("aria-expanded", open ? "true" : "false");
    });
    render();
  });

  window.EfhasApp = { runScan: runScan, showResult: showResult, go: go, state: state, esc: esc, loadHistory: loadHistory, saveHistory: saveHistory, addHistory: addHistory, levelClass: levelClass, reasonsHtml: reasonsHtml, verdictHtml: verdictHtml, limitsHtml: limitsHtml, fmtDate: fmtDate };
})();
