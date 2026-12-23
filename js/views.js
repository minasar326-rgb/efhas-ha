/* صفحات: QR / السجل / إزاي بنفحص / تعلّم / الأسئلة / الخدمات / الخصوصية / عن المشروع */
(function () {
  "use strict";
  var V = {};
  var A = null; // EfhasApp, بيتظبط عند أول استخدام

  function app() { return A || (A = window.EfhasApp); }
  function esc(s) { return app().esc(s); }

  /* ================= 4) فحص كود QR ================= */
  V.qr = function (state) {
    return "<h1>فحص كود QR</h1>" +
      '<p class="lead">ارفع صورة كود QR أو استخدم الكاميرا. الكود بيتفك هنا في المتصفح — الصورة نفسها مش بتطلع من جهازك. ' +
      "وبنعرضلك اللينك اللي جواه بالظبط قبل أي تحليل.</p>" +
      '<p class="small" style="margin-top:-8px">فك الكود محلي بالكامل — الصورة والكاميرا مش بيطلعوا من جهازك. لما تدوس «افحص اللينك ده» بعد كده، اسم الدومين بس هو اللي بيتبعت لـCloudflare DNS وRDAP.</p>' +

      '<div class="grid two">' +
      '<div class="card"><h3 style="margin-top:0">من صورة على الجهاز</h3>' +
      '<div class="drop" id="qrDrop" tabindex="0" role="button" aria-label="اختر صورة كود QR">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M14 14h3v3h-3zM20 14v.01M14 20v.01M20 20v.01"/></svg>' +
      "<p style=\"margin:0 0 4px\"><strong>اختار صورة الكود</strong></p>" +
      '<p class="small" style="margin:0">أو اسحب الصورة وارميها هنا — PNG أو JPG</p>' +
      '<input type="file" id="qrFile" accept="image/*" hidden />' +
      "</div>" +
      '<div class="form-msg err" id="qrMsg"></div>' +
      '<div id="qrPreviewWrap" style="margin-top:12px"></div>' +
      "</div>" +

      '<div class="card"><h3 style="margin-top:0">بالكاميرا</h3>' +
      '<p class="small">بيشتغل على HTTPS وعلى متصفحات حديثة. الكاميرا بتقفل أول ما تسيب الصفحة.</p>' +
      '<div class="row"><button class="btn" type="button" id="qrCamStart">شغّل الكاميرا</button>' +
      '<button class="btn ghost" type="button" id="qrCamStop" disabled>وقّف</button></div>' +
      '<div id="qrCamWrap" style="margin-top:12px"></div>' +
      '<p class="small" id="qrCamNote" style="margin-top:8px">لو الكاميرا مش متاحة، استخدم صورة من الجهاز.</p>' +
      "</div></div>" +

      '<div id="qrPayload"></div>' +

      '<div class="note"><p><strong>حاجة مهمة:</strong> كود QR مجرد طريقة لتخزين نص. اللي بيفرق هو اللينك اللي جواه. ' +
      "الأداة بتقولك شكل اللينك ده إيه — ومش بتقولك إن صاحب الكود ناوي خير ولا شر.</p></div>";
  };

  function classifyPayload(text) {
    var t = String(text || "").trim();
    if (/^WIFI:/i.test(t)) return { type: "wifi", label: "بيانات شبكة واي فاي" };
    if (/^BEGIN:VCARD/i.test(t)) return { type: "vcard", label: "بطاقة تواصل (vCard)" };
    if (/^tel:/i.test(t)) return { type: "tel", label: "رقم تليفون" };
    if (/^mailto:/i.test(t)) return { type: "mailto", label: "عنوان إيميل" };
    if (/^smsto:|^sms:/i.test(t)) return { type: "sms", label: "رسالة SMS جاهزة" };
    if (/^https?:\/\//i.test(t) || /^www\./i.test(t) || /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/|$|\?|#)/i.test(t)) return { type: "url", label: "لينك" };
    return { type: "text", label: "نص عادي" };
  }

  function payloadHtml(text, imgDataUrl) {
    var kind = classifyPayload(text);
    var head = '<div class="card" style="margin-top:16px"><div class="eyebrow">اللي كان جوه الكود بالظبط</div>' +
      '<p class="small" style="margin-bottom:8px">نوع المحتوى: <strong>' + esc(kind.label) + "</strong></p>";
    var img = imgDataUrl ? '<img class="qr-preview" src="' + imgDataUrl + '" alt="صورة كود QR اللي اترفع" />' : "";

    if (kind.type === "url") {
      return head +
        '<div class="url-box mono" id="qrUrlText">' + esc(text) + "</div>" +
        '<p class="small" style="margin-top:10px">ده اللينك اللي الكود بيوصي عليه — مش اللينك اللي ممكن يبان في صورة أو كلام حوالين الكود.</p>' +
        '<div class="row" style="margin-top:12px"><button class="btn" type="button" id="qrScanBtn">افحص اللينك ده</button>' +
        '<button class="btn ghost" type="button" id="qrCopyBtn">انسخ اللينك</button>' +
        '<a class="btn ghost" href="#/">الرئيسية</a></div>' +
        (img ? '<div style="margin-top:14px">' + img + "</div>" : "") +
        "</div>";
    }
    var bodyText = text;
    if (kind.type === "wifi") {
      var ssid = (text.match(/S:([^;]*)/i) || [])[1] || "";
      bodyText = "الشبكة: " + (ssid || "(مش مقروء)") + "\n(كلمة السر مخفية في العرض لأمانك)";
    }
    return head +
      '<div class="url-box mono" style="white-space:pre-wrap">' + esc(bodyText) + "</div>" +
      '<div class="note warn" style="margin-top:12px"><p>الكود ده مش لينك، فمفيش لينك نفحصه. ' +
      "لو المحتوى نص أو بيانات، الحكم عليه ليك.</p></div>" +
      (img ? '<div style="margin-top:14px">' + img + "</div>" : "") +
      "</div>";
  }

  V.bindQr = function (state, runScan, showResult, showMsg) {
    var drop = document.getElementById("qrDrop");
    var file = document.getElementById("qrFile");
    var payloadEl = document.getElementById("qrPayload");

    function decodeFile(f) {
      if (!f) return;
      if (!/^image\//.test(f.type)) { showMsg("qrMsg", "اختار صورة (PNG أو JPG)."); return; }
      var reader = new FileReader();
      reader.onload = function () {
        var dataUrl = String(reader.result);
        var img = new Image();
        img.onload = function () {
          var canvas = document.createElement("canvas");
          var maxSide = 1400;
          var scale = Math.min(1, maxSide / Math.max(img.width, img.height));
          canvas.width = Math.max(1, Math.round(img.width * scale));
          canvas.height = Math.max(1, Math.round(img.height * scale));
          var ctx = canvas.getContext("2d", { willReadFrequently: true });
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          var data;
          try { data = ctx.getImageData(0, 0, canvas.width, canvas.height); }
          catch (e) { showMsg("qrMsg", "مش قادرين نقرا الصورة دي. جرّب صورة تانية."); return; }
          if (typeof window.jsQR !== "function") { showMsg("qrMsg", "مكتبة فك الكود مش محمّلة."); return; }
          var code = window.jsQR(data.data, data.width, data.height, { inversionAttempts: "attemptBoth" });
          if (!code || !code.data) {
            showMsg("qrMsg", "مفيش كود QR واضح في الصورة دي. جرّب صورة أوضح أو قريبة أكتر من الكود.");
            return;
          }
          document.getElementById("qrMsg").classList.remove("show");
          var thumb = img.width > 460 ? canvas.toDataURL("image/png") : dataUrl;
          payloadEl.innerHTML = payloadHtml(code.data, thumb);
          bindPayload(code.data, runScan, showResult);
          document.getElementById("qrPreviewWrap").innerHTML = "";
        };
        img.onerror = function () { showMsg("qrMsg", "الصورة مش مقروءة."); };
        img.src = dataUrl;
      };
      reader.readAsDataURL(f);
    }

    if (drop) {
      drop.addEventListener("click", function () { file.click(); });
      drop.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); file.click(); } });
      ["dragenter", "dragover"].forEach(function (ev) {
        drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add("over"); });
      });
      ["dragleave", "drop"].forEach(function (ev) {
        drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove("over"); });
      });
      drop.addEventListener("drop", function (e) {
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) decodeFile(e.dataTransfer.files[0]);
      });
    }
    if (file) file.addEventListener("change", function () { decodeFile(file.files && file.files[0]); });

    var startBtn = document.getElementById("qrCamStart");
    var stopBtn = document.getElementById("qrCamStop");
    var camWrap = document.getElementById("qrCamWrap");
    var camNote = document.getElementById("qrCamNote");

    function stopCam() {
      if (state.camera) {
        if (state.camera.raf) cancelAnimationFrame(state.camera.raf);
        state.camera.stream.getTracks().forEach(function (t) { t.stop(); });
        state.camera = null;
      }
      if (camWrap) camWrap.innerHTML = "";
      if (startBtn) startBtn.disabled = false;
      if (stopBtn) stopBtn.disabled = true;
    }
    V.stopCamera = stopCam;

    if (startBtn) startBtn.addEventListener("click", function () {
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        if (camNote) camNote.textContent = "المتصفح ده مش بيدعم الكاميرا. استخدم صورة من الجهاز.";
        return;
      }
      navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: "environment" } }, audio: false })
        .then(function (stream) {
          var video = document.createElement("video");
          video.className = "qr-video";
          video.setAttribute("playsinline", "");
          video.muted = true;
          video.srcObject = stream;
          camWrap.innerHTML = "";
          camWrap.appendChild(video);
          var canvas = document.createElement("canvas");
          var ctx = canvas.getContext("2d", { willReadFrequently: true });
          var last = 0;
          state.camera = { stream: stream, raf: 0 };
          startBtn.disabled = true; stopBtn.disabled = false;
          video.play();
          function tick(ts) {
            if (!state.camera) return;
            state.camera.raf = requestAnimationFrame(tick);
            if (ts - last < 180) return;
            last = ts;
            if (!video.videoWidth) return;
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0);
            var imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            var code = window.jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: "dontInvert" });
            if (code && code.data) {
              stopCam();
              payloadEl.innerHTML = payloadHtml(code.data, null);
              bindPayload(code.data, runScan, showResult);
              payloadEl.scrollIntoView({ behavior: "smooth", block: "start" });
            }
          }
          state.camera.raf = requestAnimationFrame(tick);
          if (camNote) camNote.textContent = "وجّه الكاميرا ناحية الكود وثبّتها.";
        })
        .catch(function (err) {
          if (camNote) camNote.textContent = "الكاميرا مش متاحة (" + (err && err.name ? err.name : "خطأ") + "). استخدم صورة من الجهاز.";
        });
    });
    if (stopBtn) stopBtn.addEventListener("click", stopCam);
  };

  function bindPayload(text, runScan, showResult) {
    var b = document.getElementById("qrScanBtn");
    if (b) b.addEventListener("click", function () {
      var out = runScan(text, "كود QR");
      if (out.error) { alert(out.error); return; }
      showResult(out.result);
    });
    var c = document.getElementById("qrCopyBtn");
    if (c) c.addEventListener("click", function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { c.textContent = "اتنسخ ✓"; });
      }
    });
  }

  /* ================= 5) السجل ================= */
  V.history = function () {
    var list = app().loadHistory();
    var head = "<h1>السجل</h1>" +
      '<p class="lead">كل الفحوصات اللي عملتها، محفوظة في متصفحك بس. مفيش حاجة منها بتطلع من جهازك، وبتتحذف من هنا في أي وقت.</p>';
    if (!list.length) {
      return head + '<div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/><path d="M12 8v4l3 2"/></svg></div>' +
        "<b>لسه مفيش فحوصات</b><span class=\"small\">أول لينك تفحصه هيظهر هنا، على جهازك بس.</span>" +
        '<div style="margin-top:14px"><a class="btn small" href="#/">افحص لينك</a></div></div>';
    }
    var items = list.map(function (h) {
      return '<div class="hist-item"><div class="hist-main">' +
        '<div class="hist-url mono">' + esc(h.url) + "</div>" +
        '<div class="hist-meta">' + esc(app().fmtDate(h.ts)) + " · " + h.score + " من 100</div>" +
        "</div>" +
        '<span class="pill ' + app().levelClass(h.level) + '">' + (h.level === "high" ? "عالي" : h.level === "mid" ? "متوسط" : "مفيش مؤشرات") + "</span>" +
        '<div class="row" style="gap:6px"><a class="btn ghost small" href="#/result/' + esc(h.id) + '">افتح</a>' +
        '<button class="btn ghost small" type="button" data-del="' + esc(h.id) + '">احذف</button></div>' +
        "</div>";
    }).join("");
    return head + '<div class="row" style="margin-bottom:14px">' +
      '<button class="btn ghost small" type="button" id="histClear">امسح كل السجل</button>' +
      '<a class="btn ghost small" href="#/scan">فحص جديد</a></div>' + items +
      '<p class="small">الحد الأقصى ' + 40 + " فحص، والأقدم بيتشال لوحده.</p>";
  };

  V.bindHistory = function (state, rerender) {
    document.querySelectorAll("[data-del]").forEach(function (b) {
      b.addEventListener("click", function () {
        var id = b.getAttribute("data-del");
        app().saveHistory(app().loadHistory().filter(function (x) { return x.id !== id; }));
        rerender();
      });
    });
    var clr = document.getElementById("histClear");
    if (clr) clr.addEventListener("click", function () {
      if (confirm("تمسح كل السجل من المتصفح؟ مش ممكن نرجّعه.")) {
        app().saveHistory([]);
        rerender();
      }
    });
  };

  /* ================= 6) إزاي بنفحص ================= */
  V.how = function () {
    var E = window.EfhasEngine || {};
    var R = E.RULES || {};
    var order = ["impersonation", "impersonationPath", "multiBrand", "userinfo", "iphost", "punycode", "mixedScript", "badTld", "shortener", "noHttps", "noScheme", "subdomains", "fileDownload", "oddPort", "longUrl", "veryLongUrl", "keywords", "hyphens"];
    var rows = order.filter(function (id) { return R[id]; }).map(function (id) {
      var r = R[id];
      var src = (r.sources || []).map(function (x) {
        return '<a href="' + esc(x.url) + '" target="_blank" rel="noopener noreferrer">' + esc(x.label) + "</a>";
      }).join("<br>") || '<span class="small">مفيش مصدر مباشر</span>';
      return "<tr><td><strong>" + esc(r.name) + "</strong><br><span class=\"small\">" +
        (r.basis === "source" ? "القاعدة من المصدر" : "القاعدة اجتهاد") + "</span></td>" +
        "<td>" + src + "</td>" +
        "<td>" + r.weight + '<br><span class="small">اجتهادي</span></td>' +
        "<td>" + esc(r.why) + "</td></tr>";
    }).join("");

    var seen = {}, sources = [];
    Object.keys(R).forEach(function (id) {
      (R[id].sources || []).forEach(function (x) {
        if (!seen[x.url]) { seen[x.url] = 1; sources.push(x); }
      });
    });
    var srcList = sources.map(function (x) {
      return '<li><a href="' + esc(x.url) + '" target="_blank" rel="noopener noreferrer">' + esc(x.label) + "</a></li>";
    }).join("");

    return "<h1>إزاي بنفحص</h1>" +
      '<p class="lead">المنهجية كلها مكتوبة تحت: كل قاعدة في المحرك، مصدرها، وزنها، وليه الوزن ده. مفيش قاعدة مخفية. وفي الآخر في خطوة اختيارية برة القواعد: فحص سمعة اللينك عند VirusTotal — ودي بتحصل بس لما إنت تدوس زرار.</p>' +

      '<div class="note"><p><strong>اقرا ده الأول:</strong> الدرجة اللي بتظهرلك = مجموع أوزان القواعد اللي ظهرت في اللينك. ' +
      "القواعد نفسها مستندة لمصادر عامة موثقة (في الجدول تحت)، لكن <strong>الأوزان اجتهاد من فريق المشروع</strong> — " +
      "مفيش معيار صناعي معتمد ورا الأرقام دي، ومفيش جهة خارجية راجعتها. الدرجة أداة تنبيه ومقارنة، مش مقياس علمي.</p></div>" +

      "<h2>جدول القواعد</h2>" +
      '<div class="card" style="padding:0;overflow:auto"><table class="simple"><thead><tr>' +
      "<th>القاعدة</th><th>المصدر</th><th>الوزن</th><th>ليه الوزن ده</th>" +
      "</tr></thead><tbody>" + rows + "</tbody></table></div>" +
      '<p class="small">عمود الوزن كله اجتهادي — مكتوب ده في كل صف. عمود المصدر بيقول القاعدة نفسها مستندة على إيه، ' +
      "أو «مفيش مصدر مباشر» لو مفيش مرجع بيذكرها.</p>" +

      "<h2>التصنيف</h2>" +
      "<p>بنجمع أوزان القواعد اللي ظهرت (بحد أقصى 100). أقل من 18: <strong>مفيش مؤشرات واضحة</strong>. من 18 لـ39: <strong>متوسط</strong>. " +
      "40 وأكتر، أو أي قاعدة من قواعد الخطر القوي (تقليد خدمة، @، IP، punycode، حروف مختلطة، ملف تحميل): <strong>عالي</strong>. " +
      "الدرجة دي مجموع أوزان، مش احتمال.</p>" +

      "<h2>المصادر</h2>" +
      '<ul class="clean">' + srcList + "</ul>" +
      '<p class="small">آخر مراجعة للمصادر: ٢٢ ديسمبر ٢٠٢٦. اللينكات كلها بتفتح على مواقع الجهات الأصلية (IC3/FBI، APWG، Interisle، ICANN، Unicode، CISA، CSA، RFC Editor، Google، Microsoft، web.dev، Let\'s Encrypt).</p>' +

      "<h2>فحص السمعة (VirusTotal) — اختياري</h2>" +
      '<div class="note"><p><strong>القاعدة الأولى:</strong> اللصق وفك كود QR محليين ١٠٠٪ — مفيش طلب شبكة. ' +
      "لما تدوس «افحص»: بيتبعت <strong>اسم الدومين بس</strong> لـCloudflare DNS وسجل RDAP عشان نتأكد إنه مسجل وشغال (مش اللينك كامل). " +
      "وفحص السمعة حاجة تالتة: <strong>اختياري بزر</strong> في صفحة النتيجة، وبياخد اللينك كامل لـVirusTotal.</p></div>" +
      "<p>لو دوست الزرار، اللي بيحصل بالظبط:</p>" +
      '<ol class="steps">' +
      "<li>الصفحة بتبعت <strong>اللينك زي ما هو</strong> لسيرفر المشروع (Cloudflare Worker): <span class=\"mono\">efhas-vt.sareanymina.workers.dev</span>. مفيش تعديل على اللينك قبل الإرسال، ومفيش أي حاجة عنك معاه: مفيش IP بيتسجل عندنا، مفيش كوكيز، مفيش معرّف جهاز.</li>" +
      "<li>السيرفر بيضيف مفتاح VirusTotal من إعداداته (secret) وبيسأل الـAPI. المفتاح مش موجود في كود الصفحة ولا في الريبو العام.</li>" +
      "<li>النتيجة بترجع: عدد المحركات اللي كشفت اللينك كخطر، عدد اللي شافوه مشبوه، إجمالي المحركات، وتاريخ آخر تحليل.</li>" +
      "<li>النتيجة بتتخزن في كاش السيرفر ٦ ساعات لنفس اللينك، عشان نفس اللينك ميتسألش عنه كل مرة (توفير لحدود الـAPI).</li>" +
      "<li>السيرفر بيبعت طلب بحث عن تقرير موجود — مش طلب فحص جديد. الفحص الجديد في VirusTotal بيبقى علني، فإحنا مش بنعمله من غير ما إنت تطلبه.</li>" +
      "</ol>" +
      "<p>إحنا مش بنضمن إيه اللي VirusTotal بتحتفظ بيه بعد الطلب — <a href=\"https://docs.virustotal.com/docs/privacy-policy\" target=\"_blank\" rel=\"noopener noreferrer\">سياسة خصوصية VirusTotal</a> هي المرجع، مش إحنا.</p>" +
      '<div class="note warn"><p><strong>حدود لازم تعرفها:</strong> VirusTotal public API مسموح له <strong>٤ طلبات في الدقيقة و٥٠٠ في اليوم</strong>، وممنوع الاستخدام التجاري. لو الحد خلص، الصفحة بتقول كده صريح وبتكمل بتحليل الشكل. ' +
      "و«صفر كشف» مش معناها إن اللينك آمن: لينك جديد أو نصب لسه مش معروف للمحركات ممكن يعدي.</p></div>" +
      '<p class="small">المصادر: <a href="https://docs.virustotal.com/reference/url-info" target="_blank" rel="noopener noreferrer">توثيق VirusTotal API v3 — URL report</a> · ' +
      '<a href="https://docs.virustotal.com/reference/public-vs-premium-api" target="_blank" rel="noopener noreferrer">حدود الـpublic API</a> · ' +
      '<a href="https://developers.cloudflare.com/workers/" target="_blank" rel="noopener noreferrer">توثيق Cloudflare Workers</a></p>' +

      "<h2>التحقق من وجود الدومين</h2>" +
      "<p>بعد تحليل الشكل، الأداة بتسأل سؤال واحد إضافي: <strong>الدومين ده متسجل وشغال فعلًا؟</strong> اللي بيتبعت هو اسم الدومين بس (مش اللينك كامل):</p>" +
      '<ol class="steps">' +
      "<li><strong>DNS</strong> عن طريق Cloudflare DNS-over-HTTPS (مجاني، بدون مفتاح): بنشوف إذا كان الاسم بيرد على سجل A، ولا NXDOMAIN.</li>" +
      "<li><strong>RDAP</strong> عن طريق rdap.org (سجل التسجيل الرسمي، مجاني، بدون مفتاح): 404 معناها الاسم <strong>مش مسجل</strong>.</li>" +
      "</ol>" +
      "<p>الحكم: مش مسجل → <strong>أحمر</strong>. مسجل وDNS بيرد → طبيعي. مسجل ومش بيرد → <strong>تحذير</strong>. الخدمة مش رادة → <strong>رمادي «مش قادر أتأكد»</strong> — ومش بنقول «تمام» على حاجة مش متحقق منها.</p>" +
      '<div class="note"><p><strong>ليه ده مهم:</strong> قبل كده، لينك زي <span class="mono">jsbsjsb33jsj..com</span> كان ممكن يعدي من غير تحذير. دلوقتي أي اسم مش صالح بيتوقف عند التحقق من الصيغة، وأي اسم صالح لكن مش متسجل بيتقال عليه صريح.</p></div>' +

      "<h2>اللينك اللي مش صالح</h2>" +
      "<p>قبل أي تحليل، بنتحقق من صيغة اسم المضيف: نقطتين ورا بعض، نقطة في الأول أو الآخر، جزء فاضي، جزء أطول من 63 حرف، حروف أو رموز مش مسموحة، شرطة في أول أو آخر جزء، أو امتداد مش حروف. " +
      "أي حالة من دول = <strong>«اللينك ده مش صالح» بدرجة 0</strong>، والتحليل بيقف — لأن مفيش دومين أصلًا نطلع منه نتيجة.</p>" +

      "<h2>اللي مش بنشوفه (وده مهم)</h2>" +
      '<ul class="clean">' +
      "<li><strong>مش بنفتح اللينك ولا بنزوره</strong> — عشان كده مش عارفين الموقع شكله إيه ولا بيطلب إيه.</li>" +
      "<li><strong>مش بنتبع التحويلات</strong> — لينك مختصر أو لينك بيعمل redirect لموقع تاني هيفضل مجهول عندنا.</li>" +
      "<li><strong>مش بنسأل Google Safe Browsing ولا urlscan.io</strong> — سمعة اللينك عندنا من VirusTotal بس. الأدوات التانية موجودة كلينكات لو عايز تفحص بنفسك.</li>" +
      "<li><strong>مش بنعرف لو الموقع الحقيقي نفسه اتخترق</strong> — ممكن دومين رسمي 100% وفيه صفحة نصب متحطوطة عليه.</li>" +
      "<li><strong>مش بنفحص الملفات</strong> — لينك تحميل بنقولك إنه تحميل وخلاص.</li>" +
      "<li><strong>مش بنعرف مين بعتلك اللينك</strong> — الثقة في المرسل حاجة إنت اللي تعرفها.</li>" +
      "<li><strong>مش بنكشف كل النصب</strong> — النصب اللي لينكه شكله عادي جدًا هيعدي من هنا. الأداة بتقلل المخاطرة، مش بتلغيها.</li>" +
      "<li><strong>قائمة الخدمات ثابتة ومحدودة</strong> — بنقارن بعدد معروف من الخدمات المصرية (شوفها في <a href=\"#/brands\">صفحة الخدمات</a>)، ومش بتتحدّث لوحدها.</li>" +
      "</ul>" +

      "<h2>الخصوصية في التنفيذ</h2>" +
      "<p>تحليل الشكل كله ملفات ثابتة بتشتغل في متصفحك: مفيش تحليلات، ومفيش سكريبت من طرف تالت. " +
      "اللصق وفك الكود مفيش فيهم طلب شبكة. لما تدوس «افحص»: اسم الدومين بس بيروح لـCloudflare DNS وسجل RDAP. " +
      "وفحص السمعة (اختياري بزر) بياخد اللينك كامل. لو النت فصل، تحليل الشكل وفحص اللينك بيشتغلوا عادي.</p>" +
      '<div class="note"><p>الفحص بيجاوب سؤال واحد: <strong>شكل اللينك فيه علامات مشهورة للنصب؟</strong> ومش بيجاوب: <strong>الموقع ده أمين؟</strong></p></div>';
  };

  /* ================= 7) تعلّم ================= */
  V.learn = function () {
    var tips = [
      { t: "اكتب اسم الموقع بنفسك", b: "بدل ما تدوس على لينك جالك في رسالة، اكتب اسم البنك أو الخدمة في جوجل وادخل من النتيجة الرسمية. الحيلة كلها بتبقى بلا قيمة لو انت اللي بدأت الطريق." },
      { t: "اللينك المختصر بيخفي الوجهة", b: "bit.ly وأخواتها مش خطر في حد ذاتها، لكنها بتشيل منظر اللينك اللي كنت هتفحصه. لو جالك مختصر من حد مش متوقع، متفتحوش." },
      { t: "كود الـOTP محدش بيطلبه منك", b: "لا البنك ولا فوري ولا خدمة المحفظة بيطلبو منك كود التحقق. أي حد بيطلبه — حتى لو قال إنه موظف دعم — هو اللي بيحاول يدخل حسابك." },
      { t: "افحص اللينك من غير ما تفتحه", b: "قبل ما تدوس، ارفعه على VirusTotal أو urlscan.io أو Google Safe Browsing. الأدوات دي بتفتح اللينك على سيرفراتها هي، مش على جهازك." },
      { t: "افهم شكل الدومين", b: "الدومين الحقيقي هو آخر جزء قبل الامتداد: في online.fawry.com الدومين هو fawry.com. أي كلام قبله أو بعده مش ملك للخدمة." },
      { t: "الحروف المتشابهة بتخدع العين", b: "arnazon.com بدل amazon.com، أو حروف روسية شكلها لاتيني. لو اللينك جالك من مكان مش متوقع، بص على الدومين حرف حرف." },
      { t: "كود QR ممكن يوديك مكان تاني", b: "الكود مجرد نص مخزّن. اللي بيتحط على ستيكر فوق كود حقيقي في مطعم أو محطة ممكن يكون كود تاني خالص. امسح بس من مصدر تثق فيه." },
      { t: "خط الشبكة اللي بيفصل فجأة", b: "لو الموبايل فقد الشبكة فترة وبعدها رجعت من غير سبب، ده ممكن يكون محاولة سحب الخط (SIM swap). اتصل بالشركة واتأكد إن مفيش طلب استبدال شريحة باسمك." }
    ];
    return "<h1>تعلّم</h1>" +
      '<p class="lead">نصايح قصيرة عملية. دي معلومات عامة مستفادة من محتوى قناة «خليك ذكي» ومصادر أمان معروفة — مش ضمان، ومش بديل عن إنك تتأكد بنفسك.</p>' +
      '<div class="grid two">' + tips.map(function (x, i) {
        return '<div class="card"><div class="eyebrow">نصيحة ' + (i + 1) + "</div><h3 style=\"margin-top:0\">" + esc(x.t) + "</h3><p class=\"small\" style=\"margin-bottom:0\">" + esc(x.b) + "</p></div>";
      }).join("") + "</div>" +
      '<div class="note" style="margin-top:18px"><p>المصدر: حلقات قناة <a href="https://youtube.com/@khallik-zaki" target="_blank" rel="noopener noreferrer">خليك ذكي</a> عن أمان الحسابات والنصب الإلكتروني، بالإضافة لمعلومات عامة عن حماية الحسابات.</p></div>' +
      '<p><a class="btn" href="#/scan">طبّقها: افحص لينك</a></p>';
  };

  /* ================= 8) الأسئلة الشائعة ================= */
  V.faq = function () {
    var qa = [
      ["الأداة دي بتكشف كل عمليات النصب؟", "لأ، وبنقولها صريحة في كل صفحة. الأداة بتطبق قواعد على شكل اللينك. لينك نصبه شكله عادي جدًا هيمر من غير ما يظهر فيه مؤشر خطر. الأداة بتقلل احتمال إنك تدوس على حاجة واضحة إنها مشبوهة، ومش أكتر."],
      ["إزاي الأداة بتتأكد إن الدومين موجود؟", "بعد ما تدوس «افحص»، بنبعت <strong>اسم الدومين بس</strong> (مش اللينك كامل) لسؤالين: Cloudflare DNS (هل الاسم بيرد؟) وسجل RDAP العام (هل الاسم متسجل؟). لو الاسم مش مسجل، النتيجة بتبقى حمرا. لو الخدمتين مش رادين، بنقول «مش قادر أتأكد» — مش بنقول إنه سليم."],
      ["ليه لينك طلع «مش لينك صالح»؟", "لأن اسم الدومين نفسه مكتوب بشكل مش ممكن يكون موجود: نقطتين ورا بعض، نقطة زيادة، جزء فاضي، جزء أطول من 63 حرف، حروف مش مسموحة، أو امتداد مش حروف. الحالة دي بتاخد درجة 0 والتحليل بيقف عندها — مش بنحاول نطلع دومين من لينك مش صالح."],
      ["إيه اللي بيتبعت بالظبط؟", "تلات حالات منفصلة: (١) اللصق وفك كود QR: مفيش أي حاجة بتتبعت — كله محلي. (٢) لما تدوس «افحص»: اسم الدومين بس بيتبعت لـCloudflare DNS وسجل RDAP عشان نتأكد إنه مسجل وشغال. (٣) لو دوست زرار فحص السمعة: اللينك كامل بيروح لسيرفر المشروع ومنه لـVirusTotal."],
      ["لو اللينك فيه باسورد أو توكن؟", "متستخدمش فحص السمعة عليه. الزرار ده بيبعت اللينك كامل زي ما هو، فلينك استرجاع حساب أو لينك فيه توكن بيبقى محتوى حساس. تحليل شكل اللينك وفحص الدومين مش محتاجين اللينك كامل — سيب الجزء الحساس برة."],
      ["هل الأداة بتفتح اللينك أو بتزوره؟", "لأ. إحنا بنقرا النص اللي إنت كتبته، ومش بنزور الموقع. لو دوست على فحص السمعة، بيتبعت سؤال لـVirusTotal عن اللينك نفسه — ومش بيتفتح ولا بيتزار."],
      ["هل دي أداة ذكاء اصطناعي؟", "لأ. دي قواعد ثابتة (rules) مكتوبة بالإيد: قائمة خدمات، قوائم امتدادات، حسابات مسافة الحروف (Levenshtein)، وفحوصات شكلية على الدومين. النتيجة قابلة للتفسير بالكامل — كل مؤشر ليه سبب مكتوب."],
      ["ليه لينك شكلعادي طلع «خطر عالي»؟", "غالبًا لأنه بيقلّد اسم خدمة معروفة: اسم الخدمة موجود في الدومين لكن الدومين مش بتاعها، أو فيه حرف زيادة/ناقص. شوف قسم الأسباب في صفحة النتيجة — كل مؤشر مكتوب بالتفصيل مع الدومين اللي اتقارن."],
      ["ليه لينك نصب طلع «مفيش مؤشرات»؟", "لأن شكله سليم فعلًا: دومين جديد اسمه عادي، https شغال، مفيش كلمات مشبوهة. الحاجات دي مش بتتكشف من شكل اللينك — محتاجة فحص سمعة أو إنك تعرف مصدر الرسالة. الأداة مش بديل عن الحكم الشخصي."],
      ["الدرجة معناها احتمال إن اللينك خطر؟", "لأ. الدرجة مجموع أوزان القواعد اللي ظهرت (بحد أقصى 100)، والتصنيف مبني عليها. مش نسبة مئوية ولا احتمال محسوب."],
      ["القواعد والأوزان دي معتمدة من جهة خارجية؟", "القواعد مستندة لمصادر عامة موثقة (FBI IC3، APWG، Interisle، ICANN، Unicode، CISA، CSA، RFCات، إرشادات جوجل ومايكروسوفت) وكل قاعدة مكتوب جنبها مصدرها في صفحة «إزاي بنفحص» وفي صفحة النتيجة. لكن الأوزان نفسها اجتهاد فريق المشروع: مفيش معيار صناعي معتمد ورا الأرقام، ومفيش جهة راجعتنا. لو الوزن مش مبني على مصدر، مكتوب في الجدول حرفيًا."],
      ["بتشتغل من غير إنترنت؟", "تحليل الشكل آه: الصفحة ملفات ثابتة ومكتبة فك الـQR مع المشروع. فحص السمعة محتاج نت — من غيره بيقولك إنه مش قادر يوصل، وتحليل الشكل بيكمل عادي."],
      ["فين بياناتي بتروح؟", "السجل بيتحفظ في localStorage على جهازك وبيتحذف من صفحة السجل، ومفيش تحليلات ولا كوكيز تتبّع. اللي بيطلع من الجهاز: اسم الدومين لما تدوس «افحص» (لـCloudflare DNS وRDAP)، واللينك كامل لو إنت دوست زرار فحص السمعة. مفيش أي بيانات عنك معاهم. إحنا مش بنضمن إيه اللي VirusTotal بتحتفظ بيه، وسياسة خصوصيتهم هي المرجع."],
      ["الكاميرا بتصوّر إيه؟", "الفيديو بيتحلل في الصفحة نفسها لحظيًا عشان نلقط الكود، ومش بيتسجل ولا بيتبعت. الكاميرا بتتقفل أول ما تسيب الصفحة أو تدوس «وقّف»."],
      ["هل هي بديل عن مضاد الفيروسات؟", "لأ. مضاد الفيروسات بيفحص ملفات وتطبيقات. الأداة دي بتفحص شكل اللينك قبل ما تفتحه. الاتنين مختلفين، وكل واحد ليه دور."],
      ["الخدمات اللي بتقارنوا بيها كام؟ ومين بيحدّثها؟", "قائمة ثابتة بعدد محدود من الخدمات المصرية، مكتوبة في كود المشروع وموجودة كلها في صفحة الخدمات. مش بتتحدّث لوحدها، ولو خدمة جديدة مش في القائمة مش هنقارن بيها."],
      ["ينفع أستخدمها على الموبايل؟", "آه، الصفحة متصممة للموبايل الأول، وكل حاجة فيها شغالة على شاشة صغيرة — بما فيها رفع صورة كود QR من الكاميرا."]
    ];
    return "<h1>الأسئلة الشائعة</h1>" +
      '<p class="lead">إجابات مباشرة، من غير مبالغة.</p>' +
      qa.map(function (x) {
        return "<details class=\"card\"><summary>" + esc(x[0]) + '</summary><div class="answer">' + esc(x[1]) + "</div></details>";
      }).join("") +
      '<p style="margin-top:18px" class="small">سؤال مش موجود؟ الأداة مش بتجمع بيانات، فمفيش نموذج تواصل — بس تقدر تشوف <a href="#/how">إزاي بنفحص</a>.</p>';
  };

  /* ================= 9) الخدمات ================= */
  V.brands = function () {
    var list = window.BRANDS || [];
    var rows = list.map(function (b) {
      return "<tr><td>" + esc(b.name) + "</td><td class=\"mono\">" + (b.official.length ? esc(b.official.join(" ، ")) : "<span class=\"small\">مش مسجّل عندنا — بنقارن بالاسم بس</span>") + "</td></tr>";
    }).join("");
    return "<h1>الخدمات اللي بنقارن بيها</h1>" +
      '<p class="lead">دي القائمة الكاملة اللي الأداة بتقارن بيها. مفيش قائمة مخفية. لو خدمة مش هنا، مش هنقدر نقول إن دومينها مقلَّد.</p>' +
      '<div class="card" style="padding:0;overflow:auto"><table class="simple"><thead><tr><th>الخدمة</th><th>الدومين الرسمي المسجّل عندنا</th></tr></thead><tbody>' + rows + "</tbody></table></div>" +
      '<div class="note warn"><p><strong>اقرا ده قبل ما تعتمد على الجدول:</strong> الدومينات دي مكتوبة يدوي في كود المشروع، ومش بتتحدّث تلقائيًا. ' +
      "لو خدمة غيّرت دومينها، ممكن الجدول يبقى قديم. والأهم: <strong>مطابقة الدومين مع الجدول مش دليل أمان</strong> — الموقع الرسمي نفسه ممكن يكون فيه صفحة مخترقة.</p></div>" +
      '<p class="small">عدد الخدمات في القائمة دلوقتي: ' + list.length + ".</p>";
  };

  /* ================= 10) الخصوصية ================= */
  V.privacy = function () {
    return "<h1>الخصوصية</h1>" +
      '<p class="lead">فيه تلات حاجات منفصلة، وكل واحدة ليها حكم مختلف. عشان متبقاش في لخبطة، دول بالترتيب:</p>' +

      '<div class="grid three" style="margin-bottom:18px">' +
      '<div class="card"><h3 style="margin-top:0">أ) اللصق وفك كود QR</h3><p class="small" style="margin:0">محلي ١٠٠٪. مفيش أي طلب شبكة — لا للينك ولا للدومين ولا للصورة.</p></div>' +
      '<div class="card"><h3 style="margin-top:0">ب) لما تدوس «افحص»</h3><p class="small" style="margin:0">بيتبعت <strong>اسم الدومين بس</strong> لـCloudflare DNS وسجل RDAP عشان نتأكد إنه مسجل وشغال.</p></div>' +
      '<div class="card"><h3 style="margin-top:0">ج) فحص السمعة (اختياري)</h3><p class="small" style="margin:0">بزر لوحده في صفحة النتيجة، وبياخد <strong>اللينك كامل</strong> لسيرفر المشروع ومنه لـVirusTotal.</p></div>' +
      "</div>" +

      '<h2>أ) اللصق وفك الكود: محلي بالكامل</h2>' +
      "<p>لما تلصق لينك، أو تفتح صفحة، أو ترفع صورة كود QR، أو تفك الكود بالكاميرا — كل ده بيحصل جوه متصفحك. " +
      "مفيش أي طلب شبكة في أي خطوة من دول، والصورة نفسها مش بتطلع من جهازك.</p>" +

      '<h2>ب) لما تدوس «افحص»: الدومين بس</h2>' +
      '<ul class="clean">' +
      "<li>بيتبعت <strong>اسم الدومين بس</strong> (زي <span class=\"mono\">fawry.com</span>) — مش اللينك كامل، ومش المسار، ومش أي باراميتر أو توكن.</li>" +
      "<li>السؤال بيروح لـ<strong>Cloudflare DNS</strong> (DNS-over-HTTPS) و<strong>سجل RDAP العام</strong> (rdap.org) عشان نعرف: الاسم مسجل؟ وبيرد؟</li>" +
      "<li>الطلب ده بيطلع من متصفحك مباشرة، يعني <strong>الـIP بتاعك بيبان لـCloudflare ولسجل التسجيل</strong> زي أي زيارة موقع عادي. إحنا مش بنسجله عندنا.</li>" +
      "<li>لو الدومين فيه اسم مستخدم أو بورت أو أي حاجة تانية في اللينك، مش بيتبعت منها حاجة — الدومين لوحده.</li>" +
      "</ul>" +

      '<h2>ج) فحص السمعة: اختياري بزر، وبياخد اللينك كامل</h2>' +
      '<ul class="clean">' +
      "<li>مفيش أي حاجة بتتبعت لـVirusTotal غير لما تدوس زرار «افحص السمعة على VirusTotal» بنفسك.</li>" +
      "<li>وقتها <strong>اللينك كامل زي ما هو</strong> بيروح لسيرفر المشروع (Cloudflare Worker) ومنه لـVirusTotal.</li>" +
      "<li><strong>متبعتش لينكات فيها باسورد أو توكن أو لينك استرجاع حساب.</strong> لو اللينك فيه حاجة زي دي، سيبها برة — الأداة مش محتاجة اللينك كامل عشان تحلل شكله.</li>" +
      "<li>السيرفر بيحتفظ بالنتيجة في كاش ٦ ساعات لنفس اللينك. مفيش لوجات للينكات عندنا، ومفتاح VirusTotal في إعدادات السيرفر بس (secret).</li>" +
      "</ul>" +

      '<h2>اللي بيتخزن على جهازك</h2>' +
      '<ul class="clean">' +
      "<li>سجل الفحوصات في <span class=\"mono\">localStorage</span>: اللينك، التصنيف، الدرجة، ووقت الفحص. أقصى " + 40 + " فحص، والأقدم بيتشال لوحده.</li>" +
      "<li>تقدر تحذف فحص واحد أو السجل كله من <a href=\"#/history\">صفحة السجل</a>.</li>" +
      "</ul>" +

      '<h2>إحنا مش بنضمن حاجة عن VirusTotal</h2>' +
      "<p>الطلب بيروح لـVirusTotal، وسياسة الخصوصية بتاعتهم هي المرجع لإيه اللي بيحتفظوا بيه وإيه اللي بيظهر في تقاريرهم العامة. " +
      '<a href="https://docs.virustotal.com/docs/privacy-policy" target="_blank" rel="noopener noreferrer">سياسة خصوصية VirusTotal</a>.</p>' +
      "<p>كمان: إحنا بنبعت طلب <strong>بحث عن تقرير موجود</strong>، مش طلب فحص جديد. لو إنت بنفسك دوست على «افحصه على VirusTotal» في صفحة النتيجة، ده بيعمل فحص جديد عندهم — وده اختيارك وإنت اللي بتبعت.</p>" +

      '<h2>اللي مش بيحصل خالص</h2>' +
      '<ul class="checklist no">' +
      "<li>مفيش إرسال صور كود QR لأي مكان — بتتفك في المتصفح.</li>" +
      "<li>مفيش إرسال اللينك كامل قبل ما تدوس زرار فحص السمعة (الدومين بس هو اللي بيتبعت وقت الفحص).</li>" +
      "<li>مفيش كوكيز تتبّع ولا أدوات تحليلات.</li>" +
      "<li>مفيش تسجيل دخول ولا حساب مستخدم.</li>" +
      "<li>مفيش مكتبات من CDN — كل الملفات (بما فيها الخطوط) من نفس الموقع.</li>" +
      "</ul>" +

      '<h2>الكاميرا</h2>' +
      "<p>لو استخدمت الكاميرا، المتصفح بيطلب إذنك. الفيديو بيتحلل في الصفحة لالتقاط الكود، ومش بيتسجل ولا بيتبعت، والكاميرا بتقفل لما تسيب الصفحة.</p>" +

      '<h2>الاستضافة والأطراف التانية</h2>' +
      "<p>الصفحة مستضافة على GitHub Pages، وسيرفر السمعة على Cloudflare Workers، والسمعة من VirusTotal، وفحص الدومين بيروح لـCloudflare DNS وrdap.org. كل واحد فيهم ليه سياسة خصوصية خاصة بيه. " +
      "سيرفر الاستضافة بطبيعته بيشوف إن فيه زيارة حصلت (زي أي موقع) — لكن مفيش أي بيانات فحص بتتبعت له لأنه مش موجود في الكود أصلاً.</p>";
  };

  /* ================= 11) عن المشروع ================= */
  V.about = function () {
    return "<h1>عن المشروع</h1>" +
      '<p class="lead">«افحصها» أداة ويب عربية بتفحص شكل اللينك أو محتوى كود QR وتقول للمستخدم المؤشرات اللي بتشبه النصب — وليه، وبصراحة كاملة عن حدودها.</p>' +
      '<div class="card"><h3 style="margin-top:0">وصف المشروع في ٥ سطور</h3><ol class="steps">' +
      "<li>المستخدم بيلصق لينك أو يمسح كود QR، والأداة بتستخرج الدومين الحقيقي من غير ما تفتح اللينك.</li>" +
      "<li>بتقارن الدومين بخدمات مصرية معروفة (بنوك، محافظ، فوري، إنستاباي، شحن) وبتكشف التقليد بحرف زيادة أو ناقص.</li>" +
      "<li>بتكشف الحيل الشكلية: علامة @، IP بدل دومين، punycode وحروف مش لاتينية، اختصارات، امتدادات مشبوهة، وملفات تحميل.</li>" +
      "<li>بتطلع درجة من 100 وتصنيف (مفيش مؤشرات / متوسط / عالي) وكل سبب مكتوب بالمصري مع الخطوة اللي يعملها.</li>" +
      "<li>تحليل شكل اللينك في المتصفح، والفحص بيبعت اسم الدومين بس لـDNS وRDAP، والأداة بتوضح في كل صفحة إنها مش بتكشف كل النصب ومش بديل عن الحكم الشخصي.</li>" +
      "</ol></div>" +
      '<h2>٣ نقاط قوة</h2>' +
      '<div class="grid three">' +
      '<div class="card"><h3 style="margin-top:0">١. صدق في التصميم</h3><p class="small">مفيش ادعاء «بنكشف كل النصب» ولا ادعاء ذكاء اصطناعي. صفحة النتيجة بتفصل اللي اتشاف عن اللي مش ممكن يتشاف.</p></div>' +
      '<div class="card"><h3 style="margin-top:0">٢. خصوصية بالتنفيذ مش بالكلام</h3><p class="small">اللصق وفك الكود محليين تمامًا، ومفيش تحليلات ولا CDN. لما تدوس «افحص» بيتبعت <strong>اسم الدومين بس</strong> لـDNS وRDAP. وسمعة VirusTotal <strong>اختيارية بزر</strong> وبتاخد اللينك كامل — ومكتوب ده صريح في <a href="#/privacy">الخصوصية</a>.</p></div>' +
      '<div class="card"><h3 style="margin-top:0">٣. محلي في مصر</h3><p class="small">قواعد مبنية على الخدمات اللي الناس بتتعرض لتقليدها فعلاً: بنوك، محافظ، فوري، إنستاباي، وشركات شحن — بواجهة مصرية بسيطة.</p></div>' +
      "</div>" +
      '<h2>الشاشات (' + 11 + ")</h2>" +
      '<p class="small">الرئيسية · الفحص · النتيجة · فحص كود QR · السجل · إزاي بنفحص · تعلّم · الأسئلة الشائعة · الخدمات · الخصوصية · عن المشروع.</p>' +
      '<h2>التقنية</h2>' +
      "<p>HTML و CSS و JavaScript عاديين، من غير build ولا إطار عمل. فك أكواد QR بمكتبة jsQR مضمّنة مع المشروع (مفتوحة المصدر، MIT). " +
      "التصنيف كله قواعد مكتوبة في <span class=\"mono\">js/engine.js</span>، والسجل في localStorage. " +
      "سمعة اللينك بتيجي من VirusTotal عن طريق Cloudflare Worker صغير (<span class=\"mono\">worker/worker.js</span>) بيحتفظ بالمفتاح كـ secret وبيحدّ من الطلبات.</p>" +
      '<h2>المنهجية والمصادر</h2>' +
      "<p>كل قاعدة في المحرك مكتوب جنبها مصدرها في <a href=\"#/how\">إزاي بنفحص</a>: FBI IC3، APWG، Interisle، ICANN/SSAC، Unicode UTS #39، CISA، CSA Singapore، RFC 3492/3986، إرشادات جوجل ومايكروسوفت. " +
      "والأوزان اجتهاد فريق المشروع — مكتوب ده صريح في الجدول وفي صفحة النتيجة.</p>" +
      '<h2>الهاكاثون</h2>' +
      "<p>المشروع مقدم في هاكاثون «صناع المستقبل الرقمي» التابع لوزارة الشباب والرياضة، في فئة المشروعات الفردية (١٨–٣٥ سنة).</p>" +
      '<h2>اللي مش منفّذ (بصراحة)</h2>' +
      '<ul class="clean">' +
      "<li>تتبّع تحويلات اللينك (redirects) — محتاج فتح اللينك، وإحنا مش بنفتحه.</li>" +
      "<li>فحص الملفات نفسها — خارج نطاق أداة بتشتغل في المتصفح.</li>" +
      "<li>تحديث قائمة الخدمات تلقائيًا — القائمة يدوية ومحدودة، ومكتوب ده في صفحة الخدمات.</li>" +
      "<li>قواعد سمعة غير VirusTotal (Google Safe Browsing، urlscan.io) — محتاجة حسابات ومفاتيح تانية، ومحطوطة كلينكات للي عايز يفحص بنفسه.</li>" +
      "</ul>" +
      '<p class="small">الأداة تعليمية/وقائية. لو شكيت إنك اتحايلت عليك، اتصل بالبنك أو الخدمة من الرقم الرسمي بتاعها، وغيّر كلمات السر من جهاز تاني.</p>';
  };

  window.EfhasViews = V;
})();
