/* محرك الفحص — قواعد ثابتة على شكل اللينك فقط.
   مفيش أي اتصال بالشبكة هنا: بنقرأ النص اللي المستخدم كتبه/فكّه من الـQR وبس. */
(function (root) {
  "use strict";

  var MULTI_SUFFIX = ["com.eg", "gov.eg", "edu.eg", "org.eg", "net.eg", "mil.eg", "sci.eg", "co.uk", "org.uk", "com.sa", "com.tr", "co.il"];
  var SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "t.ly", "rebrand.ly", "s.id", "bl.ink", "lnkd.in", "tiny.cc", "short.gy", "v.gd", "bit.do", "mcaf.ee", "x.co", "soo.gd", "clck.ru", "qrco.de", "1url.com", "shorte.st", "adf.ly"];
  var BAD_TLDS = ["top", "xyz", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "cyou", "icu", "buzz", "cam", "sbs", "lol", "monster", "quest", "rest", "work", "loan", "men", "date", "racing", "win", "bid", "trade", "gdn", "kim", "party", "review", "stream", "download", "link", "host", "press", "website", "space", "site", "online"];
  var SUSPICIOUS_WORDS = ["login", "signin", "verify", "verification", "secure", "account", "update", "confirm", "otp", "wallet", "recover", "unlock", "support", "help", "billing", "payment", "refund", "gift", "bonus", "prize", "free", "win", "claim", "تأكيد", "تفعيل", "تحديث", "استرجاع", "جوايز", "هدية", "شحن"];
  var DANGEROUS_EXT = ["apk", "exe", "msi", "bat", "cmd", "scr", "vbs", "js", "jar", "zip", "rar", "7z", "iso", "dmg", "pkg", "hta", "lnk"];

  function cleanInput(raw) {
    if (typeof raw !== "string") return "";
    return raw.replace(/[\u200b-\u200f\u202a-\u202e\ufeff]/g, "")
      .replace(/\s+/g, " ")
      .trim()
      .replace(/^[<"'(\[]+|[>"')\]]+$/g, "")
      .trim();
  }

  function hasScheme(s) { return /^[a-z][a-z0-9+.-]*:/i.test(s); }

  function registrableDomain(host) {
    if (!host) return "";
    host = host.toLowerCase().replace(/\.$/, "");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf(":") !== -1) return host;
    var parts = host.split(".");
    if (parts.length <= 2) return host;
    var last2 = parts.slice(-2).join(".");
    if (MULTI_SUFFIX.indexOf(last2) !== -1) return parts.slice(-3).join(".");
    return last2;
  }

  function levenshtein(a, b) {
    a = a || ""; b = b || "";
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    var prev = new Array(b.length + 1), cur = new Array(b.length + 1), i, j;
    for (j = 0; j <= b.length; j++) prev[j] = j;
    for (i = 1; i <= a.length; i++) {
      cur[0] = i;
      for (j = 1; j <= b.length; j++) {
        var cost = a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1;
        cur[j] = Math.min(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
      }
      for (j = 0; j <= b.length; j++) prev[j] = cur[j];
    }
    return prev[b.length];
  }

  // فك ترميز punycode (RFC 3492) عشان نعرض الدومين الحقيقي بدل xn--
  function punyDecode(input) {
    var base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128;
    var output = [], i = 0, n = initialN, bias = initialBias;
    var basic = input.lastIndexOf("-");
    if (basic < 0) basic = 0;
    for (var j = 0; j < basic; j++) output.push(input.charCodeAt(j));
    for (var idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
      var oldi = i, w = 1, k = base;
      for (;; k += base) {
        if (idx >= input.length) return null;
        var c = input.charCodeAt(idx++), digit;
        if (c >= 48 && c <= 57) digit = c - 22;
        else if (c >= 65 && c <= 90) digit = c - 65;
        else if (c >= 97 && c <= 122) digit = c - 97;
        else return null;
        if (digit > Math.floor((0x7fffffff - i) / w)) return null;
        i += digit * w;
        var t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias);
        if (digit < t) break;
        if (w > Math.floor(0x7fffffff / (base - t))) return null;
        w *= base - t;
      }
      var out = output.length + 1;
      var delta = i - oldi;
      delta = Math.floor(oldi === 0 ? delta / damp : delta / 2);
      delta += Math.floor(delta / out);
      var k2 = 0;
      while (delta > Math.floor(((base - tMin) * tMax) / 2)) { delta = Math.floor(delta / (base - tMin)); k2 += base; }
      bias = Math.floor(k2 + ((base - tMin + 1) * delta) / (delta + skew));
      n += Math.floor(i / out);
      i = i % out;
      output.splice(i, 0, n);
      i++;
    }
    try { return String.fromCodePoint.apply(null, output); } catch (e) { return null; }
  }

  function decodeHost(host) {
    return host.split(".").map(function (label) {
      if (label.indexOf("xn--") !== 0) return label;
      var d = punyDecode(label.slice(4));
      return d || label;
    }).join(".");
  }

  function classify(raw) {
    var s = cleanInput(raw);
    if (!s) return { kind: "empty", value: "" };
    if (/^(mailto:|tel:|sms:|geo:)/i.test(s)) return { kind: "other-scheme", value: s };
    if (/^(https?:\/\/|www\.)/i.test(s)) return { kind: "url", value: s };
    if (/^[^\s@/]+@[^\s@/]+\.[a-z]{2,}$/i.test(s)) return { kind: "email", value: s };
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/|$|\?|#)/i.test(s) || /^[^\s/]+\.[a-z]{2,}(\/|$|\?|#)/i.test(s)) return { kind: "url", value: s };
    return { kind: "text", value: s };
  }

  function parse(raw) {
    var c = classify(raw);
    if (c.kind !== "url") return { kind: c.kind, input: c.value, url: null };
    var withScheme = hasScheme(c.value) ? c.value : "http://" + c.value;
    var u;
    try { u = new URL(withScheme); } catch (e) { return { kind: "invalid", input: c.value, url: null }; }
    return { kind: "url", input: c.value, url: u, explicitScheme: hasScheme(c.value) };
  }

  var LURE_WORDS = ["verify", "login", "secure", "support", "update", "online", "app", "pay", "cash", "wallet", "eg", "egypt", "service", "help", "account", "id", "confirm", "recovery", "vip", "bonus"];
  function looksLikeLureLabel(label, tok) {
    if (label.indexOf(tok) === -1) return false;
    var rest = label.split(tok).join("|").split("|").filter(function (x) { return x; });
    if (!rest.length) return false;
    return rest.every(function (part) {
      return part.replace(/^[-_.]+|[-_.]+$/g, "") === "" || LURE_WORDS.indexOf(part.replace(/^[-_.]+|[-_.]+$/g, "")) !== -1;
    });
  }

  function push(list, sev, weight, title, detail, fix) {
    list.push({ sev: sev, weight: weight, title: title, detail: detail, fix: fix || "" });
  }

  function analyze(rawInput, opts) {
    opts = opts || {};
    var brands = opts.brands || root.BRANDS || [];
    var input = cleanInput(rawInput);
    var reasons = [], positives = [];
    var p = parse(input);

    if (p.kind === "empty") return { ok: false, error: "مفيش حاجة في الخانة. الصق لينك أو كود QR الأول.", input: input };
    if (p.kind === "text") return { ok: false, error: "ده مش شكل لينك. اكتب حاجة زي example.com أو https://example.com", input: input };
    if (p.kind === "email") return { ok: false, error: "ده إيميل مش لينك. لو عايز تفحص لينك، خد الجزء اللي بعد @.", input: input };
    if (p.kind === "other-scheme") return { ok: false, error: "ده مش لينك ويب (tel/mailto/sms). الأداة بتفحص لينكات http و https بس.", input: input };
    if (p.kind === "invalid" || !p.url) return { ok: false, error: "مش قادرين نقرا اللينك ده كـURL صحيح. راجع إنه مكتوب كامل.", input: input };

    var u = p.url;
    var scheme = (u.protocol || "").replace(":", "").toLowerCase();
    var isHttps = scheme === "https";
    var host = u.hostname.toLowerCase();
    var decodedHost = decodeHost(host);
    var registrable = registrableDomain(host);
    var labels = host.split(".");
    var subCount = Math.max(0, labels.length - registrable.split(".").length);
    var tld = labels[labels.length - 1] || "";
    var hasUserinfo = !!(u.username || u.password);
    var isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf("[") === 0 || host.indexOf(":") !== -1;
    var isPunycode = host.indexOf("xn--") !== -1;
    var mixedScript = /[\u0400-\u04ff\u0370-\u03ff\u0530-\u058f\u10a0-\u10ff]/.test(decodedHost);
    var fullUrl = u.href;
    var pathQuery = (u.pathname || "") + (u.search || "");
    var totalLen = fullUrl.length;
    var isShortener = SHORTENERS.indexOf(registrable) !== -1;

    // 1) النص اللي قبل @ — المتصفح بيتجاهله
    if (hasUserinfo || input.indexOf("@") !== -1) {
      push(reasons, "high", 30, "اللينك فيه علامة @",
        "أي حاجة قبل @ بتتجاهلها المتصفح، والدومين الحقيقي هو اللي بعد @. الحيلة دي بتخلي اللينك يبان كأنه موقع تاني: " + (u.username ? "@" + u.username + "…" : ""),
        "اتأكد إنك بتقرا الجزء اللي بعد @ بس: " + registrable);
    }

    // 2) الدومين IP
    if (isIp) {
      push(reasons, "high", 30, "الدومين عنوان IP مش اسم موقع",
        "الموقع الحقيقي بيربط اسم سهل زي fawry.com، نادر جدًا إن خدمة معروفة تطلب منك تدخل على أرقام زي " + host + ".",
        "لو الخدمة معروفة، اكتب اسمها في جوجل وادخل من نتيجة البحث الرسمية.");
    }

    // 3) punycode وحروف مش لاتينية
    if (isPunycode) {
      push(reasons, "high", 26, "الدومين مكتوب بترميز خاص (xn--)",
        "الدومين ده بيستخدم حروف مش لاتينية بتشبه الحروف العادية. لما نفتحه بيبان: " + decodedHost + " — وده أسلوب مشهور في تقليد أسماء المواقع والخدمات.",
        "اقرا الدومين بحروفه الحقيقية قبل أي إدخال بيانات.");
    }
    if (mixedScript) {
      push(reasons, "high", 24, "الدومين فيه حروف من لغات مختلفة",
        "خلط حروف لاتينية مع حروف روسية/يونانية بيدّي شكل قريب من اسم مشهور، وهو مؤشر تقليد. الشكل الحقيقي: " + decodedHost,
        "اكتب اسم الموقع بنفسك بدل ما تفتح اللينك.");
    }

    // 4) تقليد خدمات معروفة
    var impersonations = [];
    var officialHit = null;
    brands.forEach(function (b) {
      if (b.official && b.official.indexOf(registrable) !== -1) { officialHit = b; return; }
      var tokens = b.tokens || [];
      tokens.forEach(function (tok) {
        tok = tok.toLowerCase();
        if (tok.length < 3) return;
        labels.forEach(function (label, idx) {
          var isSub = idx < labels.length - registrable.split(".").length;
          if (label === tok) {
            impersonations.push({ name: b.name, token: tok, how: isSub ? "subdomain" : "label" });
          } else if (tok.length >= 4 && looksLikeLureLabel(label, tok)) {
            impersonations.push({ name: b.name, token: tok, how: "contains" });
          } else if (tok.length >= 4 && label.length >= 3 && label.charAt(0) === tok.charAt(0) &&
                     Math.abs(label.length - tok.length) <= 2 && levenshtein(label, tok) <= (tok.length >= 6 ? 2 : 1)) {
            impersonations.push({ name: b.name, token: tok, how: "typo" });
          }
        });
      });
    });
    // لو الاسم موجود في المسار بس والدومين مش رسمي
    if (!officialHit && !impersonations.length) {
      brands.forEach(function (b) {
        (b.tokens || []).forEach(function (tok) {
          if (tok.length >= 5 && pathQuery.toLowerCase().indexOf(tok) !== -1) {
            impersonations.push({ name: b.name, token: tok, how: "path" });
          }
        });
      });
    }
    if (officialHit) {
      positives.push("الدومين " + registrable + " مطابق للدومين المسجّل عندنا لـ" + officialHit.name);
    }
    if (impersonations.length) {
      var top = impersonations[0];
      var howText = {
        label: "اسم الخدمة نفسها مستخدم كاسم دومين، لكن الدومين ده مش الدومين الرسمي المسجّل عندنا.",
        subdomain: "اسم الخدمة محطوط كـsubdomain على دومين مش بتاعها — الحيلة الأشهر: " + top.token + "." + registrable,
        contains: "اسم الخدمة مدموج جوه اسم دومين تاني (زي " + top.token + "-verify).",
        typo: "اسم الدومين قريب جدًا من اسم الخدمة بحرف زيادة أو ناقص أو مختلف — ده تقليد (typosquatting).",
        path: "اسم الخدمة موجود في مسار اللينك، لكن الدومين نفسه مش بتاعها."
      }[top.how] || "الدومين فيه اسم خدمة معروفة لكنه مش الدومين الرسمي.";
      push(reasons, "high", top.how === "path" ? 22 : 40,
        "الدومين بيقلّد " + top.name,
        howText + " الدومين اللي اتحلل: " + registrable + "." + (officialHit ? "" : " الدومين الرسمي المسجّل عندنا: " + (((brands.filter(function (x) { return x.name === top.name; })[0] || {}).official || []).join(" أو ") || "غير مسجّل في قائمتنا")),
        "لو محتاج الخدمة دي، اكتب اسمها في جوجل أو افتح تطبيقها الرسمي.");
      if (impersonations.length > 1) {
        push(reasons, "mid", 10, "أكتر من اسم خدمة معروفة في نفس الدومين",
          "الدومين بيلمّ أسماء خدمات مختلفة في نفس المكان — أسلوب شائع في صفحات بتجمع أسماء بنوك ومحافظ عشان تكسب ثقة.");
      }
    }

    // 5) امتداد مشبوه
    if (BAD_TLDS.indexOf(tld) !== -1) {
      push(reasons, "mid", 20, "امتداد الدومين (" + tld + ") من الامتدادات اللي بيتستخدم كتير في النصب",
        "الامتدادات دي رخيصة وسهلة التسجيل، وبتظهر كتير في صفحات نصب. ده مش دليل لوحده، لكنه مؤشر.",
        "شوف الدومين نفسه مين مالكه قبل أي تعامل.");
    }

    // 6) اختصارات اللينك
    if (isShortener) {
      push(reasons, "mid", 20, "ده لينك مختصر (" + registrable + ")",
        "اللينك المختصر بيخفي الوجهة الحقيقية. أداتنا مش بتتبع التحويلات، فمش هنعرف نوصل للوجهة من غير ما تفتحه.",
        "لو مش عارف مين اللي بعت اللينك، متفتحوش. أو اطلب من المرسل اللينك الأصلي.");
    }

    // 7) HTTPS
    if (!isHttps && p.explicitScheme) {
      push(reasons, "mid", 12, "اللينك مكتوب بـ http مش https",
        "اللينك نفسه بيقول إن الاتصال غير مشفّر. أي بيانات تكتبها على الموقع ده ممكن تكون مكشوفة على الشبكة.",
        "متدخلش بيانات أو كلمات سر على موقع مش https.");
    } else if (!isHttps) {
      push(reasons, "low", 6, "اللينك مكتوب من غير بروتوكول",
        "إحنا حللناه على أساس http عشان نقدر نقراه، لكن ده مش معناه إن الموقع مش بيدعم https — الأداة مش بتفتح اللينك عشان تتأكد.",
        "الأفضل تكتب اللينك كامل بـhttps:// قبل ما تفتحه.");
    } else {
      positives.push("اللينك https — الاتصال مشفّر (وده مش معناه إن الموقع نفسه أمين)");
    }

    // 8) طول اللينك + عدد الـsubdomains
    if (totalLen > 180) {
      push(reasons, "mid", 18, "اللينك طويل جدًا (" + totalLen + " حرف)",
        "اللينكات الطويلة بتستخدم عشان تخبي الجزء المهم أو تخلط العين. بص على الدومين الأول بس.");
    } else if (totalLen > 100) {
      push(reasons, "low", 8, "اللينك أطول من العادي (" + totalLen + " حرف)",
        "مش خطر لوحده، بس بيصعّب إنك تشوف الدومين الحقيقي.");
    } else {
      positives.push("طول اللينك طبيعي (" + totalLen + " حرف)");
    }
    if (subCount >= 3) {
      push(reasons, "mid", 16, "الدومين فيه " + subCount + " subdomains",
        "الأسماء المتداخلة (a.b.c.example.com) حيلة بتخلي اسم الخدمة يبان في اللينك وهو مش الدومين الحقيقي. الدومين الحقيقي: " + registrable);
    } else if (subCount >= 1) {
      positives.push("فيه " + subCount + " subdomain — طبيعي");
    }

    // 9) بورت غريب
    if (u.port && u.port !== "80" && u.port !== "443") {
      push(reasons, "mid", 12, "اللينك بيستخدم بورت غير معتاد (" + u.port + ")",
        "المواقع العادية بتشتغل على 443 (https) أو 80. بورت مخصص غالبًا بيبقى سيرفر شخصي أو أداة تحكم.",
        "متدخلش بيانات على بورت غريب.");
    }

    // 10) ملف بيتحمّل
    var extMatch = pathQuery.toLowerCase().match(/\.([a-z0-9]{2,4})(?:$|[?#])/);
    if (extMatch && DANGEROUS_EXT.indexOf(extMatch[1]) !== -1) {
      push(reasons, "high", 25, "اللينك بيحمّل ملف (" + extMatch[1] + ")",
        "لينكات التحميل المباشر لأبلكيشن أو ملف مضغوط من مصدر مش معروف من أشهر طرق تثبيت برامج ضارة على الموبايل والكمبيوتر.",
        "نزّل تطبيقاتك من المتجر الرسمي بس.");
    }

    // 11) كلمات مشبوهة
    var wordHits = SUSPICIOUS_WORDS.filter(function (w) { return pathQuery.toLowerCase().indexOf(w) !== -1; });
    if (wordHits.length) {
      push(reasons, "low", 8, "فيه كلمات في المسار بتتكرر في صفحات النصب (" + wordHits.slice(0, 3).join("، ") + ")",
        "كلمات زي login/verify/تأكيد بتتستخدم في صفحات بتقلد تسجيل الدخول. الكلمة لوحدها مش دليل — المهم الدومين.",
        "بص على الدومين، مش على الكلام اللي في آخر اللينك.");
    }

    // 12) شرطات وأرقام كتير في اسم الدومين
    var mainLabel = registrable.split(".")[0] || "";
    var hyphenCount = (mainLabel.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      push(reasons, "low", 8, "اسم الدومين فيه " + hyphenCount + " شرطات",
        "الدومينات اللي فيها شرطات كتيرة بتتسجل بسرعة للنصب، لكن شرطات عادية موجودة في مواقع شريفة كمان.");
    }

    // النتيجة
    var score = 0;
    reasons.forEach(function (r) { score += r.weight; });
    score = Math.max(0, Math.min(100, score));
    var hasStrong = reasons.some(function (r) { return r.sev === "high"; });
    var level = (hasStrong || score >= 40) ? "high" : (score >= 18 ? "mid" : "low");
    var headline = {
      high: "الأفضل متفتحش اللينك ده",
      mid: "افتحه بس بحرص شديد",
      low: "مفيش مؤشرات خطر واضحة في شكل اللينك"
    }[level];
    var levelLabel = { high: "خطر عالي", mid: "خطر متوسط", low: "مفيش مؤشرات واضحة" }[level];
    var strongCount = reasons.filter(function (r) { return r.sev === "high"; }).length;
    var strongText = strongCount === 1 ? "مؤشر خطر قوي واحد" : (strongCount === 2 ? "مؤشرين خطر قويين" : strongCount + " مؤشرات خطر قوية");
    var summary = {
      high: "فيه " + strongText + " في شكل اللينك. المؤشرات دي مش دليل قاطع، لكنها كفاية إنك متفتحوش من غير ما تتأكد من المصدر.",
      mid: "فيه حاجات في شكل اللينك محتاجة حذر. مش بالضرورة نصب، لكن متكتبش بيانات أو كلمات سر قبل ما تتأكد.",
      low: "الفحص ده ببص على شكل اللينك بس. مفيش مؤشرات ظاهرة، وده مش معناه إنه آمن: الموقع نفسه ممكن يكون مخترق أو اللينك جاي من حد مش موثوق."
    }[level];

    return {
      ok: true,
      input: input,
      analyzedUrl: fullUrl,
      host: host,
      decodedHost: decodedHost,
      registrable: registrable,
      tld: tld,
      scheme: scheme,
      schemeAssumed: !p.explicitScheme,
      isHttps: isHttps,
      subCount: subCount,
      length: totalLen,
      isIp: isIp,
      isPunycode: isPunycode,
      mixedScript: mixedScript,
      isShortener: isShortener,
      officialBrand: officialHit ? officialHit.name : null,
      impersonations: impersonations,
      reasons: reasons,
      positives: positives,
      score: score,
      level: level,
      levelLabel: levelLabel,
      headline: headline,
      summary: summary,
      scannedAt: new Date().toISOString()
    };
  }

  var api = { analyze: analyze, classify: classify, registrableDomain: registrableDomain, levenshtein: levenshtein, decodeHost: decodeHost, SHORTENERS: SHORTENERS, BAD_TLDS: BAD_TLDS };
  root.EfhasEngine = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
