/* اختبارات محرك الفحص — node test/engine.test.js */
var assert = require("assert");
var path = require("path");
var BRANDS = require(path.join(__dirname, "..", "js", "brands.js"));
var E = require(path.join(__dirname, "..", "js", "engine.js"));

var pass = 0, fail = 0;
function check(name, fn) {
  try { fn(); pass++; console.log("  ok  " + name); }
  catch (e) { fail++; console.log("FAIL  " + name + "\n      " + e.message); }
}
function a(url) { return E.analyze(url, { brands: BRANDS }); }

check("دومين رسمي (فوري) → مفيش مؤشرات + تعرّف على الخدمة", function () {
  var r = a("https://www.fawry.com/pay");
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.level, "low", "level=" + r.level + " score=" + r.score);
  assert.strictEqual(r.officialBrand, "فوري");
  assert.strictEqual(r.registrable, "fawry.com");
});

check("دومين رسمي (my.gov.eg) → مفيش مؤشرات", function () {
  var r = a("https://my.gov.eg");
  assert.strictEqual(r.registrable, "my.gov.eg");
  assert.strictEqual(r.level, "low");
});

check("تقليد فوري بدومين فيه اسم الخدمة → عالي", function () {
  var r = a("https://fawry-verify.top/login");
  assert.strictEqual(r.level, "high", "score=" + r.score);
  assert.ok(r.impersonations.length > 0);
  assert.ok(r.reasons.some(function (x) { return x.title.indexOf("فوري") !== -1; }));
});

check("subdomain مضلل (fawry.com.evil.tld) → عالي", function () {
  var r = a("https://fawry.com.evil.tld/login");
  assert.strictEqual(r.level, "high", "score=" + r.score);
  assert.strictEqual(r.registrable, "evil.tld");
});

check("typosquat (arnazon.com) → عالي", function () {
  var r = a("http://arnazon.com/account");
  assert.strictEqual(r.level, "high", "score=" + r.score);
  assert.ok(r.reasons.some(function (x) { return x.title.indexOf("أمازون") !== -1; }));
});

check("IP بدل دومين → عالي", function () {
  var r = a("http://192.0.2.10/login");
  assert.strictEqual(r.isIp, true);
  assert.strictEqual(r.level, "high");
});

check("علامة @ → عالي", function () {
  var r = a("https://fawry.com@192.0.2.10/");
  assert.strictEqual(r.level, "high");
  assert.ok(r.reasons.some(function (x) { return x.title.indexOf("@") !== -1; }));
});

check("punycode → عالي + فك الترميز", function () {
  var r = a("https://xn--80ak6aa92e.com");
  assert.strictEqual(r.isPunycode, true);
  assert.strictEqual(r.level, "high");
  assert.notStrictEqual(r.decodedHost, r.host);
});

check("حروف كيريلية (аpple) → عالي", function () {
  var r = a("https://\u0430pple.com/login");
  assert.strictEqual(r.mixedScript, true);
  assert.strictEqual(r.level, "high");
});

check("اختصار لينك → متوسط", function () {
  var r = a("https://bit.ly/3xample");
  assert.strictEqual(r.isShortener, true);
  assert.strictEqual(r.level, "mid", "score=" + r.score);
});

check("لينك تحميل apk → عالي", function () {
  var r = a("https://download-app.example.net/files/bank.apk");
  assert.strictEqual(r.level, "high");
  assert.ok(r.reasons.some(function (x) { return x.title.indexOf("apk") !== -1; }));
});

check("دومين بسيط من غير https → مش عالي", function () {
  var r = a("http://example.com");
  assert.strictEqual(r.isHttps, false);
  assert.strictEqual(r.level, "low", "score=" + r.score);
});

check("مدخلات مش لينك بترجع رسالة واضحة", function () {
  assert.strictEqual(a("").ok, false);
  assert.strictEqual(a("كلام عادي خالص").ok, false);
  assert.strictEqual(a("someone@example.com").ok, false);
  assert.strictEqual(a("tel:+201000000000").ok, false);
});

check("تنضيف المسافات والحروف المخفية", function () {
  var r = a("  https://www.fawry.com\u200b  ");
  assert.strictEqual(r.registrable, "fawry.com");
});

check("كل النتائج فيها أسباب نصية ودرجة داخل النطاق", function () {
  ["https://fawry.com", "https://fawry-verify.top/login", "http://example.com"].forEach(function (u) {
    var r = a(u);
    assert.ok(r.score >= 0 && r.score <= 100);
    assert.ok(typeof r.summary === "string" && r.summary.length > 20);
    r.reasons.forEach(function (x) {
      assert.ok(x.title && x.detail && x.sev && typeof x.weight === "number");
    });
  });
});

console.log("\n" + pass + " passed, " + fail + " failed");
process.exit(fail ? 1 : 0);
