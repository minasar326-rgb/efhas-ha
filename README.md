# افحصها — فاحص اللينكات وأكواد QR

أداة ويب عربية (RTL) تفحص لينك أو كود QR وتقول للمستخدم مؤشرات الخطر اللي في **شكل** اللينك، وليه — من غير ما تفتح اللينك، ومن غير أي باك إند.

الفحص كله قواعد ثابتة (rules) مكتوبة بالإيد. مفيش ذكاء اصطناعي، ومفيش ادعاء إن الأداة بتكشف كل النصب.

**الموقع:** https://minasar326-rgb.github.io/efhas-ha/

## الشاشات (١١)

| # | الشاشة | المسار |
|---|--------|--------|
| 1 | الرئيسية | `#/` |
| 2 | الفحص | `#/scan` |
| 3 | النتيجة | `#/result` |
| 4 | فحص كود QR | `#/qr` |
| 5 | السجل (محلي) | `#/history` |
| 6 | إزاي بنفحص | `#/how` |
| 7 | تعلّم | `#/learn` |
| 8 | الأسئلة الشائعة | `#/faq` |
| 9 | الخدمات اللي بنقارن بيها | `#/brands` |
| 10 | الخصوصية | `#/privacy` |
| 11 | عن المشروع | `#/about` |

## اللي بتفحصه

1. استخراج الدومين الحقيقي من الـURL (مش من النص).
2. علامة `@` في اللينك، وعنوان IP بدل الدومين.
3. punycode (`xn--`) والحروف من لغات مختلفة اللي بتشبه اللاتيني.
4. تقليد خدمات مصرية معروفة: بنوك، محافظ، فوري، إنستاباي، شركات شحن — بحرف زيادة/ناقص أو subdomain مضلل.
5. امتدادات مشبوهة، اختصارات اللينك، غياب https، طول اللينك، عدد الـsubdomains، بورت غريب، ملفات للتحميل.
6. كود QR: بيتفك في المتصفح، واللينك اللي جواه بيتعرض بالظبط قبل أي تحليل.
7. سمعة اللينك من VirusTotal (عن طريق Cloudflare Worker): المحركات اللي كشفته، العدد الكلي، وتاريخ آخر تحليل.

كل مؤشر له وزن، والمجموع (من 100) بيتحول لتصنيف: مفيش مؤشرات / متوسط / عالي.

## المنهجية والمصادر

كل قاعدة في المحرك (`js/engine.js` → `RULES`) مكتوب جنبها مصدرها، ووزنها، وسبب الوزن. الجدول كامل في صفحة `#/how` وفي صفحة النتيجة جنب كل سبب.

| القاعدة | المصدر |
|---|---|
| تقليد اسم خدمة معروفة | [FBI IC3 PSA 220118](https://www.ic3.gov/PSA/2022/PSA220118)، [APWG Trends](https://apwg.org/trendsreports/) |
| علامة @ في اللينك | [RFC 3986 §3.2.1](https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1) |
| punycode / xn-- | [RFC 3492](https://www.rfc-editor.org/rfc/rfc3492)، [ICANN SSAC — IDN Homographs](https://itp.cdn.icann.org/en/files/meetings/presentation-ssac-idn-homograph-22oct18-en.pdf) |
| خلط حروف لغات | [Unicode UTS #39](https://www.unicode.org/reports/tr39/) |
| امتدادات عالية التصيد | [Interisle — Phishing Landscape 2026](https://www.cybercrimeinfocenter.org/phishing-landscape-2026) |
| اختصار اللينك | [CSA Singapore — Risks of Shortened URLs](https://www.csa.gov.sg/alerts-and-advisories/advisories/advisory-on-risks-of-shortened-urls/) |
| غياب https | [web.dev — Why HTTPS matters](https://web.dev/articles/why-https-matters)، [Let's Encrypt](https://letsencrypt.org/) |
| ملفات للتحميل | [FBI IC3 PSA 230814](https://www.ic3.gov/PSA/2023/PSA230814) |
| الدومين الحقيقي / subdomains | [Google — Avoid & report phishing emails](https://support.google.com/mail/answer/8253)، [Microsoft — Protect yourself from online scams](https://support.microsoft.com/en-us/support/protect-yourself-from-online-scams-and-attacks) |

**الأوزان اجتهاد فريق المشروع** — مفيش معيار صناعي معتمد ورا الأرقام، ومفيش جهة خارجية راجعتها. القواعد اللي ملهاش مصدر مباشر (طول اللينك، الشرطات، البورت) مكتوب عليها «مفيش مصدر مباشر» في الجدول.

## التحقق من صحة اللينك ووجود الدومين

- **صيغة اسم المضيف** بتتحقق قبل أي تحليل (`validateHost` في `js/engine.js`): نقطتين ورا بعض، نقطة زيادة، جزء فاضي، جزء أطول من 63 حرف، حروف مش مسموحة، شرطة في الأطراف، امتداد مش حروف، punycode غير سليم. أي حالة = «اللينك ده مش صالح» بدرجة 0 والتحليل بيقف.
- **وجود الدومين** بيتفحص مع زرار «افحص»: Cloudflare DNS-over-HTTPS + RDAP (بدون مفاتيح، بدون تكلفة). اللي بيتبعت **اسم الدومين بس**.
- الأحكام: مش مسجل → أحمر (ويقلب حكم الصفحة). مسجل ومش بيرد → تحذير. الخدمة مش رادة → «مش قادر أتأكد»، ومفيش أي نص بيقول «تمام» على حاجة مش متحقق منها.
- `worker/worker.js` فيه endpoint جاهز (`?domain=`) يعمل نفس الفحص عن طريق السيرفر (يخفي IP المستخدم عن Cloudflare/السجل). لما يتنشر: `PREFER_WORKER = true` في `js/domain.js`.

## اللي مش بتعمله (مكتوب جوه الموقع كمان)

- مش بتفتح اللينك ولا بتتبعه.
- مش بتتبع التحويلات (اختصارات اللينك بتفضل وجهتها مخفية).
- مش بتسأل غير VirusTotal (مفيش Google Safe Browsing ولا urlscan.io جوه الأداة).
- «صفر كشف» في VirusTotal مش شهادة أمان — ممكن يكون لينك جديد أو نصب لسه مش معروف للمحركات.
- مش بتعرف لو الموقع الرسمي نفسه اتخترق.
- مش بتفحص الملفات.
- مش بديل عن الحكم الشخصي، ومش بتكشف كل النصب.

## الخصوصية

- تحليل الشكل، واللصق، وفك كود QR: كلهم محليين — **مفيش أي طلب شبكة**.
- الضغط على «افحص» بيبعت **اسم الدومين بس** لـCloudflare DNS وسجل RDAP (مش اللينك كامل، ولا المسار، ولا أي باراميتر). الطلب بيطلع من متصفح المستخدم، فالـIP بيبان لـCloudflare/السجل زي أي زيارة موقع.
- فحص السمعة **اختياري وبيبدأ بزر صريح** «افحص السمعة على VirusTotal». لو المستخدم دوسه، اللينك بيتبعت **زي ما هو** لـCloudflare Worker المشروع ومنه لـVirusTotal. مفيش IP بيتسجل عندنا، مفيش كوكيز، مفيش معرّف جهاز، ومفيش تعديل على اللينك قبل الإرسال.
- إحنا مش بنضمن إيه اللي VirusTotal بتحتفظ بيه — سياسة خصوصيتهم هي المرجع.
- مفيش تحليلات ولا كوكيز تتبّع.
- السجل في `localStorage` بس، وبيتحذف من صفحة السجل.
- مكتبة فك الـQR (`jsQR`) وخط Cairo مضمّنين في المشروع، مش من CDN.

## سمعة اللينك (VirusTotal + Cloudflare Worker)

- الـ Worker: `worker/worker.js` (تفاصيل النشر في `worker/README.md`).
- العنوان: `https://efhas-vt.sareanymina.workers.dev/?url=<encoded>`
- مفتاح VirusTotal متخزن كـ secret اسمه `VT_API_KEY` في إعدادات الـ Worker — **مش** في الكود ولا في الريبو.
- حدود VirusTotal public API: ٤ طلبات/دقيقة و٥٠٠/يوم، وممنوع الاستخدام التجاري. الـ Worker بيعمل كاش ٦ ساعات لكل لينك وبيمرر رسالة الحد للصفحة لو اتعدى.
- الـ Worker بيسمح بس لأصل `https://minasar326-rgb.github.io` (وبـlocalhost للتطوير) — أي أصل تاني بياخد 403.
- بيسأل عن تقرير موجود بس، مش بيبعت طلب فحص جديد (submission)، لأن الفحص الجديد في VirusTotal بيبقى علني.

## التشغيل محليًا

```bash
python3 -m http.server 8000
# افتح http://localhost:8000
```

## اختبار المحرك

```bash
node test/engine.test.js
```

## التقنية

HTML + CSS + JavaScript عاديين، من غير build ولا إطار عمل. `js/engine.js` هو محرك القواعد، `js/brands.js` قائمة الخدمات، `js/reputation.js` فحص السمعة، `js/views.js` الشاشات، `js/app.js` الراوتر. السيرفر الوسيط Cloudflare Worker في `worker/`. الكاميرا بتستخدم `getUserMedia` + jsQR.

## المشروع

مقدم في هاكاثون «صناع المستقبل الرقمي» — وزارة الشباب والرياضة، مصر.
