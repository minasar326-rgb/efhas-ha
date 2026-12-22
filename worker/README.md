# بروكسي سمعة اللينك (Cloudflare Worker)

الملف `worker.js` هو سيرفر صغير بيقف بين الصفحة و VirusTotal، عشان مفتاح الـAPI ميبقاش في كود الصفحة.

## إيه اللي بيعمله

```
GET https://efhas-vt.sareanymina.workers.dev/?url=https://example.com
```

| الحالة | الرد |
|-------|------|
| لينك عنده تقرير | `{ok:true, stats:{malicious, suspicious, harmless, undetected, timeout}, total, last_analysis_date, permalink}` |
| لينك محدش فحصه | `{ok:false, error:"not_analyzed"}` |
| الحد خلص | `{ok:false, error:"rate_limited", retry_after_seconds}` |
| لينك مش http/https | `{ok:false, error:"bad_scheme"}` |
| أصل الطلب مش موقع المشروع | `403 origin_not_allowed` |

## المفتاح

مفتاح VirusTotal متخزن كـ **secret** اسمه `VT_API_KEY` في إعدادات الـ Worker:

- Dashboard → Workers & Pages → `efhas-vt` → Settings → Variables and secrets → `VT_API_KEY` (نوعه Secret).
- مش موجود في الكود، ولا في الريبو، ولا في الصفحة.

## الحدود

VirusTotal public API: **٤ طلبات في الدقيقة و٥٠٠ في اليوم**، وممنوع الاستخدام التجاري.

- كاش ٦ ساعات لكل لينك (`caches.default`)، فالتكرار مبيستهلكش من الحد.
- عدّاد داخلي للطلبات في الـ Worker.
- لو VirusTotal رد 429، الـ Worker بيمرر الرسالة للصفحة بدل ما يكسرها.

## النشر

```bash
# تسجيل الدخول بحساب Cloudflare بتاع المشروع
npx wrangler login
npx wrangler deploy worker/worker.js --name efhas-vt
npx wrangler secret put VT_API_KEY --name efhas-vt
```

أو من الداشبورد: انسخ محتوى `worker.js` في محرر الـ Worker → Deploy.

## إيقافه أو حذفه

- إيقاف مؤقت: احذف الـ secret `VT_API_KEY` (الصفحة هتقول «خدمة السمعة مش متظبطة»).
- حذف كامل: Workers & Pages → `efhas-vt` → Settings → Delete.

## الخصوصية

اللي بيوصل للـ Worker هو اللينك اللي المستخدم بيفحصه، وبس. مفيش IP بيتسجل، مفيش كوكيز، ومفيش لوجات للينكات.
