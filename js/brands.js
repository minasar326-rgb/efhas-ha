/* قائمة الخدمات المصرية اللي بنقارن بيها.
   official = الدومين الرسمي المسجّل عندنا (ثابت، مش بيتحدّث تلقائيًا).
   tokens   = الكلمات اللي لو ظهرت في دومين تاني بندقق فيها.
   القائمة دي مرجع ثابت ومحدود، ومش دليل أمان: مطابقة الدومين معناها "الدومين ده هو اللي عندنا في القائمة" بس. */
(function (root) {
  var BRANDS = [
    // بنوك
    { name: "البنك الأهلي المصري", tokens: ["nbe", "alahly", "ahlybank"], official: ["nbe.com.eg", "nbeonline.com"] },
    { name: "بنك مصر", tokens: ["banquemisr", "banquemisr"], official: ["banquemisr.com"] },
    { name: "البنك التجاري الدولي CIB", tokens: ["cib", "cibeg"], official: ["cibeg.com"] },
    { name: "QNB الأهلي", tokens: ["qnb", "qnbalahli"], official: ["qnbalahli.com"] },
    { name: "بنك الإسكندرية", tokens: ["alexbank"], official: ["alexbank.com"] },
    { name: "البنك العربي الأفريقي", tokens: ["aaib"], official: ["aaib.com"] },
    { name: "بنك الاستثمار العربي", tokens: ["aib", "ai-bank"], official: ["aibegypt.com"] },
    // محافظ ومدفوعات
    { name: "فوري", tokens: ["fawry"], official: ["fawry.com"] },
    { name: "إنستاباي", tokens: ["instapay"], official: ["instapay.today"] },
    { name: "فاليو", tokens: ["valu"], official: ["valu.com.eg"] },
    { name: "بيموب", tokens: ["paymob"], official: ["paymob.com"] },
    { name: "ميزة", tokens: ["meeza"], official: [] },
    { name: "فودافون كاش", tokens: ["vodafone", "vodafonecash"], official: ["vodafone.com.eg"] },
    { name: "اتصالات كاش", tokens: ["etisalat", "etisalateg"], official: ["etisalat.eg"] },
    { name: "أورنج كاش", tokens: ["orange"], official: ["orange.eg"] },
    { name: "وي WE", tokens: ["we", "telecomegypt"], official: ["te.eg", "we.eg"] },
    // شحن وتوصيل
    { name: "أرامكس", tokens: ["aramex"], official: ["aramex.com"] },
    { name: "بوسطة", tokens: ["bosta"], official: ["bosta.co"] },
    { name: "SMSA Express", tokens: ["smsa", "smsaexpress"], official: ["smsaexpress.com"] },
    { name: "DHL", tokens: ["dhl"], official: ["dhl.com"] },
    { name: "البريد المصري", tokens: ["egyptpost", "egyptianpost"], official: ["egyptpost.org"] },
    // حكومة وخدمات
    { name: "بوابة مصر الرقمية", tokens: ["mygov", "egyptgov"], official: ["my.gov.eg", "egypt.gov.eg"] },
    { name: "مصلحة الضرائب المصرية", tokens: ["eta", "etatax"], official: ["eta.gov.eg"] },
    // تجارة إلكترونية
    { name: "أمازون مصر", tokens: ["amazon"], official: ["amazon.eg", "amazon.com"] },
    { name: "نون", tokens: ["noon"], official: ["noon.com", "noon.eg"] },
    { name: "OLX مصر", tokens: ["olx"], official: ["olx.com.eg"] }
  ];
  root.BRANDS = BRANDS;
  if (typeof module !== "undefined" && module.exports) module.exports = BRANDS;
})(typeof window !== "undefined" ? window : globalThis);
