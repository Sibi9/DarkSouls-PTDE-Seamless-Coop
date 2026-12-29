# Dark Souls: Prepare to Die Edition — Seamless Co-op (`B2c-144`)

مشروع تعاوني مفتوح المصدر ومجاني بالكامل للعبة **Dark Souls: Prepare to Die Edition** (`DATA.exe` 1.0.2.0) عبر بديل مخصص لمكتبة `xlive.dll`، يتيح اللعب حتى **4 لاعبين** على الشبكة المحلية أو عبر الإنترنت **دون أي خوادم مدفوعة أو اشتراكات**.

A 100% free, zero-server-cost, open-source seamless co-op `xlive.dll` replacement for **Dark Souls: Prepare to Die Edition** supporting up to **4 players** over LAN and Internet with built-in voice chat and an Arabic WPF launcher.

---

## التحميل الجاهز (بدون Visual Studio) / Pre-Built Download (No Build Tools Required)

إذا كنت تريد **التشغيل مباشرةً دون تثبيت Visual Studio أو أدوات البناء**، حمّل النسخة المبنية الجاهزة من صفحة Releases:

- **التحميل المباشر:** https://github.com/Sibi9/DarkSouls-PTDE-Seamless-Coop/releases/latest
- **لا يحتاج أي متطلبات إضافية:** `xlive.dll` مبني بـ `/MT` (ساكن)، و`DarkSoulsCoop.exe` يعتمد على `.NET Framework 4.x` المدمج في Windows.
- فك ضغط `DarkSouls-PTDE-Seamless-Coop-B2c144.zip` بجانب `DARKSOULS.exe` وشغّل `DarkSoulsCoop.exe`.

---

## المميزات الرئيسية / Key Features

- **تعاون حتى 4 لاعبين (1 مضيف + 3 ضيوف):** استدعاء سريع تلقائي، إزالة التوهّج الأبيض، إزالة حواجز الضباب التعاونية، السماح بقارورة إستوس للضيف، إلغاء طرد الضيف بعد هزيمة البوس، والسماح للضيف بالجلوس على النار مع مزامنة جلوس الجميع قبل تفعيلها.
- **لعب عبر الإنترنت مجاني بالكامل + كود غرفة خاص (`RoomCode`):**
  - اكتشاف عنوان IP العام عبر `STUN` المجاني (`stun.cloudflare.com:3478` و`stun1.l.google.com:19302`).
  - تبادل إشارات مشفّر عبر `https://ntfy.sh` بتشفير `AES-256-GCM` و`SHA-256` مشتق من كود الغرفة (`Windows CNG`) حتى لا يدخل أي لاعب غريب.
  - عمل متوازٍ مع `XLAN` للشبكة المحلية (`LAN` / `Radmin VPN`) مع نظام منافذ `stride-4`.
- **دردشة صوتية مدمجة ومؤشر موجي داخل اللعبة (`Direct3D 9`):**
  - `WASAPI 16kHz` مع ضغط `IMA-ADPCM 4:1` (8 KB/s لكل متحدث، و0 B/s عند الصمت).
  - زر **`T`** للتبديل بين فتح المايك وكتمه (`Toggle Mute`) مع **إشعار عربي فوري داخل اللعبة** (`الميكروفون: شغّال [T]` / `الميكروفون: مكتوم [T]`) وأيقونة ميكروفون، ويتوقف تلقائياً أثناء كتابة الاسم أو إعادة تعيين الأزرار.
  - مؤشر دائري أعلى اليمين بأفاتار مخصص (`coop_avatar.png`) أو شعار عشوائي فريد مع موجات بيضاء ديناميكية (`8-band Goertzel`) وتلاشي ناعم وترتيب من اليمين إلى اليسار.
  - نظام منافذ هجين: منفذ صوت منفصل (`3524..3527`) على الشبكة المحلية، وتوجيه مباشر معزول على الإنترنت.
- **حماية ملفات الحفظ السابقة:** يفحص تلقائياً مجلد `Documents\NBGI\DarkSouls\*\DRAKS0005.sl2` لاستكمال حفظك القديم دون استبداله باسم الجهاز.
- **مشغّل عربي (`DarkSoulsCoop.exe`):** اختيار وضع أوفلاين/أونلاين، اختيار ملف الحفظ، توليد/نسخ `RoomCode`، تفعيل الصوت، واختيار صورة الأفاتار قبل تشغيل اللعبة.
- **إصلاح خطأ الخروج (`B2c-143`):** إيقاف حارس إعادة التعيين عند إغلاق `FSDPTransport` لتفادي رسالة `Visual C++ Runtime Error` أثناء الخروج.

---

## هيكلة المستودع / Repository Structure

- `src/xlivelite.cpp` — البديل الأساسي لمكتبة `xlive.dll` والهوكات التعاونية وإصلاحات `B2c-135`–`B2c-143`.
- `src/xlive_peers.h` — إدارة حتى 4 لاعبين، تشفير `RoomCode`، `STUN`، `ntfy.sh`، ونقل `XWMX`/`XWPN`.
- `src/xlive_voice_hud.h` — محرك الصوت `WASAPI`/`IMA-ADPCM`، تحليل الطيف، الأفاتارات، ومؤشر وإشعار `Direct3D 9`.
- `src/xlivedefs.h`, `src/xlive.def` — تعريفات وتصديرات `xlive.dll` (`182` تصديراً).
- `launcher/DarkSoulsCoopLauncher.cs`, `launcher/build_launcher.bat` — المشغّل العربي بواجهة WPF.
- `config/xlivelite_auto.ini`, `config/xlive_auto.ini` — ملفات الإعداد الافتراضية.
- `scripts/build.bat`, `scripts/verify144.py` — سكربتات البناء والتحقق الآلي من البايتات مقابل `DATA.exe`.

---

## طريقة البناء / Build Instructions

### المتطلبات
- Windows مع Visual Studio Build Tools (`x86` / `vcvars32.bat`) وWindows SDK.
- `.NET Framework 4.x` (مدمج في Windows، لبناء `DarkSoulsCoop.exe`).

### بناء المكتبة `xlive.dll`
```bat
cd scripts
build.bat
```

### بناء المشغّل العربي `DarkSoulsCoop.exe`
```bat
cd launcher
build_launcher.bat
```

---

## الاستخدام / Usage

1. انسخ `xlive.dll` و`DarkSoulsCoop.exe` و`xlivelite.ini` (من `config/xlivelite_auto.ini`) و`xlive.ini` (من `config/xlive_auto.ini`) إلى مجلد اللعبة بجانب `DARKSOULS.exe`.
2. شغّل `DarkSoulsCoop.exe`، اختر **أونلاين** وملف الحفظ الخاص بك.
3. شارك نفس **كود الغرفة (`RoomCode`)** مع أصدقائك (حتى 4 لاعبين).
4. اضغط **ابدأ اللعبة**، واستخدم زر **`T`** داخل اللعبة لفتح الميكروفون أو كتمه.

---

## إخلاء مسؤولية / Legal Disclaimer

هذا المشروع يحتوي على **شفرة مصدرية أصلية فقط** ولا يتضمن أي ملفات لعبة أو ملفات تنفيذية أو ملفات حفظ محمية بحقوق النشر. يتطلب نسخة قانونية من لعبة *Dark Souls: Prepare to Die Edition*. مرخّص تحت رخصة **MIT**.
