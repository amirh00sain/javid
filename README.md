<p align="center">
  <img src="javid-gui/assets/logo-full.png" alt="Javid" width="480">
</p>

# Javid

یک رابط گرافیکی بومی (Rust / egui، بدون webview) برای کنترل تونل `javid-client`،
و یک اسکریپت نصب برای `javid-server` که با یک دستور، سرویس را روی سرور بالا
می‌آورد و با دستور `javid` مدیریت می‌شود.

```
.
├─ core/             کتابخانه + javid-client + javid-server (موتور تونل)
├─ javid-gui/        اپ دسکتاپ (egui/eframe) که javid-client را کنترل می‌کند
├─ deploy/           start.sh + javid.sh برای سمت سرور
└─ .github/workflows/build.yml   بیلد AppImage/deb/exe برای کلاینت
```

## صادقانه بگویم چه چیزی واقعاً کار می‌کند

Javid (دسکتاپ) یک پوسته‌ی گرافیکی دور همان دودویی `javid-client` است (آن را
به‌صورت زیرفرآیند اجرا می‌کند و خروجی‌اش را می‌خواند)، نه بازنویسیِ موتور تونل.
فقط چهار تب دارد و هرکدام کاملاً وصل‌اند، چیزی نمایشی/جاافتاده نیست:

- **01 Home** -- Start/Stop واقعی، Check route، آمار بالا/پایین و uptime زنده
  (از خطوط `STAT` که به `core/src/lib.rs` اضافه شد)، آدرس پراکسی با دکمه‌ی Copy.
- **02 Settings** -- اتصال (سرور/توکن/IP عمومی با تشخیص خودکار/آدرس پراکسی
  محلی)، Protocol (حالت spoof SNI/IP/هر دو، دقیقاً هم‌ارز `javid-client setup`)،
  Identity برای نصب/حذف/وضعیت CA، و Advanced برای مسیر فایل‌ها و پیش‌نمایش JSON.
- **03 Log** -- همان خروجی زنده‌ای که در Home بود، به‌علاوه‌ی رویدادهای
  Check route و CA، حالا در یک تب جدا و با فضای بیشتر.
- **04 About** -- نسخه، وضعیت Elevated، حالت تیره/روشن، و لینک‌های سازنده.

تب‌های Scan، MASQUE، TLS جدا، Tor، Psiphon، Zero Trust، Routing و کنترل
«System traffic» که در نسخه‌ی قبلی فقط پیام «هنوز پیاده نشده» نشان می‌دادند،
حذف شدند -- چون کار نمی‌کردند، نگه‌داشتن‌شان گمراه‌کننده بود.

**نکته‌ی مجوز:** `javid-client start` همیشه به اجرای ریشه/روت نیاز دارد (رفتار
همان باینری، تغییرش نداده‌ایم). پس Javid را هم باید با `sudo`/Administrator اجرا
کنید تا دکمه‌ی Start فعال شود؛ وگرنه یک پیام واضح نشان می‌دهد چرا غیرفعال است.

## تغییرات اضافه‌شده روی موتور (`core`)

فقط افزودنی، چیزی حذف/رفتار اصلی عوض نشده:
- شمارنده‌ی ترافیک سراسری (`add_up`/`add_down`) + چاپ دوره‌ای `STAT <up> <down>`
  در stdout (هر ۱ ثانیه در کلاینت، هر ۳۰ ثانیه در سرور) تا هم GUI و هم
  `javid status` بتوانند بخوانندش.
- `copy_bidirectional_counted` به‌جای `tokio::io::copy_bidirectional` در مسیر
  تونل خام، تا بایت‌ها لحظه‌ای شمرده شوند.
- چاپ `EXITIP <ip>` وقتی سرور IP مبدأ مؤثر را گزارش می‌دهد.
- پرچم `--listen` روی `javid-server start` تا `javid` بتواند پورت را عوض کند.

## ساخت

```bash
cargo build --release          # javid-client, javid-server, javid (GUI)
cargo run --release -p javid   # فقط اجرای GUI
```

`javid-client.json` باید کنار باینری GUI (یا کنار `javid-client`) باشد؛ اگر نبود،
تب Settings دکمه‌ی «ساخت پیکربندی جدید» دارد.

> **محدودیت محیط ساخت این پاسخ:** کامپایلرِ Rust موجود در سندباکسی که این کد در
> آن نوشته شد قدیمی‌تر از MSRV وابستگی‌های پروژه است، پس خودکار `cargo
> build`/`cargo check` اجرا نشد. کد با دقت و بر پایه‌ی خواندن دقیق امضای توابع
> موجود نوشته شده؛ لطفاً اولین بیلد را خودتان (یا با همین `build.yml` در GitHub
> Actions) اجرا کنید و اگر خطایی داد اطلاع دهید.

## بیلد CI (`build.yml`)

روی push تگ `v*` یا دستی (`workflow_dispatch`):
- **AppImage + .deb + javid-server/javid-client برای x86_64 و aarch64** (لینوکس)
- **exe** برای کلاینت (ویندوز)

**انتشار Release اختیاری است:** وقتی خودتان تگ `vX.Y.Z` را push کنید، بعد از
بیلد یک GitHub Release خودکار ساخته می‌شود. اگر به‌جایش از تب Actions دستی
("Run workflow") اجرا کنید، یک چک‌باکس `release` می‌بینید -- اگر تیکش نزنید فقط
بیلد می‌شود و artifact ها روی همان اجرا قابل دانلودند بدون Release؛ اگر تیکش
بزنید باید در فیلد `tag` یک تگ مثل `v0.2.0` هم بدهید تا Release با همان تگ
ساخته شود.

## نصب سمت سرور

```bash
curl -fsSL https://raw.githubusercontent.com/amith00sain/javid/main/deploy/start.sh | sudo bash
```

این کار باینری `javid-server` را از آخرین Release دانلود می‌کند، یک
`javid-server.json` پیش‌فرض می‌سازد (token را حتماً عوض کنید)، سرویس systemd
می‌سازد و روشنش می‌کند، و `javid` را روی PATH می‌گذارد.

```
$ javid
javid -- مدیریت javid-server
--------------------------------
1) reinstall
2) uninstall
3) log
4) status      (شامل ترافیک بالا/پایین از جمع‌بندی STAT در لاگ)
5) turn off
6) turn on
7) change port
```
هرکدام را هم می‌شود مستقیم زد: `javid status`، `javid port` و... .

## سازنده

- GitHub: [github.com/amith00sain/javid](https://github.com/amith00sain/javid)
- Telegram: [t.me/amirh00sain](https://t.me/amirh00sain)

> یک تفاوت کوچک دیدم: در پیام شما آدرس گیت‌هاب با نام کاربری `amith00sain` نوشته
> شده، ولی در پروژه‌های قبلی‌تان (`amirh00sain`) دیدم. هر دو را همین‌طور که
> فرستادید گذاشتم -- اگر یکی‌شان تایپی بوده بگویید تا اصلاح کنم.
