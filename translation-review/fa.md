# FreeSocks translation review — Persian (فارسی)

Generated from `messages/en.json` (source of truth) vs `messages/fa.json`.
**435 of 1049 strings are missing** (the app currently shows English for
those); the rest are first-pass machine translations that need a native speaker's
review.

## How to review

- Fix anything that reads unnatural, wrong, or machine-translated. Earlier MT
  passes produced real errors (e.g. "Xray" rendered as "X-ray", "proxy" as
  "malware") — please be suspicious.
- **Keep untranslated:** product/protocol names (FreeSocks, Unredacted, Xray,
  VLESS, Outline, HPKE, QR), app names (Hiddify, Karing, sing-box…), and
  placeholders in braces like `{count}`, `{amount}`, `{label}` (keep them
  exactly, including braces; you may move them within the sentence).
- Tone: plain, calm, and direct — much of the audience is under internet
  censorship and possibly at risk; avoid alarmist or bureaucratic phrasing.
  The `reveal.*` strings are the most safety-critical: losing the 32-digit
  number permanently locks the user out, and the copy must make that unmissable.
- This locale renders right-to-left; word order matters more than punctuation.

- Edit the **"Persian (فارسی)" column** (or add a correction below a row). Rows marked
  ⚠️ MISSING have no translation yet.


## `faq` — The landing-page FAQ (questions + answers). *(2 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `faq.title` | Frequently asked questions | سوالات متداول |
| `faq.tabGeneral` | General | عمومی |
| `faq.tabThreat` | What we protect you from | از چه چیزی از شما محافظت می‌کنیم |
| `faq.contactPrefix` | For anything else, email | برای هر مورد دیگر، ایمیل بزنید به |
| `faq.contactSuffix` | and include your Support ID. | و شناسهٔ پشتیبانی خود را ذکر کنید. |
| `faq.q1.question` | What is FreeSocks? | فری‌ساکس چیست؟ |
| `faq.q1.answer` | A free VPN service that helps people in heavily-censored regions reach the open internet. It's operated by Unredacted, a US 501(c)(3) nonprofit. | یک سرویس پروکسی رایگان که به مردم در مناطق به شدت سانسور شده کمک می‌کند تا به اینترنت آزاد دسترسی پیدا کنند. این سرویس توسط Unredacted، یک سازمان غیرانتفاعی 501(c)(3) ایالات متحده، اداره می‌شود. |
| `faq.q2.question` | Is it really free? | آیا واقعاً رایگان است؟ |
| `faq.q2.answer` | Yes. A free account gives you a working VPN. A paid FreeSocks membership lifts the limits and helps fund free access for others. | بله. یک حساب کاربری رایگان به شما یک پروکسی فعال می‌دهد. عضویت پولی FreeSocks محدودیت‌ها را برمی‌دارد و به تأمین مالی دسترسی رایگان برای دیگران کمک می‌کند. |
| `faq.q3.question` | Do I need to give an email or password? | آیا باید ایمیل یا رمز عبور بدهم؟ |
| `faq.q3.answer` | No. You pass a one-time human check and we generate a 32-digit account number - that's your only credential. We never ask for an email, phone number, or name. | خیر. شما یک بررسی انسانی یک‌باره را با موفقیت پشت سر می‌گذارید و ما یک شماره حساب ۳۲ رقمی تولید می‌کنیم - این تنها مدرک شناسایی شماست. ما هرگز ایمیل، شماره تلفن یا نام شما را درخواست نمی‌کنیم. |
| `faq.q4.question` | What if I lose my account number? | اگر شماره حسابم را گم کنم چه می‌شود؟ |
| `faq.q4.answer` | It's the only way back into your account and we can't recover it (we store only a hashed version), so save it in a password manager when you create it. If you lose it, just create a new free account. | این تنها راه بازگشت به حساب کاربری شماست و ما نمی‌توانیم آن را بازیابی کنیم (ما فقط یک نسخه هش شده را ذخیره می‌کنیم)، بنابراین هنگام ایجاد آن، آن را در یک مدیر رمز عبور ذخیره کنید. اگر آن را گم کردید، کافیست یک حساب کاربری رایگان جدید ایجاد کنید. |
| `faq.q5.question` | How do I connect? | چگونه وصل شوم؟ |
| `faq.q5.answer` | Create a subscription, copy its link (or scan the QR code), and add it to a compatible app. Your account page lists the recommended app for each platform (Android, iPhone, Windows, macOS / Linux). | یک اشتراک ایجاد کنید، لینک آن را کپی کنید (یا کد QR را اسکن کنید) و آن را به یک برنامه سازگار مانند v2rayNG، Hiddify یا Streisand اضافه کنید. صفحه حساب شما برنامه‌های پیشنهادی برای هر پلتفرم را فهرست می‌کند. |
| `faq.q6.question` | What do you log about me? | چه چیزی در مورد من ثبت می‌کنی؟ |
| `faq.q6.answer` | As little as possible: only a hashed version of your account number - never your email, name, or IP address - and no logs of the sites you visit or the traffic you send. | تا حد امکان کم: فقط یک نسخه هش شده از شماره حساب شما - هرگز ایمیل یا نام شما - و هیچ گزارشی از سایت‌هایی که بازدید می‌کنید یا ترافیکی که ارسال می‌کنید، ثبت نشود. |
| `faq.q7.question` | The link is blocked where I am. What can I do? | لینک در جایی که من هستم مسدود شده است. چه کاری می‌توانم انجام دهم؟ |
| `faq.q7.answer` | On your account page, open "Trouble connecting?" to get a mirror link served from a different host that may not be blocked. You can also set your delivery preference to favor staying connected. | در صفحه حساب کاربری خود، گزینه «مشکل در اتصال؟» را باز کنید تا لینک آینه‌ای از میزبان دیگری که ممکن است مسدود نباشد، دریافت کنید. همچنین می‌توانید ترجیح خود را برای دریافت لینک به صورت «در ارتباط ماندن» تنظیم کنید. |
| `faq.q8.question` | Can I buy a membership for someone else? | آیا می‌توانم برای شخص دیگری عضویت خریداری کنم؟ |
| `faq.q8.answer` | Yes - on your account page use "Buy codes to share" to purchase membership codes you can give to friends or family. Each one works on any account and doesn't affect yours. | بله - در صفحه حساب کاربری خود از گزینه «خرید کد برای اشتراک‌گذاری» برای خرید کدهای عضویتی که می‌توانید به دوستان یا خانواده بدهید استفاده کنید. هر کدام از این کدها روی هر حسابی کار می‌کنند و روی حساب شما تأثیری ندارند. |
| `faq.q9.question` | Can I pay anonymously? | آیا می‌توانم به صورت ناشناس پرداخت کنم؟ |
| `faq.q9.answer` | Yes. You can pay with cryptocurrency - Bitcoin, or Monero and Zcash for the most privacy - with no account, email, or card. Your membership activates automatically once the payment confirms. | بله. شما می‌توانید با ارز دیجیتال - بیت‌کوین، یا مونرو و زی‌کش برای بیشترین حریم خصوصی - بدون نیاز به حساب، ایمیل یا کارت پرداخت کنید. عضویت شما پس از تأیید پرداخت، به‌طور خودکار فعال می‌شود. |
| `faq.q10.question` | Do you own your servers, or rent them? | سرورهایتان متعلق به خودتان است یا اجاره‌ای هستند؟ |
| `faq.q10.answer` | We own our hardware and run it ourselves. Plenty of VPN companies rent theirs from datacenters or cloud hosts, which puts the machine your traffic passes through in someone else's hands - they can be pressured to hand it over, or just quietly copy what is on it. That is a line we are not willing to cross, so we buy and run our own equipment instead. It costs more and we grow slower because of it, but it is the only way the privacy promises on this page actually mean anything. | ما سخت‌افزار خودمان را داریم و خودمان آن را اداره می‌کنیم. بسیاری از شرکت‌های VPN سرورهایشان را از دیتاسنترها یا میزبان‌های ابری اجاره می‌کنند، و این یعنی ماشینی که ترافیک شما از آن عبور می‌کند در دست دیگری است - می‌توان به آن‌ها فشار آورد تا آن را تحویل دهند، یا بی‌سروصدا آنچه روی آن است را کپی کنند. این خطی است که ما حاضر نیستیم از آن عبور کنیم، به همین دلیل تجهیزات خودمان را می‌خریم و خودمان اداره می‌کنیم. این کار هزینهٔ بیشتری دارد و به خاطرش کندتر رشد می‌کنیم، اما تنها راهی است که وعده‌های حریم خصوصی این صفحه واقعاً معنا پیدا کنند. |
| `faq.q11.question` | My app says "encryption: none". Is my connection encrypted? | ⚠️ **MISSING** |
| `faq.q11.answer` | Yes. Your app always encrypts the connection with TLS 1.3. The "encryption" field is for an optional extra layer inside that connection, and "none" only means that extra layer is off. On REALITY and Hysteria connections the TLS runs from your app to our server, so the extra layer is not needed. On connections that pass through a CDN, the TLS ends at the CDN: apps that support the extra layer get an entry with it on (a long value starting with "mlkem768x25519plus"), so the CDN cannot read what is inside, while an entry that shows "none" there is readable by the CDN. Many current apps also use a post-quantum key exchange, which protects recorded traffic from future quantum computers. | ⚠️ **MISSING** |

## `threat` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `threat.subtitle` | An honest look at what this service can and cannot do. Security tools that overpromise get people hurt, so here is exactly where the lines are. | نگاهی صادقانه به آنچه این سرویس می‌تواند و نمی‌تواند انجام دهد. ابزارهای امنیتی که بیش از حد وعده می‌دهند به مردم آسیب می‌زنند، پس اینجا دقیقاً می‌گوییم مرزها کجاست. |
| `threat.q1.question` | What does FreeSocks protect me from? | فری‌ساکس از من در برابر چه چیزی محافظت می‌کند؟ |
| `threat.q1.answer` | FreeSocks tunnels your traffic through an encrypted VPN connection, so your ISP, mobile carrier, school, or workplace network cannot see which sites you visit or block them. It is built for getting past censorship and for keeping the network you are on from watching what you do. | فری‌ساکس ترافیک شما را از طریق یک اتصال رمزگذاری‌شدهٔ VPN تونل می‌کند، پس ارائه‌دهندهٔ اینترنت، اپراتور موبایل، مدرسه یا شبکهٔ محل کار شما نمی‌تواند ببیند به چه سایت‌هایی سر می‌زنید یا آن‌ها را مسدود کند. این سرویس برای عبور از سانسور ساخته شده و برای اینکه شبکه‌ای که به آن وصل هستید نتواند کارتان را زیر نظر بگیرد. |
| `threat.q2.question` | What does FreeSocks NOT protect me from? | فری‌ساکس از من در برابر چه چیزهایی محافظت نمی‌کند؟ |
| `threat.q2.answer` | It does not make you anonymous to sites you sign in to: if you log in to an account, that site knows who you are. It cannot protect a device that is already compromised (spyware, a managed work profile, someone with physical access). And a powerful adversary that can watch traffic at many points on the internet may still correlate patterns. If your safety depends on strong anonymity, use Tor and follow specialist guidance for your situation. | اگر وارد یک حساب کاربری شوید، شما را ناشناس نگه نمی‌دارد: وقتی در یک سایت وارد حسابتان می‌شوید، آن سایت می‌داند شما کی هستید. همچنین نمی‌تواند از دستگاهی که از قبل آلوده شده محافظت کند (جاسوس‌افزار، پروفایل مدیریت‌شدهٔ کاری، یا کسی که دسترسی فیزیکی دارد). و یک دشمن قدرتمند که بتواند ترافیک را در نقاط زیادی از اینترنت زیر نظر بگیرد، شاید هنوز بتواند الگوها را به هم پیوند بزند. اگر امنیت شما به ناشناسی قوی بستگی دارد، از تور استفاده کنید و راهنمایی‌های تخصصی مخصوص وضعیت خود را دنبال کنید. |
| `threat.q3.question` | Can FreeSocks see my traffic? | آیا فری‌ساکس می‌تواند ترافیک من را ببیند؟ |
| `threat.q3.answer` | Your traffic exits through our servers, so treat us like any exit: sites you use over HTTPS (almost all of the modern web) stay encrypted end to end and we cannot read their contents. We configure our servers to keep no connection logs, no visited-site logs, and no source IPs, and the control plane never stores your IP address at all. | ترافیک شما از سرورهای ما خارج می‌شود، پس ما را مثل هر نقطهٔ خروجی دیگری در نظر بگیرید: سایت‌هایی که با HTTPS استفاده می‌کنید (تقریباً همهٔ وب امروزی) از ابتدا تا انتها رمزگذاری می‌مانند و ما نمی‌توانیم محتوایشان را بخوانیم. ما سرورهایمان را طوری پیکربندی می‌کنیم که هیچ گزارش اتصال، هیچ گزارش سایت‌های بازدیدشده و هیچ IP مبدأیی نگه ندارند، و بخش مدیریت سرویس اصلاً آدرس IP شما را ذخیره نمی‌کند. |
| `threat.q4.question` | What happens if a FreeSocks server is seized or compromised? | اگر یک سرور فری‌ساکس توقیف یا به خطر بیفتد چه اتفاقی می‌افتد؟ |
| `threat.q4.answer` | There is nothing identifying on it. Servers hold no names, emails, IPs, or traffic history, because we never collect those in the first place. Access keys can be revoked and reissued quickly, and we can rotate infrastructure without losing accounts. | هیچ چیز شناسایی‌کننده‌ای روی آن نیست. سرورها نه نام، نه ایمیل، نه IP و نه تاریخچهٔ ترافیکی نگه می‌دارند، چون ما از همان اول این‌ها را جمع نمی‌کنیم. کلیدهای دسترسی را می‌توان سریع باطل و دوباره صادر کرد، و می‌توانیم زیرساخت را بدون از دست دادن حساب‌ها جابه‌جا کنیم. |
| `threat.q5.question` | Can my government or ISP tell that I am using FreeSocks? | آیا دولت یا ارائه‌دهندهٔ اینترنت من می‌تواند بفهمد از فری‌ساکس استفاده می‌کنم؟ |
| `threat.q5.answer` | Sometimes censors can detect that circumvention traffic is in use even when they cannot read it. Our transports are designed to look like ordinary encrypted web traffic, and Internet Freedom Mode routes through infrastructure that is expensive to block. Still, whether use is detectable, and what the consequences are, varies by country. Weigh your local risk. | گاهی سانسورکنندگان می‌توانند تشخیص دهند که ترافیک عبور از سانسور در جریان است، حتی وقتی نمی‌توانند آن را بخوانند. روش‌های انتقال ما طوری طراحی شده‌اند که شبیه ترافیک عادی رمزگذاری‌شدهٔ وب به نظر برسند، و حالت آزادی اینترنت از زیرساختی عبور می‌کند که مسدود کردنش گران است. با این حال، اینکه استفاده قابل تشخیص باشد یا نه، و عواقبش چیست، از کشوری به کشور دیگر فرق می‌کند. خطر محلی خود را بسنجید. |
| `threat.q6.question` | Why should I believe any of this? | چرا باید به این حرف‌ها باور کنم؟ |
| `threat.q6.answer` | The control plane is open source, so anyone can read exactly what it stores and check that there is no place a name, email, or IP address could even go. Claims that depend on server configuration (like disabled logging) are documented and enforced by the same code. You still have to trust the operator for the parts you cannot see, as with every VPN; our approach is to minimize what there is to trust. | کد مدیریت سرویس متن‌باز است، پس هر کسی می‌تواند دقیقاً ببیند چه چیزی ذخیره می‌شود و بررسی کند که اصلاً جایی برای نام، ایمیل یا آدرس IP وجود ندارد. ادعاهایی که به پیکربندی سرور بستگی دارند (مثل غیرفعال بودن ثبت گزارش) مستند هستند و توسط همان کد اعمال می‌شوند. برای بخش‌هایی که نمی‌توانید ببینید، باز هم باید به اپراتور اعتماد کنید، مثل هر VPN دیگری؛ رویکرد ما این است که آنچه باید به آن اعتماد کنید را به حداقل برسانیم. |
| `threat.q7.question` | Do payments link my identity to my browsing? | آیا پرداخت‌ها هویت من را به گشت‌وگذارم پیوند می‌زنند؟ |
| `threat.q7.answer` | Membership is optional, and payment is handled by outside processors: we never store the payer's name, email, or address, and an order is tied to your account only through an opaque reference. Cryptocurrency options (including Monero) exist for people who do not want a card trail at all. | عضویت اختیاری است و پرداخت توسط پردازشگرهای بیرونی انجام می‌شود: ما هرگز نام، ایمیل یا آدرس پرداخت‌کننده را ذخیره نمی‌کنیم، و یک سفارش فقط از طریق یک مرجع مات به حساب شما گره می‌خورد. گزینه‌های رمزارزی (از جمله مونرو) برای کسانی هست که اصلاً نمی‌خواهند ردی از کارت باقی بماند. |

## `common` — Shared buttons/labels (copy, download, close, working…) used across every page.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `common.copy` | Copy | کپی |
| `common.copied` | Copied to clipboard | در کلیپ‌بورد کپی شد |
| `common.copyFailed` | Copy failed - select the text and copy it manually | کپی نشد - متن را انتخاب و دستی کپی کنید |
| `common.download` | Download | دانلود |
| `common.cancel` | Cancel | لغو |
| `common.close` | Close | بستن |
| `common.retry` | Retry | تلاش دوباره |
| `common.loading` | Loading… | در حال بارگذاری… |
| `common.working` | Working… | در حال انجام… |
| `common.reload` | Reload | بارگذاری مجدد |
| `common.language` | Language | زبان |
| `common.deviceCount [countPlural=one]` | 1 device | 1 دستگاه |
| `common.deviceCount [countPlural=other]` | {count} devices | {count} دستگاه |

## `nav` — The site header: navigation buttons, menu, language/theme controls.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `nav.getAccount` | Get a free account | دریافت حساب رایگان |
| `nav.signIn` | Sign in | ورود |
| `nav.account` | My account | حساب من |
| `nav.menu` | Menu | منو |
| `nav.home` | FreeSocks home | خانهٔ فری‌ساکس |

## `captcha` — The proof-of-work human check widget states.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `captcha.initial` | I'm human | من انسان هستم |
| `captcha.verifying` | Verifying… | در حال بررسی… |
| `captcha.solved` | Verified | تأیید شد |
| `captcha.error` | Check failed - retry | بررسی ناموفق بود - دوباره تلاش کنید |
| `captcha.failedTitle` | Couldn't complete the human check. | بررسی انسانی کامل نشد. |
| `captcha.failedBody` | The check runs on your device and didn't finish. This is usually a network problem, not something you did wrong. | این بررسی روی دستگاه شما اجرا می‌شود و کامل نشد. معمولاً این یک مشکل شبکه است، نه اشتباه شما. |
| `captcha.failedTip1` | Wait a moment, then try again | کمی صبر کنید و دوباره تلاش کنید |
| `captcha.failedTip2` | Try a different network - or a VPN if sites are blocked where you are | شبکهٔ دیگری را امتحان کنید - یا اگر سایت‌ها در منطقهٔ شما مسدودند، از یک VPN/پراکسی استفاده کنید |
| `captcha.failedTip3` | Still stuck? Try a private/incognito window or turn off browser extensions | هنوز مشکل دارید؟ یک پنجرهٔ ناشناس باز کنید یا افزونه‌های مرورگر را غیرفعال کنید |

## `reveal` — The save-your-account-number modal (the 32-digit sign-in number is shown ONCE; users must download it and paste it back to verify). The single most safety-critical copy in the product.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `reveal.title` | Save your account number now | شمارهٔ حساب خود را همین حالا ذخیره کنید |
| `reveal.subtitle` | This 32-digit number is the ONLY way to sign in again. There is no email or password to recover it. If you lose it, your account is gone for good. | این شمارهٔ ۳۲ رقمی تنها راه ورود دوباره است. هیچ ایمیل یا رمز عبوری برای بازیابی آن وجود ندارد. اگر آن را گم کنید، حسابتان برای همیشه از دست می‌رود. |
| `reveal.cannotRecover` | We cannot recover it for you - not even support can. | ما نمی‌توانیم آن را برایتان بازیابی کنیم - حتی پشتیبانی هم نمی‌تواند. |
| `reveal.saveHint` | Save it in a password manager, or write it down somewhere safe and private. | آن را در یک مدیر رمز عبور ذخیره کنید یا در جایی امن و خصوصی یادداشت کنید. |
| `reveal.downloadRequired` | Download your account number to continue. Keep the file somewhere safe. | برای ادامه، شمارهٔ حساب خود را دانلود کنید. فایل را در جایی امن نگه دارید. |
| `reveal.continue` | Continue | ادامه |
| `reveal.verifyTitle` | Confirm you saved it | تأیید کنید که آن را ذخیره کرده‌اید |
| `reveal.verifySubtitle` | Your account number is now hidden. Enter or paste it from the copy you just saved to confirm you can sign in later. | شمارهٔ حساب شما اکنون پنهان است. آن را از رونوشتی که همین حالا ذخیره کرده‌اید وارد یا جای‌گذاری کنید تا مطمئن شویم بعداً می‌توانید وارد شوید. |
| `reveal.verifyPlaceholder` | Paste your 32-digit account number | شمارهٔ حساب ۳۲ رقمی خود را جای‌گذاری کنید |
| `reveal.verifyMismatch` | That doesn't match your account number. Check the copy you saved, or go back to see it again. | این با شمارهٔ حساب شما مطابقت ندارد. رونوشتی که ذخیره کرده‌اید را بررسی کنید، یا برگردید تا دوباره ببینید. |
| `reveal.back` | Back | بازگشت |
| `reveal.done` | I've saved it | ذخیره کردم |
| `reveal.savedConfirmed` | Account number saved and verified | شمارهٔ حساب ذخیره و تأیید شد |
| `reveal.downloadFilename` | freesocks-account-number.txt | شماره حساب freesocks.txt |
| `reveal.leaveWarning` | Your account number is still on screen. If you leave now without saving it, you will not be able to sign in again. | شمارهٔ حساب شما هنوز روی صفحه است. اگر اکنون بدون ذخیره‌کردن خارج شوید، دیگر نمی‌توانید وارد شوید. |

## `support` — The support-ID line (a non-secret handle for contacting support).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `support.label` | Support ID | شناسهٔ پشتیبانی |
| `support.hint` | Share this if you contact us. It is NOT your sign-in number and grants no access. | اگر با ما تماس گرفتید این را به اشتراک بگذارید. این شمارهٔ ورود شما نیست و دسترسی‌ای نمی‌دهد. |
| `support.copyAria` | Copy your support ID | کپی شناسهٔ پشتیبانی |
| `support.emailUs` | Email us: | به ما ایمیل بزنید: |
| `support.getAccountLine` | Questions or problems? Email us at | سؤال یا مشکلی دارید؟ به ما ایمیل بزنید: |

## `login` — The sign-in page (account number + optional passkey).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `login.title` | Sign in with your account number | با شمارهٔ حساب خود وارد شوید |
| `login.subtitle` | Enter the 32-digit account number you saved. It's the only way to sign in - there's no email or password to recover. | شمارهٔ حساب ۳۲ رقمی‌ای را که ذخیره کرده‌اید وارد کنید. این تنها راه ورود است - ایمیل یا رمز عبوری برای بازیابی وجود ندارد. |
| `login.label` | Account number | شمارهٔ حساب |
| `login.show` | Show | نمایش |
| `login.hide` | Hide | پنهان |
| `login.submit` | Sign in | ورود |
| `login.submitting` | Signing in… | در حال ورود… |
| `login.noAccount` | Don't have an account number yet? | هنوز شمارهٔ حساب ندارید؟ |
| `login.getOne` | Get a free account | دریافت حساب رایگان |
| `login.failed` | Sign-in failed | ورود ناموفق بود |
| `login.success` | Signed in | وارد شدید |
| `login.credentialManagement` | Sign in again to manage your account number or passkeys. | برای مدیریت شمارهٔ حساب یا کلیدهای عبور خود، دوباره وارد شوید. |
| `login.sessionExpired` | Please sign in again - your session may have ended. | لطفاً دوباره وارد شوید - ممکن است نشست شما پایان یافته باشد. |
| `login.popBroken` | Your browser can't secure this session because Web Workers are blocked or unavailable. Enable them (check your browser's privacy settings) or try a different browser, then sign in again. | مرورگر شما نمی‌تواند این نشست را امن کند چون Web Workers مسدود یا در دسترس نیست. آن‌ها را فعال کنید (تنظیمات حریم خصوصی مرورگر را بررسی کنید) یا از مرورگر دیگری استفاده کنید و دوباره وارد شوید. |
| `login.digitProgress` | {count} of {total} digits entered | {count} از {total} رقم وارد شده است |
| `login.or` | or | یا |

## `passkey` — Optional passkey (Face ID / fingerprint) sign-in management.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `passkey.title` | Passkeys | کلیدهای عبور |
| `passkey.desc` | Sign in with Face ID, Touch ID, a security key, or your password manager - no account number to type. | با Face ID، Touch ID، یک کلید امنیتی یا مدیر رمز عبورتان وارد شوید - بدون نیاز به تایپ شمارهٔ حساب. |
| `passkey.warning` | Heads-up: a passkey saved on your phone or in your browser may sync to your Apple or Google account, which can link this anonymous account to that identity. Use a hardware security key, or skip passkeys, if that matters to you. | توجه: کلید عبوری که روی گوشی یا در مرورگرتان ذخیره شود ممکن است با حساب Apple یا Google شما همگام شود، و این می‌تواند این حساب ناشناس را به آن هویت پیوند بزند. اگر این برایتان مهم است، از یک کلید امنیتی سخت‌افزاری استفاده کنید یا از کلید عبور صرف‌نظر کنید. |
| `passkey.unsupported` | This device or browser doesn't support passkeys. | این دستگاه یا مرورگر از کلید عبور پشتیبانی نمی‌کند. |
| `passkey.none` | No passkeys yet. Your account number still signs you in. | هنوز کلید عبوری ندارید. شمارهٔ حساب شما همچنان شما را وارد می‌کند. |
| `passkey.add` | Add a passkey | افزودن کلید عبور |
| `passkey.adding` | Adding… | در حال افزودن… |
| `passkey.added` | Passkey added | کلید عبور اضافه شد |
| `passkey.addFailed` | Couldn't add the passkey | کلید عبور اضافه نشد |
| `passkey.remove` | Remove | حذف |
| `passkey.removed` | Passkey removed | کلید عبور حذف شد |
| `passkey.removeFailed` | Couldn't remove the passkey | کلید عبور حذف نشد |
| `passkey.deviceLabelLabel` | Device name (optional) | نام دستگاه (اختیاری) |
| `passkey.deviceLabelPlaceholder` | e.g. My phone | مثلاً گوشی من |
| `passkey.addedOn` | Added {date} | اضافه شده در {date} |
| `passkey.lastUsed` | last used {date} | آخرین استفاده {date} |
| `passkey.signIn` | Sign in with a passkey | ورود با کلید عبور |
| `passkey.signingIn` | Authenticating… | در حال احراز هویت… |
| `passkey.signInFailed` | Passkey sign-in failed | ورود با کلید عبور ناموفق بود |
| `passkey.notNow` | Not now | فعلاً نه |

## `account` — The signed-in /account dashboard: connection, membership, codes, security tabs. *(14 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `account.title` | Your account | حساب شما |
| `account.tierLabel` | Your plan | پلن شما |
| `account.statusActive` | Active | فعال |
| `account.statusGrace` | Expiring soon | به‌زودی منقضی می‌شود |
| `account.statusDisabled` | Disabled | منقضی شده |
| `account.regenerate` | Create a new key | ساخت کلید جدید |
| `account.switchBackend` | Switch server type | تغییر نوع سرور |
| `account.rotate` | Change account number | تغییر شمارهٔ حساب |
| `account.signOut` | Sign out | خروج |
| `account.redeemTitle` | Have a membership code? | کد عضویت دارید؟ |
| `account.redeemPlaceholder` | FSM-XXXX-XXXX-XXXX | FSM-XXXX-XXXX-XXXX |
| `account.redeemSubmit` | Redeem code | استفاده از کد |
| `account.redeemSuccess` | Redeemed - you're now on {tier} for {days} more days. | استفاده شد - اکنون {days} روز دیگر در {tier} هستید. |
| `account.redeemFailed` | That code is not valid, or has already been used. | این کد معتبر نیست یا قبلاً استفاده شده است. |
| `account.redeemAriaLabel` | Membership code | کد عضویت |
| `account.switchTo` | Switch to {label} | تغییر به {label} |
| `account.devicesTitle` | Connected devices | دستگاه‌های متصل |
| `account.lastSeen` | Last seen {date} | آخرین اتصال {date} |
| `account.noSubTitle` | No key yet | هنوز اشتراکی ندارید |
| `account.noSubBody` | Create your key to get a link you can use in any compatible VPN app. | اولین اشتراک خود را بسازید تا لینکی دریافت کنید که در هر برنامهٔ VPN سازگار قابل استفاده است. |
| `account.createSub` | Get my key | ساخت اشتراک |
| `account.creating` | Creating your key… | در حال ساخت… |
| `account.rotateTitle` | Change your account number? | شمارهٔ حساب تغییر کند؟ |
| `account.rotateBody` | A new 32-digit number is generated and shown once. Your current number stops working immediately. Anyone who has it loses access. Do this if your number may have leaked. All passkeys on the account will be removed, and other sessions will be signed out. | یک شمارهٔ ۳۲ رقمی جدید ساخته و فقط یک بار نمایش داده می‌شود. شمارهٔ فعلی بلافاصله از کار می‌افتد و هر کسی که آن را دارد دسترسی‌اش را از دست می‌دهد. اگر فکر می‌کنید شماره‌تان لو رفته این کار را انجام دهید. همهٔ کلیدهای عبور حساب حذف می‌شوند و نشست‌های دیگر پایان می‌یابند. |
| `account.rotateConfirm` | Yes, change it | بله، تغییر بده |
| `account.rotating` | Rotating… | در حال تغییر… |
| `account.rotateFailedTitle` | Could not change the account number | تغییر شمارهٔ حساب ناموفق بود |
| `account.refreshMembership` | Already paid? Check for my membership | قبلاً پرداخت کرده‌اید؟ عضویتم را بررسی کن |
| `account.memberActiveTitle` | Membership active | عضویت فعال |
| `account.memberActiveExpiry` | Active until {date} | فعال تا {date} |
| `account.udpUnavailable.title` | UDP connection unavailable right now | ⚠️ **MISSING** |
| `account.udpUnavailable.body` | No server is answering your Hysteria connection right now. To stay connected, pick another connection mode, or copy your configuration again later. | ⚠️ **MISSING** |
| `account.bundleUnavailable.title` | Some ways to connect are off right now | ⚠️ **MISSING** |
| `account.bundleUnavailable.body` | Not available right now: {modes}. Your app uses the other ways meanwhile. Copy your configuration again later to get them back. | ⚠️ **MISSING** |
| `account.appNotice.oldTitle` | One of your apps is too old to connect | ⚠️ **MISSING** |
| `account.appNotice.modeTitle` | One of your apps can't use this connection mode | ⚠️ **MISSING** |
| `account.appNotice.oldBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps and add your link to it. Your other apps are not affected. | ⚠️ **MISSING** |
| `account.appNotice.modeBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps, or pick another connection mode. | ⚠️ **MISSING** |
| `account.appNotice.action` | See supported apps | ⚠️ **MISSING** |
| `account.map.title` | Where your key lives | ⚠️ **MISSING** |
| `account.map.network` | One of {count} FreeSocks locations | ⚠️ **MISSING** |
| `account.map.aria` | Globe of FreeSocks server locations, highlighting yours | ⚠️ **MISSING** |
| `account.tab.connection` | Connection | اتصال |
| `account.tab.membership` | Membership | عضویت |
| `account.tab.gifts` | Gifts & referrals | هدیه و معرفی |
| `account.tab.security` | Security | امنیت |
| `account.refreshing` | Refreshing… | در حال به‌روزرسانی… |
| `account.regenSuccessTitle` | New subscription URL generated | لینک اشتراک جدید ساخته شد |
| `account.regenSuccessBody` | Re-import it on each of your devices. The old URL has stopped working; connections already set up keep working for 24 more hours. | آن را دوباره در همهٔ دستگاه‌هایتان وارد کنید. لینک قبلی دیگر کار نمی‌کند؛ اتصال‌هایی که از قبل برقرار شده‌اند تا ۲۴ ساعت دیگر کار می‌کنند. |
| `account.regenFailedTitle` | Could not create a new key | ساخت کلید جدید ناموفق بود |
| `account.switchSuccessTitle` | Switched to {tier} | به {tier} تغییر کرد |
| `account.switchSuccessBody` | Check your account for the connection details for your new server type. | ⚠️ **MISSING** |
| `account.switchFailedTitle` | Could not switch server type | تغییر نوع سرور ناموفق بود |
| `account.refreshWelcome` | Welcome to {tier} | به {tier} خوش آمدید |
| `account.refreshNoneTitle` | No active membership found yet | هنوز عضویت فعالی یافت نشد |
| `account.refreshNoneBody` | If you just paid, give it a moment and try again. | اگر همین حالا پرداخت کرده‌اید، کمی صبر کنید و دوباره امتحان کنید. |
| `account.refreshFailedTitle` | Could not refresh membership | به‌روزرسانی عضویت ناموفق بود |
| `account.graceTitle` | Your account is in a grace period | حساب شما در مهلت ارفاقی است |
| `account.graceBody` | Your membership has lapsed, so this account will be limited soon. Renew - donate or redeem a membership code below - to keep your plan. | عضویت شما به پایان رسیده و این حساب به‌زودی محدود می‌شود. برای حفظ پلن خود تمدید کنید - کمک مالی کنید یا کد عضویت را در پایین وارد کنید. |
| `account.graceRenewBody` | Your membership has lapsed, so this account will be limited soon. Renew to keep your plan. | ⚠️ **MISSING** |
| `account.disabledTitle` | Your account is currently disabled | حساب شما در حال حاضر غیرفعال است |
| `account.disabledBody` | New keys and changes are paused on this account. Redeem a membership code below to reactivate it, or contact support and share your Support ID. | ساخت کلید جدید و تغییرات در این حساب متوقف شده است. برای فعال‌سازی دوباره، کد عضویت را در پایین وارد کنید یا با پشتیبانی تماس بگیرید و شناسهٔ پشتیبانی خود را اعلام کنید. |
| `account.rotateHint` | Replace your 32-digit account number if it may have leaked - or, if you never saved it, rotate now to get a fresh one you can save. The old one stops working immediately. | اگر شماره حساب ۳۲ رقمی شما لو رفته باشد، آن را تغییر دهید. شماره قبلی فوراً از کار می‌افتد. |
| `account.section.membership.title` | Membership | عضویت |
| `account.section.membership.desc` | Your plan - upgrade, extend, or redeem a membership code. | طرح شما — ارتقا، تمدید، یا بازخرید کد عضویت. |
| `account.section.gifts.title` | Gifts & referrals | هدیه و معرفی |
| `account.section.gifts.desc` | Buy codes to share, and invite people you trust. | کد بخرید تا با دیگران بدهید، و آشنایان خود را دعوت کنید. |
| `account.section.codes.title` | Codes & gifts | کدها و هدایا |
| `account.section.codes.desc` | Redeem a membership code, or buy codes to share with others. | یک کد عضویت را بازخرید کنید، یا کدهایی را برای اشتراک‌گذاری با دیگران خریداری کنید. |
| `account.section.security.title` | Account & security | حساب کاربری و امنیت |
| `account.section.security.desc` | Your support ID and account-number controls. | کنترل‌های شناسه پشتیبانی و شماره حساب شما. |
| `account.deviceRevoke` | Revoke | لغو |
| `account.deviceRevokedTitle` | Device revoked | دستگاه باطل شد |
| `account.deviceRevokedBody` | The slot is free. That device loses access until it re-imports your subscription. | اسلات خالی است. آن دستگاه تا زمانی که اشتراک شما را دوباره وارد نکند، دسترسی خود را از دست می‌دهد. |
| `account.deviceRevokeFailedTitle` | Couldn't revoke the device | نتوانستم دستگاه را باطل کنم |
| `account.deleteAccount.title` | Delete account | حذف حساب |
| `account.deleteAccount.hint` | Delete this account and everything tied to it: your keys, mirror links and history. This cannot be undone. | این حساب و هر چیزی که به آن مربوط است حذف می‌شود: کلیدها، لینک‌های آینه و سابقه. این کار برگشت‌پذیر نیست. |
| `account.deleteAccount.button` | Delete account | حذف حساب |
| `account.deleteAccount.dialogTitle` | Delete your account? | حساب خود را حذف می‌کنید؟ |
| `account.deleteAccount.dialogBody` | Your keys stop working and are removed from our servers, with their mirror links. Your account number stops working. We cannot bring any of it back. | کلیدهای شما از کار می‌افتند و همراه با لینک‌های آینه از سرورهای ما حذف می‌شوند. شمارهٔ حساب شما دیگر کار نمی‌کند. ما نمی‌توانیم هیچ‌کدام را برگردانیم. |
| `account.deleteAccount.paidWarning` | Your paid membership runs until {date}. Deleting the account ends it now. | عضویت پولی شما تا {date} اعتبار دارد. با حذف حساب، همین حالا تمام می‌شود. |
| `account.deleteAccount.signInAgain` | We may ask you to sign in again first, to make sure it is you. | ممکن است اول از شما بخواهیم دوباره وارد شوید تا مطمئن شویم خودتان هستید. |
| `account.deleteAccount.typeLabel` | Type {word} to confirm | برای تأیید، {word} را بنویسید |
| `account.deleteAccount.word` | delete | حذف |
| `account.deleteAccount.confirm` | Delete my account | حساب مرا حذف کن |
| `account.deleteAccount.deleting` | Deleting… | در حال حذف… |
| `account.deleteAccount.failedTitle` | Could not delete the account | حذف حساب انجام نشد |
| `account.deleteAccount.doneTitle` | Your account is deleted | حساب شما حذف شد |
| `account.deleteAccount.doneBody` | Your keys will stop working shortly. This device is signed out. | کلیدهای شما به‌زودی از کار می‌افتند. این دستگاه از حساب خارج شد. |

## `hero` — The subscription panel: the key/URL block, traffic + expiry stats, QR, status callouts. *(10 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `hero.titleDefault` | Your key | اشتراک شما |
| `hero.urlLabelSubscription` | Your link | لینک اشتراک |
| `hero.urlLabelMirror` | Your mirror link | ⚠️ **MISSING** |
| `hero.urlLabelAccessKey` | Access key | کلید دسترسی |
| `hero.tierLine` | Plan {tier} | سطح {tier} |
| `hero.viaLine` | via {backend} | از طریق {backend} |
| `hero.copyUrl` | Copy link | کپی لینک |
| `hero.copiedShort` | Copied | کپی شد |
| `hero.qrShow` | QR | QR |
| `hero.qrHide` | Hide | پنهان |
| `hero.scanPhone` | Scan with your phone | با تلفن خود اسکن کنید |
| `hero.scanOther` | Scan with another device | با دستگاه دیگری اسکن کنید |
| `hero.importTitle` | Add to your app | افزودن به برنامه |
| `hero.importPlain` | Plain link | پیوند ساده |
| `hero.importOpenHint` | Tap to import on this device, or scan the code from your phone. | برای وارد کردن روی همین دستگاه ضربه بزنید، یا کد را با گوشی خود اسکن کنید. |
| `hero.scanFallback` | Scan the fallback on another device | لینک جایگزین را با دستگاه دیگری اسکن کنید |
| `hero.fallbackLabel` | Fallback link | لینک جایگزین |
| `hero.fallbackHint` | Use this if the main link gets blocked | اگر لینک اصلی مسدود شد از این استفاده کنید |
| `hero.fallbackQrAria` | Show fallback link QR code | نمایش کد QR لینک جایگزین |
| `hero.downloaded` | Downloaded {filename} | {filename} دانلود شد |
| `hero.traffic` | Traffic | ترافیک |
| `hero.unlimited` | Unlimited | نامحدود |
| `hero.configBelowNote` | Your full configuration is below - add the servers by hand. For privacy, the auto-updating subscription link isn't shown by default (your app would fetch it through a CDN). | پیکربندی کامل شما در پایین است - سرورها را دستی اضافه کنید. برای حفظ حریم خصوصی، لینک اشتراک خودبه‌روزشونده به‌طور پیش‌فرض نشان داده نمی‌شود (برنامهٔ شما آن را از طریق یک CDN دریافت می‌کرد). |
| `hero.showUrlAnyway` | Show the subscription link anyway | با این حال لینک اشتراک را نشان بده |
| `hero.urlDangerBody` | This link works in any app, but the app then downloads your configuration through a third-party CDN in plain text - the CDN operator can see your server details and that you use FreeSocks. That is exactly what this focus avoids. Use it only if your app cannot import the configuration below. | این لینک در هر برنامه‌ای کار می‌کند، اما برنامه بعداً پیکربندی شما را به‌صورت متن ساده از طریق یک CDN شخص ثالث دانلود می‌کند - اپراتور CDN می‌تواند جزئیات سرور شما و اینکه از فری‌ساکس استفاده می‌کنید را ببیند. این دقیقاً همان چیزی است که این حالت از آن دوری می‌کند. فقط اگر برنامهٔ شما نمی‌تواند پیکربندی پایین را وارد کند از آن استفاده کنید. |
| `hero.usedSoFar` | {amount} used so far | {amount} مصرف شده |
| `hero.leftThisPeriod` | {amount} left this period. | {amount} از این دوره باقی مانده. |
| `hero.nearlyOut` | Nearly out, only {amount} left this period. | رو به اتمام - فقط {amount} از این دوره باقی مانده. |
| `hero.expires` | Expires | انقضا |
| `hero.noExpiry` | No expiry | بدون انقضا |
| `hero.validityLabel` | Validity | ⚠️ **MISSING** |
| `hero.staysActive` | Active while you use it | ⚠️ **MISSING** |
| `hero.idleNote` | Paused after {days} days of no use - sign in to reactivate. | ⚠️ **MISSING** |
| `hero.expiresToday` | Expires today | امروز منقضی می‌شود |
| `hero.daysRemaining [countPlural=one]` | 1 day remaining | 1 روز باقی مانده |
| `hero.daysRemaining [countPlural=other]` | {count} days remaining | {count} روز باقی مانده |
| `hero.expiredDaysAgo [countPlural=one]` | Expired 1 day ago | 1 روز پیش منقضی شد |
| `hero.expiredDaysAgo [countPlural=other]` | Expired {count} days ago | {count} روز پیش منقضی شد |
| `hero.nodeOnline` | Node online | گره آنلاین است |
| `hero.nodeOffline` | Node offline | گره آفلاین است |
| `hero.nodeUnknown` | Node status unknown | وضعیت گره نامشخص است |
| `hero.nodeStatusLink` | Network status | وضعیت شبکه |
| `hero.relayRefreshSuggested` | New connection details are available. Update this subscription in your app to keep connecting. | ⚠️ **MISSING** |
| `hero.manualRefreshApp` | {app} does not update by itself. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | ⚠️ **MISSING** |
| `hero.manualRefreshAppOff` | {app} does not update by itself unless you turn that on in its settings. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | ⚠️ **MISSING** |
| `hero.manualRefreshAppsLink` | See recommended apps | ⚠️ **MISSING** |
| `hero.relayEntry` | Your app lists it as “{name}”. | ⚠️ **MISSING** |
| `hero.relayEntries` | Your app lists “{primary}” and “{backup}”. If one stops working, pick the other. | ⚠️ **MISSING** |
| `hero.nodeOnlineHint` | The server behind your config is up and responding. If you still can't connect, your network or ISP is likely filtering it - try another connection mode or location. | سرور پشت پیکربندی شما روشن است و پاسخ می‌دهد. اگر هنوز وصل نمی‌شوید، احتمالاً شبکه یا ارائه‌دهندهٔ اینترنت شما آن را فیلتر می‌کند - حالت اتصال یا مکان دیگری را امتحان کنید. |
| `hero.nodeOfflineBody` | The server behind your config is currently offline. This is on our side, not your network. Try again in a few minutes, or create a new config (optionally in a different location). | سرور پشت پیکربندی شما فعلاً آفلاین است. این مشکل از سمت ماست، نه شبکهٔ شما. چند دقیقهٔ دیگر دوباره امتحان کنید، یا یک پیکربندی جدید بسازید (در صورت تمایل در مکانی دیگر). |
| `hero.keyLimited` | You've used all your data for this period. It resets automatically, or you can upgrade for more. | شما تمام داده‌های خود را برای این مدت استفاده کرده‌اید. به‌طور خودکار بازنشانی می‌شود، یا می‌توانید برای اطلاعات بیشتر ارتقا دهید. |
| `hero.keyExpired` | This key has expired. Renew your membership or create a new key to reconnect. | این کلید منقضی شده است. عضویت خود را تمدید کنید یا برای اتصال مجدد، کلید جدیدی ایجاد کنید. |
| `hero.keyDisabled` | This key is currently disabled. If your membership lapsed, renew it; otherwise contact support with your support ID. | این کلید در حال حاضر غیرفعال است. اگر عضویت شما منقضی شده است، آن را تمدید کنید؛ در غیر این صورت با شناسه پشتیبانی خود با پشتیبانی تماس بگیرید. |
| `hero.resetsInDays [countPlural=one]` | Resets in 1 day | ۱ روز دیگه ریست میشه |
| `hero.resetsInDays [countPlural=other]` | Resets in {count} days | مقدار را در {count} روز تنظیم مجدد می‌کند |

## `location` — Miscellaneous strings. *(11 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `location.pickerLabel` | Server location | مکان سرور |
| `location.auto` | Automatic (least busy) | خودکار (خلوت‌ترین) |
| `location.offline` | offline | آفلاین |
| `location.pickerHint` | Where your config's server is. Automatic picks the least busy location; pick one yourself if it works better on your network. | محل سرور پیکربندی شما. حالت خودکار خلوت‌ترین مکان را انتخاب می‌کند؛ اگر مکان دیگری روی شبکهٔ شما بهتر کار می‌کند، خودتان انتخابش کنید. |
| `location.recommended` | Recommended for you | ⚠️ **MISSING** |
| `location.pickerHintRecommended` | Automatic tries the locations recommended for your country first. Pick one yourself if another works better on your network. | ⚠️ **MISSING** |
| `location.membersOnly` | Members | ⚠️ **MISSING** |
| `location.current` | Current | ⚠️ **MISSING** |
| `location.lockedTitle` | {location} is for members | ⚠️ **MISSING** |
| `location.lockedBody` | Upgrade your membership to connect from {location}. Your key uses a location included in your plan until then. | ⚠️ **MISSING** |
| `location.lockedCta` | See membership | ⚠️ **MISSING** |
| `location.pickedLocked` | Members only | ⚠️ **MISSING** |
| `location.keepsFirst` | Your free key stays in the location you picked first. Members can switch location at any time. | ⚠️ **MISSING** |
| `location.autoShort` | Automatic | ⚠️ **MISSING** |
| `location.autoHint` | Least busy | ⚠️ **MISSING** |

## `usage` — The 30-day usage trend under the traffic stats. *(1 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `usage.show` | Show usage trend | نمایش روند استفاده |
| `usage.title` | Usage (last 30 days) | میزان استفاده (30 روز گذشته) |
| `usage.total` | {amount} used in the last 30 days | {amount} در 30 روز گذشته استفاده شده است |
| `usage.unavailable` | Usage isn't available right now. | امکان استفاده در حال حاضر وجود ندارد. |
| `usage.none` | No usage recorded yet. | هنوز هیچ استفاده‌ای ثبت نشده است. |
| `usage.panelTitle` | Usage & validity | ⚠️ **MISSING** |

## `regen` — The regenerate-subscription confirmation dialog. *(4 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `regen.title` | Create a new key? | ⚠️ **MISSING** |
| `regen.body` | For when your subscription URL itself is the problem - it stopped working everywhere, or you think someone else has it. Your current URL (ending …{suffix}) is replaced with a brand-new one, and the old one stops working right away. Connections already set up keep working for 24 hours, then the old key is deleted. | ⚠️ **MISSING** |
| `regen.point1` | Your current key remains usable for the next 24 hours | کلید فعلی شما تا ۲۴ ساعت آینده قابل استفاده می‌ماند |
| `regen.point2` | You'll need to re-import the new URL in each of your devices | باید لینک جدید را در هر یک از دستگاه‌هایتان دوباره وارد کنید |
| `regen.pointDevices [countPlural=one]` | You currently have 1 connected device - it will need the new URL | اکنون 1 دستگاه متصل دارید - همگی به لینک جدید نیاز دارند |
| `regen.pointDevices [countPlural=other]` | You currently have {count} connected devices - they will all need the new URL | اکنون {count} دستگاه متصل دارید - همگی به لینک جدید نیاز دارند |
| `regen.confirm` | Create new key | ⚠️ **MISSING** |
| `regen.working` | Creating… | در حال ساخت… |
| `regen.vsSwitch` | Just need a different server? Use "Switch server" instead - your URL stays the same and there is nothing to re-import. | ⚠️ **MISSING** |

## `switch` — The switch-backend confirmation dialog. *(4 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `switch.title` | Switch to {to}? | تغییر به {to}؟ |
| `switch.body` | Your current {from} subscription is replaced with a new {to} one. | ⚠️ **MISSING** |
| `switch.point1` | A new key is issued on the {to} backend | ⚠️ **MISSING** |
| `switch.point2` | When switching into Privacy Mode, copy the new configuration from your account. Other backend switches keep your subscription link. | ⚠️ **MISSING** |
| `switch.point3` | The old key keeps working for 24 hours while your apps refresh | ⚠️ **MISSING** |
| `switch.confirm` | Switch to {to} | تغییر به {to} |
| `switch.working` | Switching… | در حال تغییر… |

## `get` — The /get-account sign-up flow: create account (step 1) and create subscription (step 2). *(19 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `get.badge` | Free account | حساب رایگان |
| `get.title` | Get a FreeSocks account | دریافت حساب فری‌ساکس |
| `get.progressAria` | Sign-up progress | پیشرفت ثبت‌نام |
| `get.progress.step1` | Create account | ساخت حساب |
| `get.progress.step2` | Save your number | ذخیرهٔ شماره |
| `get.progress.step3` | Get connected | اتصال |
| `get.step1Title` | Create your account | حساب خود را بسازید |
| `get.chooseBackend` | Choose a connection type | نوع اتصال را انتخاب کنید |
| `get.backendAria` | Connection type | نوع اتصال |
| `get.backendMultiProtocol` | VLESS (Xray) | VLESS (Xray) |
| `get.backendShadowsocks` | Shadowsocks via Outline | Shadowsocks از طریق Outline |
| `get.createAccount` | Create my account | ساخت حساب من |
| `get.freeAccountNote` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. Limited to {devices}. No email or password. | ⚠️ **MISSING** |
| `get.freeAccountNoteNoDevices` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. No email or password. | ⚠️ **MISSING** |
| `get.step3Title` | Get your key | کلید خود را دریافت کنید |
| `get.step3Intro` | Your key is what connects your app to the VPN. Create it, then add it to your app. | کلید شما چیزی است که برنامه‌تان را به VPN وصل می‌کند. آن را بسازید، سپس به برنامه‌تان اضافه‌اش کنید. |
| `get.manageHintPrefix` | Manage your key anytime from | این اشتراک را هر زمان مدیریت کنید از |
| `get.manageLinkLabel` | your account | حساب شما |
| `get.subErrorSafePrefix` | Your account is safe. You can create your key later from | حساب شما امن است. بعداً می‌توانید اشتراک را بسازید از |
| `get.subErrorSafeSuffix` | once a server is available. | وقتی سروری در دسترس شد. |
| `get.createSubToastTitle` | Your key is ready | اشتراک ساخته شد |
| `get.createSubToastBody` | Copy the link into your VPN app, or scan the QR code. | لینک را در برنامهٔ VPN خود کپی کنید یا کد QR را اسکن کنید. |
| `get.createAccountFailedTitle` | Could not create account | ساخت حساب ناموفق بود |
| `get.createSubFailedTitle` | Could not create your key | ساخت اشتراک ناموفق بود |
| `get.haveAccountPrefix` | Already have an account? | از قبل حساب دارید؟ |
| `get.lostNumberHint` | Lost your account number before saving it? You can switch to a new one - | شمارهٔ حساب را پیش از ذخیره گم کردید؟ می‌توانید شمارهٔ جدیدی بگیرید - |
| `get.lostNumberLinkLabel` | change it from your account page | از صفحهٔ حساب خود آن را تغییر دهید |
| `get.redeemTitle` | Got a gift code? | کد هدیه گرفتی؟ |
| `get.redeemBody` | Redeem it now to upgrade your new account instantly. | همین حالا آن را بازخرید کنید تا فوراً حساب جدید خود را ارتقا دهید. |
| `get.createFreeSub` | Get my free key | ⚠️ **MISSING** |
| `get.plansTitle` | What each plan includes | ⚠️ **MISSING** |
| `get.plansSubtitle` | The free plan is yours already, and your key works either way. Membership is an optional upgrade that supports the network. | ⚠️ **MISSING** |
| `get.spotlight.titleUnlimited` | No cap. Faster. More places to connect from. | ⚠️ **MISSING** |
| `get.spotlight.title` | Faster, with more places to connect from. | ⚠️ **MISSING** |
| `get.spotlight.bodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | ⚠️ **MISSING** |
| `get.spotlight.body` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | ⚠️ **MISSING** |
| `get.spotlight.priceNote` | a month, paid ahead for the months you choose | ⚠️ **MISSING** |
| `get.spotlight.unlimited` | Unlimited bandwidth | ⚠️ **MISSING** |
| `get.spotlight.freeCompare` | Free accounts get {gb} GB a month | ⚠️ **MISSING** |
| `get.spotlight.cta` | Get a membership | ⚠️ **MISSING** |
| `get.spotlight.ctaNote` | The payment options open right here. | ⚠️ **MISSING** |
| `get.nudge.titleCapped` | Your free key has {gb} GB a month. | ⚠️ **MISSING** |
| `get.nudge.title` | Want more from FreeSocks? | ⚠️ **MISSING** |
| `get.nudge.bodyUnlimited` | A membership is unlimited, faster, and lets you pick other locations. | ⚠️ **MISSING** |
| `get.nudge.body` | A membership is faster and lets you pick other locations. | ⚠️ **MISSING** |
| `get.nudge.cta` | See membership | ⚠️ **MISSING** |

## `tiers` — The plan-comparison cards (Free vs Membership limits). *(5 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `tiers.title` | Tiers | سطح‌ها |
| `tiers.subtitle` | What each tier includes. | هر سطح چه چیزهایی دارد. |
| `tiers.yourTier` | Your plan | سطح شما |
| `tiers.gbPerMonth` | {gb} GB / month | {gb} گیگابایت / ماه |
| `tiers.upgradeCta` | Upgrade | ارتقا |
| `tiers.recommended` | Recommended | ⚠️ **MISSING** |
| `tiers.feature.fasterSpeeds` | Faster speeds | ⚠️ **MISSING** |
| `tiers.feature.alternateLocations` | Alternate locations | ⚠️ **MISSING** |
| `tiers.feature.mirrors` | Mirror links if the main one is blocked | ⚠️ **MISSING** |
| `tiers.feature.supportsFree` | Helps keep free accounts running | ⚠️ **MISSING** |

## `impact` — The donation-impact panel: bandwidth donated, free users helped, charts. *(6 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `impact.title` | Donations support Unredacted | کمک‌های مالی از Unredacted پشتیبانی می‌کنند |
| `impact.body` | Unredacted is a US 501(c)(3) nonprofit. FreeSocks is one of the projects it runs. Donations fund the work. See what that work is on the Unredacted site. | Unredacted یک سازمان غیرانتفاعی 501(c)(3) آمریکایی است. فری‌ساکس یکی از پروژه‌های آن است. کمک‌های مالی هزینهٔ این کار را تأمین می‌کنند. جزئیات را در سایت Unredacted ببینید. |
| `impact.collectiveTitle` | Donation impact | اثر کمک‌های مالی |
| `impact.collectiveBody` | Donations made through FreeSocks raise every free user's bandwidth for at least {days} days from the day they're given. This is what the community's donations are doing right now. | کمک‌های مالی که از طریق فری‌ساکس انجام می‌شود، پهنای باند ماهانهٔ هر کاربر رایگان را برای همان ماه افزایش می‌دهد. این همان کاری است که کمک‌های جامعه همین حالا دارد انجام می‌دهد. |
| `impact.bonusThisMonth` | GB on every free account now | گیگابایت اضافه‌شده این ماه |
| `impact.bonusThisMonthDetail` | on top of every free account's monthly allowance | علاوه بر سهمیهٔ ماهانهٔ هر حساب رایگان |
| `impact.usersHelped` | free accounts reached | حساب‌های رایگان تحت پوشش |
| `impact.usersHelpedDetail` | active free users whose allowance the bonus raises | کاربران فعال رایگان که سهمیه‌شان با این پاداش افزایش می‌یابد |
| `impact.dailyTitle` | Bandwidth added this month | ⚠️ **MISSING** |
| `impact.dailyChartAria` | Bandwidth added to every free user by donations, day by day this month | ⚠️ **MISSING** |
| `impact.yourContribution` | Your contribution | سهم شما |
| `impact.yourGiven` | You've given {amount} | شما {amount} کمک کرده‌اید |
| `impact.yourGb` | That's about {gb} GB of extra bandwidth for free users | یعنی حدود {gb} گیگابایت پهنای باند اضافی برای کاربران رایگان |
| `impact.yourCount [countPlural=one]` | across 1 donation | در 1 کمک مالی |
| `impact.yourCount [countPlural=other]` | across {count} donations | در {count} کمک مالی |
| `impact.empty` | No donations yet this month - the first one starts the counter. | هنوز این ماه کمکی نشده است - اولین کمک شمارنده را روشن می‌کند. |
| `impact.externalNote` | This counter tracks donations made through FreeSocks - they're the ones that raise free users' bandwidth. | ⚠️ **MISSING** |
| `impact.aboutUnredacted` | About Unredacted | دربارهٔ Unredacted |
| `impact.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount to help keep it running - a donation also raises the bandwidth every free user gets. | ⚠️ **MISSING** |
| `impact.giftsTitle` | Recent donations | ⚠️ **MISSING** |
| `impact.giftActiveUntil` | Boosting free users until {date} | ⚠️ **MISSING** |

## `donate` — The donation card + amount picker (donations add bandwidth for all free users). *(14 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `donate.addTitle` | Add a donation | افزودن کمک مالی |
| `donate.addSubtitle` | Chip in to help keep FreeSocks free for everyone. | کمک کنید تا فری‌ساکس برای همه رایگان بماند. |
| `donate.standaloneTitle` | Donate to FreeSocks | کمک مالی به فری‌ساکس |
| `donate.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount - your gift raises every free user's bandwidth for the next {days} days. | ⚠️ **MISSING** |
| `donate.amountLabel` | Amount | مبلغ |
| `donate.none` | No thanks | نه، ممنون |
| `donate.custom` | Custom | دلخواه |
| `donate.customPlaceholder` | Other amount | مبلغ دیگر |
| `donate.impact` | Adds about {gb} GB to every free user | این ماه حدود {gb} گیگابایت به سهمیهٔ هر کاربر رایگان اضافه می‌کند |
| `donate.bonusActive` | Donations have added {gb} GB to every free user’s allowance right now. | کمک‌های این ماه {gb} گیگابایت به سهمیهٔ ماهانهٔ هر کاربر رایگان اضافه کرده است. |
| `donate.minNote` | Minimum {amount} | حداقل {amount} |
| `donate.give` | Donate {amount} | کمک {amount} |
| `donate.giving` | Starting… | در حال شروع… |
| `donate.startFailed` | Couldn't start the donation | شروع کمک مالی ممکن نشد |
| `donate.badge` | Donor | اهداکننده |
| `donate.badgeTooltip` | Thank you for supporting FreeSocks | از حمایت شما از فری‌ساکس سپاسگزاریم |
| `donate.thanksTitle` | You're a FreeSocks donor | شما یک اهداکنندهٔ فری‌ساکس هستید |
| `donate.thanksBody` | Thank you - your support helps keep FreeSocks free for everyone. | سپاسگزاریم - حمایت شما کمک می‌کند فری‌ساکس برای همه رایگان بماند. |
| `donate.pageTitle` | Donate | ⚠️ **MISSING** |
| `donate.pageIntro` | FreeSocks is free for everyone, funded by donations. Every gift raises every free user's bandwidth for the next {days} days. | ⚠️ **MISSING** |
| `donate.signInTitle` | Sign in and donate | ⚠️ **MISSING** |
| `donate.signInBody` | Your gift is recorded on your account: you earn the donor badge and can see your giving history. | ⚠️ **MISSING** |
| `donate.signInInstead` | Have an account? Sign in to donate instead | ⚠️ **MISSING** |
| `donate.anonTitle` | Donate anonymously | ⚠️ **MISSING** |
| `donate.anonBody` | No account needed. Your gift funds the shared bandwidth pool just the same - it simply is not recorded anywhere. | ⚠️ **MISSING** |
| `donate.anonNote` | Anonymous donation: not linked to any account, so no donor badge or giving history. Keep your receipt from the payment page - it is your only record. | ⚠️ **MISSING** |
| `donate.paidTitle` | Thank you! | ⚠️ **MISSING** |
| `donate.paidBody` | Your donation is in. Every free user's bandwidth is raised for the next {days} days because of it. | ⚠️ **MISSING** |
| `donate.orderFailedBody` | The payment did not complete - nothing was charged, or the payment page expired. You can try again below. | ⚠️ **MISSING** |
| `donate.orderUnderpaidBody` | Your payment arrived, but short of the amount, often because an exchange took its withdrawal fee out of it. We will review it by hand. Thank you for giving. | ⚠️ **MISSING** |
| `donate.unavailable` | Donations are not available right now. Please check back later. | ⚠️ **MISSING** |

## `referral` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `referral.fieldLabel` | Referral code (optional) | کد معرف (اختیاری) |
| `referral.fieldHint` | Have a code from a friend? You each get bonus membership days when you upgrade. | کدی از یک دوست دارید؟ وقتی ارتقا دهید، هر دوی شما روزهای اضافی عضویت می‌گیرید. |
| `referral.fieldPlaceholder` | FSR-XXXX-XXXX | FSR-XXXX-XXXX |
| `referral.applied` | Referral applied — bonus days are yours when you upgrade. | کد معرف اعمال شد - وقتی ارتقا دهید، روزهای اضافی مال شماست. |
| `referral.cardTitle` | Referrals | معرفی دوستان |
| `referral.cardBody` | Share your link. When someone signs up with it and becomes a member, you each get bonus days — theirs right away, yours after {vestingDays} days. | لینک خود را به اشتراک بگذارید. وقتی کسی با آن ثبت‌نام کند و عضو شود، هر دوی شما روزهای اضافی می‌گیرید - روزهای او بلافاصله، روزهای شما پس از {vestingDays} روز. |
| `referral.copyLink` | Copy invite link | کپی لینک دعوت |
| `referral.codeLabel` | Your code | کد شما |
| `referral.statsInvited` | Signed up | ثبت‌نام کرده‌اند |
| `referral.statsConverted` | Became members | عضو شده‌اند |
| `referral.statsPending` | Not yet members | هنوز عضو نشده‌اند |
| `referral.statsDays` | Bonus days earned | روزهای اضافی به‌دست‌آمده |

## `qr` — QR-code helper labels.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `qr.ariaLabel` | QR code for the subscription URL | کد QR لینک اشتراک |
| `qr.failed` | Couldn't generate the QR code. | کد QR ایجاد نشد. |

## `app` — App-level chrome (skip link, page titles).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `app.skipToContent` | Skip to content | رفتن به محتوا |
| `app.notFound` | Not found | یافت نشد |
| `app.goHome` | Go home | بازگشت به خانه |
| `app.adminLoadFailedTitle` | Couldn't load the admin console | نتوانستم کنسول مدیریت را بارگیری کنم |
| `app.adminLoadFailedBody` | The network request for this section failed. Reload to retry. | درخواست شبکه برای این بخش ناموفق بود. برای تلاش مجدد، دوباره بارگیری کنید. |

## `footer` — The site footer (nonprofit line, terms/privacy links). *(1 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `footer.operatedPrefix` | Operated by | اداره‌شده توسط |
| `footer.operatedSuffix` | , a US 501(c)(3) nonprofit | ، یک سازمان غیرانتفاعی 501(c)(3) آمریکایی |
| `footer.viewSource` | View source | مشاهدهٔ کد منبع |
| `footer.terms` | Terms of Service | شرایط استفاده |
| `footer.privacy` | Privacy Policy | سیاست حریم خصوصی |
| `footer.transparency` | Transparency Report | گزارش شفافیت |
| `footer.socialX` | FreeSocks on X | فری‌ساکس در X |
| `footer.socialMastodon` | FreeSocks on Mastodon | فری‌ساکس در ماستودون |
| `footer.socialBluesky` | FreeSocks on Bluesky | فری‌ساکس در بلوسکای |
| `footer.support` | Support | پشتیبانی |
| `footer.telegramShop` | Gift codes on Telegram | ⚠️ **MISSING** |

## `renew` — Expiring/expired membership callouts and renewal prompts. *(4 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `renew.expiringTitle` | Your membership is expiring soon | عضویت شما به‌زودی منقضی می‌شود |
| `renew.expiredTitle` | Your membership has expired | عضویت شما منقضی شده است |
| `renew.body` | FreeSocks is community-funded - donations keep it running. To renew your membership, donate or contact us for a membership code. | فری‌ساکس با کمک‌های مردمی اداره می‌شود. برای تمدید عضویت، کمک مالی کنید یا برای دریافت کد عضویت با ما تماس بگیرید. |
| `renew.renewBody` | Renew now to keep your membership. | ⚠️ **MISSING** |
| `renew.renewBodyDonation` | Renew now to keep your membership. When you renew, you can also add an optional donation to help free users. | ⚠️ **MISSING** |
| `renew.expiredRenewBody` | Renew to get your membership back. | ⚠️ **MISSING** |
| `renew.expiredRenewBodyDonation` | Renew to get your membership back. When you renew, you can also add an optional donation to help free users. | ⚠️ **MISSING** |
| `renew.donate` | Donate | کمک مالی |
| `renew.contact` | Contact us | تماس با ما |
| `renew.lapsedBody` | You're on the free tier now. Renew below to restore your membership. | اکنون در طرح رایگان هستید. برای بازگرداندن عضویت خود، از پایین تمدید کنید. |
| `renew.renewCta` | Renew membership | تمدید عضویت |

## `upgrade` — The paid-membership purchase panel (payment method, duration, totals). *(5 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `upgrade.title` | Upgrade to a FreeSocks membership | به عضویت FreeSocks ارتقا دهید |
| `upgrade.extendTitle` | Extend your membership | عضویت خود را تمدید کنید |
| `upgrade.extendStacks` | Time you add stacks on top of your current end date. | ⚠️ **MISSING** |
| `upgrade.subtitle` | Unlimited bandwidth and devices. Choose a length and how to pay. | پهنای باند و دستگاه‌های نامحدود. مدت و روش پرداخت را انتخاب کنید. |
| `upgrade.subtitleNoDevices` | Unlimited bandwidth. Choose a length and how to pay. | پهنای باند نامحدود. مدت و روش پرداخت را انتخاب کنید. |
| `upgrade.compareBandwidth` | Bandwidth per month | پهنای باند در ماه |
| `upgrade.compareDevices` | Devices | دستگاه‌ها |
| `upgrade.durationLabel` | Membership length | مدت عضویت |
| `upgrade.cryptoMinNote` | Crypto payments start at {months} months - shorter terms fall below the network minimum. Pick another method for shorter terms. | پرداخت رمزارزی از {months} ماه شروع می‌شود - مدت‌های کوتاه‌تر کمتر از حداقل شبکه هستند. برای مدت کوتاه‌تر روش دیگری انتخاب کنید. |
| `upgrade.months [countPlural=one]` | 1 month | 1 ماه |
| `upgrade.months [countPlural=other]` | {count} months | {count} ماه |
| `upgrade.perMonth` | {price}/mo | {price}/ماه |
| `upgrade.fromPerMonth` | From {price}/month | از {price} در ماه |
| `upgrade.benefitsShort` | Unlimited bandwidth and devices | پهنای باند و دستگاه‌های نامحدود |
| `upgrade.benefitsShortNoDevices` | Unlimited bandwidth | پهنای باند نامحدود |
| `upgrade.save` | save {pct}% | {pct}٪ صرفه‌جویی |
| `upgrade.methodLabel` | Payment method | روش پرداخت |
| `upgrade.payNowpayments` | Cryptocurrency | ارز دیجیتال |
| `upgrade.payNowpaymentsHint` | Bitcoin, Monero, Zcash & more | بیت‌کوین، مونرو و بیشتر |
| `upgrade.payNowpaymentsBadge` | Private | خصوصی |
| `upgrade.cryptoPrivacyNote` | No account, email, or card needed - pay privately. Monero and Zcash offer the most privacy. | بدون نیاز به حساب، ایمیل یا کارت - پرداخت خصوصی. مونرو و زی‌کش بیشترین حریم خصوصی را ارائه می‌دهند. |
| `upgrade.exchangeFeeNote` | Paying from an exchange? Many take their withdrawal fee out of the amount they send. Add the fee so the full amount shown arrives. | ⚠️ **MISSING** |
| `upgrade.payBtcpay` | Bitcoin | بیت‌کوین |
| `upgrade.payBtcpayHint` | On-chain or Lightning | روی زنجیره یا لایتنینگ |
| `upgrade.payBtcpayBadge` | No intermediary | بدون واسطه |
| `upgrade.payStripe` | Card | کارت |
| `upgrade.payStripeHint` | Credit or debit card | کارت اعتباری یا نقدی |
| `upgrade.payPaypal` | PayPal | پی‌پال |
| `upgrade.payPaypalHint` | PayPal balance or card | موجودی پی‌پال یا کارت |
| `upgrade.total` | Total {price} | مجموع {price} |
| `upgrade.continue` | Continue to payment | ادامه به پرداخت |
| `upgrade.starting` | Starting checkout… | در حال شروع پرداخت… |
| `upgrade.startFailed` | Could not start checkout | شروع پرداخت ممکن نشد |
| `upgrade.noStoreNote` | We never see your card or wallet, and store no payment details. | ما هرگز ایمیل یا اطلاعات پرداخت شما را ذخیره نمی‌کنیم. |
| `upgrade.confirmingTitle` | Confirming your payment… | در حال تأیید پرداخت شما… |
| `upgrade.confirmingBody` | Crypto can take a few minutes to confirm. You can leave this page - your membership activates automatically. | تأیید ارز دیجیتال ممکن است چند دقیقه طول بکشد. می‌توانید این صفحه را ترک کنید - عضویت شما به‌طور خودکار فعال می‌شود. |
| `upgrade.paidTitle` | Membership active | عضویت فعال شد |
| `upgrade.paidBody` | Thank you! Your membership is now active. | متشکریم! عضویت شما اکنون فعال است. |
| `upgrade.failedTitle` | Payment not completed | پرداخت کامل نشد |
| `upgrade.failedBody` | Your payment did not go through, or the checkout expired. You can try again. | پرداخت شما انجام نشد یا مهلت پرداخت به پایان رسید. می‌توانید دوباره تلاش کنید. |
| `upgrade.underpaidTitle` | Your payment arrived short | ⚠️ **MISSING** |
| `upgrade.underpaidBody` | We received less than the price, often because an exchange took its withdrawal fee out of the amount it sent. Your money is not lost: contact support and share your Support ID, and we will sort it out. | ⚠️ **MISSING** |
| `upgrade.cardReachHint` | If the payment page doesn't load, connect with your free FreeSocks key first, then try again. | ⚠️ **MISSING** |

## `gift` — Gift membership codes: buying, revealing (show-once), and redeeming.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `gift.title` | Buy codes to share | خرید کد برای اشتراک گذاری |
| `gift.subtitle` | Purchase membership codes to give to friends or family. Each works on any account and never touches yours. | کدهای عضویت را برای هدیه دادن به دوستان یا خانواده خریداری کنید. هر کدام روی هر حسابی کار می‌کند و هرگز با حساب شما کاری ندارد. |
| `gift.quantityLabel` | How many | چند تا؟ |
| `gift.buy` | Buy codes | خرید کد |
| `gift.starting` | Starting checkout… | شروع تسویه حساب… |
| `gift.startFailed` | Could not start checkout | پرداخت شروع نشد |
| `gift.boughtTitle` | Codes you've bought | کدهایی که خریداری کرده‌اید |
| `gift.boughtEmpty` | You haven't bought any codes yet. | شما هنوز هیچ کدی نخریده‌اید. |
| `gift.statusAvailable` | Available | موجود است |
| `gift.statusRedeemed` | Redeemed | بازخرید شده |
| `gift.statusRevoked` | Revoked | لغو شد |
| `gift.redeemedOn` | Redeemed {date} | بازخرید شده {date} |
| `gift.copyAll` | Copy all | همه را کپی کنید |
| `gift.reveal.title` | Save these codes now | همین حالا این کدها را ذخیره کنید |
| `gift.reveal.body` | Copy and share each code. For security we show them only once - afterwards you will see only a prefix. | هر کد را کپی و به اشتراک بگذارید. برای امنیت، ما آنها را فقط یک بار نشان می‌دهیم - پس از آن فقط یک پیشوند خواهید دید. |
| `gift.reveal.ack` | I have saved these codes | من این کدها را ذخیره کرده‌ام |
| `gift.reveal.saved` | I've saved them | من آنها را ذخیره کرده‌ام |
| `gift.reveal.leaveWarning` | Your codes are still on screen. If you leave now without saving them, you will not be able to see them again. | کدهای شما هنوز روی صفحه هستند. اگر بدون ذخیره کردن آنها از صفحه خارج شوید، دیگر نمی‌توانید آنها را ببینید. |

## `error` — API error messages shown to members. *(9 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `error.offline` | You appear to be offline. Check your connection and try again. | به نظر می‌رسد آفلاین هستید. اتصال خود را بررسی و دوباره تلاش کنید. |
| `error.rateLimited` | Too many attempts. Please wait a minute and try again. | تلاش‌های زیاد. لطفاً یک دقیقه صبر کنید و دوباره تلاش کنید. |
| `error.backendUnavailable` | No VPN server is available right now. Your account is safe - try creating your key again in a few minutes. | در حال حاضر هیچ سرور پروکسی در دسترس نیست. حساب شما امن است - چند دقیقه دیگر دوباره کلید بسازید. |
| `error.configUnavailable` | Your configuration cannot be shown right now. Your app keeps the one it has; try again in a few minutes. | ⚠️ **MISSING** |
| `error.generic` | Something went wrong. Please try again. | مشکلی پیش آمد. لطفاً دوباره تلاش کنید. |
| `error.captchaFailed` | The human check failed. Please complete it and try again. | بررسی انسانی ناموفق بود. لطفاً آن را کامل کنید و دوباره تلاش کنید. |
| `error.captchaUnconfigured` | The service is temporarily unavailable. Please try again in a few minutes. | سرویس موقتاً در دسترس نیست. لطفاً چند دقیقه دیگر دوباره تلاش کنید. |
| `error.renderTitle` | Something went wrong | چیزی اشتباه پیش رفت |
| `error.renderBody` | The page failed to render. This is a bug in the app, and refreshing usually fixes it. If it keeps happening, please report it. | صفحه نمایش داده نشد. این یک اشکال در برنامه است و معمولاً با رفرش کردن برطرف می‌شود. اگر این مشکل ادامه پیدا کرد، لطفاً آن را گزارش دهید. |
| `error.reloadPage` | Reload page | صفحه را دوباره بارگذاری کنید |
| `error.tryAgain` | Try again | دوباره امتحان کنید |
| `error.sessionExpired` | Your session has ended. Please sign in again. | جلسه شما به پایان رسیده است. لطفاً دوباره وارد شوید. |
| `error.invalidAccountId` | That account number wasn't recognized. Check it and try again. | آن شماره حساب شناسایی نشد. آن را بررسی کنید و دوباره امتحان کنید. |
| `error.codeInvalid` | That code can't be redeemed. Check it for typos and try again. | این کد قابل استفاده نیست. آن را از نظر غلط املایی بررسی کنید و دوباره امتحان کنید. |
| `error.changeInProgress` | Another change is already in progress - try again in a moment. | تغییر دیگری در حال انجام است - چند لحظه دیگر دوباره امتحان کنید. |
| `error.backendDisabled` | That option is currently unavailable. | اون گزینه فعلا در دسترس نیست. |
| `error.noPeerTier` | Switching isn't available for your plan yet. | هنوز امکان تغییر طرح برای شما فراهم نشده است. |
| `error.deviceNotFound` | That device is no longer on your account. | آن دستگاه دیگر در حساب شما نیست. |
| `error.deviceUnsupported` | Your current server type doesn't support removing individual devices. | نوع سرور فعلی شما از حذف دستگاه‌های جداگانه پشتیبانی نمی‌کند. |
| `error.billing` | The payment service couldn't process this. Please try again later. | سرویس پرداخت نتوانست این را پردازش کند. لطفاً بعداً دوباره امتحان کنید. |
| `error.serverError` | The server had a problem handling this. Please try again in a few minutes. | سرور در مدیریت این مشکل داشت. لطفاً چند دقیقه دیگر دوباره امتحان کنید. |
| `error.modeUnavailable` | Your current connection mode is no longer available. Switch to another mode first, then try again. | حالت اتصال فعلی شما دیگر در دسترس نیست. ابتدا به حالت دیگری تغییر دهید، سپس دوباره امتحان کنید. |
| `error.noOtherServer` | There is no other server in this location right now. Please try again later. | ⚠️ **MISSING** |
| `error.switchServerUnsupported` | Switching servers is not available for this key. | ⚠️ **MISSING** |
| `error.coinMinimum` | This amount is below that coin's minimum. Pick another coin or a longer term. | ⚠️ **MISSING** |
| `error.coinUnavailable` | That coin isn't available right now. Pick another one. | ⚠️ **MISSING** |
| `error.locationMembersOnly` | That location is for members. Upgrade your membership to use it. | ⚠️ **MISSING** |
| `error.locationSwitchMembership` | Changing your location is part of membership. | ⚠️ **MISSING** |
| `error.locationUnavailable` | That location cannot take your key right now. Please try again later. | ⚠️ **MISSING** |
| `error.locationSame` | Your key is already in that location. | ⚠️ **MISSING** |
| `error.accountDeletePaid` | This account has a paid membership. Reload the page and try again. | این حساب عضویت پولی دارد. صفحه را دوباره بارگذاری کنید و دوباره تلاش کنید. |

## `setup` — The "set up your app" section: recommended VPN clients per platform, install steps. *(36 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `setup.title` | Set up your VPN app | برنامهٔ پروکسی خود را تنظیم کنید |
| `setup.mirrorNotReady` | Imports your main link for now: your mirror link for this app is still being set up. Check back in a few minutes. | ⚠️ **MISSING** |
| `setup.xhttpOnly` | Only apps that work with XHTTP are shown. To use a different app, pick another connection mode. | ⚠️ **MISSING** |
| `setup.hysteriaOnly` | Only apps we have checked with Hysteria are shown. To use a different app, pick another connection mode. | ⚠️ **MISSING** |
| `setup.hysteriaNoApps` | No app we have checked with Hysteria runs on this platform yet. To connect this device, pick another connection mode. | ⚠️ **MISSING** |
| `setup.noApps` | No recommended apps for this platform yet - use any compatible client and add your subscription manually. | هنوز برنامهٔ پیشنهادی برای این پلتفرم نیست - از هر کلاینت سازگاری استفاده کنید و اشتراک خود را دستی اضافه کنید. |
| `setup.openSource` | Open source | متن‌باز |
| `setup.ipv6Works` | IPv6 ready | ⚠️ **MISSING** |
| `setup.ipv4Only` | IPv4 only | ⚠️ **MISSING** |
| `setup.proprietary` | Proprietary | اختصاصی |
| `setup.easeEasy` | Easy to use | آسان برای استفاده |
| `setup.easeAdvanced` | Advanced | پیشرفته |
| `setup.viewSource` | Source | کد منبع |
| `setup.android` | Android | اندروید |
| `setup.ios` | iPhone / iPad | آیفون / آی‌پد |
| `setup.windows` | Windows | ویندوز |
| `setup.desktop` | macOS / Linux | مک / لینوکس |
| `setup.step.import` | Open it, add a subscription / profile, and paste your link | آن را باز کنید، یک اشتراک/پروفایل اضافه کنید و لینک خود را جای‌گذاری کنید |
| `setup.step.importConfig` | Open it, choose to add servers manually, and enter the configuration shown below | آن را باز کنید، گزینه افزودن دستی سرورها را انتخاب کنید و پیکربندی نشان داده شده در زیر را وارد کنید. |
| `setup.noDeviceLimit` | no device limit | بدون محدودیت دستگاه |
| `setup.hwidNote` | On a device-limited plan, turn on "device identification" (HWID) in the app's settings so your device is recognized. | در طرح‌های محدود به دستگاه، «شناسایی دستگاه» (HWID) را در تنظیمات برنامه فعال کنید تا دستگاه شما شناسایی شود. |
| `setup.linkKind.play` | Google Play | Google Play |
| `setup.linkKind.appStore` | App Store | App Store |
| `setup.clientDesc.hiddify` | The easiest all-round choice: one-tap import, a clean interface, and builds for every platform. | آسان‌ترین انتخاب همه‌کاره: واردکردن با یک ضربه، رابط تمیز و نسخه برای هر پلتفرم. |
| `setup.clientDesc.karing` | Feature-rich and honors your plan's device limit. Slightly busier than Hiddify, but works well everywhere. | پرامکانات و به محدودیت دستگاه پلن شما احترام می‌گذارد. کمی شلوغ‌تر از Hiddify است، اما همه‌جا خوب کار می‌کند. |
| `setup.clientDesc.anywhere` | A polished, easy client for Apple devices only: iPhone, iPad, Apple TV, and Mac. No Android, Windows, or Linux version. | کلاینتی صیقل‌خورده و آسان فقط برای دستگاه‌های اپل: آیفون، آی‌پد، Apple TV و مک. نسخهٔ اندروید، ویندوز یا لینوکس ندارد. |
| `setup.clientDesc.singBox` | The reference app for the sing-box core. Powerful but minimal, so it's best if you are comfortable with technical settings. | برنامهٔ مرجع برای هستهٔ sing-box. قدرتمند اما مینیمال است، پس اگر با تنظیمات فنی راحتید بهترین است. |
| `setup.clientDesc.v2rayng` | A long-standing, lightweight Android client with one-tap import. More utilitarian than Hiddify, but dependable. | کلاینت اندرویدی قدیمی و سبک با واردکردن با یک ضربه. کاربردی‌تر از Hiddify است، اما قابل اعتماد. |
| `setup.clientDesc.v2rayn` | A powerful desktop app for advanced users. Import is manual, and links using encryption "none" can need a manual tweak. Prefer Hiddify if that sounds fiddly. | برنامهٔ دسکتاپی قدرتمند برای کاربران پیشرفته. واردکردن دستی است، و لینک‌هایی با رمزگذاری "none" ممکن است به تنظیم دستی نیاز داشته باشند. اگر این پیچیده به نظر می‌رسد، Hiddify را ترجیح دهید. |
| `setup.clientDesc.clash` | Clash Verge, a popular desktop app with strong routing rules. Some versions reject VLESS subscription links; if yours won't import, use Hiddify or v2rayN instead. | Clash Verge، یک برنامهٔ دسکتاپی محبوب با قوانین مسیریابی قوی. برخی نسخه‌ها لینک‌های اشتراک VLESS را نمی‌پذیرند؛ اگر وارد نشد، به‌جای آن از Hiddify یا v2rayN استفاده کنید. |
| `setup.clientDesc.flclash` | A clean, cross-platform Clash-family app. Import by pasting your subscription link (no one-tap import). | برنامه‌ای تمیز و چندسکویی از خانوادهٔ Clash. با جای‌گذاری لینک اشتراک وارد کنید (واردکردن با یک ضربه ندارد). |
| `setup.clientDesc.clashMetaForAndroid` | The Android app from the team behind the Clash (mihomo) core. Imports with one tap. | ⚠️ **MISSING** |
| `setup.clientDesc.mihomoParty` | A friendly desktop app for the Clash (mihomo) core. Paste your subscription link to import. | برنامهٔ دسکتاپی دوستانه برای هستهٔ Clash (mihomo). برای واردکردن، لینک اشتراک خود را جای‌گذاری کنید. |
| `setup.clientDesc.throne` | An advanced desktop client that honors your plan's device limit, with solid Linux support. Expect manual setup. | کلاینت دسکتاپی پیشرفته‌ای که به محدودیت دستگاه پلن شما احترام می‌گذارد و پشتیبانی خوبی از لینوکس دارد. منتظر راه‌اندازی دستی باشید. |
| `setup.clientDesc.shadowrocket` | A paid, closed-source iOS app that is popular and reliable. Worth using if you already own it; the open-source apps above do the same job for free. | برنامهٔ iOS پولی و بسته‌متنی که محبوب و قابل اعتماد است. اگر از قبل آن را دارید ارزش استفاده دارد؛ برنامه‌های متن‌باز بالا همان کار را رایگان انجام می‌دهند. |
| `setup.clientDesc.outline` | The simplest experience there is: paste your access key and connect. Only works with Outline (Shadowsocks) access keys. | ساده‌ترین تجربه‌ای که هست: کلید دسترسی خود را جای‌گذاری کنید و وصل شوید. فقط با کلیدهای دسترسی Outline (Shadowsocks) کار می‌کند. |
| `setup.notRecommended.title` | Not recommended | ⚠️ **MISSING** |
| `setup.notRecommended.intro` | These apps don't pick up our new servers on their own. After we change servers they stop connecting until you refresh them. | ⚠️ **MISSING** |
| `setup.notRecommended.refreshOffTitle` | Work after you change one setting | ⚠️ **MISSING** |
| `setup.notRecommended.refreshOffBody` | Turn on automatic subscription updates in the app's settings. Then it works like the apps above. | ⚠️ **MISSING** |
| `setup.notRecommended.manualOnlyTitle` | Need a manual refresh | ⚠️ **MISSING** |
| `setup.notRecommended.manualOnlyBody` | When it stops connecting, open the app and refresh your subscription. | ⚠️ **MISSING** |
| `setup.notRecommended.unverifiedTitle` | Not checked yet | ⚠️ **MISSING** |
| `setup.notRecommended.unverifiedBody` | We haven't confirmed it picks up new servers on its own. When it stops connecting, refresh your subscription in the app. | ⚠️ **MISSING** |
| `setup.notRecommended.noneRecommended` | None of the apps for this device update your key by themselves. You can still use one: read its note below. | ⚠️ **MISSING** |
| `setup.pick.intro` | Install one of these apps, then add your key to it. They all pick up our new servers on their own, so you stay connected. | ⚠️ **MISSING** |
| `setup.pick.ourPick` | Our pick for {platform} | ⚠️ **MISSING** |
| `setup.pick.installApp` | Install {app} | ⚠️ **MISSING** |
| `setup.pick.installFrom` | Get it on {store} | ⚠️ **MISSING** |
| `setup.pick.addKey` | Add your key | ⚠️ **MISSING** |
| `setup.pick.addTo` | Add to {app} | ⚠️ **MISSING** |
| `setup.pick.pasteHint` | Open the app, add a subscription and paste your key. | ⚠️ **MISSING** |
| `setup.pick.copyKey` | Copy key | ⚠️ **MISSING** |
| `setup.pick.keyCopied` | Copied | ⚠️ **MISSING** |
| `setup.pick.showQr` | Show QR code | ⚠️ **MISSING** |
| `setup.pick.hideQr` | Hide QR code | ⚠️ **MISSING** |
| `setup.pick.qrHint` | Scan with the phone you want to set up. It opens {app} and adds your key. | ⚠️ **MISSING** |
| `setup.pick.connect` | Open {app} and tap Connect | ⚠️ **MISSING** |
| `setup.pick.about` | About {app} | ⚠️ **MISSING** |
| `setup.pick.otherApps` | Other apps that work | ⚠️ **MISSING** |
| `setup.pick.noDeviceId` | This app doesn't identify your device, so each launch can use up one of your device slots. | ⚠️ **MISSING** |
| `setup.pick.installGithub` | Download from GitHub | ⚠️ **MISSING** |
| `setup.pick.installApk` | Download the app | ⚠️ **MISSING** |
| `setup.pick.installWebsite` | Go to the download page | ⚠️ **MISSING** |
| `setup.pick.introRawConfig` | Install one of these apps, then add the configuration from this page to it. | ⚠️ **MISSING** |

## `mirror` — The "trouble connecting? try a mirror" fallback flow. *(13 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `mirror.disclosure` | Trouble connecting? | مشکل در اتصال دارید؟ |
| `mirror.explainer` | If your normal subscription link won't connect where you are, add a mirror link below. It serves the same key from a different host that may not be blocked. | اگر لینک اشتراک معمولی شما در محل شما وصل نمی‌شود، یک لینک آینه از پایین اضافه کنید. همان کلید را از میزبانی دیگر که ممکن است مسدود نباشد ارائه می‌دهد. |
| `mirror.unavailable` | Mirrors aren't available on this deployment right now - there are no mirror links to add. | آینه‌ها در حال حاضر روی این استقرار در دسترس نیستند — هیچ پیوند آینه‌ای برای افزودن وجود ندارد. |
| `mirror.addedLabel` | Your mirror links | لینک‌های آینهٔ شما |
| `mirror.addYoursHint` | Add the link for your app as an extra subscription, then try connecting. | ⚠️ **MISSING** |
| `mirror.formatMost` | For most apps | ⚠️ **MISSING** |
| `mirror.formatFor` | For {apps} | ⚠️ **MISSING** |
| `mirror.regionLabel` | Your region | منطقهٔ شما |
| `mirror.regionGlobal` | Global (any region) | جهانی (هر منطقه) |
| `mirror.regionNotStored` | Used only to pick a nearby mirror - it isn't stored. | فقط برای انتخاب یک آینهٔ نزدیک استفاده می‌شود - ذخیره نمی‌شود. |
| `mirror.getButton` | Get a mirror link | دریافت لینک آینه |
| `mirror.tryAnother` | Try another mirror | امتحان آینهٔ دیگر |
| `mirror.working` | Working… | در حال انجام… |
| `mirror.capped` | You've added the maximum number of mirrors. | به حداکثر تعداد آینه‌ها رسیده‌اید. |
| `mirror.exhausted` | No more mirrors are available for your region right now. | در حال حاضر آینهٔ دیگری برای منطقهٔ شما موجود نیست. |
| `mirror.noSubscription` | Create your key first, then you can add a mirror. | ابتدا کلید خود را بسازید، سپس می‌توانید آینه اضافه کنید. |
| `mirror.failed` | Couldn't add a mirror just now. Please try again in a minute. | ⚠️ **MISSING** |
| `mirror.removeAll` | Remove all mirrors | حذف همهٔ آینه‌ها |
| `mirror.errorToast` | Couldn't add a mirror | افزودن آینه ممکن نشد |
| `mirror.removedToast` | Mirrors removed | آینه‌ها حذف شدند |
| `mirror.quickLabel` | First, try moving servers | ⚠️ **MISSING** |
| `mirror.quickHint` | A blocked or overloaded server is the most common cause. Switching keeps your link the same; picking a new location creates a new key. | ⚠️ **MISSING** |
| `mirror.pickLocation` | Pick a different location | ⚠️ **MISSING** |
| `mirror.countryHelp` | A mirror link is a fixed copy of your settings, so it can't tell where you are. Tell us, and we'll set it up for that country. | ⚠️ **MISSING** |
| `mirror.setFor` | Your mirror links are set up for {country}. | ⚠️ **MISSING** |
| `mirror.setForNone` | Your mirror links aren't set up for any country. | ⚠️ **MISSING** |
| `mirror.notSetPrompt` | Your mirror links aren't set up for a country. Pick yours so they work better there. | ⚠️ **MISSING** |
| `mirror.willUpdate` | Your mirror links will update in a few minutes. Your app picks it up at its next refresh. | ⚠️ **MISSING** |
| `mirror.saveCountry` | Save | ⚠️ **MISSING** |

## `mirrorSuggest` — Miscellaneous strings. *(11 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `mirrorSuggest.title` | The main link may be blocked in {country} | ⚠️ **MISSING** |
| `mirrorSuggest.body` | Your app fetches your key from our main website, and networks in {country} often block it. A mirror link serves the same key from a different host that is harder to block. | ⚠️ **MISSING** |
| `mirrorSuggest.recommend` | We recommend adding a mirror link to your app instead of the main link. | ⚠️ **MISSING** |
| `mirrorSuggest.create` | Create a mirror link | ⚠️ **MISSING** |
| `mirrorSuggest.chooseLabel` | Which link should your app use? | ⚠️ **MISSING** |
| `mirrorSuggest.optionMirror` | Mirror link | ⚠️ **MISSING** |
| `mirrorSuggest.optionMirrorHint` | Served from another host, harder to block. | ⚠️ **MISSING** |
| `mirrorSuggest.optionMain` | Main link | ⚠️ **MISSING** |
| `mirrorSuggest.optionMainHint` | Served from our main website. | ⚠️ **MISSING** |
| `mirrorSuggest.recommended` | Recommended | ⚠️ **MISSING** |
| `mirrorSuggest.chooseHint` | Copy, download, the QR code and the app buttons below use the link you pick. Clash and sing-box apps read the mirror in their own format: use the link under each one below. | ⚠️ **MISSING** |

## `rawconfig` — The raw-configuration viewer (privacy mode delivers config text, not a URL). *(3 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `rawconfig.disclosure` | Show raw configuration | نمایش پیکربندی خام |
| `rawconfig.title` | Your configuration | پیکربندی شما |
| `rawconfig.explainer` | Your full VPN configuration, fetched over an encrypted channel so it never crosses a CDN in plain text. Copy it into your app by hand instead of using a subscription link. | پیکربندی کامل پروکسی شما، که از طریق یک کانال رمزگذاری‌شده دریافت می‌شود تا هرگز به‌صورت متن ساده از CDN عبور نکند. به‌جای استفاده از لینک اشتراک، آن را دستی در برنامه‌تان وارد کنید. |
| `rawconfig.addHint` | Paste these server entries into your VPN app manually. | این ورودی‌های سرور را به‌صورت دستی در برنامهٔ پروکسی خود وارد کنید. |
| `rawconfig.confirmTitle` | Show the raw configuration? | ⚠️ **MISSING** |
| `rawconfig.confirmBody` | These connection details are a snapshot and can change at any time, so a copied configuration may stop working without warning. In Freedom Mode, your subscription link is the best way to connect - it updates automatically when servers change. | ⚠️ **MISSING** |
| `rawconfig.confirmCta` | Show configuration | ⚠️ **MISSING** |

## `advanced` — Miscellaneous strings. *(11 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `advanced.disclosure` | Advanced settings | ⚠️ **MISSING** |
| `advanced.someOn` | Changed | ⚠️ **MISSING** |
| `advanced.explainer` | Options for the configuration your apps download through your subscription link and mirror links. They apply to Clash and Mihomo apps such as Clash Verge, FlClash, Clash Meta for Android, Clash Party and Stash. | ⚠️ **MISSING** |
| `advanced.confirmTitle` | Change advanced settings? | ⚠️ **MISSING** |
| `advanced.confirmBody` | These settings change the configuration your apps download. Leave them as they are unless you know you need them: the wrong setting can stop websites from loading while you are connected. | ⚠️ **MISSING** |
| `advanced.confirmCta` | Show advanced settings | ⚠️ **MISSING** |
| `advanced.ownResolver.label` | I run my own DNS resolver | ⚠️ **MISSING** |
| `advanced.ownResolver.help` | For a DNS resolver on this device, such as dnscrypt-proxy. Your app then answers name lookups with real addresses instead of placeholder ones, so your resolver never keeps an address that stops working. | ⚠️ **MISSING** |
| `advanced.ownResolver.appHint` | Your app's own TUN setting still sends DNS (port 53) through the VPN. Apps such as FlClash and Clash Verge set this DNS hijack in their own settings, not in this configuration. | ⚠️ **MISSING** |
| `advanced.applyHint` | Changes reach your app the next time it updates your subscription. To apply them sooner, wait a minute after saving, then update the subscription in your app. | ⚠️ **MISSING** |
| `advanced.saved` | Advanced settings saved | ⚠️ **MISSING** |

## `region` — The "Where are you connecting from?" question (account page, sign-up, mirror request). On the account page a "Why we ask" dropdown lists `whyNames`..`whyPlace` as bullet points under `whyUse`, so they are lowercase fragments. *(31 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `region.title` | Where are you connecting from? | ⚠️ **MISSING** |
| `region.help` | Leave this on Automatic unless connecting is unreliable. | ⚠️ **MISSING** |
| `region.why` | Why we ask | ⚠️ **MISSING** |
| `region.whyUse` | We use it only to choose what works where you are: | ⚠️ **MISSING** |
| `region.whyNames` | the website names your key uses | ⚠️ **MISSING** |
| `region.whyAddresses` | the addresses it connects to first | ⚠️ **MISSING** |
| `region.whyMode` | the connection mode we suggest | ⚠️ **MISSING** |
| `region.whyPlace` | where a new key is placed, if you pick a country | ⚠️ **MISSING** |
| `region.whyKept` | It is kept with your key, deleted with it, and never shared. | ⚠️ **MISSING** |
| `region.whyDetect` | On Automatic, we keep the country we guess from your connection and forget it {days} days after we last see you there. | ⚠️ **MISSING** |
| `region.automatic` | Automatic | ⚠️ **MISSING** |
| `region.elsewhere` | Somewhere else, or I'd rather not say | ⚠️ **MISSING** |
| `region.guessed` | We think you're connecting from {country}. | ⚠️ **MISSING** |
| `region.chosen` | You told us you're connecting from {country}. | ⚠️ **MISSING** |
| `region.chosenElsewhere` | You opted out: we do not use your location. | ⚠️ **MISSING** |
| `region.change` | Change | ⚠️ **MISSING** |
| `region.saved` | Saved. Refresh your app to pick up the change. | ⚠️ **MISSING** |
| `region.failed` | That did not save. Try again. | ⚠️ **MISSING** |
| `region.tooOften` | You can change your country a few times a day. Try again tomorrow. | ⚠️ **MISSING** |
| `region.exitFaster` | From {country}, {location} is usually faster than where your key is now. | ⚠️ **MISSING** |
| `region.exitMove` | Move my key there | ⚠️ **MISSING** |
| `region.exitConfirm` | Your key moves there once. Your link stays the same, so there is nothing to import again, and you stay on Automatic. | ⚠️ **MISSING** |
| `region.exitMoveNow` | Move it | ⚠️ **MISSING** |
| `region.exitMoved` | Your key moved. Refresh your app to pick up the change. | ⚠️ **MISSING** |
| `region.exitFailed` | Your key did not move. Try again later. | ⚠️ **MISSING** |
| `region.signupHelp` | We use this to give you server names and addresses that work in your country. It's saved with your key, never shared, and you can change it any time on your account page. | ⚠️ **MISSING** |
| `region.choose` | Choose one | ⚠️ **MISSING** |
| `region.prefilled` | We filled this in from your connection. Change it if it's wrong. | ⚠️ **MISSING** |
| `region.required` | Choose where you're connecting from, or pick Somewhere else. | ⚠️ **MISSING** |
| `region.alsoMirrors` | This also shapes your mirror links. | ⚠️ **MISSING** |
| `region.automaticMirrorWarn` | Automatic doesn't apply to mirror links. They won't be set up for any country. | ⚠️ **MISSING** |

## `delivery` — The connection-mode picker: "Beat censorship" (for censored countries) vs "Maximum privacy" (for open internet), plus the switch-confirmation dialog. *(34 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `delivery.privateSwitchBody` | By default, your old links cannot fetch the new configuration. Copy it from your account to each device after switching. | به‌طور پیش‌فرض، پیوندهای قبلی نمی‌توانند پیکربندی جدید را دریافت کنند. پس از تغییر حالت، آن را از حساب کاربری خود در هر دستگاه کپی کنید. |
| `delivery.keepUnsealedUrls` | Keep my existing links and mirrors. Anyone with a link, including a service that saw it, can then fetch my new configuration without signing in. | پیوندها و آینه‌های فعلی‌ام حفظ شوند. هر کسی که پیوند را داشته باشد، از جمله سرویسی که آن را دیده است، می‌تواند بدون ورود به حساب، پیکربندی جدیدم را دریافت کند. |
| `delivery.privateSwitchSuccess` | Copy the new configuration from your account to each device. Your previous subscription links cannot fetch it. | پیکربندی جدید را از حساب خود در هر دستگاه کپی کنید. پیوندهای اشتراک قبلی به آن دسترسی ندارند. |
| `delivery.title` | Connection mode | ⚠️ **MISSING** |
| `delivery.subtitle` | Pick what fits where you are. Saved on this device only - change it anytime. | ⚠️ **MISSING** |
| `delivery.subtitleServer` | Switching moves your key to the matching servers. Your link stays the same. | ⚠️ **MISSING** |
| `delivery.subtitleSignup` | Pick what fits where you are. Your first key uses it - change it anytime. | ⚠️ **MISSING** |
| `delivery.freedomTitle` | Freedom Mode | ⚠️ **MISSING** |
| `delivery.freedomAudience` | For places where sites or VPNs are blocked | ⚠️ **MISSING** |
| `delivery.freedomBody` | Built to keep working under censorship, with backup links that are harder to block. | ⚠️ **MISSING** |
| `delivery.freedomWsTitle` | WebSocket | ⚠️ **MISSING** |
| `delivery.freedomWsBody` | The standard option - an auto-updating link that works in every app. | ⚠️ **MISSING** |
| `delivery.freedomRealityTitle` | REALITY | ⚠️ **MISSING** |
| `delivery.freedomRealityBody` | For the heaviest censorship, when WebSocket won't connect. Harder to block, but you copy the configuration in by hand. | ⚠️ **MISSING** |
| `delivery.freedomRealityLinkBody` | For the heaviest censorship, when WebSocket won't connect. Harder to block, and it still comes as an auto-updating link. | ⚠️ **MISSING** |
| `delivery.freedomAutoTitle` | Automatic | ⚠️ **MISSING** |
| `delivery.freedomAutoBody` | Your app tries each way to connect and uses one that works. | ⚠️ **MISSING** |
| `delivery.bundleIncludes` | Includes {modes}. | ⚠️ **MISSING** |
| `delivery.bundleHint` | If one stops working, pick another in your app. | ⚠️ **MISSING** |
| `delivery.freedomXhttpTitle` | XHTTP | ⚠️ **MISSING** |
| `delivery.freedomXhttpBody` | Another way through when REALITY keeps getting cut off. Works in up-to-date Hiddify, v2rayNG, v2rayN, Throne and Clash apps. sing-box and Karing can't use it. | ⚠️ **MISSING** |
| `delivery.privacyTitle` | Privacy Mode | ⚠️ **MISSING** |
| `delivery.privacyAudience` | For open internet - a traditional VPN | ⚠️ **MISSING** |
| `delivery.privacyBody` | Your traffic mixes with everyone else's on a shared address, and your configuration stays off third-party servers. Not built for censored networks. | ⚠️ **MISSING** |
| `delivery.privacyRealityTitle` | REALITY | ⚠️ **MISSING** |
| `delivery.privacyRealityBody` | A direct connection with no CDN in the path. | ⚠️ **MISSING** |
| `delivery.privacyHysteriaTitle` | Hysteria | ⚠️ **MISSING** |
| `delivery.privacyHysteriaBody` | Uses UDP for quicker connections on Wi-Fi and mobile. If your network blocks UDP, pick REALITY instead. | ⚠️ **MISSING** |
| `delivery.transportLabel` | Connection method | ⚠️ **MISSING** |
| `delivery.recommendedForYou` | Recommended for you | ⚠️ **MISSING** |
| `delivery.alsoRecommended` | Also recommended | ⚠️ **MISSING** |
| `delivery.unavailable` | Not available yet | هنوز موجود نیست |
| `delivery.currentUnavailable` | Currently unavailable | ⚠️ **MISSING** |
| `delivery.confirmTitle` | Switch to "{label}"? | به " {label} "تغییر دهید؟ |
| `delivery.confirmBody` | This moves your existing key to the {label} servers, keeping the same subscription URL. Your apps keep working and pick up the new servers on their next refresh. | ⚠️ **MISSING** |
| `delivery.confirmPoint1` | Your key moves to the {label} servers - same subscription URL, nothing to re-import | ⚠️ **MISSING** |
| `delivery.confirmPoint2` | Takes effect within a minute - reconnect in your app if it doesn't refresh on its own | کلید فعلی شما به مدت ۲۴ ساعت کار می‌کند، سپس حذف می‌شود |
| `delivery.confirmPoint3` | Using the raw config? Copy the new one after switching | شما باید URL جدید را در هر کلاینت VPN که استفاده می‌کنید، دوباره وارد کنید. |
| `delivery.confirmPointDevices [countPlural=one]` | Your 1 connected device will reconnect to the new servers | شما در حال حاضر یک دستگاه متصل دارید؛ دوباره آن را وارد کنید |
| `delivery.confirmPointDevices [countPlural=other]` | Your {count} connected devices will reconnect to the new servers | شما در حال حاضر {count} دستگاه متصل دارید؛ همه آنها را دوباره وارد کنید |
| `delivery.confirm` | Switch mode | ⚠️ **MISSING** |
| `delivery.working` | Switching… | سوئیچینگ… |
| `delivery.switchSuccessTitle` | Switched to "{label}" | به " {label} " تغییر یافت. |
| `delivery.switchSuccessBody` | Same subscription URL - your apps will pick up the new servers on their next refresh. | آدرس اینترنتی اشتراک جدید را در هر دستگاه دوباره وارد کنید. |
| `delivery.switchFailedTitle` | Could not switch mode | ⚠️ **MISSING** |
| `delivery.detailsToggle` | More details | ⚠️ **MISSING** |

## `home` — The public landing page: hero, feature sections, impact section, FAQ intros. *(23 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `home.sections.faq` | FAQ | سوالات متداول |
| `home.sections.about` | About | درباره |
| `home.impact.cta` | Make a donation | کمک مالی کنید |
| `home.impact.allowanceTitle` | What every free account gets this month | ⚠️ **MISSING** |
| `home.impact.allowanceDonations` | Added by donations | ⚠️ **MISSING** |
| `home.impact.bonusGb` | +{gb} GB | ⚠️ **MISSING** |
| `home.hero.variants.freedom` | A VPN for freedom | ⚠️ **MISSING** |
| `home.hero.variants.dissidents` | A VPN for dissidents | یک VPN برای مخالفان |
| `home.hero.variants.privacy` | A VPN for privacy | یک VPN برای حریم خصوصی |
| `home.hero.variants.world` | A VPN for the world | یک VPN برای جهان |
| `home.hero.subtitle` | FreeSocks is built to defeat Internet censorship. No email or password is required to sign up, just an account ID. Your subscription URL works in most VPN clients, and memberships come with {limits}. | ⚠️ **MISSING** |
| `home.hero.impactNote` | Donations made through FreeSocks directly power free users: every donation buys real bandwidth for people in censored countries, right away. | کمک‌هایی که از طریق فری‌ساکس انجام می‌شود مستقیماً کاربران رایگان را تقویت می‌کند: هر کمک، همان ماه برای مردم در کشورهای سانسورشده پهنای باند واقعی می‌خرد. |
| `home.hero.impactLink` | See the impact | اثرش را ببینید |
| `home.cta.getMembership` | Get a membership | عضویت بگیرید |
| `home.freeCard.title` | Free tier | سطح رایگان |
| `home.privacy.title` | What we store | آنچه ما ذخیره می‌کنیم |
| `home.privacy.subtitle` | FreeSocks is built to know as little about you as possible. | FreeSocks طوری ساخته شده که تا حد امکان اطلاعات کمی در مورد شما داشته باشد. |
| `home.privacy.point1` | We store only a hashed version of your account number - never the number itself. | ما فقط یک نسخه هش شده از شماره حساب شما را ذخیره می‌کنیم - هرگز خود شماره را ذخیره نمی‌کنیم. |
| `home.privacy.point2` | No email, phone number, or name. We never ask for them. | نه ایمیلی، نه شماره تلفنی، نه اسمی. ما هرگز از آنها چیزی نمی‌پرسیم. |
| `home.privacy.point3` | No logs of the sites you visit or the traffic you send - and we don't store your IP address, on our servers or the VPN nodes. | هیچ گزارشی از سایت‌هایی که بازدید می‌کنید یا ترافیکی که ارسال می‌کنید، ثبت نمی‌شود. |
| `home.privacy.point4` | We store no payment details - you pay on the provider's own page, and the provider never sees your account or VPN subscription. | ما هیچ جزئیات پرداختی را ذخیره نمی‌کنیم - شما در صفحه خود ارائه‌دهنده پرداخت می‌کنید و ارائه‌دهنده هرگز حساب یا اشتراک پروکسی شما را نمی‌بیند. |
| `home.how.title` | How it works | چگونه کار می‌کند؟ |
| `home.how.cta` | Try it now | همین حالا امتحان کنید |
| `home.how.s1.title` | Create a free account | ایجاد حساب کاربری رایگان |
| `home.how.s1.body` | Solve a quick human-check. You get a 32-digit account number to save: it is how you sign back in. | یک بررسی سریع انسانی را حل کنید. شما یک شماره حساب ۳۲ رقمی برای ذخیره دریافت می‌کنید: این روشی است که شما دوباره وارد سیستم می‌شوید. |
| `home.how.s2.title` | Create your subscription | اشتراک خود را ایجاد کنید |
| `home.how.s2.body` | Once you are signed in, create a subscription URL, with a QR code for handoff to a phone. | پس از ورود به سیستم، یک URL اشتراک به همراه یک کد QR برای انتقال به تلفن ایجاد کنید. |
| `home.how.s3.title` | Paste it into a VPN client | آن را در یک کلاینت VPN قرار دهید |
| `home.how.s3.body` | Add the URL as a subscription in any compatible client. | URL را به عنوان اشتراک در هر کلاینت سازگار اضافه کنید. |
| `home.membership.title` | Membership | عضویت |
| `home.membership.lead` | Free covers the basics. | رایگان اصول اولیه را پوشش می‌دهد. |
| `home.membership.descriptionFallback` | A FreeSocks membership lifts every limit. | عضویت در FreeSocks هر محدودیتی را از بین می‌برد. |
| `home.membership.payNote` | Pay privately with Bitcoin, Monero, or Zcash - or use a card or PayPal. | با ارز دیجیتال (بیت‌کوین، مونرو و موارد دیگر)، کارت یا پی‌پال پرداخت کنید. |
| `home.limits.unlimitedBoth` | unlimited bandwidth and devices | پهنای باند و دستگاه‌های نامحدود |
| `home.limits.unlimitedBandwidth` | unlimited bandwidth | پهنای باند نامحدود |
| `home.limits.unlimitedDevices` | unlimited devices | دستگاه‌های نامحدود |
| `home.limits.bandwidthAndDevices` | {bandwidth} and {devices} | {bandwidth} و {devices} |
| `home.limits.upToDevices [countPlural=one]` | up to 1 device | تا ۱ دستگاه |
| `home.limits.upToDevices [countPlural=other]` | up to {count} devices | تا {count} دستگاه |
| `home.donate.title` | Donations buy bandwidth for free users | ⚠️ **MISSING** |
| `home.support.heroLine` | Free accounts are paid for by donations and memberships. | ⚠️ **MISSING** |
| `home.support.heroLink` | Help keep it free | ⚠️ **MISSING** |
| `home.support.title` | Free accounts run on your support | ⚠️ **MISSING** |
| `home.support.addMore` | Your donation adds more for everyone. | ⚠️ **MISSING** |
| `home.support.donateTitle` | Donate | ⚠️ **MISSING** |
| `home.support.donateBody` | Every donation goes into a shared pool that raises this month's allowance for every free account. Give once, anonymously if you like. | ⚠️ **MISSING** |
| `home.support.donateCta` | Donate now | ⚠️ **MISSING** |
| `home.support.donateLink` | See where it goes | ⚠️ **MISSING** |
| `home.support.memberTitle` | Become a member | ⚠️ **MISSING** |
| `home.support.memberBodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | ⚠️ **MISSING** |
| `home.support.memberBody` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | ⚠️ **MISSING** |
| `home.support.perMonth` | a month | ⚠️ **MISSING** |
| `home.locations.title` | Where our servers are | ⚠️ **MISSING** |
| `home.locations.subtitle` | You pick a location when you create your key. Members can switch between all of them at any time. | ⚠️ **MISSING** |
| `home.locations.everyone` | Free and members | ⚠️ **MISSING** |
| `home.locations.members` | Members only | ⚠️ **MISSING** |
| `home.locations.statusLink` | Live network status | ⚠️ **MISSING** |

## `hpke` — The HPKE "encrypted to this server" badge + verification panel. *(1 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `hpke.badgeActiveTitle` | Encrypted to this server with HPKE. Click to verify. | با HPKE در این سرور رمزگذاری شده است. برای تأیید کلیک کنید. |
| `hpke.badgeWarnTitle` | Couldn't verify the encryption key. Click to verify out-of-band before entering your account number. | کلید رمزگذاری تأیید نشد. قبل از وارد کردن شماره حساب خود، برای تأیید خارج از باند، کلیک کنید. |
| `hpke.badgeActiveTitleAdmin` | Sensitive member and admin actions are HPKE-encrypted on this deployment. Click for details. | اقدامات حساس اعضا و مدیران در این پیاده‌سازی با HPKE رمزگذاری شده‌اند. برای جزئیات بیشتر کلیک کنید. |
| `hpke.badgeWarnTitleAdmin` | Couldn't verify this deployment's encryption key. Click for details and out-of-band verification. | کلید رمزگذاری این استقرار تأیید نشد. برای جزئیات و تأیید خارج از باند کلیک کنید. |
| `hpke.badgeOff` | TLS | TLS |
| `hpke.badgeOffTitle` | Standard TLS only. Extra HPKE body encryption isn't enabled on this deployment. | فقط TLS استاندارد. رمزگذاری بدنه اضافی HPKE در این پیاده‌سازی فعال نیست. |
| `hpke.bannerWarn` | Couldn't verify the encryption key | کلید رمزگذاری قابل تأیید نیست |
| `hpke.bannerWarnDetail` | Don't enter your account number yet - verify this connection out-of-band first. | هنوز شماره حساب خود را وارد نکنید - ابتدا این اتصال را خارج از باند تأیید کنید. |
| `hpke.verify` | Verify | تأیید |
| `hpke.verifyTitle` | Verify this connection | این ارتباط را تأیید کنید |
| `hpke.verifyIntro` | FreeSocks seals your account number and VPN key to this server with HPKE, so a compromised CDN can't read them. These fingerprints identify the keys your browser is using - compare them against the values published out-of-band to be sure they haven't been swapped. | FreeSocks شماره حساب و کلید پروکسی شما را با HPKE به این سرور متصل می‌کند، بنابراین یک CDN آسیب‌پذیر نمی‌تواند آنها را بخواند. این اثر انگشت‌ها کلیدهایی را که مرورگر شما استفاده می‌کند شناسایی می‌کنند - آنها را با مقادیر منتشر شده خارج از باند مقایسه کنید تا مطمئن شوید که آنها جابجا نشده‌اند. |
| `hpke.protectHeading` | What this protects | این از چه چیزی محافظت می‌کند؟ |
| `hpke.protectScope` | Your account number and key are encrypted to this server with HPKE, so the network and any CDN in front of it can't read them. | شماره حساب و کلید شما با HPKE برای این سرور رمزگذاری شده‌اند، بنابراین شبکه و هر CDN مقابل آن نمی‌تواند آنها را بخواند. |
| `hpke.protectServerReads` | FreeSocks itself can read them to set up your account, so this protects you from the network in between, not from the server. | خود FreeSocks می‌تواند آنها را بخواند تا حساب شما را تنظیم کند، بنابراین این شما را از شبکه بین آنها محافظت می‌کند، نه از سرور. |
| `hpke.protectTunnel` | It's separate from your VPN connection, which is encrypted on its own. | این جدا از اتصال VPN شماست که به خودی خود رمزگذاری شده است. |
| `hpke.protectAdmin` | On the admin dashboard, sensitive actions - creating API tokens, invites, and membership codes, and uploading backend, billing, or storage credentials - are HPKE-encrypted to this server too. Routine reads and settings use TLS, your passkey, and proof-of-possession. | در داشبورد مدیریت، اقدامات حساس - ایجاد توکن‌های API، دعوت‌نامه‌ها و کدهای عضویت، و آپلود اعتبارنامه‌های backend، صورتحساب یا ذخیره‌سازی - نیز توسط HPKE در این سرور رمزگذاری می‌شوند. خواندن‌ها و تنظیمات معمول از TLS، کلید عبور شما و اثبات مالکیت استفاده می‌کنند. |
| `hpke.fingerprintsHeading` | Key fingerprints | اثر انگشت کلید |
| `hpke.fpHpke` | Server key (HPKE / X-Wing) | کلید سرور (HPKE / X-Wing) |
| `hpke.fpKid` | Key id | شناسه کلید |
| `hpke.fpManifest` | Manifest key (Ed25519) | کلید مانیفست (Ed25519) |
| `hpke.fpManifestPq` | Manifest key (ML-DSA-65, post-quantum) | کلید مانیفست (ML-DSA-65، پسا کوانتومی) |
| `hpke.fpSuite` | Cipher suite | مجموعه رمز |
| `hpke.copy` | Copy | کپی |
| `hpke.copied` | Copied | کپی شده |
| `hpke.attestationHeading` | Live server attestation | تأیید سرور زنده |
| `hpke.attestationOk` | Verified - the server is attesting a valid key signed by the manifest key your app trusts. | تأیید شده - سرور در حال تأیید یک کلید معتبر است که توسط کلید مانیفست مورد اعتماد برنامه شما امضا شده است. |
| `hpke.attestationEpoch` | Current key {kid}, expires {expiry}. | کلید فعلی {kid} , منقضی می‌شود {expiry} . |
| `hpke.attestationFail` | Could not verify the server's current key - a network problem, or a CDN tampering with the key endpoint. Verify out-of-band before continuing. | کلید فعلی سرور تأیید نشد - مشکل شبکه یا دستکاری CDN در نقطه پایانی کلید. قبل از ادامه، خارج از باند تأیید کنید. |
| `hpke.attestationUnreachable` | The live key check is temporarily unavailable. Your connection still uses the verified key built into the app. | بررسی کلید زنده موقتاً در دسترس نیست. اتصال شما هنوز از کلید تأیید شده‌ی داخلی برنامه استفاده می‌کند. |
| `hpke.attestationStale` | The server isn't publishing a current rotating key right now, so your connection is using the verified key built into the app. Nothing here suggests tampering. | ⚠️ **MISSING** |
| `hpke.attestationUnconfigured` | Live key checking isn't set up on this build. | بررسی کلید زنده در این نسخه راه‌اندازی نشده است. |
| `hpke.compareHeading` | How to verify | نحوه تأیید |
| `hpke.compareBody` | Compare the fingerprints above against the values published through a channel this server doesn't control. They must match. | اثر انگشت‌های بالا را با مقادیر منتشر شده از طریق کانالی که این سرور کنترل نمی‌کند مقایسه کنید. آنها باید مطابقت داشته باشند. |
| `hpke.channelRelease` | Signed release notes | یادداشت‌های انتشار امضا شده |
| `hpke.channelSource` | Source code (rebuild to compare) | کد منبع (برای مقایسه بازسازی کنید) |
| `hpke.channelOnion` | Tor mirror | آینه تور |
| `hpke.dnsHeading` | Verify via DNS | از طریق DNS تأیید کنید |
| `hpke.dnsBody` | Look the pin up yourself in a terminal, through your own DNS resolver - a path that doesn't run through this site or its CDN. The answer should contain the same fingerprints shown above. (If it returns nothing, the operator may not have published the record yet; use the signed release instead.) | خودتان در ترمینال، از طریق DNS resolver خودتان - مسیری که از این سایت یا CDN آن عبور نمی‌کند - پین را جستجو کنید. پاسخ باید حاوی همان اثر انگشت‌های نشان داده شده در بالا باشد. (اگر چیزی برنگرداند، ممکن است اپراتور هنوز رکورد را منتشر نکرده باشد؛ به جای آن از نسخه امضا شده استفاده کنید.) |
| `hpke.dnsCommand` | Run this in a terminal | این را در ترمینال اجرا کنید |
| `hpke.dnsExpected` | It should return | باید برگردد. |
| `hpke.dnsCaveat` | Independent only if your DNS isn't run by the same company as the CDN; a DNSSEC-validating resolver is best. For full assurance, confirm the same values in the signed release too. | فقط در صورتی مستقل عمل کنید که DNS شما توسط همان شرکت CDN اداره نشود؛ یک تحلیلگر اعتبارسنجی DNSSEC بهترین گزینه است. برای اطمینان کامل، مقادیر مشابه را در نسخه امضا شده نیز تأیید کنید. |
| `hpke.verifierExtension` | A verifier browser extension that re-checks this build on every visit is planned, but not available yet. | یک افزونه مرورگر تأییدکننده که این نسخه را در هر بازدید دوباره بررسی کند، برنامه‌ریزی شده است، اما هنوز در دسترس نیست. |
| `hpke.verifierExtensionInstall` | Install the verifier extension - it re-checks this build against the published one on every visit (the strongest protection against a tampered page). | افزونه‌ی تأییدکننده را نصب کنید - این افزونه در هر بازدید، این نسخه را با نسخه منتشر شده مقایسه می‌کند (قوی‌ترین محافظت در برابر صفحه‌ی دستکاری‌شده). |
| `hpke.caveat` | This in-page check is a convenience. A tampered page could lie about its own status, so the real proof comes from comparing these values somewhere outside this server, such as the DNS lookup above or a published release. | این بررسی درون صفحه‌ای یک مزیت است. یک صفحه دستکاری‌شده می‌تواند در مورد وضعیت خود دروغ بگوید، بنابراین اثبات واقعی از مقایسه این مقادیر در جایی خارج از این سرور، مانند جستجوی DNS در بالا یا یک نسخه منتشر شده، حاصل می‌شود. |
| `hpke.close` | Close | بستن |

## `deviceRevoke` — The disconnect-a-device confirmation dialog.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `deviceRevoke.title` | Revoke this device? | این دستگاه را باطل کنیم؟ |
| `deviceRevoke.body` | The device ending …{suffix} will be disconnected and its slot freed. It can reconnect later by re-importing your subscription URL. | دستگاهی که به ... {suffix} ختم می‌شود، قطع شده و اسلات آن آزاد می‌شود. می‌تواند بعداً با وارد کردن مجدد URL اشتراک شما دوباره متصل شود. |
| `deviceRevoke.confirm` | Revoke device | لغو دستگاه |
| `deviceRevoke.working` | Revoking… | لغو… |

## `status` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `status.title` | Network status | وضعیت شبکه |
| `status.updated` | Updated {time} | به‌روزرسانی‌شده {time} |
| `status.overallOk` | All locations are operating normally | همهٔ مکان‌ها عادی کار می‌کنند |
| `status.overallPartial` | Some locations are having issues | برخی مکان‌ها مشکل دارند |
| `status.overallMajor` | A major outage is in progress | یک قطعی بزرگ در جریان است |
| `status.configFetchDegraded` | Some apps can't update their settings right now. | برخی برنامه‌ها در حال حاضر نمی‌توانند تنظیمات خود را به‌روز کنند. |
| `status.configFetchOutage` | Apps can't update their settings right now. Your app keeps the settings it already has. | برنامه‌ها در حال حاضر نمی‌توانند تنظیمات خود را به‌روز کنند. برنامهٔ شما تنظیماتی را که دارد نگه می‌دارد. |
| `status.unreachable` | We can't reach the service right now. | در حال حاضر به سرویس دسترسی نداریم. |
| `status.staleData` | This page may be out of date. | ممکن است این صفحه به‌روز نباشد. |
| `status.locationsTitle` | Locations | مکان‌ها |
| `status.online` | Online | آنلاین |
| `status.offline` | Offline | آفلاین |
| `status.srOnline` | online | آنلاین |
| `status.srOffline` | offline | آفلاین |
| `status.loadQuiet` | Not busy | خلوت |
| `status.loadBusy` | Busy | شلوغ |
| `status.loadCrowded` | Crowded | بسیار شلوغ |
| `status.locConfigFetchDegraded` | Some updates fail | برخی به‌روزرسانی‌ها ناموفق است |
| `status.locConfigFetchOutage` | Updates fail | به‌روزرسانی‌ها ناموفق است |
| `status.matrixTitle` | Availability in censored regions | دسترسی‌پذیری در مناطق سانسورشده |
| `status.matrixBody` | How well each connection mode works from specific countries, based on reports we receive. "Partial" means some networks or times of day block it. | هر حالت اتصال از کشورهای مشخص چقدر خوب کار می‌کند، بر اساس گزارش‌هایی که دریافت می‌کنیم. «جزئی» یعنی برخی شبکه‌ها یا برخی ساعت‌های روز آن را مسدود می‌کنند. |
| `status.matrixAvailable` | Available | در دسترس |
| `status.matrixPartial` | Partial | جزئی |
| `status.matrixBlocked` | Blocked | مسدود |
| `status.matrixEmpty` | No country data published yet. | هنوز داده‌ای برای کشوری منتشر نشده است. |
| `status.incidentsTitle` | Incidents | حوادث |
| `status.incidentsNone` | No incidents in the last 30 days. | در 30 روز گذشته حادثه‌ای نبوده است. |
| `status.incidentsOngoing` | Ongoing | در جریان |
| `status.incidentsResolved` | Resolved {time} | حل‌شده {time} |
| `status.incidentsStarted` | Started {time} | شروع‌شده {time} |
| `status.incidentsGlobal` | All locations | همهٔ مکان‌ها |
| `status.incidentsPast` | Past incidents | حوادث گذشته |
| `status.report` | Report a problem | گزارش مشکل |

## `switchServer` — Miscellaneous strings. *(20 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `switchServer.action` | Switch server | ⚠️ **MISSING** |
| `switchServer.title` | Move to another server in the same location? | ⚠️ **MISSING** |
| `switchServer.body` | For when your current server is the problem - blocked, slow, or unreliable. We move your key to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | ⚠️ **MISSING** |
| `switchServer.bodyWithServer` | For when your current server is the problem - blocked, slow, or unreliable. We move your key off {server} to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | ⚠️ **MISSING** |
| `switchServer.reasonLegend` | What's wrong with your current server? | ⚠️ **MISSING** |
| `switchServer.reasonSlow` | It's slow | ⚠️ **MISSING** |
| `switchServer.reasonBlocked` | It's blocked where I am | ⚠️ **MISSING** |
| `switchServer.reasonDisconnects` | It keeps disconnecting | ⚠️ **MISSING** |
| `switchServer.reasonOther` | Something else | ⚠️ **MISSING** |
| `switchServer.point1` | Your apps pick up the new server on their next refresh | ⚠️ **MISSING** |
| `switchServer.point2` | Your account and the data you have left are unchanged | ⚠️ **MISSING** |
| `switchServer.point3` | If your key has to be recreated on another server, your devices reconnect and register again | ⚠️ **MISSING** |
| `switchServer.confirm` | Move my key | ⚠️ **MISSING** |
| `switchServer.working` | Moving… | ⚠️ **MISSING** |
| `switchServer.done` | Your key has moved to a different server. | ⚠️ **MISSING** |
| `switchServer.failed` | Could not move your key | ⚠️ **MISSING** |
| `switchServer.vsNewKey` | If the subscription URL itself stopped working everywhere, or you think someone else has it, use "Create a new key" instead - that replaces the URL. | ⚠️ **MISSING** |
| `switchServer.actionIn` | Switch server in {location} | ⚠️ **MISSING** |
| `switchServer.titleIn` | Move to another server in {location}? | ⚠️ **MISSING** |
| `switchServer.vsLocation` | Want to connect from a different city instead? Use "Switch location". | ⚠️ **MISSING** |

## `report` — Miscellaneous strings. *(20 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `report.action` | Report issue | ⚠️ **MISSING** |
| `report.title` | Report a connection problem | ⚠️ **MISSING** |
| `report.body` | Tell us what's going wrong. Nothing about your key or account changes. | ⚠️ **MISSING** |
| `report.reasonLegend` | What's the problem? | ⚠️ **MISSING** |
| `report.connectionLegend` | Which connection were you using? | ⚠️ **MISSING** |
| `report.connectionUnsure` | Not sure | ⚠️ **MISSING** |
| `report.connectionTwoEntriesHint` | Your app has two entries for each address. If the one marked Encrypted does not connect, try the other one before you report. | ⚠️ **MISSING** |
| `report.reasonCantConnect` | I can't connect at all | ⚠️ **MISSING** |
| `report.reasonSlow` | It connects, but it's very slow | ⚠️ **MISSING** |
| `report.reasonDisconnects` | It keeps disconnecting | ⚠️ **MISSING** |
| `report.reasonBlockedSite` | A site or app won't load through the VPN | ⚠️ **MISSING** |
| `report.reasonAppProblem` | The VPN app itself is giving me trouble | ⚠️ **MISSING** |
| `report.reasonOther` | Something else | ⚠️ **MISSING** |
| `report.tellUsMore` | Need to tell us more? Email us: | ⚠️ **MISSING** |
| `report.nothingChanges` | Reporting changes nothing on your account. If you need a fix right now, try "Switch server" or "Create a new key". | ⚠️ **MISSING** |
| `report.confirm` | Send report | ⚠️ **MISSING** |
| `report.working` | Sending… | ⚠️ **MISSING** |
| `report.done` | Report sent | ⚠️ **MISSING** |
| `report.doneBody` | Thank you. Reports like this show us where things are breaking. If you need a fix right now, try "Switch server". | ⚠️ **MISSING** |
| `report.failed` | Could not send the report | ⚠️ **MISSING** |

## `telemetry` — Miscellaneous strings. *(7 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `telemetry.sendLabel` | Include connection details | ⚠️ **MISSING** |
| `telemetry.sendExplainer` | This helps us see patterns, like one network or region blocking us. Only the values shown below are sent. They are not tied to your account, and your IP address is never included. | ⚠️ **MISSING** |
| `telemetry.countryLabel` | Country | ⚠️ **MISSING** |
| `telemetry.cityLabel` | City | ⚠️ **MISSING** |
| `telemetry.asnLabel` | Network (ASN) | ⚠️ **MISSING** |
| `telemetry.notSet` | Not set | ⚠️ **MISSING** |
| `telemetry.editHint` | Check these before sending. If you are connected to FreeSocks right now, they may show our server's network instead of yours. Fix anything that looks wrong, or clear it. | ⚠️ **MISSING** |

## `direct` — Miscellaneous strings. *(33 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `direct.coinLabel` | Coin and network | ⚠️ **MISSING** |
| `direct.coinHint` | Pick the network your wallet or exchange will send on. You pay on this page; you are not sent anywhere else. | ⚠️ **MISSING** |
| `direct.title` | Send your payment | ⚠️ **MISSING** |
| `direct.waiting` | Waiting for your payment. This page updates by itself. | ⚠️ **MISSING** |
| `direct.timeLeft` | Time left | ⚠️ **MISSING** |
| `direct.methodLabel` | Payment method | ⚠️ **MISSING** |
| `direct.sendExactly` | Send exactly {amount} {unit} on {network}. | ⚠️ **MISSING** |
| `direct.networkWarning` | Send only on {network}. Money sent on any other network is lost. | ⚠️ **MISSING** |
| `direct.lightningOnly` | Pay this invoice from a Lightning wallet. | ⚠️ **MISSING** |
| `direct.amountLabel` | Amount ({unit}) | ⚠️ **MISSING** |
| `direct.addressLabel` | {network} address | ⚠️ **MISSING** |
| `direct.invoiceLabel` | Lightning invoice | ⚠️ **MISSING** |
| `direct.memoLabel` | Memo / tag | ⚠️ **MISSING** |
| `direct.memoWarning` | Include this memo (also called tag or destination tag). Without it the payment cannot be matched to you. | ⚠️ **MISSING** |
| `direct.copyLabel` | Copy {what} | ⚠️ **MISSING** |
| `direct.qrAddressOnly` | QR has the address only. Enter the amount yourself. | ⚠️ **MISSING** |
| `direct.qrWithAmount` | QR includes the amount. | ⚠️ **MISSING** |
| `direct.seenBody` | We have seen your payment. It activates automatically once it confirms. | ⚠️ **MISSING** |
| `direct.showDetails` | Show payment details | ⚠️ **MISSING** |
| `direct.expiredTitle` | This payment address has expired | ⚠️ **MISSING** |
| `direct.expiredBody` | Don't send anything to it. Start again to get a fresh address and amount. | ⚠️ **MISSING** |
| `direct.startAgain` | Start again | ⚠️ **MISSING** |
| `direct.hostedFallback` | Prefer the payment provider's own page? | ⚠️ **MISSING** |
| `direct.hostedFallbackLink` | Open it instead | ⚠️ **MISSING** |
| `direct.lightning` | Lightning | ⚠️ **MISSING** |
| `direct.bitcoinOnchain` | Bitcoin (on-chain) | ⚠️ **MISSING** |
| `direct.allCoins` | All coins | ⚠️ **MISSING** |
| `direct.needsMemo` | needs memo | ⚠️ **MISSING** |
| `direct.coinsLoading` | Loading coins… | ⚠️ **MISSING** |
| `direct.searchLabel` | Search coins | ⚠️ **MISSING** |
| `direct.searchPlaceholder` | Search {count} coins by name or network | ⚠️ **MISSING** |
| `direct.noMatch` | No coin matches. Try the coin's name, like USDT, or its network, like Tron. | ⚠️ **MISSING** |
| `direct.pickedCoin` | Selected: {coin} on {network} | ⚠️ **MISSING** |

## `bot` — Miscellaneous strings. *(51 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `bot.closed` | The FreeSocks gift shop is closed right now. You can still get FreeSocks on our website: {site} | ⚠️ **MISSING** |
| `bot.welcome` | Buy FreeSocks membership gift codes here.<br><br>Each code adds membership to any FreeSocks account. Redeem it in the app under Account, then Redeem a code. This bot never asks for your account number.<br><br>The official FreeSocks bot is the one linked from {site} | ⚠️ **MISSING** |
| `bot.buttonBuy` | Buy gift codes | ⚠️ **MISSING** |
| `bot.buttonPrivacy` | What this bot stores | ⚠️ **MISSING** |
| `bot.buttonLanguage` | Language | ⚠️ **MISSING** |
| `bot.buttonBack` | Back | ⚠️ **MISSING** |
| `bot.chooseLanguage` | Choose a language. | ⚠️ **MISSING** |
| `bot.chooseDuration` | How long should each code last? | ⚠️ **MISSING** |
| `bot.chooseQuantity` | How many codes? | ⚠️ **MISSING** |
| `bot.durationOne` | 1 month | ⚠️ **MISSING** |
| `bot.durationMany` | {months} months | ⚠️ **MISSING** |
| `bot.starsAmount` | {stars} Stars | ⚠️ **MISSING** |
| `bot.orderSummary` | {quantity} x {duration} gift codes | ⚠️ **MISSING** |
| `bot.failed` | This payment did not go through. Start a new one with /buy. | ⚠️ **MISSING** |
| `bot.orderNotFound` | That order was not found. Start a new one with /buy. | ⚠️ **MISSING** |
| `bot.codesTitle` | Your FreeSocks gift codes: | ⚠️ **MISSING** |
| `bot.codesHelp` | Each code gives {duration} of FreeSocks membership. Redeem it in the app: Account, then Redeem a code. A code works once, and anyone who has it can use it, so share them carefully.<br><br>Save them now, then tap the button below to delete this message from the chat. | ⚠️ **MISSING** |
| `bot.buttonSaved` | Saved, delete this message | ⚠️ **MISSING** |
| `bot.buttonRedeem` | Redeem on the website | ⚠️ **MISSING** |
| `bot.codesGone` | These codes were already shown. If you lost them, contact support and quote order {ref}. | ⚠️ **MISSING** |
| `bot.deleted` | Deleted. Thank you for supporting FreeSocks. | ⚠️ **MISSING** |
| `bot.orderRef` | Order {ref} | ⚠️ **MISSING** |
| `bot.starsTitle` | FreeSocks gift codes | ⚠️ **MISSING** |
| `bot.starsDescription` | {quantity} x {duration} of FreeSocks membership, as gift codes. | ⚠️ **MISSING** |
| `bot.starsLabel` | Gift codes | ⚠️ **MISSING** |
| `bot.starsRefused` | This order can no longer be paid. Start a new one with /buy. | ⚠️ **MISSING** |
| `bot.privacy` | What this bot stores: for each message Telegram tells it your chat, your Telegram name and your app language. It keeps none of that. It stores only the order (length, number of codes, price and status) under a random reference. The codes are not linked to you or to any FreeSocks account.<br><br>Telegram keeps this chat on its own servers, so delete the codes message once you have saved the codes. Payments are made in Telegram Stars, through Telegram. | ⚠️ **MISSING** |
| `bot.help` | /buy: buy gift codes<br>/terms: terms of sale<br>/paysupport: help with a payment<br>/language: change the language<br>/privacy: what this bot stores<br><br>Redeem codes in the app or on the website: Account, then Redeem a code. | ⚠️ **MISSING** |
| `bot.rateLimited` | Too many requests. Wait a minute and try again. | ⚠️ **MISSING** |
| `bot.error` | Something went wrong. Try again in a moment. | ⚠️ **MISSING** |
| `bot.unknown` | Use the buttons, or send /buy to start. | ⚠️ **MISSING** |
| `bot.unavailable` | This is not for sale right now. Start again with /buy. | ⚠️ **MISSING** |
| `bot.commandBuy` | Buy gift codes | ⚠️ **MISSING** |
| `bot.commandLanguage` | Change the language | ⚠️ **MISSING** |
| `bot.commandPrivacy` | What this bot stores | ⚠️ **MISSING** |
| `bot.commandHelp` | Help | ⚠️ **MISSING** |
| `bot.buttonAccept` | I accept, pay {amount} | ⚠️ **MISSING** |
| `bot.buttonTerms` | Terms | ⚠️ **MISSING** |
| `bot.termsAsk` | Before you pay, read the terms of sale below. The button accepts them and opens a Telegram Stars invoice. | ⚠️ **MISSING** |
| `bot.terms` | Terms of sale<br><br>1. You are buying gift codes. Each code adds the stated length of FreeSocks membership to the account it is redeemed on.<br>2. Anyone who has a code can redeem it, once. Keep codes private until you use or give them.<br>3. Codes are shown in this chat as soon as the payment is confirmed. If we cannot deliver them, a Stars payment is refunded in full.<br>4. Codes that were delivered cannot be refunded or exchanged. For a payment problem, use /paysupport.<br>5. FreeSocks is provided as it is. Your network may limit how well it works. | ⚠️ **MISSING** |
| `bot.termsMore` | Full terms: {url} | ⚠️ **MISSING** |
| `bot.paySupport` | Payment problem? Write to {email} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | ⚠️ **MISSING** |
| `bot.paySupportSite` | Payment problem? Contact us through {site} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | ⚠️ **MISSING** |
| `bot.starsNotFulfilled` | We could not fulfil this order, so your Stars were refunded in full. | ⚠️ **MISSING** |
| `bot.starsRefundFailed` | We could not fulfil this order and will return your Stars. Use /paysupport and quote order {ref}. | ⚠️ **MISSING** |
| `bot.commandTerms` | Terms of sale | ⚠️ **MISSING** |
| `bot.commandPaySupport` | Help with a payment | ⚠️ **MISSING** |
| `bot.orderPrice` | Price: {amount} | ⚠️ **MISSING** |
| `bot.priceChanged` | The price changed. Here is the current price; nothing was charged. | ⚠️ **MISSING** |
| `bot.deleteFailed` | Telegram could not delete the message just now. Tap the button again in a moment. | ⚠️ **MISSING** |
| `bot.deleteYourself` | Telegram no longer lets the bot delete that message. Please delete it yourself. | ⚠️ **MISSING** |

## `telegramShop` — Miscellaneous strings. *(13 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `telegramShop.title` | Buy gift codes on Telegram | ⚠️ **MISSING** |
| `telegramShop.body` | Our Telegram bot sells FreeSocks membership gift codes, paid in Telegram Stars. Each code adds membership to any FreeSocks account, so you can keep it or give it away. | ⚠️ **MISSING** |
| `telegramShop.officialLabel` | Our only official bot | ⚠️ **MISSING** |
| `telegramShop.officialNote` | It is linked only from this site, and it never asks for your account number. Ignore any other bot that uses our name. | ⚠️ **MISSING** |
| `telegramShop.copyHandle` | Copy the bot's username | ⚠️ **MISSING** |
| `telegramShop.openApp` | Open in Telegram | ⚠️ **MISSING** |
| `telegramShop.openWeb` | Open t.me link | ⚠️ **MISSING** |
| `telegramShop.stepsTitle` | How it works | ⚠️ **MISSING** |
| `telegramShop.step1` | Open the bot and choose a length and how many codes you want. | ⚠️ **MISSING** |
| `telegramShop.step2` | Accept the terms and pay with Telegram Stars. Your codes appear in the chat. | ⚠️ **MISSING** |
| `telegramShop.step3` | Redeem a code in FreeSocks: Account, then Redeem a code. | ⚠️ **MISSING** |
| `telegramShop.privacy` | Telegram sees that you paid. The bot keeps no chat, and the codes are not linked to you or to your Telegram account. | ⚠️ **MISSING** |
| `telegramShop.compact` | You can also buy gift codes for Telegram Stars in our official bot. | ⚠️ **MISSING** |

## `switchLocation` — Miscellaneous strings. *(19 missing)*

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `switchLocation.action` | Switch location | ⚠️ **MISSING** |
| `switchLocation.title` | Switch location | ⚠️ **MISSING** |
| `switchLocation.body` | Pick where your key connects from. Your subscription URL stays the same, so there is nothing to re-import: your apps pick up the new location on their next refresh. | ⚠️ **MISSING** |
| `switchLocation.legend` | Move my key to | ⚠️ **MISSING** |
| `switchLocation.current` | You are here | ⚠️ **MISSING** |
| `switchLocation.point1` | Your account and the data you have left are unchanged | ⚠️ **MISSING** |
| `switchLocation.point2` | Your devices reconnect and register again | ⚠️ **MISSING** |
| `switchLocation.confirm` | Move my key | ⚠️ **MISSING** |
| `switchLocation.working` | Moving… | ⚠️ **MISSING** |
| `switchLocation.done` | Your key has moved to {location}. | ⚠️ **MISSING** |
| `switchLocation.failed` | Could not move your key | ⚠️ **MISSING** |
| `switchLocation.noOther` | There is no other location to move to right now. | ⚠️ **MISSING** |
| `switchLocation.memberTitle` | Choosing your location is part of membership | ⚠️ **MISSING** |
| `switchLocation.memberBody` | Members can move their key to any of our locations, whenever they like. | ⚠️ **MISSING** |
| `switchLocation.memberBodyFrom` | Your free key stays in {location}. Members can move their key to any of our locations, whenever they like. | ⚠️ **MISSING** |
| `switchLocation.memberLocations` | Members can also use: {list} | ⚠️ **MISSING** |
| `switchLocation.memberCta` | See membership | ⚠️ **MISSING** |
| `switchLocation.serverAlt` | Is your server blocked or slow? Switching to another server in the same location is free. | ⚠️ **MISSING** |
| `switchLocation.serverAltCta` | Switch server instead | ⚠️ **MISSING** |
