# FreeSocks translation review — Persian (فارسی)

Generated from `messages/en.json` (source of truth) vs `messages/fa.json`.
All 1120 strings are translated. Corrections from people who speak the language are welcome.

## How to review

- Fix anything that reads unnatural or wrong.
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


## `faq` — The landing-page FAQ (questions + answers).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `faq.title` | Frequently asked questions | سوالات متداول |
| `faq.tabGeneral` | General | عمومی |
| `faq.tabThreat` | What we protect you from | از چه چیزی از شما محافظت می‌کنیم |
| `faq.contactPrefix` | For anything else, email | برای هر مورد دیگر، ایمیل بزنید به |
| `faq.contactSuffix` | and include your Support ID. | و شناسهٔ پشتیبانی خود را ذکر کنید. |
| `faq.q1.question` | What is FreeSocks? | FreeSocks چیست؟ |
| `faq.q1.answer` | A free VPN service that helps people in heavily-censored regions reach the open internet. It's operated by Unredacted, a US 501(c)(3) nonprofit. | یک سرویس VPN رایگان که به مردم در مناطق به‌شدت سانسورشده کمک می‌کند به اینترنت آزاد دسترسی پیدا کنند. این سرویس را Unredacted، یک سازمان غیرانتفاعی 501(c)(3) آمریکایی، اداره می‌کند. |
| `faq.q2.question` | Is it really free? | آیا واقعاً رایگان است؟ |
| `faq.q2.answer` | Yes. A free account gives you a working VPN. A paid FreeSocks membership lifts the limits and helps fund free access for others. | بله. یک حساب رایگان به شما یک VPN فعال می‌دهد. عضویت پولی FreeSocks محدودیت‌ها را برمی‌دارد و به تأمین هزینهٔ دسترسی رایگان برای دیگران کمک می‌کند. |
| `faq.q3.question` | Do I need to give an email or password? | آیا باید ایمیل یا رمز عبور بدهم؟ |
| `faq.q3.answer` | No. You pass a one-time human check and we generate a 32-digit account number - that's your only credential. We never ask for an email, phone number, or name. | نه. یک بررسی انسانی یک‌باره را می‌گذرانید و ما یک شمارهٔ حساب ۳۲ رقمی می‌سازیم. این تنها چیزی است که با آن وارد می‌شوید. ما هرگز ایمیل، شماره تلفن یا نام نمی‌خواهیم. |
| `faq.q4.question` | What if I lose my account number? | اگر شمارهٔ حسابم را گم کنم چه می‌شود؟ |
| `faq.q4.answer` | It's the only way back into your account and we can't recover it (we store only a hashed version), so save it in a password manager when you create it. If you lose it, just create a new free account. | این تنها راه برگشتن به حساب شماست و ما نمی‌توانیم آن را بازیابی کنیم (فقط یک نسخهٔ هش‌شده از آن را ذخیره می‌کنیم)، پس وقتی آن را می‌سازید در یک مدیر رمز عبور ذخیره‌اش کنید. اگر آن را گم کردید، کافی است یک حساب رایگان جدید بسازید. |
| `faq.q5.question` | How do I connect? | چگونه وصل شوم؟ |
| `faq.q5.answer` | Get your key, install the app we suggest for your device, and add your key to it. Your account page shows the app and each step for Android, iPhone, Windows, macOS and Linux. | کلیدتان را بگیرید، برنامه‌ای را که برای دستگاهتان پیشنهاد می‌کنیم نصب کنید و کلید را به آن اضافه کنید. صفحهٔ حساب شما برنامه و همهٔ مراحل را برای اندروید، آیفون، ویندوز، مک و لینوکس نشان می‌دهد. |
| `faq.q6.question` | What do you log about me? | چه چیزی دربارهٔ من ثبت می‌کنید؟ |
| `faq.q6.answer` | As little as possible: only a hashed version of your account number - never your email, name, or IP address - and no logs of the sites you visit or the traffic you send. | تا حد امکان کم: فقط یک نسخهٔ هش‌شده از شمارهٔ حساب شما، و هرگز ایمیل، نام یا آدرس IP شما. هیچ گزارشی هم از سایت‌هایی که می‌بینید یا ترافیکی که می‌فرستید نگه نمی‌داریم. |
| `faq.q7.question` | The link is blocked where I am. What can I do? | لینک در محل من مسدود است. چه کار کنم؟ |
| `faq.q7.answer` | On your account page, open "Trouble connecting?". It can move your key to another server, switch you to another way to connect, or give you a mirror link served from a different host that may not be blocked. | در صفحهٔ حساب خود، «مشکل در اتصال دارید؟» را باز کنید. از آنجا می‌توانید کلیدتان را به سرور دیگری منتقل کنید، روش اتصال را عوض کنید، یا یک لینک آینه بگیرید که از میزبان دیگری ارائه می‌شود و ممکن است مسدود نباشد. |
| `faq.q8.question` | Can I buy a membership for someone else? | آیا می‌توانم برای شخص دیگری عضویت خریداری کنم؟ |
| `faq.q8.answer` | Yes - on your account page use "Buy codes to share" to purchase membership codes you can give to friends or family. Each one works on any account and doesn't affect yours. | بله. در صفحهٔ حساب خود از «خرید کد برای اشتراک‌گذاری» استفاده کنید تا کدهای عضویتی بخرید که می‌توانید به دوستان یا خانواده بدهید. هر کد روی هر حسابی کار می‌کند و روی حساب شما اثری ندارد. |
| `faq.q9.question` | Can I pay anonymously? | آیا می‌توانم به صورت ناشناس پرداخت کنم؟ |
| `faq.q9.answer` | Yes. You can pay with cryptocurrency - Bitcoin, or Monero and Zcash for the most privacy - with no account, email, or card. Your membership activates automatically once the payment confirms. | بله. می‌توانید بدون حساب، ایمیل یا کارت با ارز دیجیتال پرداخت کنید: بیت‌کوین، یا برای بیشترین حریم خصوصی، مونرو و زی‌کش. عضویت شما پس از تأیید پرداخت به‌طور خودکار فعال می‌شود. |
| `faq.q10.question` | Do you own your servers, or rent them? | سرورهایتان متعلق به خودتان است یا اجاره‌ای هستند؟ |
| `faq.q10.answer` | We own our hardware and run it ourselves. Plenty of VPN companies rent theirs from datacenters or cloud hosts, which puts the machine your traffic passes through in someone else's hands - they can be pressured to hand it over, or just quietly copy what is on it. That is a line we are not willing to cross, so we buy and run our own equipment instead. It costs more and we grow slower because of it, but it is the only way the privacy promises on this page actually mean anything. | ما سخت‌افزار خودمان را داریم و خودمان آن را اداره می‌کنیم. بسیاری از شرکت‌های VPN سرورهایشان را از دیتاسنترها یا میزبان‌های ابری اجاره می‌کنند، و این یعنی ماشینی که ترافیک شما از آن عبور می‌کند در دست دیگری است: می‌توان به آن‌ها فشار آورد تا آن را تحویل دهند، یا ممکن است بی‌سروصدا آنچه روی آن است را کپی کنند. این خطی است که ما حاضر نیستیم از آن عبور کنیم، به همین دلیل تجهیزات خودمان را می‌خریم و خودمان اداره می‌کنیم. این کار هزینهٔ بیشتری دارد و به خاطرش کندتر رشد می‌کنیم، اما تنها راهی است که وعده‌های حریم خصوصی این صفحه واقعاً معنا پیدا کنند. |
| `faq.q11.question` | My app says "encryption: none". Is my connection encrypted? | برنامهٔ من می‌نویسد «encryption: none». آیا اتصال من رمزگذاری شده است؟ |
| `faq.q11.answer` | Yes. Your app always encrypts the connection with TLS 1.3. The "encryption" field is for an optional extra layer inside that connection, and "none" only means that extra layer is off. On REALITY and Hysteria connections the TLS runs from your app to our server, so the extra layer is not needed. On connections that pass through a CDN, the TLS ends at the CDN: apps that support the extra layer get an entry with it on (a long value starting with "mlkem768x25519plus"), so the CDN cannot read what is inside, while an entry that shows "none" there is readable by the CDN. Many current apps also use a post-quantum key exchange, which protects recorded traffic from future quantum computers. | بله. برنامهٔ شما همیشه اتصال را با TLS 1.3 رمزگذاری می‌کند. گزینهٔ «encryption» مربوط به یک لایهٔ اضافی و اختیاری درون همین اتصال است و «none» فقط یعنی آن لایهٔ اضافی خاموش است. در اتصال‌های REALITY و Hysteria، رمزگذاری TLS از برنامهٔ شما تا سرور ما ادامه دارد، پس به لایهٔ اضافی نیازی نیست. در اتصال‌هایی که از یک CDN می‌گذرند، TLS در CDN تمام می‌شود: برنامه‌هایی که از لایهٔ اضافی پشتیبانی می‌کنند موردی می‌گیرند که این لایه در آن روشن است (مقداری طولانی که با «mlkem768x25519plus» شروع می‌شود) و CDN نمی‌تواند محتوای آن را بخواند، اما موردی که آنجا «none» نشان می‌دهد برای CDN خواندنی است. بسیاری از برنامه‌های امروزی از تبادل کلید پساکوانتومی هم استفاده می‌کنند که ترافیک ضبط‌شده را در برابر کامپیوترهای کوانتومی آینده محافظت می‌کند. |

## `threat` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `threat.subtitle` | An honest look at what this service can and cannot do. Security tools that overpromise get people hurt, so here is exactly where the lines are. | نگاهی صادقانه به آنچه این سرویس می‌تواند و نمی‌تواند انجام دهد. ابزارهای امنیتی که بیش از حد وعده می‌دهند باعث آسیب دیدن مردم می‌شوند، پس اینجا دقیقاً می‌گوییم مرزها کجاست. |
| `threat.q1.question` | What does FreeSocks protect me from? | FreeSocks از من در برابر چه چیزی محافظت می‌کند؟ |
| `threat.q1.answer` | FreeSocks tunnels your traffic through an encrypted VPN connection, so your ISP, mobile carrier, school, or workplace network cannot see which sites you visit or block them. It is built for getting past censorship and for keeping the network you are on from watching what you do. | سرویس FreeSocks ترافیک شما را از یک اتصال رمزگذاری‌شدهٔ VPN عبور می‌دهد، پس ارائه‌دهندهٔ اینترنت، اپراتور موبایل، مدرسه یا شبکهٔ محل کار شما نمی‌تواند ببیند به چه سایت‌هایی سر می‌زنید یا آن‌ها را مسدود کند. این سرویس برای عبور از سانسور ساخته شده و برای اینکه شبکه‌ای که به آن وصل هستید نتواند کارتان را زیر نظر بگیرد. |
| `threat.q2.question` | What does FreeSocks NOT protect me from? | FreeSocks از من در برابر چه چیزهایی محافظت نمی‌کند؟ |
| `threat.q2.answer` | It does not make you anonymous to sites you sign in to: if you log in to an account, that site knows who you are. It cannot protect a device that is already compromised (spyware, a managed work profile, someone with physical access). And a powerful adversary that can watch traffic at many points on the internet may still correlate patterns. If your safety depends on strong anonymity, use Tor and follow specialist guidance for your situation. | شما را برای سایت‌هایی که در آن‌ها وارد حساب می‌شوید ناشناس نمی‌کند: اگر وارد یک حساب شوید، آن سایت می‌داند شما کی هستید. نمی‌تواند از دستگاهی که از قبل آلوده یا در دسترس دیگران است محافظت کند (جاسوس‌افزار، پروفایل کاری مدیریت‌شده، یا کسی که دسترسی فیزیکی دارد). و یک دشمن قدرتمند که بتواند ترافیک را در نقاط زیادی از اینترنت زیر نظر بگیرد، شاید هنوز بتواند الگوها را به هم ربط بدهد. اگر امنیت شما به ناشناسی قوی بستگی دارد، از تور استفاده کنید و راهنمایی‌های تخصصی مناسب وضعیت خود را دنبال کنید. |
| `threat.q3.question` | Can FreeSocks see my traffic? | آیا FreeSocks می‌تواند ترافیک من را ببیند؟ |
| `threat.q3.answer` | Your traffic exits through our servers, so treat us like any exit: sites you use over HTTPS (almost all of the modern web) stay encrypted end to end and we cannot read their contents. We configure our servers to keep no connection logs, no visited-site logs, and no source IPs, and the control plane never stores your IP address at all. | ترافیک شما از سرورهای ما خارج می‌شود، پس ما را مثل هر نقطهٔ خروجی دیگری در نظر بگیرید: سایت‌هایی که با HTTPS استفاده می‌کنید (تقریباً همهٔ وب امروزی) از ابتدا تا انتها رمزگذاری می‌مانند و ما نمی‌توانیم محتوایشان را بخوانیم. ما سرورهایمان را طوری پیکربندی می‌کنیم که هیچ گزارش اتصال، هیچ گزارش سایت‌های بازدیدشده و هیچ IP مبدأیی نگه ندارند، و بخش مدیریت سرویس اصلاً آدرس IP شما را ذخیره نمی‌کند. |
| `threat.q4.question` | What happens if a FreeSocks server is seized or compromised? | اگر یک سرور FreeSocks توقیف یا هک شود چه اتفاقی می‌افتد؟ |
| `threat.q4.answer` | There is nothing identifying on it. Servers hold no names, emails, IPs, or traffic history, because we never collect those in the first place. Access keys can be revoked and reissued quickly, and we can rotate infrastructure without losing accounts. | هیچ چیز شناسایی‌کننده‌ای روی آن نیست. سرورها نه نام، نه ایمیل، نه IP و نه تاریخچهٔ ترافیکی نگه می‌دارند، چون ما از همان اول این‌ها را جمع نمی‌کنیم. کلیدهای دسترسی را می‌توان سریع باطل و دوباره صادر کرد، و می‌توانیم زیرساخت را بدون از دست دادن حساب‌ها جابه‌جا کنیم. |
| `threat.q5.question` | Can my government or ISP tell that I am using FreeSocks? | آیا دولت یا ارائه‌دهندهٔ اینترنت من می‌تواند بفهمد از FreeSocks استفاده می‌کنم؟ |
| `threat.q5.answer` | Sometimes censors can detect that circumvention traffic is in use even when they cannot read it. Our transports are designed to look like ordinary encrypted web traffic, and Internet Freedom Mode routes through infrastructure that is expensive to block. Still, whether use is detectable, and what the consequences are, varies by country. Weigh your local risk. | گاهی سانسورکنندگان می‌توانند تشخیص دهند که ترافیک عبور از سانسور در جریان است، حتی وقتی نمی‌توانند آن را بخوانند. روش‌های اتصال ما طوری طراحی شده‌اند که شبیه ترافیک عادی رمزگذاری‌شدهٔ وب به نظر برسند، و حالت آزادی از زیرساختی عبور می‌کند که مسدود کردنش گران است. با این حال، اینکه استفاده قابل تشخیص باشد یا نه، و عواقبش چیست، از کشوری به کشور دیگر فرق می‌کند. خطر محلی خود را بسنجید. |
| `threat.q6.question` | Why should I believe any of this? | چرا باید این حرف‌ها را باور کنم؟ |
| `threat.q6.answer` | The control plane is open source, so anyone can read exactly what it stores and check that there is no place a name, email, or IP address could even go. Claims that depend on server configuration (like disabled logging) are documented and enforced by the same code. You still have to trust the operator for the parts you cannot see, as with every VPN; our approach is to minimize what there is to trust. | کد مدیریت سرویس متن‌باز است، پس هر کسی می‌تواند دقیقاً ببیند چه چیزی ذخیره می‌شود و بررسی کند که اصلاً جایی برای نام، ایمیل یا آدرس IP وجود ندارد. ادعاهایی که به پیکربندی سرور بستگی دارند (مثل غیرفعال بودن ثبت گزارش) مستند هستند و توسط همان کد اعمال می‌شوند. برای بخش‌هایی که نمی‌توانید ببینید، باز هم باید به اپراتور اعتماد کنید، مثل هر VPN دیگری؛ رویکرد ما این است که آنچه باید به آن اعتماد کنید را به حداقل برسانیم. |
| `threat.q7.question` | Do payments link my identity to my browsing? | آیا پرداخت‌ها هویت من را به فعالیت اینترنتی‌ام ربط می‌دهند؟ |
| `threat.q7.answer` | Membership is optional, and payment is handled by outside processors: we never store the payer's name, email, or address, and an order is tied to your account only through an opaque reference. Cryptocurrency options (including Monero) exist for people who do not want a card trail at all. | عضویت اختیاری است و پرداخت را شرکت‌های پرداخت بیرونی انجام می‌دهند: ما هرگز نام، ایمیل یا آدرس پرداخت‌کننده را ذخیره نمی‌کنیم، و یک سفارش فقط با یک شناسهٔ بی‌معنا به حساب شما وصل می‌شود. گزینه‌های ارز دیجیتال (از جمله مونرو) برای کسانی هست که اصلاً نمی‌خواهند ردی از کارت باقی بماند. |

## `common` — Shared buttons/labels (copy, download, close, working…) used across every page.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `common.copy` | Copy | کپی |
| `common.copied` | Copied to clipboard | در کلیپ‌بورد کپی شد |
| `common.copyFailed` | Copy failed - select the text and copy it manually | کپی نشد. متن را انتخاب و دستی کپی کنید |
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
| `nav.home` | FreeSocks home | صفحهٔ اصلی FreeSocks |
| `nav.darkTheme` | Switch to dark theme | تغییر به پوستهٔ تیره |
| `nav.lightTheme` | Switch to light theme | تغییر به پوستهٔ روشن |

## `captcha` — The proof-of-work human check widget states.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `captcha.initial` | I'm human | من انسان هستم |
| `captcha.verifying` | Verifying… | در حال بررسی… |
| `captcha.solved` | Verified | تأیید شد |
| `captcha.error` | Check failed - retry | بررسی ناموفق بود، دوباره تلاش کنید |
| `captcha.failedTitle` | Couldn't complete the human check. | بررسی انسانی کامل نشد. |
| `captcha.failedBody` | The check runs on your device and didn't finish. This is usually a network problem, not something you did wrong. | این بررسی روی دستگاه شما اجرا می‌شود و کامل نشد. معمولاً این یک مشکل شبکه است، نه اشتباه شما. |
| `captcha.failedTip1` | Wait a moment, then try again | کمی صبر کنید و دوباره تلاش کنید |
| `captcha.failedTip2` | Try a different network - or a VPN if sites are blocked where you are | شبکهٔ دیگری را امتحان کنید، یا اگر سایت‌ها در محل شما مسدودند از یک VPN استفاده کنید |
| `captcha.failedTip3` | Still stuck? Try a private/incognito window or turn off browser extensions | هنوز مشکل دارید؟ یک پنجرهٔ ناشناس باز کنید یا افزونه‌های مرورگر را غیرفعال کنید |

## `reveal` — The save-your-account-number modal (the 32-digit sign-in number is shown ONCE; users must download it and paste it back to verify). The single most safety-critical copy in the product.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `reveal.title` | Save your account number | شمارهٔ حساب خود را ذخیره کنید |
| `reveal.subtitle` | You need this number to sign in again. There is no email or password, and we can't get it back for you. | برای ورود دوباره به این شماره نیاز دارید. ایمیل یا رمز عبوری در کار نیست و ما نمی‌توانیم شماره را برایتان برگردانیم. |
| `reveal.cannotRecover` | We cannot recover it for you - not even support can. | ما نمی‌توانیم آن را برایتان بازیابی کنیم. حتی پشتیبانی هم نمی‌تواند. |
| `reveal.saveHint` | Keep it in your notes, a password manager, or on paper somewhere private. | آن را در یادداشت‌هایتان، در یک مدیر رمز عبور یا روی کاغذ در جایی خصوصی نگه دارید. |
| `reveal.continue` | Continue | ادامه |
| `reveal.savedConfirmed` | Account number saved and verified | شمارهٔ حساب ذخیره و تأیید شد |
| `reveal.downloadFilename` | freesocks-account-number.txt | freesocks-account-number.txt |
| `reveal.leaveWarning` | Your account number is still on screen. If you leave now without saving it, you will not be able to sign in again. | شمارهٔ حساب شما هنوز روی صفحه است. اگر اکنون بدون ذخیره‌کردن خارج شوید، دیگر نمی‌توانید وارد شوید. |
| `reveal.saveFile` | Save as a file | ذخیره به‌صورت فایل |
| `reveal.copiedHint` | Copied. Paste it into your notes or a password manager now, before you copy anything else. | کپی شد. همین حالا، پیش از آنکه چیز دیگری کپی کنید، آن را در یادداشت‌ها یا مدیر رمز عبورتان جای‌گذاری کنید. |
| `reveal.savedCheckbox` | I saved my number where I can find it again | شماره‌ام را جایی ذخیره کردم که دوباره پیدایش می‌کنم |
| `reveal.notSavedHere` | You haven't saved or copied it here. If you wrote down all 32 digits, press Continue again. | شماره را اینجا ذخیره یا کپی نکرده‌اید. اگر هر ۳۲ رقم را یادداشت کرده‌اید، دوباره «ادامه» را بزنید. |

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
| `login.subtitle` | Enter the 32-digit account number you saved. It's the only way to sign in - there's no email or password to recover. | شمارهٔ حساب ۳۲ رقمی‌ای را که ذخیره کرده‌اید وارد کنید. این تنها راه ورود است و ایمیل یا رمز عبوری برای بازیابی وجود ندارد. |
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
| `login.sessionExpired` | Please sign in again - your session may have ended. | لطفاً دوباره وارد شوید. ممکن است نشست شما پایان یافته باشد. |
| `login.popBroken` | Your browser can't secure this session because Web Workers are blocked or unavailable. Enable them (check your browser's privacy settings) or try a different browser, then sign in again. | مرورگر شما نمی‌تواند این نشست را امن کند چون Web Workers مسدود یا در دسترس نیست. آن‌ها را فعال کنید (تنظیمات حریم خصوصی مرورگر را بررسی کنید) یا از مرورگر دیگری استفاده کنید و دوباره وارد شوید. |
| `login.digitProgress` | {count} of {total} digits entered | {count} از {total} رقم وارد شده است |
| `login.or` | or | یا |

## `passkey` — Optional passkey (Face ID / fingerprint) sign-in management.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `passkey.title` | Passkeys | کلیدهای عبور |
| `passkey.desc` | Sign in with Face ID, Touch ID, a security key, or your password manager - no account number to type. | با Face ID، Touch ID، یک کلید امنیتی یا مدیر رمز عبورتان وارد شوید، بدون نیاز به تایپ شمارهٔ حساب. |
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

## `account` — The signed-in /account dashboard: connection, membership, codes, security tabs.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `account.title` | Your account | حساب شما |
| `account.tierLabel` | Your plan | پلن شما |
| `account.statusActive` | Active | فعال |
| `account.statusGrace` | Expiring soon | به‌زودی منقضی می‌شود |
| `account.statusDisabled` | Disabled | غیرفعال |
| `account.regenerate` | Create a new key | ساخت کلید جدید |
| `account.switchBackend` | Switch server type | تغییر نوع سرور |
| `account.rotate` | Change account number | تغییر شمارهٔ حساب |
| `account.signOut` | Sign out | خروج |
| `account.redeemTitle` | Have a membership code? | کد عضویت دارید؟ |
| `account.redeemPlaceholder` | FSM-XXXX-XXXX-XXXX | FSM-XXXX-XXXX-XXXX |
| `account.redeemSubmit` | Redeem code | استفاده از کد |
| `account.redeemSuccess` | Redeemed - you're now on {tier} for {days} more days. | کد استفاده شد. اکنون {days} روز دیگر در پلن {tier} هستید. |
| `account.redeemFailed` | That code is not valid, or has already been used. | این کد معتبر نیست یا قبلاً استفاده شده است. |
| `account.redeemAriaLabel` | Membership code | کد عضویت |
| `account.switchTo` | Switch to {label} | تغییر به {label} |
| `account.devicesTitle` | Connected devices | دستگاه‌های متصل |
| `account.lastSeen` | Last seen {date} | آخرین اتصال {date} |
| `account.noSubTitle` | No key yet | هنوز کلیدی ندارید |
| `account.noSubBody` | Create your key to get a link you can use in any compatible VPN app. | کلید خود را بسازید تا لینکی بگیرید که در هر برنامهٔ VPN سازگار کار می‌کند. |
| `account.createSub` | Get my key | دریافت کلید من |
| `account.creating` | Creating your key… | در حال ساخت کلید شما… |
| `account.rotateTitle` | Change your account number? | شمارهٔ حساب تغییر کند؟ |
| `account.rotateBody` | A new 32-digit number is generated and shown once. Your current number stops working immediately. Anyone who has it loses access. Do this if your number may have leaked. All passkeys on the account will be removed, and other sessions will be signed out. | یک شمارهٔ ۳۲ رقمی جدید ساخته و فقط یک بار نمایش داده می‌شود. شمارهٔ فعلی بلافاصله از کار می‌افتد و هر کسی که آن را دارد دسترسی‌اش را از دست می‌دهد. اگر فکر می‌کنید شماره‌تان لو رفته این کار را انجام دهید. همهٔ کلیدهای عبور حساب حذف می‌شوند و نشست‌های دیگر پایان می‌یابند. |
| `account.rotateConfirm` | Yes, change it | بله، تغییر بده |
| `account.rotateReplaceKey` | Also replace my key | کلیدم را هم عوض کن |
| `account.rotateReplaceKeyHint` | Recommended if your number leaked: anyone who saw your key's link loses it too. You will need to re-import the new key on each device. The old link works for 24 more hours. | اگر شماره‌تان لو رفته، توصیه می‌شود: هر کسی لینک کلیدتان را دیده، آن را هم از دست می‌دهد. باید کلید جدید را در همهٔ دستگاه‌ها دوباره وارد کنید. لینک قبلی تا ۲۴ ساعت دیگر کار می‌کند. |
| `account.rotating` | Rotating… | در حال تغییر… |
| `account.rotateFailedTitle` | Could not change the account number | تغییر شمارهٔ حساب ناموفق بود |
| `account.refreshMembership` | Already paid? Check for my membership | قبلاً پرداخت کرده‌اید؟ عضویتم را بررسی کن |
| `account.memberActiveTitle` | Membership active | عضویت فعال |
| `account.memberActiveExpiry` | Active until {date} | فعال تا {date} |
| `account.noServers.title` | This connection mode has no servers right now | این حالت اتصال در حال حاضر هیچ سروری ندارد |
| `account.noServers.body` | Your app can't connect with this key as it is. Pick another connection mode, then refresh your key in the app. | برنامهٔ شما نمی‌تواند با این کلید به شکل فعلی وصل شود. حالت اتصال دیگری انتخاب کنید و بعد کلیدتان را در برنامه به‌روز کنید. |
| `account.noServers.action` | Pick another connection mode | انتخاب حالت اتصال دیگر |
| `account.udpUnavailable.title` | UDP connection unavailable right now | اتصال UDP در حال حاضر در دسترس نیست |
| `account.udpUnavailable.body` | No server is answering your Hysteria connection right now. To stay connected, pick another connection mode, or copy your configuration again later. | در حال حاضر هیچ سروری به اتصال Hysteria شما پاسخ نمی‌دهد. برای اینکه وصل بمانید، حالت اتصال دیگری انتخاب کنید یا بعداً پیکربندی‌تان را دوباره کپی کنید. |
| `account.bundleUnavailable.title` | Some ways to connect are off right now | بعضی از روش‌های اتصال در حال حاضر خاموش‌اند |
| `account.bundleUnavailable.body` | Not available right now: {modes}. Your app uses the other ways meanwhile. Copy your configuration again later to get them back. | در حال حاضر در دسترس نیست: {modes}. برنامهٔ شما فعلاً از روش‌های دیگر استفاده می‌کند. برای برگشتن آن‌ها، بعداً پیکربندی‌تان را دوباره کپی کنید. |
| `account.appNotice.oldTitle` | One of your apps is too old to connect | یکی از برنامه‌های شما برای اتصال خیلی قدیمی است |
| `account.appNotice.modeTitle` | One of your apps can't use this connection mode | یکی از برنامه‌های شما نمی‌تواند از این حالت اتصال استفاده کند |
| `account.appNotice.oldBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps and add your link to it. Your other apps are not affected. | برنامه‌ای که در ۷ روز گذشته لینک شما را دریافت کرده، به‌جای اتصال یک پیام گرفته است. یکی از برنامه‌های پشتیبانی‌شده را نصب کنید و لینکتان را به آن اضافه کنید. برنامه‌های دیگر شما مشکلی ندارند. |
| `account.appNotice.modeBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps, or pick another connection mode. | برنامه‌ای که در ۷ روز گذشته لینک شما را دریافت کرده، به‌جای اتصال یک پیام گرفته است. یکی از برنامه‌های پشتیبانی‌شده را نصب کنید یا حالت اتصال دیگری انتخاب کنید. |
| `account.appNotice.action` | See supported apps | دیدن برنامه‌های پشتیبانی‌شده |
| `account.map.title` | Where your key lives | محل کلید شما |
| `account.map.network` | One of {count} FreeSocks locations | یکی از {count} مکان FreeSocks |
| `account.map.aria` | Globe of FreeSocks server locations, highlighting yours | کرهٔ زمین با مکان‌های سرورهای FreeSocks که مکان شما روی آن مشخص شده است |
| `account.tab.connection` | Connection | اتصال |
| `account.tab.membership` | Membership | عضویت |
| `account.tab.gifts` | Gifts & referrals | هدیه و معرفی |
| `account.tab.security` | Security | امنیت |
| `account.refreshing` | Refreshing… | در حال به‌روزرسانی… |
| `account.regenSuccessTitle` | New subscription URL generated | لینک اشتراک جدید ساخته شد |
| `account.regenSuccessBody` | Re-import it on each of your devices. The old URL has stopped working; connections already set up keep working for 24 more hours. | آن را دوباره در همهٔ دستگاه‌هایتان وارد کنید. لینک قبلی دیگر کار نمی‌کند؛ اتصال‌هایی که از قبل برقرار شده‌اند تا ۲۴ ساعت دیگر کار می‌کنند. |
| `account.regenFailedTitle` | Could not create a new key | ساخت کلید جدید ناموفق بود |
| `account.switchSuccessTitle` | Switched to {tier} | به {tier} تغییر کرد |
| `account.switchSuccessBody` | Check your account for the connection details for your new server type. | جزئیات اتصال نوع سرور جدید را در حساب خود ببینید. |
| `account.switchFailedTitle` | Could not switch server type | تغییر نوع سرور ناموفق بود |
| `account.refreshWelcome` | Welcome to {tier} | به {tier} خوش آمدید |
| `account.refreshNoneTitle` | No active membership found yet | هنوز عضویت فعالی یافت نشد |
| `account.refreshNoneBody` | If you just paid, give it a moment and try again. | اگر همین حالا پرداخت کرده‌اید، کمی صبر کنید و دوباره امتحان کنید. |
| `account.refreshFailedTitle` | Could not refresh membership | به‌روزرسانی عضویت ناموفق بود |
| `account.graceTitle` | Your account is in a grace period | حساب شما در مهلت ارفاقی است |
| `account.graceBody` | Your membership has lapsed, so this account will be limited soon. Renew - donate or redeem a membership code below - to keep your plan. | عضویت شما به پایان رسیده و این حساب به‌زودی محدود می‌شود. برای حفظ پلن خود تمدید کنید: کمک مالی کنید یا کد عضویت را در پایین وارد کنید. |
| `account.graceRenewBody` | Your membership has lapsed, so this account will be limited soon. Renew to keep your plan. | عضویت شما به پایان رسیده و این حساب به‌زودی محدود می‌شود. برای حفظ پلن خود، تمدید کنید. |
| `account.disabledTitle` | Your account is currently disabled | حساب شما در حال حاضر غیرفعال است |
| `account.disabledBody` | New keys and changes are paused on this account. Redeem a membership code below to reactivate it, or contact support and share your Support ID. | ساخت کلید جدید و تغییرات در این حساب متوقف شده است. برای فعال‌سازی دوباره، کد عضویت را در پایین وارد کنید یا با پشتیبانی تماس بگیرید و شناسهٔ پشتیبانی خود را اعلام کنید. |
| `account.rotateHint` | Replace your 32-digit account number if it may have leaked - or, if you never saved it, rotate now to get a fresh one you can save. The old one stops working immediately. | اگر ممکن است شمارهٔ حساب ۳۲ رقمی شما لو رفته باشد، آن را عوض کنید. اگر هم هرگز ذخیره‌اش نکرده‌اید، همین حالا عوضش کنید تا شمارهٔ تازه‌ای بگیرید و ذخیره کنید. شمارهٔ قبلی بلافاصله از کار می‌افتد. |
| `account.section.membership.title` | Membership | عضویت |
| `account.section.membership.desc` | Your plan - upgrade, extend, or redeem a membership code. | پلن شما: ارتقا، تمدید یا استفاده از کد عضویت. |
| `account.section.gifts.title` | Gifts & referrals | هدیه و معرفی |
| `account.section.gifts.desc` | Buy codes to share, and invite people you trust. | کد بخرید تا به دیگران بدهید، و افراد مورد اعتمادتان را دعوت کنید. |
| `account.section.codes.title` | Codes & gifts | کدها و هدایا |
| `account.section.codes.desc` | Redeem a membership code, or buy codes to share with others. | از یک کد عضویت استفاده کنید، یا کد بخرید تا به دیگران بدهید. |
| `account.section.security.title` | Account & security | حساب و امنیت |
| `account.section.security.desc` | Your support ID and account-number controls. | شناسهٔ پشتیبانی و تنظیمات شمارهٔ حساب شما. |
| `account.deviceRevoke` | Revoke | حذف دسترسی |
| `account.deviceRevokedTitle` | Device revoked | دسترسی دستگاه حذف شد |
| `account.deviceRevokedBody` | The slot is free. That device loses access until it re-imports your subscription. | یک جای خالی برای دستگاه باز شد. آن دستگاه تا وقتی اشتراک شما را دوباره وارد نکند دسترسی ندارد. |
| `account.deviceRevokeFailedTitle` | Couldn't revoke the device | حذف دسترسی دستگاه ناموفق بود |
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

## `hero` — The subscription panel: the key/URL block, traffic + expiry stats, QR, status callouts.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `hero.titleDefault` | Your key | کلید شما |
| `hero.urlLabelSubscription` | Your link | لینک شما |
| `hero.urlLabelMirror` | Your mirror link | لینک آینهٔ شما |
| `hero.urlLabelAccessKey` | Access key | کلید دسترسی |
| `hero.copyUrl` | Copy link | کپی لینک |
| `hero.copiedShort` | Copied | کپی شد |
| `hero.qrShow` | QR | QR |
| `hero.qrHide` | Hide | پنهان |
| `hero.scanPhone` | Scan with your phone | با تلفن خود اسکن کنید |
| `hero.scanOther` | Scan with another device | با دستگاه دیگری اسکن کنید |
| `hero.importTitle` | Add to your app | افزودن به برنامه |
| `hero.importPlain` | Plain link | لینک ساده |
| `hero.importOpenHint` | Tap to import on this device, or scan the code from your phone. | برای وارد کردن روی همین دستگاه ضربه بزنید، یا کد را با گوشی خود اسکن کنید. |
| `hero.scanFallback` | Scan the fallback on another device | لینک جایگزین را با دستگاه دیگری اسکن کنید |
| `hero.fallbackLabel` | Fallback link | لینک جایگزین |
| `hero.fallbackHint` | Use this if the main link gets blocked | اگر لینک اصلی مسدود شد از این استفاده کنید |
| `hero.fallbackQrAria` | Show fallback link QR code | نمایش کد QR لینک جایگزین |
| `hero.downloaded` | Downloaded {filename} | {filename} دانلود شد |
| `hero.traffic` | Traffic | ترافیک |
| `hero.unlimited` | Unlimited | نامحدود |
| `hero.configBelowNote` | Your full configuration is below - add the servers by hand. For privacy, the auto-updating subscription link isn't shown by default (your app would fetch it through a CDN). | پیکربندی کامل شما در پایین است: سرورها را دستی اضافه کنید. برای حفظ حریم خصوصی، لینک اشتراکی که خودکار به‌روز می‌شود به‌طور پیش‌فرض نشان داده نمی‌شود (برنامهٔ شما آن را از طریق یک CDN دریافت می‌کرد). |
| `hero.showUrlAnyway` | Show the subscription link anyway | با این حال لینک اشتراک را نشان بده |
| `hero.urlDangerBody` | This link works in any app, but the app then downloads your configuration through a third-party CDN in plain text - the CDN operator can see your server details and that you use FreeSocks. That is exactly what this focus avoids. Use it only if your app cannot import the configuration below. | این لینک در هر برنامه‌ای کار می‌کند، اما برنامه بعداً پیکربندی شما را به‌صورت متن ساده از طریق CDN یک شرکت دیگر دانلود می‌کند و گردانندهٔ CDN می‌تواند جزئیات سرور شما و اینکه از FreeSocks استفاده می‌کنید را ببیند. این دقیقاً همان چیزی است که این حالت از آن دوری می‌کند. فقط اگر برنامهٔ شما نمی‌تواند پیکربندی پایین را وارد کند از آن استفاده کنید. |
| `hero.usedSoFar` | {amount} used so far | {amount} مصرف شده |
| `hero.leftThisPeriod` | {amount} left this period. | {amount} از این دوره باقی مانده. |
| `hero.nearlyOut` | Nearly out, only {amount} left this period. | رو به اتمام است: فقط {amount} از این دوره باقی مانده. |
| `hero.expires` | Expires | انقضا |
| `hero.noExpiry` | No expiry | بدون انقضا |
| `hero.validityLabel` | Validity | اعتبار |
| `hero.staysActive` | Active while you use it | تا وقتی استفاده می‌کنید فعال است |
| `hero.idleNote` | Paused after {days} days of no use - sign in to reactivate. | پس از {days} روز بدون استفاده متوقف می‌شود. برای فعال‌سازی دوباره وارد شوید. |
| `hero.expiresToday` | Expires today | امروز منقضی می‌شود |
| `hero.daysRemaining [countPlural=one]` | 1 day remaining | 1 روز باقی مانده |
| `hero.daysRemaining [countPlural=other]` | {count} days remaining | {count} روز باقی مانده |
| `hero.expiredDaysAgo [countPlural=one]` | Expired 1 day ago | 1 روز پیش منقضی شد |
| `hero.expiredDaysAgo [countPlural=other]` | Expired {count} days ago | {count} روز پیش منقضی شد |
| `hero.nodeUnknown` | Server status unknown | وضعیت سرور نامشخص است |
| `hero.nodeStatusLink` | Network status | وضعیت شبکه |
| `hero.relayRefreshSuggested` | New connection details are available. Update this subscription in your app to keep connecting. | جزئیات اتصال جدیدی آماده است. برای اینکه همچنان وصل شوید، این اشتراک را در برنامه‌تان به‌روز کنید. |
| `hero.manualRefreshApp` | {app} does not update by itself. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | {app} خودش به‌روز نمی‌شود. همین حالا این اشتراک را در {app} دستی به‌روز کنید، یا از یکی از برنامه‌های پیشنهادی که خودکار به‌روز می‌شوند استفاده کنید. |
| `hero.manualRefreshAppOff` | We have new servers for you. Update your key in {app}, then disconnect and connect again. Or switch to an app that updates by itself. | سرورهای جدیدی برای شما داریم. کلیدتان را در {app} به‌روز کنید، بعد اتصال را قطع کنید و دوباره وصل شوید. یا از برنامه‌ای استفاده کنید که خودش به‌روز می‌شود. |
| `hero.manualRefreshAppsLink` | See recommended apps | دیدن برنامه‌های پیشنهادی |
| `hero.relayEntries` | Your app lists “{primary}” and “{backup}”. If one stops working, pick the other. | برنامهٔ شما «{primary}» و «{backup}» را نشان می‌دهد. اگر یکی از کار افتاد، دیگری را انتخاب کنید. |
| `hero.nodeOnlineHint` | Your server is online. If you can't connect, your network is probably blocking it. | سرور شما آنلاین است. اگر نمی‌توانید وصل شوید، احتمالاً شبکهٔ شما آن را مسدود می‌کند. |
| `hero.nodeOfflineBody` | This server is offline. The problem is on our side, not your network. Try again in a few minutes, or create a new key. | این سرور آفلاین است. مشکل از سمت ماست، نه شبکهٔ شما. چند دقیقهٔ دیگر دوباره تلاش کنید یا کلید جدیدی بسازید. |
| `hero.keyLimited` | You've used all your data for this period. It resets automatically, or you can upgrade for more. | همهٔ حجم این دوره را مصرف کرده‌اید. حجم شما خودکار از نو شروع می‌شود، یا می‌توانید برای حجم بیشتر ارتقا دهید. |
| `hero.keyExpired` | This key has expired. Renew your membership or create a new key to reconnect. | این کلید منقضی شده است. برای اتصال دوباره، عضویت خود را تمدید کنید یا کلید جدیدی بسازید. |
| `hero.keyDisabled` | This key is currently disabled. If your membership lapsed, renew it; otherwise contact support with your support ID. | این کلید در حال حاضر غیرفعال است. اگر عضویت شما به پایان رسیده، آن را تمدید کنید؛ در غیر این صورت با پشتیبانی تماس بگیرید و شناسهٔ پشتیبانی خود را بدهید. |
| `hero.resetsInDays [countPlural=one]` | Resets in 1 day | {count} روز دیگر از نو شروع می‌شود |
| `hero.resetsInDays [countPlural=other]` | Resets in {count} days | {count} روز دیگر از نو شروع می‌شود |

## `location` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `location.pickerLabel` | Server location | مکان سرور |
| `location.auto` | Automatic (least busy) | خودکار (خلوت‌ترین) |
| `location.offline` | offline | آفلاین |
| `location.pickerHint` | Where your config's server is. Automatic picks the least busy location; pick one yourself if it works better on your network. | محل سرور پیکربندی شما. حالت خودکار خلوت‌ترین مکان را انتخاب می‌کند؛ اگر مکان دیگری روی شبکهٔ شما بهتر کار می‌کند، خودتان انتخابش کنید. |
| `location.recommended` | Recommended for you | پیشنهاد ما برای شما |
| `location.pickerHintRecommended` | Automatic tries the locations recommended for your country first. Pick one yourself if another works better on your network. | حالت خودکار اول مکان‌های پیشنهادی برای کشور شما را امتحان می‌کند. اگر مکان دیگری روی شبکهٔ شما بهتر کار می‌کند، خودتان انتخابش کنید. |
| `location.membersOnly` | Members | اعضا |
| `location.current` | Current | فعلی |
| `location.lockedTitle` | {location} is for members | {location} مخصوص اعضاست |
| `location.lockedBody` | Upgrade your membership to connect from {location}. Your key uses a location included in your plan until then. | برای اتصال از {location}، عضویت خود را ارتقا دهید. تا آن زمان کلید شما از مکانی استفاده می‌کند که در پلن شما هست. |
| `location.lockedCta` | See membership | دیدن عضویت |
| `location.pickedLocked` | Members only | فقط برای اعضا |
| `location.keepsFirst` | Your free key stays in the location you picked first. Members can switch location at any time. | کلید رایگان شما در همان مکانی می‌ماند که اول انتخاب کردید. اعضا هر زمان می‌توانند مکان را عوض کنند. |
| `location.autoShort` | Automatic | خودکار |
| `location.autoHint` | Least busy | خلوت‌ترین |

## `usage` — The 30-day usage trend under the traffic stats.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `usage.show` | Show usage trend | نمایش روند مصرف |
| `usage.title` | Usage (last 30 days) | مصرف (۳۰ روز گذشته) |
| `usage.total` | {amount} used in the last 30 days | {amount} در ۳۰ روز گذشته مصرف شده است |
| `usage.unavailable` | Usage isn't available right now. | اطلاعات مصرف در حال حاضر در دسترس نیست. |
| `usage.none` | No usage recorded yet. | هنوز مصرفی ثبت نشده است. |
| `usage.panelTitle` | Usage & validity | مصرف و اعتبار |

## `regen` — The regenerate-subscription confirmation dialog.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `regen.title` | Create a new key? | کلید جدید ساخته شود؟ |
| `regen.body` | For when your subscription URL itself is the problem - it stopped working everywhere, or you think someone else has it. Your current URL (ending …{suffix}) is replaced with a brand-new one, and the old one stops working right away. Connections already set up keep working for 24 hours, then the old key is deleted. | برای وقتی که مشکل از خود لینک اشتراک شماست: همه‌جا از کار افتاده، یا فکر می‌کنید کس دیگری آن را دارد. لینک فعلی شما (که به …{suffix} ختم می‌شود) با یک لینک کاملاً جدید عوض می‌شود و لینک قبلی بلافاصله از کار می‌افتد. اتصال‌هایی که از قبل برقرار شده‌اند تا ۲۴ ساعت کار می‌کنند و بعد کلید قبلی حذف می‌شود. |
| `regen.point1` | Your current key remains usable for the next 24 hours | کلید فعلی شما تا ۲۴ ساعت آینده قابل استفاده می‌ماند |
| `regen.point2` | You'll need to re-import the new URL in each of your devices | باید لینک جدید را در هر یک از دستگاه‌هایتان دوباره وارد کنید |
| `regen.pointDevices [countPlural=one]` | You currently have 1 connected device - it will need the new URL | اکنون {count} دستگاه متصل دارید و به لینک جدید نیاز دارد |
| `regen.pointDevices [countPlural=other]` | You currently have {count} connected devices - they will all need the new URL | اکنون {count} دستگاه متصل دارید و همه به لینک جدید نیاز دارند |
| `regen.confirm` | Create new key | ساخت کلید جدید |
| `regen.working` | Creating… | در حال ساخت… |
| `regen.vsSwitch` | Just need a different server? Use "Switch server" instead - your URL stays the same and there is nothing to re-import. | فقط سرور دیگری می‌خواهید؟ به‌جای این کار از «تغییر سرور» استفاده کنید: لینک شما همان می‌ماند و لازم نیست چیزی را دوباره وارد کنید. |

## `switch` — The switch-backend confirmation dialog.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `switch.title` | Switch to {to}? | تغییر به {to}؟ |
| `switch.body` | Your current {from} subscription is replaced with a new {to} one. | اشتراک فعلی {from} شما با یک اشتراک جدید {to} عوض می‌شود. |
| `switch.point1` | A new key is issued on the {to} backend | یک کلید جدید روی سرورهای {to} صادر می‌شود |
| `switch.point2` | When switching into Privacy Mode, copy the new configuration from your account. Other backend switches keep your subscription link. | وقتی به حالت حریم خصوصی می‌روید، پیکربندی جدید را از حساب خود کپی کنید. در تغییرهای دیگرِ نوع سرور، لینک اشتراک شما همان می‌ماند. |
| `switch.point3` | The old key keeps working for 24 hours while your apps refresh | کلید قبلی تا ۲۴ ساعت کار می‌کند تا برنامه‌هایتان به‌روز شوند |
| `switch.confirm` | Switch to {to} | تغییر به {to} |
| `switch.working` | Switching… | در حال تغییر… |

## `get` — The /get-account sign-up flow: create account (step 1) and create subscription (step 2).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `get.badge` | Free account | حساب رایگان |
| `get.title` | Get a FreeSocks account | دریافت حساب FreeSocks |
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
| `get.freeAccountNote` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. Limited to {devices}. No email or password. | حساب رایگان تا وقتی از آن استفاده می‌کنید فعال می‌ماند؛ پس از {days} روز بدون استفاده متوقف می‌شود تا دوباره وارد شوید. محدود به {devices}. بدون ایمیل یا رمز عبور. |
| `get.freeAccountNoteNoDevices` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. No email or password. | حساب رایگان تا وقتی از آن استفاده می‌کنید فعال می‌ماند؛ پس از {days} روز بدون استفاده متوقف می‌شود تا دوباره وارد شوید. بدون ایمیل یا رمز عبور. |
| `get.step3Title` | Get your key | کلید خود را دریافت کنید |
| `get.step3Intro` | Your key is what connects your app to the VPN. Create it, then add it to your app. | کلید شما چیزی است که برنامه‌تان را به VPN وصل می‌کند. آن را بسازید، سپس به برنامه‌تان اضافه‌اش کنید. |
| `get.manageHintPrefix` | Manage your key anytime from | برای مدیریت کلیدتان، هر زمان بروید به |
| `get.manageLinkLabel` | your account | حساب شما |
| `get.subErrorSafePrefix` | Your account is safe. You can create your key later from | حساب شما امن است. بعداً می‌توانید کلیدتان را بسازید از |
| `get.subErrorSafeSuffix` | once a server is available. | وقتی سروری در دسترس شد. |
| `get.createSubToastTitle` | Your key is ready | کلید شما آماده است |
| `get.createSubToastBody` | Next, install an app and add your key to it. | حالا یک برنامه نصب کنید و کلیدتان را به آن اضافه کنید. |
| `get.createAccountFailedTitle` | Could not create account | ساخت حساب ناموفق بود |
| `get.createSubFailedTitle` | Could not create your key | ساخت کلید شما ناموفق بود |
| `get.haveAccountPrefix` | Already have an account? | از قبل حساب دارید؟ |
| `get.lostNumberHint` | Lost your account number before saving it? You can switch to a new one - | شمارهٔ حساب را پیش از ذخیره گم کردید؟ می‌توانید شمارهٔ جدیدی بگیرید: |
| `get.lostNumberLinkLabel` | change it from your account page | از صفحهٔ حساب خود آن را تغییر دهید |
| `get.redeemTitle` | Got a gift code? | کد هدیه دارید؟ |
| `get.redeemBody` | Redeem it now to upgrade your new account instantly. | همین حالا از آن استفاده کنید تا حساب جدیدتان فوراً ارتقا پیدا کند. |
| `get.createFreeSub` | Get my free key | دریافت کلید رایگان من |
| `get.plansTitle` | What each plan includes | هر پلن چه چیزهایی دارد |
| `get.plansSubtitle` | The free plan is yours already, and your key works either way. Membership is an optional upgrade that supports the network. | پلن رایگان همین حالا مال شماست و کلیدتان در هر دو صورت کار می‌کند. عضویت یک ارتقای اختیاری است که از شبکه حمایت می‌کند. |
| `get.spotlight.titleUnlimited` | No cap. Faster. More places to connect from. | بدون سقف. سریع‌تر. مکان‌های بیشتر برای اتصال. |
| `get.spotlight.title` | Faster, with more places to connect from. | سریع‌تر، با مکان‌های بیشتر برای اتصال. |
| `get.spotlight.bodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | بدون سقف ماهانه، با سرورهای سریع‌تر و مکان‌های بیشتر برای انتخاب. پرداخت شما به سرپا ماندن حساب‌های رایگان هم کمک می‌کند. |
| `get.spotlight.body` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | سرورهای سریع‌تر و مکان‌های بیشتر برای انتخاب. پرداخت شما به سرپا ماندن حساب‌های رایگان هم کمک می‌کند. |
| `get.spotlight.priceNote` | a month, paid ahead for the months you choose | در ماه، با پیش‌پرداخت برای ماه‌هایی که انتخاب می‌کنید |
| `get.spotlight.unlimited` | Unlimited bandwidth | پهنای باند نامحدود |
| `get.spotlight.freeCompare` | Free accounts get {gb} GB a month | حساب‌های رایگان ماهانه {gb} گیگابایت می‌گیرند |
| `get.spotlight.cta` | Get a membership | عضویت بگیرید |
| `get.spotlight.ctaNote` | The payment options open right here. | گزینه‌های پرداخت همین‌جا باز می‌شوند. |
| `get.nudge.titleCapped` | Your free key has {gb} GB a month. | کلید رایگان شما ماهانه {gb} گیگابایت دارد. |
| `get.nudge.title` | Want more from FreeSocks? | از FreeSocks بیشتر می‌خواهید؟ |
| `get.nudge.bodyUnlimited` | A membership is unlimited, faster, and lets you pick other locations. | عضویت نامحدود و سریع‌تر است و می‌توانید مکان‌های دیگر را انتخاب کنید. |
| `get.nudge.body` | A membership is faster and lets you pick other locations. | عضویت سریع‌تر است و می‌توانید مکان‌های دیگر را انتخاب کنید. |
| `get.nudge.cta` | See membership | دیدن عضویت |

## `tiers` — The plan-comparison cards (Free vs Membership limits).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `tiers.title` | Tiers | پلن‌ها |
| `tiers.subtitle` | What each tier includes. | هر پلن چه چیزهایی دارد. |
| `tiers.yourTier` | Your plan | پلن شما |
| `tiers.gbPerMonth` | {gb} GB / month | {gb} گیگابایت / ماه |
| `tiers.upgradeCta` | Upgrade | ارتقا |
| `tiers.recommended` | Recommended | پیشنهاد ما |
| `tiers.feature.fasterSpeeds` | Faster speeds | سرعت بیشتر |
| `tiers.feature.alternateLocations` | Alternate locations | مکان‌های دیگر |
| `tiers.feature.mirrors` | Mirror links if the main one is blocked | لینک‌های آینه برای وقتی که لینک اصلی مسدود است |
| `tiers.feature.supportsFree` | Helps keep free accounts running | به سرپا ماندن حساب‌های رایگان کمک می‌کند |
| `tiers.builtIn.freeName` | Free | رایگان |
| `tiers.builtIn.freeBody` | Anonymous, captcha-gated access for users in censored regions | دسترسی ناشناس برای کاربران مناطق زیر سانسور، فقط با یک بررسی انسان بودن |
| `tiers.builtIn.memberName` | FreeSocks Membership | عضویت FreeSocks |
| `tiers.builtIn.memberBody` | Unlimited bandwidth and devices for FreeSocks supporters | پهنای باند و دستگاه نامحدود برای حامیان FreeSocks |

## `impact` — The donation-impact panel: bandwidth donated, free users helped, charts.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `impact.title` | Donations support Unredacted | کمک‌های مالی از Unredacted پشتیبانی می‌کنند |
| `impact.body` | Unredacted is a US 501(c)(3) nonprofit. FreeSocks is one of the projects it runs. Donations fund the work. See what that work is on the Unredacted site. | سازمان Unredacted یک سازمان غیرانتفاعی 501(c)(3) آمریکایی است. FreeSocks یکی از پروژه‌های آن است. کمک‌های مالی هزینهٔ این کار را تأمین می‌کنند. در سایت Unredacted ببینید این کار چیست. |
| `impact.collectiveTitle` | Donation impact | اثر کمک‌های مالی |
| `impact.collectiveBody` | Donations made through FreeSocks raise every free user's bandwidth for at least {days} days from the day they're given. This is what the community's donations are doing right now. | کمک‌های مالی از طریق FreeSocks پهنای باند همهٔ کاربران رایگان را از روز پرداخت، دست‌کم تا {days} روز بیشتر می‌کند. این کاری است که کمک‌های مردم همین حالا انجام می‌دهد. |
| `impact.bonusThisMonth` | GB on every free account now | گیگابایت روی هر حساب رایگان، همین حالا |
| `impact.bonusThisMonthDetail` | on top of every free account's monthly allowance | علاوه بر سهمیهٔ ماهانهٔ هر حساب رایگان |
| `impact.usersHelped` | free accounts reached | حساب رایگان بهره‌مند شده‌اند |
| `impact.usersHelpedDetail` | active free users whose allowance the bonus raises | کاربران رایگان فعالی که این پهنای باند اضافه سهمیه‌شان را بیشتر می‌کند |
| `impact.dailyTitle` | Bandwidth added this month | پهنای باند اضافه‌شده در این ماه |
| `impact.dailyChartAria` | Bandwidth added to every free user by donations, day by day this month | پهنای باندی که کمک‌های مالی به هر کاربر رایگان اضافه کرده است، روز به روز در این ماه |
| `impact.yourContribution` | Your contribution | سهم شما |
| `impact.yourGiven` | You've given {amount} | شما {amount} کمک کرده‌اید |
| `impact.yourGb` | That's about {gb} GB of extra bandwidth for free users | یعنی حدود {gb} گیگابایت پهنای باند اضافی برای کاربران رایگان |
| `impact.yourCount [countPlural=one]` | across 1 donation | در 1 کمک مالی |
| `impact.yourCount [countPlural=other]` | across {count} donations | در {count} کمک مالی |
| `impact.empty` | No donations yet this month - the first one starts the counter. | هنوز این ماه کمکی نشده است. اولین کمک شمارنده را راه می‌اندازد. |
| `impact.externalNote` | This counter tracks donations made through FreeSocks - they're the ones that raise free users' bandwidth. | این شمارنده کمک‌هایی را نشان می‌دهد که از طریق FreeSocks انجام شده‌اند. همین کمک‌ها پهنای باند کاربران رایگان را بیشتر می‌کنند. |
| `impact.aboutUnredacted` | About Unredacted | دربارهٔ Unredacted |
| `impact.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount to help keep it running - a donation also raises the bandwidth every free user gets. | FreeSocks برای همه رایگان است و هزینه‌اش با کمک‌های مالی تأمین می‌شود. با هر مبلغی به سرپا ماندن آن کمک کنید. هر کمک، پهنای باند همهٔ کاربران رایگان را هم بیشتر می‌کند. |
| `impact.giftsTitle` | Recent donations | کمک‌های اخیر |
| `impact.giftActiveUntil` | Boosting free users until {date} | تا {date} به کاربران رایگان پهنای باند اضافه می‌دهد |

## `donate` — The donation card + amount picker (donations add bandwidth for all free users).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `donate.addTitle` | Add a donation | افزودن کمک مالی |
| `donate.addSubtitle` | Chip in to help keep FreeSocks free for everyone. | کمک کنید تا FreeSocks برای همه رایگان بماند. |
| `donate.standaloneTitle` | Donate to FreeSocks | کمک مالی به FreeSocks |
| `donate.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount - your gift raises every free user's bandwidth for the next {days} days. | FreeSocks برای همه رایگان است و هزینه‌اش با کمک‌های مالی تأمین می‌شود. هر مبلغی می‌توانید بدهید: کمک شما پهنای باند همهٔ کاربران رایگان را تا {days} روز آینده بیشتر می‌کند. |
| `donate.amountLabel` | Amount | مبلغ |
| `donate.none` | No thanks | نه، ممنون |
| `donate.custom` | Custom | دلخواه |
| `donate.customPlaceholder` | Other amount | مبلغ دیگر |
| `donate.impact` | Adds about {gb} GB to every free user | حدود {gb} گیگابایت به هر کاربر رایگان اضافه می‌کند |
| `donate.bonusActive` | Donations have added {gb} GB to every free user’s allowance right now. | کمک‌های مالی در حال حاضر {gb} گیگابایت به سهمیهٔ هر کاربر رایگان اضافه کرده‌اند. |
| `donate.minNote` | Minimum {amount} | حداقل {amount} |
| `donate.give` | Donate {amount} | کمک {amount} |
| `donate.giving` | Starting… | در حال شروع… |
| `donate.startFailed` | Couldn't start the donation | شروع کمک مالی ممکن نشد |
| `donate.badge` | Donor | اهداکننده |
| `donate.badgeTooltip` | Thank you for supporting FreeSocks | از حمایت شما از FreeSocks سپاسگزاریم |
| `donate.thanksTitle` | You're a FreeSocks donor | شما یک اهداکنندهٔ FreeSocks هستید |
| `donate.thanksBody` | Thank you - your support helps keep FreeSocks free for everyone. | سپاسگزاریم. حمایت شما کمک می‌کند FreeSocks برای همه رایگان بماند. |
| `donate.pageTitle` | Donate | کمک مالی |
| `donate.pageIntro` | FreeSocks is free for everyone, funded by donations. Every gift raises every free user's bandwidth for the next {days} days. | FreeSocks برای همه رایگان است و هزینه‌اش با کمک‌های مالی تأمین می‌شود. هر کمک، پهنای باند همهٔ کاربران رایگان را تا {days} روز آینده بیشتر می‌کند. |
| `donate.signInTitle` | Sign in and donate | ورود و کمک مالی |
| `donate.signInBody` | Your gift is recorded on your account: you earn the donor badge and can see your giving history. | کمک شما در حسابتان ثبت می‌شود: نشان اهداکننده می‌گیرید و می‌توانید سابقهٔ کمک‌هایتان را ببینید. |
| `donate.signInInstead` | Have an account? Sign in to donate instead | حساب دارید؟ وارد شوید و از آنجا کمک کنید |
| `donate.anonTitle` | Donate anonymously | کمک مالی ناشناس |
| `donate.anonBody` | No account needed. Your gift funds the shared bandwidth pool just the same - it simply is not recorded anywhere. | به حساب نیازی نیست. کمک شما به همان اندازه به پهنای باند مشترک اضافه می‌کند، فقط جایی ثبت نمی‌شود. |
| `donate.anonNote` | Anonymous donation: not linked to any account, so no donor badge or giving history. Keep your receipt from the payment page - it is your only record. | کمک ناشناس: به هیچ حسابی وصل نیست، پس نشان اهداکننده و سابقهٔ کمک ندارد. رسید صفحهٔ پرداخت را نگه دارید، چون تنها مدرک شما همان است. |
| `donate.paidTitle` | Thank you! | سپاسگزاریم! |
| `donate.paidBody` | Your donation is in. Every free user's bandwidth is raised for the next {days} days because of it. | کمک شما رسید. به لطف آن، پهنای باند همهٔ کاربران رایگان تا {days} روز آینده بیشتر می‌شود. |
| `donate.orderFailedBody` | The payment did not complete - nothing was charged, or the payment page expired. You can try again below. | پرداخت کامل نشد: پولی از شما کم نشد، یا مهلت صفحهٔ پرداخت تمام شد. می‌توانید پایین همین صفحه دوباره تلاش کنید. |
| `donate.orderUnderpaidBody` | Your payment arrived, but short of the amount, often because an exchange took its withdrawal fee out of it. We will review it by hand. Thank you for giving. | پرداخت شما رسید، اما کمتر از مبلغ بود؛ اغلب به این دلیل که صرافی کارمزد برداشت را از آن کم کرده است. ما آن را دستی بررسی می‌کنیم. از کمک شما سپاسگزاریم. |
| `donate.unavailable` | Donations are not available right now. Please check back later. | کمک مالی در حال حاضر ممکن نیست. لطفاً بعداً دوباره سر بزنید. |

## `referral` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `referral.fieldLabel` | Referral code (optional) | کد معرف (اختیاری) |
| `referral.fieldHint` | Have a code from a friend? You each get bonus membership days when you upgrade. | کدی از یک دوست دارید؟ وقتی ارتقا دهید، هر دوی شما روزهای اضافی عضویت می‌گیرید. |
| `referral.fieldPlaceholder` | FSR-XXXX-XXXX | FSR-XXXX-XXXX |
| `referral.applied` | Referral applied — bonus days are yours when you upgrade. | کد معرف اعمال شد. وقتی ارتقا دهید، روزهای اضافی مال شماست. |
| `referral.cardTitle` | Referrals | معرفی دوستان |
| `referral.cardBody` | Share your link. When someone signs up with it and becomes a member, you each get bonus days — theirs right away, yours after {vestingDays} days. | لینک خود را به اشتراک بگذارید. وقتی کسی با آن ثبت‌نام کند و عضو شود، هر دوی شما روزهای اضافی می‌گیرید: روزهای او بلافاصله، روزهای شما پس از {vestingDays} روز. |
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
| `app.adminLoadFailedTitle` | Couldn't load the admin console | بارگذاری کنسول مدیریت ناموفق بود |
| `app.adminLoadFailedBody` | The network request for this section failed. Reload to retry. | درخواست شبکه برای این بخش ناموفق بود. برای تلاش دوباره، صفحه را از نو بارگذاری کنید. |
| `app.notifications` | Notifications | اعلان‌ها |

## `footer` — The site footer (nonprofit line, terms/privacy links).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `footer.operatedPrefix` | Operated by | اداره‌شده توسط |
| `footer.operatedSuffix` | , a US 501(c)(3) nonprofit | ، یک سازمان غیرانتفاعی 501(c)(3) آمریکایی |
| `footer.viewSource` | View source | مشاهدهٔ کد منبع |
| `footer.terms` | Terms of Service | شرایط استفاده |
| `footer.privacy` | Privacy Policy | سیاست حریم خصوصی |
| `footer.transparency` | Transparency Report | گزارش شفافیت |
| `footer.socialX` | FreeSocks on X | FreeSocks در X |
| `footer.socialMastodon` | FreeSocks on Mastodon | FreeSocks در ماستودون |
| `footer.socialBluesky` | FreeSocks on Bluesky | FreeSocks در بلوسکای |
| `footer.support` | Support | پشتیبانی |
| `footer.telegramShop` | Gift codes on Telegram | کدهای هدیه در Telegram |

## `renew` — Expiring/expired membership callouts and renewal prompts.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `renew.expiringTitle` | Your membership is expiring soon | عضویت شما به‌زودی منقضی می‌شود |
| `renew.expiredTitle` | Your membership has expired | عضویت شما منقضی شده است |
| `renew.body` | FreeSocks is community-funded - donations keep it running. To renew your membership, donate or contact us for a membership code. | هزینهٔ FreeSocks را مردم تأمین می‌کنند و کمک‌های مالی آن را سرپا نگه می‌دارد. برای تمدید عضویت، کمک مالی کنید یا برای گرفتن کد عضویت با ما تماس بگیرید. |
| `renew.renewBody` | Renew now to keep your membership. | برای حفظ عضویت خود، همین حالا تمدید کنید. |
| `renew.renewBodyDonation` | Renew now to keep your membership. When you renew, you can also add an optional donation to help free users. | برای حفظ عضویت خود، همین حالا تمدید کنید. هنگام تمدید می‌توانید یک کمک مالی اختیاری هم برای کاربران رایگان اضافه کنید. |
| `renew.expiredRenewBody` | Renew to get your membership back. | برای برگرداندن عضویت خود، تمدید کنید. |
| `renew.expiredRenewBodyDonation` | Renew to get your membership back. When you renew, you can also add an optional donation to help free users. | برای برگرداندن عضویت خود، تمدید کنید. هنگام تمدید می‌توانید یک کمک مالی اختیاری هم برای کاربران رایگان اضافه کنید. |
| `renew.donate` | Donate | کمک مالی |
| `renew.contact` | Contact us | تماس با ما |
| `renew.lapsedBody` | You're on the free tier now. Renew below to restore your membership. | اکنون در پلن رایگان هستید. برای برگرداندن عضویت خود، از پایین تمدید کنید. |
| `renew.renewCta` | Renew membership | تمدید عضویت |

## `upgrade` — The paid-membership purchase panel (payment method, duration, totals).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `upgrade.title` | Upgrade to a FreeSocks membership | به عضویت FreeSocks ارتقا دهید |
| `upgrade.extendTitle` | Extend your membership | عضویت خود را تمدید کنید |
| `upgrade.extendStacks` | Time you add stacks on top of your current end date. | زمانی که اضافه می‌کنید، به تاریخ پایان فعلی شما افزوده می‌شود. |
| `upgrade.subtitle` | Unlimited bandwidth and devices. Choose a length and how to pay. | پهنای باند و دستگاه‌های نامحدود. مدت و روش پرداخت را انتخاب کنید. |
| `upgrade.subtitleNoDevices` | Unlimited bandwidth. Choose a length and how to pay. | پهنای باند نامحدود. مدت و روش پرداخت را انتخاب کنید. |
| `upgrade.compareBandwidth` | Bandwidth per month | پهنای باند در ماه |
| `upgrade.compareDevices` | Devices | دستگاه‌ها |
| `upgrade.durationLabel` | Membership length | مدت عضویت |
| `upgrade.cryptoMinNote` | Crypto payments start at {months} months - shorter terms fall below the network minimum. Pick another method for shorter terms. | پرداخت با ارز دیجیتال از {months} ماه شروع می‌شود، چون مدت‌های کوتاه‌تر کمتر از حداقل شبکه هستند. برای مدت کوتاه‌تر روش دیگری انتخاب کنید. |
| `upgrade.months [countPlural=one]` | 1 month | 1 ماه |
| `upgrade.months [countPlural=other]` | {count} months | {count} ماه |
| `upgrade.perMonth` | {price}/mo | {price}/ماه |
| `upgrade.fromPerMonth` | From {price}/month | از {price} در ماه |
| `upgrade.benefitsShort` | Unlimited bandwidth and devices | پهنای باند و دستگاه‌های نامحدود |
| `upgrade.benefitsShortNoDevices` | Unlimited bandwidth | پهنای باند نامحدود |
| `upgrade.save` | save {pct}% | {pct}٪ صرفه‌جویی |
| `upgrade.methodLabel` | Payment method | روش پرداخت |
| `upgrade.payNowpayments` | Cryptocurrency | ارز دیجیتال |
| `upgrade.payNowpaymentsHint` | Bitcoin, Monero, Zcash & more | بیت‌کوین، مونرو، زی‌کش و بیشتر |
| `upgrade.payNowpaymentsBadge` | Private | خصوصی |
| `upgrade.cryptoPrivacyNote` | No account, email, or card needed - pay privately. Monero and Zcash offer the most privacy. | خصوصی پرداخت کنید، بدون نیاز به حساب، ایمیل یا کارت. مونرو و زی‌کش بیشترین حریم خصوصی را دارند. |
| `upgrade.exchangeFeeNote` | Paying from an exchange? Many take their withdrawal fee out of the amount they send. Add the fee so the full amount shown arrives. | از صرافی پرداخت می‌کنید؟ خیلی از صرافی‌ها کارمزد برداشت را از مبلغی که می‌فرستند کم می‌کنند. کارمزد را اضافه کنید تا کل مبلغ نشان‌داده‌شده برسد. |
| `upgrade.payBtcpay` | Bitcoin | بیت‌کوین |
| `upgrade.payBtcpayHint` | On-chain or Lightning | روی زنجیره یا لایتنینگ |
| `upgrade.payBtcpayBadge` | No intermediary | بدون واسطه |
| `upgrade.payStripe` | Card | کارت |
| `upgrade.payStripeHint` | Credit or debit card | کارت اعتباری یا بانکی |
| `upgrade.payPaypal` | PayPal | پی‌پال |
| `upgrade.payPaypalHint` | PayPal balance or card | موجودی پی‌پال یا کارت |
| `upgrade.total` | Total {price} | مجموع {price} |
| `upgrade.continue` | Continue to payment | ادامه به پرداخت |
| `upgrade.starting` | Starting checkout… | در حال شروع پرداخت… |
| `upgrade.startFailed` | Could not start checkout | شروع پرداخت ممکن نشد |
| `upgrade.noStoreNote` | We never see your card or wallet, and store no payment details. | ما هرگز کارت یا کیف پول شما را نمی‌بینیم و هیچ جزئیات پرداختی ذخیره نمی‌کنیم. |
| `upgrade.confirmingTitle` | Confirming your payment… | در حال تأیید پرداخت شما… |
| `upgrade.confirmingBody` | Crypto can take a few minutes to confirm. You can leave this page - your membership activates automatically. | تأیید ارز دیجیتال ممکن است چند دقیقه طول بکشد. می‌توانید این صفحه را ترک کنید. عضویت شما به‌طور خودکار فعال می‌شود. |
| `upgrade.paidTitle` | Membership active | عضویت فعال شد |
| `upgrade.paidBody` | Thank you! Your membership is now active. | متشکریم! عضویت شما اکنون فعال است. |
| `upgrade.failedTitle` | Payment not completed | پرداخت کامل نشد |
| `upgrade.failedBody` | Your payment did not go through, or the checkout expired. You can try again. | پرداخت شما انجام نشد یا مهلت پرداخت به پایان رسید. می‌توانید دوباره تلاش کنید. |
| `upgrade.underpaidTitle` | Your payment arrived short | پرداخت شما کمتر از مبلغ رسید |
| `upgrade.underpaidBody` | We received less than the price, often because an exchange took its withdrawal fee out of the amount it sent. Your money is not lost: contact support and share your Support ID, and we will sort it out. | مبلغی که رسید کمتر از قیمت بود؛ اغلب به این دلیل که صرافی کارمزد برداشت را از مبلغ ارسالی کم کرده است. پول شما از دست نرفته است: با پشتیبانی تماس بگیرید و شناسهٔ پشتیبانی خود را بدهید تا موضوع را حل کنیم. |
| `upgrade.bankSlowNote` | Card is the fastest way to pay. Paying from a bank account can take a week or longer to clear, so please use a card if you can. | کارت سریع‌ترین راه پرداخت است. پرداخت از حساب بانکی ممکن است یک هفته یا بیشتر طول بکشد، پس اگر می‌توانید لطفاً از کارت استفاده کنید. |
| `upgrade.bankTitle` | Your payment is on its way | پرداخت شما در راه است |
| `upgrade.bankWait` | Bank payments are slow. They often take a week, and sometimes longer. Please be patient: you don't need to pay again, and you can close this page. | پرداخت‌های بانکی کند هستند. اغلب یک هفته و گاهی بیشتر طول می‌کشند. لطفاً صبور باشید: لازم نیست دوباره پرداخت کنید و می‌توانید این صفحه را ببندید. |
| `upgrade.bankThenSelf` | Your membership time is added by itself once the payment clears. | وقتی پرداخت نهایی شود، زمان عضویت شما خودبه‌خود اضافه می‌شود. |
| `upgrade.bankThenGift` | Your gift codes appear on your account page once the payment clears. Check back every few days, because the codes are only shown there for two weeks. | وقتی پرداخت نهایی شود، کدهای هدیهٔ شما در صفحهٔ حسابتان ظاهر می‌شوند. هر چند روز یک بار سر بزنید، چون کدها فقط دو هفته آنجا نشان داده می‌شوند. |
| `upgrade.bankThenDonation` | Your donation is counted by itself once the payment clears. | وقتی پرداخت نهایی شود، کمک شما خودبه‌خود حساب می‌شود. |
| `upgrade.bankVerify` | If you get an email asking you to confirm your bank account, please do it soon, or the payment will be canceled. | اگر ایمیلی گرفتید که از شما می‌خواهد حساب بانکی خود را تأیید کنید، لطفاً زود این کار را بکنید، وگرنه پرداخت لغو می‌شود. |
| `upgrade.cardReachHint` | If the payment page doesn't load, connect with your free FreeSocks key first, then try again. | اگر صفحهٔ پرداخت باز نمی‌شود، اول با کلید رایگان FreeSocks خود وصل شوید و بعد دوباره تلاش کنید. |

## `gift` — Gift membership codes: buying, revealing (show-once), and redeeming.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `gift.title` | Buy codes to share | خرید کد برای اشتراک‌گذاری |
| `gift.subtitle` | Purchase membership codes to give to friends or family. Each works on any account and never touches yours. | کد عضویت بخرید و به دوستان یا خانواده بدهید. هر کد روی هر حسابی کار می‌کند و هرگز روی حساب شما اثری ندارد. |
| `gift.quantityLabel` | How many | تعداد |
| `gift.buy` | Buy codes | خرید کد |
| `gift.starting` | Starting checkout… | در حال شروع پرداخت… |
| `gift.startFailed` | Could not start checkout | شروع پرداخت ممکن نشد |
| `gift.boughtTitle` | Codes you've bought | کدهایی که خریده‌اید |
| `gift.boughtEmpty` | You haven't bought any codes yet. | هنوز هیچ کدی نخریده‌اید. |
| `gift.statusAvailable` | Available | قابل استفاده |
| `gift.statusRedeemed` | Redeemed | استفاده‌شده |
| `gift.statusRevoked` | Revoked | باطل‌شده |
| `gift.redeemedOn` | Redeemed {date} | استفاده‌شده در {date} |
| `gift.copyAll` | Copy all | کپی همه |
| `gift.reveal.title` | Save these codes now | همین حالا این کدها را ذخیره کنید |
| `gift.reveal.body` | Copy and share each code. For security we show them only once - afterwards you will see only a prefix. | هر کد را کپی کنید و به اشتراک بگذارید. برای امنیت، کدها را فقط یک بار نشان می‌دهیم. بعد از آن فقط چند نویسهٔ اول هر کد را می‌بینید. |
| `gift.reveal.ack` | I have saved these codes | این کدها را ذخیره کرده‌ام |
| `gift.reveal.saved` | I've saved them | ذخیره‌شان کردم |
| `gift.reveal.leaveWarning` | Your codes are still on screen. If you leave now without saving them, you will not be able to see them again. | کدهای شما هنوز روی صفحه هستند. اگر اکنون بدون ذخیره‌کردن خارج شوید، دیگر نمی‌توانید آن‌ها را ببینید. |

## `error` — API error messages shown to members.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `error.offline` | You appear to be offline. Check your connection and try again. | به نظر می‌رسد آفلاین هستید. اتصال خود را بررسی و دوباره تلاش کنید. |
| `error.rateLimited` | Too many attempts. Please wait a minute and try again. | تلاش‌های زیاد. لطفاً یک دقیقه صبر کنید و دوباره تلاش کنید. |
| `error.backendUnavailable` | No VPN server is available right now. Your account is safe - try creating your key again in a few minutes. | در حال حاضر هیچ سرور VPN در دسترس نیست. حساب شما امن است. چند دقیقهٔ دیگر دوباره برای ساخت کلید تلاش کنید. |
| `error.configUnavailable` | Your configuration cannot be shown right now. Your app keeps the one it has; try again in a few minutes. | پیکربندی شما در حال حاضر قابل نمایش نیست. برنامهٔ شما همانی را که دارد نگه می‌دارد؛ چند دقیقهٔ دیگر دوباره تلاش کنید. |
| `error.generic` | Something went wrong. Please try again. | مشکلی پیش آمد. لطفاً دوباره تلاش کنید. |
| `error.captchaFailed` | The human check failed. Please complete it and try again. | بررسی انسانی ناموفق بود. لطفاً آن را کامل کنید و دوباره تلاش کنید. |
| `error.captchaUnconfigured` | The service is temporarily unavailable. Please try again in a few minutes. | سرویس موقتاً در دسترس نیست. لطفاً چند دقیقه دیگر دوباره تلاش کنید. |
| `error.renderTitle` | Something went wrong | مشکلی پیش آمد |
| `error.renderBody` | The page failed to render. This is a bug in the app, and refreshing usually fixes it. If it keeps happening, please report it. | صفحه نمایش داده نشد. این یک اشکال در برنامه است و معمولاً با بارگذاری دوباره برطرف می‌شود. اگر ادامه پیدا کرد، لطفاً آن را گزارش دهید. |
| `error.reloadPage` | Reload page | بارگذاری دوبارهٔ صفحه |
| `error.tryAgain` | Try again | تلاش دوباره |
| `error.sessionExpired` | Your session has ended. Please sign in again. | نشست شما پایان یافته است. لطفاً دوباره وارد شوید. |
| `error.invalidAccountId` | That account number wasn't recognized. Check it and try again. | آن شمارهٔ حساب شناخته نشد. آن را بررسی کنید و دوباره تلاش کنید. |
| `error.codeInvalid` | That code can't be redeemed. Check it for typos and try again. | این کد قابل استفاده نیست. بررسی کنید که درست نوشته باشید و دوباره تلاش کنید. |
| `error.changeInProgress` | Another change is already in progress - try again in a moment. | تغییر دیگری در حال انجام است. کمی بعد دوباره تلاش کنید. |
| `error.backendDisabled` | That option is currently unavailable. | آن گزینه در حال حاضر در دسترس نیست. |
| `error.noPeerTier` | Switching isn't available for your plan yet. | تغییر نوع سرور هنوز برای پلن شما ممکن نیست. |
| `error.deviceNotFound` | That device is no longer on your account. | آن دستگاه دیگر در حساب شما نیست. |
| `error.deviceUnsupported` | Your current server type doesn't support removing individual devices. | نوع سرور فعلی شما از حذف دستگاه‌های جداگانه پشتیبانی نمی‌کند. |
| `error.billing` | The payment service couldn't process this. Please try again later. | سرویس پرداخت نتوانست این را پردازش کند. لطفاً بعداً دوباره امتحان کنید. |
| `error.serverError` | The server had a problem handling this. Please try again in a few minutes. | سرور نتوانست این درخواست را انجام دهد. لطفاً چند دقیقهٔ دیگر دوباره تلاش کنید. |
| `error.modeUnavailable` | Your current connection mode is no longer available. Switch to another mode first, then try again. | حالت اتصال فعلی شما دیگر در دسترس نیست. ابتدا به حالت دیگری تغییر دهید، سپس دوباره امتحان کنید. |
| `error.noOtherServer` | There is no other server in this location right now. Please try again later. | در حال حاضر سرور دیگری در این مکان نیست. لطفاً بعداً دوباره تلاش کنید. |
| `error.switchServerUnsupported` | Switching servers is not available for this key. | تغییر سرور برای این کلید ممکن نیست. |
| `error.coinMinimum` | This amount is below that coin's minimum. Pick another coin or a longer term. | این مبلغ از حداقل آن ارز کمتر است. ارز دیگری یا مدت طولانی‌تری انتخاب کنید. |
| `error.coinUnavailable` | That coin isn't available right now. Pick another one. | آن ارز در حال حاضر در دسترس نیست. ارز دیگری انتخاب کنید. |
| `error.locationMembersOnly` | That location is for members. Upgrade your membership to use it. | آن مکان مخصوص اعضاست. برای استفاده از آن، عضویت خود را ارتقا دهید. |
| `error.locationSwitchMembership` | Changing your location is part of membership. | تغییر مکان بخشی از عضویت است. |
| `error.locationUnavailable` | That location cannot take your key right now. Please try again later. | آن مکان در حال حاضر نمی‌تواند کلید شما را بپذیرد. لطفاً بعداً دوباره تلاش کنید. |
| `error.locationSame` | Your key is already in that location. | کلید شما همین حالا در آن مکان است. |
| `error.accountDeletePaid` | This account has a paid membership. Reload the page and try again. | این حساب عضویت پولی دارد. صفحه را دوباره بارگذاری کنید و دوباره تلاش کنید. |
| `error.networkUnknown` | We couldn't read your network address. Try again later, or contact support. | نشانی شبکهٔ شما خوانده نشد. بعداً دوباره تلاش کنید یا با پشتیبانی تماس بگیرید. |
| `error.signInAgain` | Sign in again to do this. | برای انجام این کار دوباره وارد شوید. |
| `error.alreadySignedIn` | You are already signed in. Sign out before creating another account. | شما از قبل وارد شده‌اید. پیش از ساختن حساب دیگر، خارج شوید. |
| `error.noBetterLocation` | There is no better location for this key right now. | در حال حاضر مکان بهتری برای این کلید وجود ندارد. |
| `error.freeCapReached` | An account was already created from this network today. Sign in with your account number instead. | امروز از این شبکه یک حساب ساخته شده است. به‌جای آن با شمارهٔ حساب خود وارد شوید. |
| `error.countryDayLimit` | You can change your country a few times a day. Try again later. | در هر روز فقط چند بار می‌توانید کشور خود را تغییر دهید. بعداً دوباره تلاش کنید. |

## `setup` — The "set up your app" section: recommended VPN clients per platform, install steps.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `setup.title` | Set up your VPN app | برنامهٔ VPN خود را راه‌اندازی کنید |
| `setup.mirrorNotReady` | Imports your main link for now: your mirror link for this app is still being set up. Check back in a few minutes. | فعلاً لینک اصلی شما را وارد می‌کند: لینک آینهٔ شما برای این برنامه هنوز در حال آماده شدن است. چند دقیقهٔ دیگر دوباره سر بزنید. |
| `setup.xhttpOnly` | Only apps that work with XHTTP are shown. To use a different app, pick another connection mode. | فقط برنامه‌هایی نشان داده می‌شوند که با XHTTP کار می‌کنند. برای استفاده از برنامهٔ دیگر، حالت اتصال دیگری انتخاب کنید. |
| `setup.hysteriaOnly` | Only apps we have checked with Hysteria are shown. To use a different app, pick another connection mode. | فقط برنامه‌هایی نشان داده می‌شوند که با Hysteria بررسی کرده‌ایم. برای استفاده از برنامهٔ دیگر، حالت اتصال دیگری انتخاب کنید. |
| `setup.hysteriaNoApps` | No app we have checked with Hysteria runs on this platform yet. To connect this device, pick another connection mode. | هنوز هیچ‌کدام از برنامه‌هایی که با Hysteria بررسی کرده‌ایم روی این پلتفرم اجرا نمی‌شود. برای اتصال این دستگاه، حالت اتصال دیگری انتخاب کنید. |
| `setup.noApps` | No recommended apps for this platform yet - use any compatible client and add your subscription manually. | هنوز برنامهٔ پیشنهادی برای این پلتفرم نیست. از هر برنامهٔ سازگاری استفاده کنید و اشتراک خود را دستی اضافه کنید. |
| `setup.openSource` | Open source | متن‌باز |
| `setup.ipv6Works` | IPv6 ready | آماده برای IPv6 |
| `setup.ipv4Only` | IPv4 only | فقط IPv4 |
| `setup.proprietary` | Proprietary | اختصاصی |
| `setup.easeEasy` | Easy to use | استفادهٔ آسان |
| `setup.easeAdvanced` | Advanced | پیشرفته |
| `setup.viewSource` | Source | کد منبع |
| `setup.android` | Android | اندروید |
| `setup.ios` | iPhone / iPad | آیفون / آی‌پد |
| `setup.windows` | Windows | ویندوز |
| `setup.desktop` | macOS / Linux | مک / لینوکس |
| `setup.step.import` | Open it, add a subscription / profile, and paste your link | آن را باز کنید، یک اشتراک/پروفایل اضافه کنید و لینک خود را جای‌گذاری کنید |
| `setup.step.importConfig` | Open it, choose to add servers manually, and enter the configuration shown below | آن را باز کنید، افزودن دستی سرور را انتخاب کنید و پیکربندی‌ای را که در پایین نشان داده شده وارد کنید |
| `setup.noDeviceLimit` | no device limit | بدون محدودیت دستگاه |
| `setup.hwidNote` | On a device-limited plan, turn on "device identification" (HWID) in the app's settings so your device is recognized. | اگر پلن شما محدودیت دستگاه دارد، «شناسایی دستگاه» (HWID) را در تنظیمات برنامه روشن کنید تا دستگاهتان شناخته شود. |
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
| `setup.clientDesc.clashMetaForAndroid` | The Android app from the team behind the Clash (mihomo) core. Imports with one tap. | برنامهٔ اندرویدی از تیم سازندهٔ هستهٔ Clash (mihomo). با یک ضربه وارد می‌کند. |
| `setup.clientDesc.mihomoParty` | A friendly desktop app for the Clash (mihomo) core. Paste your subscription link to import. | برنامهٔ دسکتاپی دوستانه برای هستهٔ Clash (mihomo). برای واردکردن، لینک اشتراک خود را جای‌گذاری کنید. |
| `setup.clientDesc.throne` | An advanced desktop client that honors your plan's device limit, with solid Linux support. Expect manual setup. | کلاینت دسکتاپی پیشرفته‌ای که به محدودیت دستگاه پلن شما احترام می‌گذارد و پشتیبانی خوبی از لینوکس دارد. منتظر راه‌اندازی دستی باشید. |
| `setup.clientDesc.shadowrocket` | A paid, closed-source iOS app that is popular and reliable. Worth using if you already own it; the open-source apps above do the same job for free. | برنامهٔ iOS پولی و بسته‌متنی که محبوب و قابل اعتماد است. اگر از قبل آن را دارید ارزش استفاده دارد؛ برنامه‌های متن‌باز بالا همان کار را رایگان انجام می‌دهند. |
| `setup.clientDesc.outline` | The simplest experience there is: paste your access key and connect. Only works with Outline (Shadowsocks) access keys. | ساده‌ترین تجربه‌ای که هست: کلید دسترسی خود را جای‌گذاری کنید و وصل شوید. فقط با کلیدهای دسترسی Outline (Shadowsocks) کار می‌کند. |
| `setup.notRecommended.title` | Not recommended | پیشنهاد نمی‌شود |
| `setup.notRecommended.intro` | These apps don't pick up our new servers on their own. After we change servers they stop connecting until you refresh them. | این برنامه‌ها سرورهای جدید ما را خودشان دریافت نمی‌کنند. وقتی سرورها را عوض کنیم، تا آن‌ها را به‌روز نکنید وصل نمی‌شوند. |
| `setup.notRecommended.refreshOffTitle` | Need an update from you | باید خودتان به‌روزشان کنید |
| `setup.notRecommended.refreshOffBody` | When one of these stops connecting, update your key in the app, then disconnect and connect again. | وقتی یکی از این‌ها دیگر وصل نشد، کلیدتان را در برنامه به‌روز کنید، بعد اتصال را قطع کنید و دوباره وصل شوید. |
| `setup.notRecommended.manualOnlyTitle` | Need a manual refresh | به‌روزرسانی دستی لازم دارند |
| `setup.notRecommended.manualOnlyBody` | When it stops connecting, open the app and refresh your subscription. | وقتی دیگر وصل نشد، برنامه را باز کنید و اشتراکتان را به‌روز کنید. |
| `setup.notRecommended.unverifiedTitle` | Not checked yet | هنوز بررسی نشده |
| `setup.notRecommended.unverifiedBody` | We haven't confirmed it picks up new servers on its own. When it stops connecting, refresh your subscription in the app. | هنوز مطمئن نشده‌ایم که سرورهای جدید را خودش دریافت می‌کند. وقتی دیگر وصل نشد، اشتراکتان را در برنامه به‌روز کنید. |
| `setup.notRecommended.noneRecommended` | None of the apps for this device update your key by themselves. You can still use one: read its note below. | هیچ‌کدام از برنامه‌های این دستگاه کلید شما را خودشان به‌روز نمی‌کنند. باز هم می‌توانید از یکی از آن‌ها استفاده کنید: توضیح زیر آن را بخوانید. |
| `setup.fixSteps.hiddify` | Stopped connecting? Open Hiddify and tap the round arrow next to FreeSocks. | دیگر وصل نمی‌شود؟ Hiddify را باز کنید و روی فلش گرد کنار FreeSocks بزنید. |
| `setup.fixSteps.singBox` | Stopped connecting? In sing-box, tap the square button to stop. Under Profiles, tap the round arrow, then tap the play button. | دیگر وصل نمی‌شود؟ در sing-box روی دکمهٔ مربعی بزنید تا متوقف شود. در «پروفایل‌ها» روی فلش گرد بزنید و بعد دکمهٔ پخش را بزنید. |
| `setup.fixSteps.clashMetaForAndroid` | Stopped connecting? Tap Running to stop. Open Profile and tap the round arrows at the top. Go back and tap Tap to start. | دیگر وصل نمی‌شود؟ روی «Running» (در حال اجرا) بزنید تا متوقف شود. «Profile» (پروفایل) را باز کنید و روی فلش‌های گرد بالای صفحه بزنید. برگردید و روی «Tap to start» (شروع) بزنید. |
| `setup.fixSteps.flclash` | Stopped connecting? Tap the power button to stop. Tap the round arrow next to Profile, then tap the power button again. | دیگر وصل نمی‌شود؟ روی دکمهٔ روشن/خاموش بزنید تا متوقف شود. روی فلش گرد کنار «Profile» (پروفایل) بزنید و بعد دوباره دکمهٔ روشن/خاموش را بزنید. |
| `setup.fixSteps.karing` | Stopped connecting? Open My Profiles and tap the cloud next to the date. Go back, tap the shield to disconnect, then tap it again. | دیگر وصل نمی‌شود؟ «پروفایل‌ها» را باز کنید و روی ابر کنار تاریخ بزنید. برگردید، روی سپر بزنید تا اتصال قطع شود و بعد دوباره روی آن بزنید. |
| `setup.fixSteps.outline` | Stopped connecting? Tap Disconnect, then Connect. | دیگر وصل نمی‌شود؟ روی «قطع اتصال» و بعد روی «متصل کردن» بزنید. |
| `setup.fixSteps.v2rayng` | Stopped connecting? Open v2rayNG and tap the round arrow next to FreeSocks. Then tap the square button to stop, and tap it again to start. | دیگر وصل نمی‌شود؟ v2rayNG را باز کنید و روی فلش گرد کنار FreeSocks بزنید. بعد روی دکمهٔ مربعی بزنید تا متوقف شود و دوباره روی آن بزنید تا شروع شود. |
| `setup.fixSteps.v2rayn` | Stopped connecting? In v2rayN, open Subscription Group and choose Update subscriptions without proxy. | دیگر وصل نمی‌شود؟ در v2rayN، «گروه اشتراک» را باز کنید و «اشتراک را بدون پروکسی به روز شود» را انتخاب کنید. |
| `setup.autoUpdate.v2rayn` | To let v2rayN update by itself, open Subscription Group, then Subscription group settings. Click your key, choose Edit, and type 60 next to Automatic update interval (minutes). | برای اینکه v2rayN خودش به‌روز شود، «گروه اشتراک» و بعد «تنظیم گروه اشتراک» را باز کنید. روی کلیدتان کلیک کنید، «ویرایش» را بزنید و جلوی «فاصله به روز رسانی خودکار (دقیقه)» عدد 60 را بنویسید. |
| `setup.pick.intro` | Install one of these apps, then add your key to it. If it stops connecting, disconnect, update your key in the app, then connect again. | یکی از این برنامه‌ها را نصب کنید و کلیدتان را به آن اضافه کنید. اگر دیگر وصل نشد، اتصال را قطع کنید، کلیدتان را در برنامه به‌روز کنید و دوباره وصل شوید. |
| `setup.pick.ourPick` | Our pick for {platform} | انتخاب ما برای {platform} |
| `setup.pick.installApp` | Install {app} | {app} را نصب کنید |
| `setup.pick.installFrom` | Get it on {store} | دریافت از {store} |
| `setup.pick.addKey` | Add your key | کلیدتان را اضافه کنید |
| `setup.pick.addTo` | Add to {app} | افزودن به {app} |
| `setup.pick.pasteHint` | Open the app, add a subscription and paste your key. | برنامه را باز کنید، یک اشتراک اضافه کنید و کلیدتان را جای‌گذاری کنید. |
| `setup.pick.pasteHintV2rayn` | Click inside the v2rayN window and press Ctrl+V. Then open Subscription Group and choose Update subscriptions without proxy. Click your server and press Enter. | داخل پنجرهٔ v2rayN کلیک کنید و Ctrl+V را بزنید. بعد «گروه اشتراک» را باز کنید و «اشتراک را بدون پروکسی به روز شود» را انتخاب کنید. روی سرورتان کلیک کنید و Enter را بزنید. |
| `setup.pick.copyKey` | Copy key | کپی کلید |
| `setup.pick.keyCopied` | Copied | کپی شد |
| `setup.pick.showQr` | Show QR code | نمایش کد QR |
| `setup.pick.hideQr` | Hide QR code | پنهان کردن کد QR |
| `setup.pick.qrHint` | Scan with the phone you want to set up. It opens {app} and adds your key. | با گوشی‌ای که می‌خواهید راه‌اندازی کنید اسکن کنید. {app} باز می‌شود و کلیدتان اضافه می‌شود. |
| `setup.pick.connect` | Open {app} and tap Connect | {app} را باز کنید و دکمهٔ اتصال را بزنید |
| `setup.pick.about` | About {app} | دربارهٔ {app} |
| `setup.pick.otherApps` | Other apps that work | برنامه‌های دیگری که کار می‌کنند |
| `setup.pick.noDeviceId` | This app doesn't identify your device, so each launch can use up one of your device slots. | این برنامه دستگاه شما را معرفی نمی‌کند، پس هر بار باز شدن آن ممکن است یکی از جایگاه‌های دستگاه شما را پر کند. |
| `setup.pick.installBlocked` | Doesn't open for you? | برایتان باز نمی‌شود؟ |
| `setup.pick.installGithub` | Download from GitHub | دانلود از GitHub |
| `setup.pick.installApk` | Download the app | دانلود برنامه |
| `setup.pick.installWebsite` | Go to the download page | رفتن به صفحهٔ دانلود |
| `setup.pick.introRawConfig` | Install one of these apps, then add the configuration from this page to it. | یکی از این برنامه‌ها را نصب کنید و بعد پیکربندی همین صفحه را به آن اضافه کنید. |
| `setup.store.tryOther` | Not in your App Store? Try one of the other apps below. | در App Store شما نیست؟ یکی از برنامه‌های دیگر پایین را امتحان کنید. |
| `setup.store.noneTitle` | Get the app from another country's App Store | برنامه را از App Store کشور دیگری بگیرید |
| `setup.store.noneBody` | The App Store in {country} doesn't have these apps, but App Stores in other countries do. You can install one with a second Apple Account. An Android phone or a computer doesn't need one: pick it above. | این برنامه‌ها در App Store کشور {country} نیستند، اما در App Store کشورهای دیگر هستند. می‌توانید با یک حساب اپل (Apple Account) دوم یکی از آن‌ها را نصب کنید. گوشی اندروید یا کامپیوتر به این حساب نیازی ندارد: آن را از بالا انتخاب کنید. |
| `setup.store.howTitle` | Show me how | نشانم بده چطور |
| `setup.store.howCreate` | Create a second Apple Account and choose another country for it: | یک حساب اپل (Apple Account) دوم بسازید و کشور دیگری برای آن انتخاب کنید: |
| `setup.store.howKeepMain` | Leave the country of your main account as it is, because it can be hard to change back. | کشور حساب اصلی‌تان را عوض نکنید، چون ممکن است برگرداندن آن سخت باشد. |
| `setup.store.howSignIn` | On your iPhone or iPad, open Settings, tap your name, then Media & Purchases, and sign out there. Then sign in to the App Store with the second account. Your iCloud stays on your main account. | در آیفون یا آی‌پد، تنظیمات (Settings) را باز کنید، روی نام خودتان و بعد روی «Media & Purchases» (رسانه و خریدها) بزنید و همان‌جا از حساب خارج شوید. بعد با حساب دوم وارد App Store شوید. iCloud شما روی حساب اصلی‌تان می‌ماند. |
| `setup.store.howInstall` | Install the app with the steps below. To update it later, sign in to the App Store with the second account again. | برنامه را با مراحل پایین نصب کنید. برای به‌روزرسانی آن در آینده، دوباره با حساب دوم وارد App Store شوید. |
| `setup.store.howWarning` | Only use an account you made yourself. Someone who shares or sells an account can take it back, and can lock your phone if you use it for iCloud. | فقط از حسابی استفاده کنید که خودتان ساخته‌اید. کسی که حسابی را به اشتراک می‌گذارد یا می‌فروشد می‌تواند آن را پس بگیرد، و اگر از آن برای iCloud استفاده کنید می‌تواند گوشی شما را قفل کند. |
| `setup.store.haveOne` | Already have {apps}? Find it below and start at step 2. | از قبل {apps} دارید؟ آن را پایین پیدا کنید و از مرحلهٔ ۲ شروع کنید. |
| `setup.store.missingTitle` | Not in the App Store in {country} | در App Store کشور {country} نیست |
| `setup.store.missingBody` | Already have one? Open it here and start at step 2. To install one, you need an Apple Account from another country. | از قبل یکی دارید؟ اینجا بازش کنید و از مرحلهٔ ۲ شروع کنید. برای نصب کردن، به یک حساب اپل (Apple Account) از کشور دیگری نیاز دارید. |

## `mirror` — The "trouble connecting? try a mirror" fallback flow.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `mirror.disclosure` | Trouble connecting? | مشکل در اتصال دارید؟ |
| `mirror.explainer` | If your normal subscription link won't connect where you are, add a mirror link below. It serves the same key from a different host that may not be blocked. | اگر لینک اشتراک معمولی شما در محل شما وصل نمی‌شود، یک لینک آینه از پایین اضافه کنید. همان کلید را از میزبانی دیگر که ممکن است مسدود نباشد ارائه می‌دهد. |
| `mirror.unavailable` | Mirrors aren't available on this deployment right now - there are no mirror links to add. | آینه‌ها در حال حاضر اینجا در دسترس نیستند و لینک آینه‌ای برای افزودن نیست. |
| `mirror.addedLabel` | Your mirror links | لینک‌های آینهٔ شما |
| `mirror.addYoursHint` | Add the link for your app as an extra subscription, then try connecting. | لینک مربوط به برنامهٔ خود را به‌عنوان یک اشتراک اضافه وارد کنید و بعد وصل شدن را امتحان کنید. |
| `mirror.formatMost` | For most apps | برای بیشتر برنامه‌ها |
| `mirror.formatFor` | For {apps} | برای {apps} |
| `mirror.regionLabel` | Your region | منطقهٔ شما |
| `mirror.regionGlobal` | Global (any region) | جهانی (هر منطقه) |
| `mirror.regionNotStored` | Used only to pick a nearby mirror - it isn't stored. | فقط برای انتخاب یک آینهٔ نزدیک استفاده می‌شود و ذخیره نمی‌شود. |
| `mirror.getButton` | Get a mirror link | دریافت لینک آینه |
| `mirror.tryAnother` | Try another mirror | امتحان آینهٔ دیگر |
| `mirror.working` | Working… | در حال انجام… |
| `mirror.capped` | You've added the maximum number of mirrors. | به حداکثر تعداد آینه‌ها رسیده‌اید. |
| `mirror.exhausted` | No more mirrors are available for your region right now. | در حال حاضر آینهٔ دیگری برای منطقهٔ شما موجود نیست. |
| `mirror.noSubscription` | Create your key first, then you can add a mirror. | ابتدا کلید خود را بسازید، سپس می‌توانید آینه اضافه کنید. |
| `mirror.failed` | Couldn't add a mirror just now. Please try again in a minute. | الان نتوانستیم آینه‌ای اضافه کنیم. لطفاً یک دقیقهٔ دیگر دوباره تلاش کنید. |
| `mirror.removeAll` | Remove all mirrors | حذف همهٔ آینه‌ها |
| `mirror.errorToast` | Couldn't add a mirror | افزودن آینه ممکن نشد |
| `mirror.removedToast` | Mirrors removed | آینه‌ها حذف شدند |
| `mirror.quickLabel` | First, try moving servers | اول سرور را عوض کنید |
| `mirror.quickHint` | A blocked or overloaded server is the most common cause. Switching keeps your link the same; picking a new location creates a new key. | رایج‌ترین علت، سرور مسدود یا شلوغ است. با تغییر سرور لینک شما همان می‌ماند؛ با انتخاب مکان جدید یک کلید جدید ساخته می‌شود. |
| `mirror.pickLocation` | Pick a different location | انتخاب مکان دیگر |
| `mirror.countryHelp` | A mirror link is a fixed copy of your settings, so it can't tell where you are. Tell us, and we'll set it up for that country. | لینک آینه یک کپی ثابت از تنظیمات شماست، پس نمی‌تواند بفهمد کجا هستید. به ما بگویید تا آن را برای همان کشور تنظیم کنیم. |
| `mirror.setFor` | Your mirror links are set up for {country}. | لینک‌های آینهٔ شما برای {country} تنظیم شده‌اند. |
| `mirror.setForNone` | Your mirror links aren't set up for any country. | لینک‌های آینهٔ شما برای هیچ کشوری تنظیم نشده‌اند. |
| `mirror.notSetPrompt` | Your mirror links aren't set up for a country. Pick yours so they work better there. | لینک‌های آینهٔ شما برای کشوری تنظیم نشده‌اند. کشورتان را انتخاب کنید تا آنجا بهتر کار کنند. |
| `mirror.willUpdate` | Your mirror links will update in a few minutes. Your app picks it up at its next refresh. | لینک‌های آینهٔ شما تا چند دقیقهٔ دیگر به‌روز می‌شوند. برنامهٔ شما تغییر را در به‌روزرسانی بعدی‌اش می‌گیرد. |
| `mirror.saveCountry` | Save | ذخیره |
| `mirror.modeLabel` | Try another way to connect | روش اتصال دیگری را امتحان کنید |
| `mirror.modeHint` | It reaches our servers in a different way, so it can work where yours is blocked. Your link stays the same. | از راه دیگری به سرورهای ما می‌رسد، پس ممکن است جایی که روش فعلی شما مسدود است کار کند. لینک شما همان می‌ماند. |
| `mirror.modeHintRaw` | It reaches our servers in a different way, so it can work where yours is blocked. After you switch, you add a link to your app. | از راه دیگری به سرورهای ما می‌رسد، پس ممکن است جایی که روش فعلی شما مسدود است کار کند. پس از تغییر، یک لینک به برنامه‌تان اضافه می‌کنید. |
| `mirror.modeAction` | Switch to {mode} | تغییر به {mode} |

## `mirrorSuggest` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `mirrorSuggest.title` | The main link may be blocked in {country} | ممکن است لینک اصلی در {country} مسدود باشد |
| `mirrorSuggest.body` | Your app fetches your key from our main website, and networks in {country} often block it. A mirror link serves the same key from a different host that is harder to block. | برنامهٔ شما کلیدتان را از وب‌سایت اصلی ما می‌گیرد و شبکه‌ها در {country} اغلب آن را مسدود می‌کنند. لینک آینه همان کلید را از میزبان دیگری می‌دهد که مسدود کردنش سخت‌تر است. |
| `mirrorSuggest.recommend` | We recommend adding a mirror link to your app instead of the main link. | پیشنهاد می‌کنیم به‌جای لینک اصلی، یک لینک آینه به برنامه‌تان اضافه کنید. |
| `mirrorSuggest.create` | Create a mirror link | ساخت لینک آینه |
| `mirrorSuggest.chooseLabel` | Which link should your app use? | برنامهٔ شما از کدام لینک استفاده کند؟ |
| `mirrorSuggest.optionMirror` | Mirror link | لینک آینه |
| `mirrorSuggest.optionMirrorHint` | Served from another host, harder to block. | از میزبان دیگری ارائه می‌شود و مسدود کردنش سخت‌تر است. |
| `mirrorSuggest.optionMain` | Main link | لینک اصلی |
| `mirrorSuggest.optionMainHint` | Served from our main website. | از وب‌سایت اصلی ما ارائه می‌شود. |
| `mirrorSuggest.recommended` | Recommended | پیشنهاد ما |
| `mirrorSuggest.chooseHint` | Copy, download, the QR code and the app buttons below use the link you pick. Clash and sing-box apps read the mirror in their own format: use the link under each one below. | کپی، دانلود، کد QR و دکمه‌های برنامه‌ها در پایین از لینکی استفاده می‌کنند که انتخاب می‌کنید. برنامه‌های Clash و sing-box آینه را با قالب خودشان می‌خوانند: از لینک زیر هر کدام در پایین استفاده کنید. |

## `rawconfig` — The raw-configuration viewer (privacy mode delivers config text, not a URL).

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `rawconfig.disclosure` | Show raw configuration | نمایش پیکربندی خام |
| `rawconfig.title` | Your configuration | پیکربندی شما |
| `rawconfig.explainer` | Your full VPN configuration, fetched over an encrypted channel so it never crosses a CDN in plain text. Copy it into your app by hand instead of using a subscription link. | پیکربندی کامل VPN شما، که از یک کانال رمزگذاری‌شده دریافت می‌شود تا هرگز به‌صورت متن ساده از CDN عبور نکند. به‌جای استفاده از لینک اشتراک، آن را دستی در برنامه‌تان کپی کنید. |
| `rawconfig.addHint` | Paste these server entries into your VPN app manually. | این موارد سرور را دستی در برنامهٔ VPN خود جای‌گذاری کنید. |
| `rawconfig.confirmTitle` | Show the raw configuration? | پیکربندی خام نمایش داده شود؟ |
| `rawconfig.confirmBody` | These connection details are a snapshot and can change at any time, so a copied configuration may stop working without warning. In Freedom Mode, your subscription link is the best way to connect - it updates automatically when servers change. | این جزئیات اتصال مربوط به همین لحظه‌اند و هر زمان ممکن است تغییر کنند، پس پیکربندی کپی‌شده ممکن است بدون هشدار از کار بیفتد. در حالت آزادی، لینک اشتراک شما بهترین راه اتصال است، چون وقتی سرورها عوض می‌شوند خودکار به‌روز می‌شود. |
| `rawconfig.confirmCta` | Show configuration | نمایش پیکربندی |

## `advanced` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `advanced.disclosure` | Advanced settings | تنظیمات پیشرفته |
| `advanced.someOn` | Changed | تغییر کرده |
| `advanced.explainer` | Options for the configuration your apps download through your subscription link and mirror links. They apply to Clash and Mihomo apps such as Clash Verge, FlClash, Clash Meta for Android, Clash Party and Stash. | گزینه‌هایی برای پیکربندی‌ای که برنامه‌هایتان از راه لینک اشتراک و لینک‌های آینهٔ شما دانلود می‌کنند. این گزینه‌ها برای برنامه‌های Clash و Mihomo مانند Clash Verge، FlClash، Clash Meta for Android، Clash Party و Stash هستند. |
| `advanced.confirmTitle` | Change advanced settings? | تنظیمات پیشرفته را تغییر می‌دهید؟ |
| `advanced.confirmBody` | These settings change the configuration your apps download. Leave them as they are unless you know you need them: the wrong setting can stop websites from loading while you are connected. | این تنظیمات پیکربندی‌ای را که برنامه‌هایتان دانلود می‌کنند تغییر می‌دهند. اگر مطمئن نیستید که به آن‌ها نیاز دارید، دست نزنید: تنظیم اشتباه می‌تواند وقتی وصل هستید جلوی باز شدن وب‌سایت‌ها را بگیرد. |
| `advanced.confirmCta` | Show advanced settings | نمایش تنظیمات پیشرفته |
| `advanced.ownResolver.label` | I run my own DNS resolver | من سرور DNS خودم را اجرا می‌کنم |
| `advanced.ownResolver.help` | For a DNS resolver on this device, such as dnscrypt-proxy. Your app then answers name lookups with real addresses instead of placeholder ones, so your resolver never keeps an address that stops working. | برای سرور DNS روی همین دستگاه، مانند dnscrypt-proxy. در این صورت برنامهٔ شما به جست‌وجوی نام‌ها با آدرس‌های واقعی پاسخ می‌دهد، نه آدرس‌های موقت، و سرور DNS شما هیچ‌وقت آدرسی را نگه نمی‌دارد که از کار می‌افتد. |
| `advanced.ownResolver.appHint` | Your app's own TUN setting still sends DNS (port 53) through the VPN. Apps such as FlClash and Clash Verge set this DNS hijack in their own settings, not in this configuration. | تنظیم TUN در خود برنامهٔ شما همچنان DNS (پورت 53) را از VPN عبور می‌دهد. برنامه‌هایی مانند FlClash و Clash Verge این هدایت DNS را در تنظیمات خودشان دارند، نه در این پیکربندی. |
| `advanced.applyHint` | Changes reach your app the next time it updates your subscription. To apply them sooner, wait a minute after saving, then update the subscription in your app. | تغییرات دفعهٔ بعد که برنامه اشتراک شما را به‌روز کند به آن می‌رسد. اگر زودتر می‌خواهید، پس از ذخیره یک دقیقه صبر کنید و بعد اشتراک را در برنامه‌تان به‌روز کنید. |
| `advanced.saved` | Advanced settings saved | تنظیمات پیشرفته ذخیره شد |

## `region` — The "Where are you connecting from?" question (account page, sign-up, mirror request). On the account page a "Why we ask" dropdown lists `whyNames`..`whyPlace` as bullet points under `whyUse`, so they are lowercase fragments.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `region.title` | Where are you connecting from? | از کجا وصل می‌شوید؟ |
| `region.help` | Leave this on Automatic unless connecting is unreliable. | اگر اتصالتان مشکلی ندارد، این را روی «خودکار» بگذارید. |
| `region.why` | Why we ask | چرا می‌پرسیم |
| `region.whyUse` | We use it only to choose what works where you are: | فقط برای انتخاب چیزی که در محل شما کار می‌کند از آن استفاده می‌کنیم: |
| `region.whyNames` | the website names your key uses | نام وب‌سایت‌هایی که کلید شما به کار می‌برد |
| `region.whyAddresses` | the addresses it connects to first | آدرس‌هایی که اول به آن‌ها وصل می‌شود |
| `region.whyMode` | the connection mode we suggest | حالت اتصالی که پیشنهاد می‌کنیم |
| `region.whyPlace` | where a new key is placed, if you pick a country | جایی که کلید جدید قرار می‌گیرد، اگر کشوری انتخاب کنید |
| `region.whyApps` | the apps we suggest for an iPhone (each country has its own App Store) | برنامه‌هایی که برای آیفون پیشنهاد می‌کنیم (هر کشور App Store خودش را دارد) |
| `region.whyKept` | It is kept with your key, deleted with it, and never shared. | همراه کلید شما نگه داشته می‌شود، با آن حذف می‌شود و هرگز با کسی به اشتراک گذاشته نمی‌شود. |
| `region.whyDetect` | On Automatic, we keep the country we guess from your connection and forget it {days} days after we last see you there. | در حالت خودکار، کشوری را که از اتصال شما حدس می‌زنیم نگه می‌داریم و {days} روز پس از آخرین باری که شما را آنجا ببینیم فراموشش می‌کنیم. |
| `region.automatic` | Automatic | خودکار |
| `region.elsewhere` | Somewhere else, or I'd rather not say | جای دیگر، یا ترجیح می‌دهم نگویم |
| `region.guessed` | We think you're connecting from {country}. | فکر می‌کنیم از {country} وصل می‌شوید. |
| `region.chosen` | You told us you're connecting from {country}. | به ما گفته‌اید که از {country} وصل می‌شوید. |
| `region.chosenElsewhere` | You opted out: we do not use your location. | شما انصراف داده‌اید: از مکان شما استفاده نمی‌کنیم. |
| `region.change` | Change | تغییر |
| `region.saved` | Saved. Refresh your app to pick up the change. | ذخیره شد. برای دریافت تغییر، برنامه‌تان را به‌روز کنید. |
| `region.failed` | That did not save. Try again. | ذخیره نشد. دوباره تلاش کنید. |
| `region.tooOften` | You can change your country a few times a day. Try again tomorrow. | کشورتان را فقط چند بار در روز می‌توانید عوض کنید. فردا دوباره تلاش کنید. |
| `region.exitFaster` | From {country}, {location} is usually faster than where your key is now. | از {country}، مکان {location} معمولاً سریع‌تر از جای فعلی کلید شماست. |
| `region.exitMove` | Move my key there | کلیدم را به آنجا منتقل کن |
| `region.exitConfirm` | Your key moves there once. Your link stays the same, so there is nothing to import again, and you stay on Automatic. | کلید شما یک بار به آنجا منتقل می‌شود. لینک شما همان می‌ماند، پس لازم نیست چیزی را دوباره وارد کنید، و روی «خودکار» می‌مانید. |
| `region.exitMoveNow` | Move it | منتقل کن |
| `region.exitMoved` | Your key moved. Refresh your app to pick up the change. | کلید شما منتقل شد. برای دریافت تغییر، برنامه‌تان را به‌روز کنید. |
| `region.exitFailed` | Your key did not move. Try again later. | کلید شما منتقل نشد. بعداً دوباره تلاش کنید. |
| `region.signupHelp` | We use this to give you server names and addresses that work in your country. It's saved with your key, never shared, and you can change it any time on your account page. | از این استفاده می‌کنیم تا نام‌ها و آدرس‌های سروری به شما بدهیم که در کشورتان کار می‌کنند. همراه کلیدتان ذخیره می‌شود، هرگز به اشتراک گذاشته نمی‌شود و هر زمان می‌توانید آن را در صفحهٔ حسابتان عوض کنید. |
| `region.choose` | Choose one | یکی را انتخاب کنید |
| `region.prefilled` | We filled this in from your connection. Change it if it's wrong. | این را از روی اتصال شما پر کردیم. اگر اشتباه است، عوضش کنید. |
| `region.required` | Choose where you're connecting from, or pick Somewhere else. | انتخاب کنید از کجا وصل می‌شوید، یا «جای دیگر» را انتخاب کنید. |
| `region.alsoMirrors` | This also shapes your mirror links. | این روی لینک‌های آینهٔ شما هم اثر دارد. |
| `region.automaticMirrorWarn` | Automatic doesn't apply to mirror links. They won't be set up for any country. | «خودکار» برای لینک‌های آینه کاربرد ندارد. آن‌ها برای هیچ کشوری تنظیم نخواهند شد. |

## `delivery` — The connection-mode picker: "Beat censorship" (for censored countries) vs "Maximum privacy" (for open internet), plus the switch-confirmation dialog.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `delivery.privacyWarnTitle` | {mode} probably won't connect from {country} | {mode} احتمالاً از {country} وصل نمی‌شود |
| `delivery.privacyWarnBody` | It isn't made to get past blocking. {freedom} is. | برای عبور از مسدودسازی ساخته نشده است. {freedom} برای همین کار است. |
| `delivery.privacyWarnUse` | Use {freedom} | استفاده از {freedom} |
| `delivery.privacyWarnStay` | Stay on {freedom} | ماندن در {freedom} |
| `delivery.privacyWarnAnyway` | Use {mode} anyway | با این حال استفاده از {mode} |
| `delivery.leaveRawBody` | This moves your key to {label}. The configuration in your app will stop working, so add your subscription link to your app after you switch. | این کار کلید شما را به {label} منتقل می‌کند. پیکربندی داخل برنامهٔ شما از کار می‌افتد، پس بعد از تغییر، لینک اشتراک خود را به برنامه‌تان اضافه کنید. |
| `delivery.leaveRawSuccess` | The configuration in your app no longer works. Add your subscription link to your app instead. | پیکربندی داخل برنامهٔ شما دیگر کار نمی‌کند. به‌جای آن، لینک اشتراک خود را به برنامه‌تان اضافه کنید. |
| `delivery.privateSwitchBody` | By default, your old links cannot fetch the new configuration. Copy it from your account to each device after switching. | به‌طور پیش‌فرض، لینک‌های قبلی شما نمی‌توانند پیکربندی جدید را دریافت کنند. پس از تغییر حالت، آن را از حساب خود در هر دستگاه کپی کنید. |
| `delivery.keepUnsealedUrls` | Keep my existing links and mirrors. Anyone with a link, including a service that saw it, can then fetch my new configuration without signing in. | لینک‌ها و آینه‌های فعلی‌ام را نگه دار. در این صورت هر کسی که یکی از لینک‌ها را داشته باشد، از جمله سرویسی که آن را دیده است، می‌تواند بدون ورود به حساب، پیکربندی جدیدم را دریافت کند. |
| `delivery.privateSwitchSuccess` | Copy the new configuration from your account to each device. Your previous subscription links cannot fetch it. | پیکربندی جدید را از حساب خود در هر دستگاه کپی کنید. لینک‌های اشتراک قبلی شما نمی‌توانند آن را دریافت کنند. |
| `delivery.title` | Connection mode | حالت اتصال |
| `delivery.subtitle` | Not sure? Keep the one that's already picked. Saved on this device only, and you can change it anytime. | مطمئن نیستید؟ همانی را که انتخاب شده نگه دارید. فقط روی همین دستگاه ذخیره می‌شود و هر زمان می‌توانید عوضش کنید. |
| `delivery.subtitleServer` | If you have trouble connecting, a different choice can help. Your link stays the same. | اگر در اتصال مشکل دارید، شاید انتخاب دیگری کمک کند. لینک شما همان می‌ماند. |
| `delivery.subtitleSignup` | Not sure? Keep the one that's already picked. You can change it anytime. | مطمئن نیستید؟ همانی را که انتخاب شده نگه دارید. هر زمان می‌توانید عوضش کنید. |
| `delivery.freedomTitle` | Freedom Mode | حالت آزادی |
| `delivery.freedomAudience` | Gets past blocking. Pick this if websites, apps or VPNs are blocked where you are. | از مسدودسازی عبور می‌کند. اگر وب‌سایت‌ها، برنامه‌ها یا سرویس‌های VPN در محل شما مسدودند، این را انتخاب کنید. |
| `delivery.freedomBody` | Made to keep connecting on networks that try to stop it. | طوری ساخته شده که در شبکه‌هایی که می‌خواهند جلویش را بگیرند هم وصل بماند. |
| `delivery.freedomWsTitle` | WebSocket | WebSocket |
| `delivery.freedomWsBody` | A good first choice. It works in every app we list. | انتخاب اول خوبی است. در همهٔ برنامه‌هایی که معرفی می‌کنیم کار می‌کند. |
| `delivery.freedomRealityTitle` | REALITY | REALITY |
| `delivery.freedomRealityBody` | Harder to block. Try it when WebSocket doesn't connect. You copy the configuration into your app by hand. | مسدود کردنش سخت‌تر است. وقتی WebSocket وصل نمی‌شود امتحانش کنید. پیکربندی را دستی در برنامه‌تان کپی می‌کنید. |
| `delivery.freedomRealityLinkBody` | Harder to block. Try it when WebSocket doesn't connect. | مسدود کردنش سخت‌تر است. وقتی WebSocket وصل نمی‌شود امتحانش کنید. |
| `delivery.freedomAutoTitle` | Automatic | خودکار |
| `delivery.freedomAutoBody` | Your app tries each way to connect and uses one that works. | برنامهٔ شما همهٔ روش‌های اتصال را امتحان می‌کند و از روشی که کار کند استفاده می‌کند. |
| `delivery.bundleIncludes` | Includes {modes}. | شامل {modes}. |
| `delivery.bundleHint` | If one stops working, pick another in your app. | اگر یکی از کار افتاد، در برنامه‌تان یکی دیگر را انتخاب کنید. |
| `delivery.freedomXhttpTitle` | XHTTP | XHTTP |
| `delivery.freedomXhttpBody` | One more to try when the others get cut off. It needs an up-to-date Hiddify, v2rayNG, v2rayN, Throne or Clash app. It doesn't work in sing-box or Karing. | یک گزینهٔ دیگر برای وقتی که بقیه قطع می‌شوند. به نسخهٔ به‌روز Hiddify، v2rayNG، v2rayN، Throne یا یک برنامهٔ Clash نیاز دارد. در sing-box و Karing کار نمی‌کند. |
| `delivery.privacyTitle` | Privacy Mode | حالت حریم خصوصی |
| `delivery.privacyAudience` | More privacy where the internet is open. Not made to get past blocking. | حریم خصوصی بیشتر در جایی که اینترنت آزاد است. برای عبور از مسدودسازی ساخته نشده است. |
| `delivery.privacyBody` | You share one address with everyone else in this mode, so your traffic blends in with theirs. Your configuration stays off other companies' servers. | در این حالت با همهٔ کاربران دیگر یک آدرس مشترک دارید، پس ترافیک شما با ترافیک آن‌ها درمی‌آمیزد. پیکربندی شما روی سرورهای شرکت‌های دیگر قرار نمی‌گیرد. |
| `delivery.privacyRealityTitle` | REALITY | REALITY |
| `delivery.privacyRealityBody` | Connects straight to our server, with no delivery network (CDN) in between. | مستقیم به سرور ما وصل می‌شود، بدون شبکهٔ توزیع محتوا (CDN) در میان راه. |
| `delivery.privacyHysteriaTitle` | Hysteria | Hysteria |
| `delivery.privacyHysteriaBody` | Can be quicker on Wi-Fi and mobile data. Some networks block it: if it doesn't connect, pick REALITY. | ممکن است روی وای‌فای و اینترنت موبایل سریع‌تر باشد. بعضی شبکه‌ها آن را مسدود می‌کنند: اگر وصل نشد، REALITY را انتخاب کنید. |
| `delivery.transportLabel` | How your app connects | روش اتصال برنامهٔ شما |
| `delivery.recommendedForYou` | Recommended for you | پیشنهاد ما برای شما |
| `delivery.alsoRecommended` | Also recommended | این هم پیشنهاد می‌شود |
| `delivery.unavailable` | Not available yet | هنوز در دسترس نیست |
| `delivery.currentUnavailable` | Currently unavailable | در حال حاضر در دسترس نیست |
| `delivery.confirmTitle` | Switch to "{label}"? | به «{label}» تغییر می‌دهید؟ |
| `delivery.confirmBody` | This moves your existing key to the {label} servers, keeping the same subscription URL. Your apps keep working and pick up the new servers on their next refresh. | این کار کلید فعلی شما را به سرورهای {label} منتقل می‌کند و لینک اشتراک همان می‌ماند. برنامه‌هایتان همچنان کار می‌کنند و سرورهای جدید را در به‌روزرسانی بعدی می‌گیرند. |
| `delivery.confirmPoint1` | Your key moves to the {label} servers - same subscription URL, nothing to re-import | کلید شما به سرورهای {label} منتقل می‌شود. لینک اشتراک همان است و لازم نیست چیزی را دوباره وارد کنید |
| `delivery.confirmPoint2` | Takes effect within a minute - reconnect in your app if it doesn't refresh on its own | تا یک دقیقهٔ دیگر اعمال می‌شود. اگر برنامه‌تان خودش به‌روز نشد، در آن دوباره وصل شوید |
| `delivery.confirmPoint3` | Using the raw config? Copy the new one after switching | از پیکربندی خام استفاده می‌کنید؟ بعد از تغییر، پیکربندی جدید را کپی کنید |
| `delivery.confirmPointDevices [countPlural=one]` | Your 1 connected device will reconnect to the new servers | {count} دستگاه متصل شما دوباره به سرورهای جدید وصل می‌شود |
| `delivery.confirmPointDevices [countPlural=other]` | Your {count} connected devices will reconnect to the new servers | {count} دستگاه متصل شما دوباره به سرورهای جدید وصل می‌شود |
| `delivery.confirm` | Switch mode | تغییر حالت |
| `delivery.working` | Switching… | در حال تغییر… |
| `delivery.switchSuccessTitle` | Switched to "{label}" | به «{label}» تغییر کرد |
| `delivery.switchSuccessBody` | Same subscription URL - your apps will pick up the new servers on their next refresh. | لینک اشتراک همان است. برنامه‌هایتان سرورهای جدید را در به‌روزرسانی بعدی می‌گیرند. |
| `delivery.switchFailedTitle` | Could not switch mode | تغییر حالت ناموفق بود |
| `delivery.detailsToggle` | More details | جزئیات بیشتر |
| `delivery.transportHint` | If the one picked doesn't connect, try the next. | اگر گزینهٔ انتخاب‌شده وصل نشد، بعدی را امتحان کنید. |

## `home` — The public landing page: hero, feature sections, impact section, FAQ intros.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `home.sections.faq` | FAQ | سوالات متداول |
| `home.sections.about` | About | درباره |
| `home.impact.cta` | Make a donation | کمک مالی کنید |
| `home.impact.allowanceTitle` | What every free account gets this month | آنچه هر حساب رایگان این ماه می‌گیرد |
| `home.impact.allowanceDonations` | Added by donations | اضافه‌شده با کمک‌های مالی |
| `home.impact.bonusGb` | +{gb} GB | +{gb} گیگابایت |
| `home.hero.variants.freedom` | A VPN for freedom | یک VPN برای آزادی |
| `home.hero.variants.dissidents` | A VPN for dissidents | یک VPN برای مخالفان |
| `home.hero.variants.privacy` | A VPN for privacy | یک VPN برای حریم خصوصی |
| `home.hero.variants.world` | A VPN for the world | یک VPN برای جهان |
| `home.hero.subtitle` | FreeSocks is built to defeat Internet censorship. Sign up without an email or password, get your key, and connect. Memberships come with {limits}. | FreeSocks برای شکست دادن سانسور اینترنت ساخته شده است. بدون ایمیل یا رمز عبور ثبت‌نام کنید، کلیدتان را بگیرید و وصل شوید. عضویت این امکانات را دارد: {limits}. |
| `home.hero.impactNote` | Donations made through FreeSocks directly power free users: every donation buys real bandwidth for people in censored countries, right away. | کمک‌های مالی از طریق FreeSocks مستقیم به کاربران رایگان می‌رسد: هر کمک، بلافاصله برای مردم در کشورهای سانسورشده پهنای باند واقعی می‌خرد. |
| `home.hero.impactLink` | See the impact | اثرش را ببینید |
| `home.hero.appLine` | You connect with a free app, such as {apps}. We show you which one to install and how to set it up. | با یک برنامهٔ رایگان وصل می‌شوید، مانند {apps}. به شما نشان می‌دهیم کدام را نصب کنید و چطور راه‌اندازی‌اش کنید. |
| `home.cta.getMembership` | Get a membership | عضویت بگیرید |
| `home.freeCard.title` | Free tier | پلن رایگان |
| `home.privacy.title` | What we store | آنچه ما ذخیره می‌کنیم |
| `home.privacy.subtitle` | FreeSocks is built to know as little about you as possible. | FreeSocks طوری ساخته شده که تا حد امکان کمترین چیز را دربارهٔ شما بداند. |
| `home.privacy.point1` | We store only a hashed version of your account number - never the number itself. | ما فقط یک نسخهٔ هش‌شده از شمارهٔ حساب شما را ذخیره می‌کنیم، هرگز خود شماره را. |
| `home.privacy.point2` | No email, phone number, or name. We never ask for them. | نه ایمیل، نه شماره تلفن، نه نام. ما هرگز این‌ها را نمی‌خواهیم. |
| `home.privacy.point3` | No logs of the sites you visit or the traffic you send - and we don't store your IP address, on our servers or the VPN nodes. | هیچ گزارشی از سایت‌هایی که می‌بینید یا ترافیکی که می‌فرستید نگه نمی‌داریم. آدرس IP شما را هم نه روی سرورهای خودمان و نه روی گره‌های VPN ذخیره نمی‌کنیم. |
| `home.privacy.point4` | We store no payment details - you pay on the provider's own page, and the provider never sees your account or VPN subscription. | ما هیچ جزئیات پرداختی ذخیره نمی‌کنیم. شما در صفحهٔ خود ارائه‌دهندهٔ پرداخت، پول را می‌پردازید و او هرگز حساب یا اشتراک VPN شما را نمی‌بیند. |
| `home.how.title` | How it works | چگونه کار می‌کند |
| `home.how.cta` | Try it now | همین حالا امتحان کنید |
| `home.how.s1.title` | Create a free account | یک حساب رایگان بسازید |
| `home.how.s1.body` | Pass a quick human check. You get a 32-digit account number to save: it's how you sign back in. | یک بررسی انسانی کوتاه را بگذرانید. یک شمارهٔ حساب ۳۲ رقمی می‌گیرید که باید ذخیره کنید: با همین شماره دوباره وارد می‌شوید. |
| `home.how.s2.title` | Get your key | کلیدتان را بگیرید |
| `home.how.s2.body` | Your key is what lets an app connect to FreeSocks. One button creates it. | کلید شما چیزی است که به یک برنامه اجازه می‌دهد به FreeSocks وصل شود. با یک دکمه ساخته می‌شود. |
| `home.how.s3.title` | Add it to a free app | آن را به یک برنامهٔ رایگان اضافه کنید |
| `home.how.s3.body` | Install the app we suggest for your phone or computer, add your key, and tap Connect. We show you each step. | برنامه‌ای را که برای گوشی یا کامپیوترتان پیشنهاد می‌کنیم نصب کنید، کلیدتان را اضافه کنید و دکمهٔ اتصال را بزنید. همهٔ مراحل را نشانتان می‌دهیم. |
| `home.membership.title` | Membership | عضویت |
| `home.membership.lead` | Free covers the basics. | پلن رایگان نیازهای اصلی را پوشش می‌دهد. |
| `home.membership.descriptionFallback` | A FreeSocks membership lifts every limit. | عضویت FreeSocks همهٔ محدودیت‌ها را برمی‌دارد. |
| `home.membership.payNote` | Pay privately with Bitcoin, Monero, or Zcash - or use a card or PayPal. | با بیت‌کوین، مونرو یا زی‌کش خصوصی پرداخت کنید، یا از کارت یا پی‌پال استفاده کنید. |
| `home.limits.unlimitedBoth` | unlimited bandwidth and devices | پهنای باند و دستگاه‌های نامحدود |
| `home.limits.unlimitedBandwidth` | unlimited bandwidth | پهنای باند نامحدود |
| `home.limits.unlimitedDevices` | unlimited devices | دستگاه‌های نامحدود |
| `home.limits.bandwidthAndDevices` | {bandwidth} and {devices} | {bandwidth} و {devices} |
| `home.limits.upToDevices [countPlural=one]` | up to 1 device | تا ۱ دستگاه |
| `home.limits.upToDevices [countPlural=other]` | up to {count} devices | تا {count} دستگاه |
| `home.donate.title` | Donations buy bandwidth for free users | کمک‌های مالی برای کاربران رایگان پهنای باند می‌خرند |
| `home.support.heroLine` | Free accounts are paid for by donations and memberships. | هزینهٔ حساب‌های رایگان با کمک‌های مالی و عضویت‌ها تأمین می‌شود. |
| `home.support.heroLink` | Help keep it free | کمک کنید رایگان بماند |
| `home.support.title` | Free accounts run on your support | حساب‌های رایگان با حمایت شما سرپا هستند |
| `home.support.addMore` | Your donation adds more for everyone. | کمک شما برای همه بیشتر اضافه می‌کند. |
| `home.support.donateTitle` | Donate | کمک مالی |
| `home.support.donateBody` | Every donation goes into a shared pool that raises this month's allowance for every free account. Give once, anonymously if you like. | هر کمک به یک منبع مشترک می‌رود که سهمیهٔ این ماه همهٔ حساب‌های رایگان را بیشتر می‌کند. یک بار کمک کنید، و اگر خواستید ناشناس. |
| `home.support.donateCta` | Donate now | همین حالا کمک کنید |
| `home.support.donateLink` | See where it goes | ببینید کجا خرج می‌شود |
| `home.support.memberTitle` | Become a member | عضو شوید |
| `home.support.memberBodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | بدون سقف ماهانه، با سرورهای سریع‌تر و مکان‌های بیشتر برای انتخاب. پرداخت شما به سرپا ماندن حساب‌های رایگان هم کمک می‌کند. |
| `home.support.memberBody` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | سرورهای سریع‌تر و مکان‌های بیشتر برای انتخاب. پرداخت شما به سرپا ماندن حساب‌های رایگان هم کمک می‌کند. |
| `home.support.perMonth` | a month | در ماه |
| `home.locations.title` | Where our servers are | سرورهای ما کجا هستند |
| `home.locations.subtitle` | You pick a location when you create your key. Members can switch between all of them at any time. | هنگام ساخت کلید یک مکان انتخاب می‌کنید. اعضا هر زمان می‌توانند بین همهٔ مکان‌ها جابه‌جا شوند. |
| `home.locations.everyone` | Free and members | رایگان و اعضا |
| `home.locations.members` | Members only | فقط برای اعضا |
| `home.locations.statusLink` | Live network status | وضعیت زندهٔ شبکه |

## `hpke` — The HPKE "encrypted to this server" badge + verification panel.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `hpke.badgeActiveTitle` | Encrypted to this server with HPKE. Click to verify. | برای این سرور با HPKE رمزگذاری شده است. برای تأیید کلیک کنید. |
| `hpke.badgeWarnTitle` | Couldn't verify the encryption key. Click to verify out-of-band before entering your account number. | کلید رمزگذاری تأیید نشد. کلیک کنید و پیش از وارد کردن شمارهٔ حساب خود، آن را از راهی جداگانه تأیید کنید. |
| `hpke.badgeActiveTitleAdmin` | Sensitive member and admin actions are HPKE-encrypted on this deployment. Click for details. | کارهای حساس اعضا و مدیران روی این سرور با HPKE رمزگذاری می‌شوند. برای جزئیات کلیک کنید. |
| `hpke.badgeWarnTitleAdmin` | Couldn't verify this deployment's encryption key. Click for details and out-of-band verification. | کلید رمزگذاری این سرور تأیید نشد. برای جزئیات و تأیید از راهی جداگانه کلیک کنید. |
| `hpke.badgeOff` | TLS | TLS |
| `hpke.badgeOffTitle` | Standard TLS only. Extra HPKE body encryption isn't enabled on this deployment. | فقط TLS استاندارد. رمزگذاری اضافی محتوا با HPKE روی این سرور فعال نیست. |
| `hpke.bannerWarn` | Couldn't verify the encryption key | کلید رمزگذاری تأیید نشد |
| `hpke.bannerWarnDetail` | Don't enter your account number yet - verify this connection out-of-band first. | هنوز شمارهٔ حساب خود را وارد نکنید. اول این اتصال را از راهی جداگانه تأیید کنید. |
| `hpke.verify` | Verify | تأیید |
| `hpke.verifyTitle` | Verify this connection | تأیید این اتصال |
| `hpke.verifyIntro` | FreeSocks seals your account number and VPN key to this server with HPKE, so a compromised CDN can't read them. These fingerprints identify the keys your browser is using - compare them against the values published out-of-band to be sure they haven't been swapped. | سرویس FreeSocks شمارهٔ حساب و کلید VPN شما را با HPKE طوری رمزگذاری می‌کند که فقط این سرور بتواند بازشان کند، پس یک CDN نفوذشده نمی‌تواند آن‌ها را بخواند. این اثرانگشت‌ها کلیدهایی را که مرورگر شما استفاده می‌کند مشخص می‌کنند. آن‌ها را با مقدارهایی که از راهی جداگانه منتشر شده‌اند مقایسه کنید تا مطمئن شوید عوض نشده‌اند. |
| `hpke.protectHeading` | What this protects | این از چه چیزی محافظت می‌کند |
| `hpke.protectScope` | Your account number and key are encrypted to this server with HPKE, so the network and any CDN in front of it can't read them. | شمارهٔ حساب و کلید شما با HPKE برای این سرور رمزگذاری می‌شوند، پس شبکه و هر CDN که جلوی سرور باشد نمی‌تواند آن‌ها را بخواند. |
| `hpke.protectServerReads` | FreeSocks itself can read them to set up your account, so this protects you from the network in between, not from the server. | خود FreeSocks می‌تواند آن‌ها را بخواند تا حساب شما را راه‌اندازی کند، پس این از شما در برابر شبکهٔ میان راه محافظت می‌کند، نه در برابر سرور. |
| `hpke.protectTunnel` | It's separate from your VPN connection, which is encrypted on its own. | این از اتصال VPN شما جداست. آن اتصال رمزگذاری خودش را دارد. |
| `hpke.protectAdmin` | On the admin dashboard, sensitive actions - creating API tokens, invites, and membership codes, and uploading backend, billing, or storage credentials - are HPKE-encrypted to this server too. Routine reads and settings use TLS, your passkey, and proof-of-possession. | در داشبورد مدیریت، کارهای حساس هم با HPKE برای این سرور رمزگذاری می‌شوند: ساخت توکن‌های API، دعوت‌نامه‌ها و کدهای عضویت، و بارگذاری اطلاعات ورود سرورها، پرداخت یا فضای ذخیره‌سازی. خواندن‌ها و تنظیمات معمولی از TLS، کلید عبور شما و اثبات مالکیت استفاده می‌کنند. |
| `hpke.fingerprintsHeading` | Key fingerprints | اثرانگشت کلیدها |
| `hpke.fpHpke` | Server key (HPKE / X-Wing) | کلید سرور (HPKE / X-Wing) |
| `hpke.fpKid` | Key id | شناسهٔ کلید |
| `hpke.fpManifest` | Manifest key (Ed25519) | کلید مانیفست (Ed25519) |
| `hpke.fpManifestPq` | Manifest key (ML-DSA-65, post-quantum) | کلید مانیفست (ML-DSA-65، پساکوانتومی) |
| `hpke.fpSuite` | Cipher suite | مجموعهٔ رمزنگاری |
| `hpke.copy` | Copy | کپی |
| `hpke.copied` | Copied | کپی شد |
| `hpke.attestationHeading` | Live server attestation | تأیید زندهٔ سرور |
| `hpke.attestationOk` | Verified - the server is attesting a valid key signed by the manifest key your app trusts. | تأیید شد: سرور کلید معتبری ارائه می‌کند که با کلید مانیفست مورد اعتماد برنامهٔ شما امضا شده است. |
| `hpke.attestationEpoch` | Current key {kid}, expires {expiry}. | کلید فعلی {kid}، انقضا {expiry}. |
| `hpke.attestationFail` | Could not verify the server's current key - a network problem, or a CDN tampering with the key endpoint. Verify out-of-band before continuing. | کلید فعلی سرور تأیید نشد: یا مشکل شبکه است، یا یک CDN نشانی کلید را دستکاری می‌کند. پیش از ادامه، آن را از راهی جداگانه تأیید کنید. |
| `hpke.attestationUnreachable` | The live key check is temporarily unavailable. Your connection still uses the verified key built into the app. | بررسی زندهٔ کلید موقتاً در دسترس نیست. اتصال شما همچنان از کلید تأییدشده‌ای استفاده می‌کند که داخل برنامه است. |
| `hpke.attestationStale` | The server isn't publishing a current rotating key right now, so your connection is using the verified key built into the app. Nothing here suggests tampering. | سرور در حال حاضر کلید چرخشی به‌روزی منتشر نمی‌کند، پس اتصال شما از کلید تأییدشده‌ای استفاده می‌کند که داخل برنامه است. هیچ نشانه‌ای از دستکاری نیست. |
| `hpke.attestationUnconfigured` | Live key checking isn't set up on this build. | بررسی زندهٔ کلید در این نسخه راه‌اندازی نشده است. |
| `hpke.compareHeading` | How to verify | روش تأیید |
| `hpke.compareBody` | Compare the fingerprints above against the values published through a channel this server doesn't control. They must match. | اثرانگشت‌های بالا را با مقدارهایی مقایسه کنید که از کانالی خارج از کنترل این سرور منتشر شده‌اند. باید یکسان باشند. |
| `hpke.channelRelease` | Signed release notes | یادداشت‌های انتشار امضاشده |
| `hpke.channelSource` | Source code (rebuild to compare) | کد منبع (برای مقایسه، خودتان بسازید) |
| `hpke.channelOnion` | Tor mirror | آینهٔ تور |
| `hpke.dnsHeading` | Verify via DNS | تأیید از طریق DNS |
| `hpke.dnsBody` | Look the pin up yourself in a terminal, through your own DNS resolver - a path that doesn't run through this site or its CDN. The answer should contain the same fingerprints shown above. (If it returns nothing, the operator may not have published the record yet; use the signed release instead.) | اثرانگشت را خودتان در ترمینال و از طریق سرور DNS خودتان جست‌وجو کنید. این مسیر از این سایت یا CDN آن نمی‌گذرد. پاسخ باید همان اثرانگشت‌های بالا را داشته باشد. (اگر چیزی برنگشت، شاید گردانندهٔ سرویس هنوز رکورد را منتشر نکرده باشد؛ به‌جای آن از نسخهٔ امضاشده استفاده کنید.) |
| `hpke.dnsCommand` | Run this in a terminal | این را در ترمینال اجرا کنید |
| `hpke.dnsExpected` | It should return | باید این را برگرداند |
| `hpke.dnsCaveat` | Independent only if your DNS isn't run by the same company as the CDN; a DNSSEC-validating resolver is best. For full assurance, confirm the same values in the signed release too. | این روش فقط وقتی مستقل است که DNS شما را همان شرکتی اداره نکند که CDN را اداره می‌کند؛ بهترین گزینه یک سرور DNS است که DNSSEC را بررسی می‌کند. برای اطمینان کامل، همین مقدارها را در نسخهٔ امضاشده هم بررسی کنید. |
| `hpke.verifierExtension` | A verifier browser extension that re-checks this build on every visit is planned, but not available yet. | یک افزونهٔ مرورگر که در هر بازدید این نسخه را دوباره بررسی کند در برنامه است، اما هنوز آماده نیست. |
| `hpke.verifierExtensionInstall` | Install the verifier extension - it re-checks this build against the published one on every visit (the strongest protection against a tampered page). | افزونهٔ بررسی را نصب کنید. در هر بازدید این نسخه را با نسخهٔ منتشرشده مقایسه می‌کند (قوی‌ترین محافظت در برابر صفحهٔ دستکاری‌شده). |
| `hpke.caveat` | This in-page check is a convenience. A tampered page could lie about its own status, so the real proof comes from comparing these values somewhere outside this server, such as the DNS lookup above or a published release. | این بررسی داخل صفحه فقط برای راحتی شماست. یک صفحهٔ دستکاری‌شده می‌تواند دربارهٔ وضعیت خودش دروغ بگوید، پس اثبات واقعی از مقایسهٔ این مقدارها در جایی بیرون از این سرور به دست می‌آید، مانند جست‌وجوی DNS بالا یا یک نسخهٔ منتشرشده. |
| `hpke.close` | Close | بستن |

## `deviceRevoke` — The disconnect-a-device confirmation dialog.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `deviceRevoke.title` | Revoke this device? | دسترسی این دستگاه حذف شود؟ |
| `deviceRevoke.body` | The device ending …{suffix} will be disconnected and its slot freed. It can reconnect later by re-importing your subscription URL. | دستگاهی که به …{suffix} ختم می‌شود قطع می‌شود و جای آن آزاد می‌شود. بعداً می‌تواند با وارد کردن دوبارهٔ لینک اشتراک شما دوباره وصل شود. |
| `deviceRevoke.confirm` | Revoke device | حذف دسترسی دستگاه |
| `deviceRevoke.working` | Revoking… | در حال حذف دسترسی… |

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

## `switchServer` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `switchServer.action` | Switch server | تغییر سرور |
| `switchServer.title` | Move to another server in the same location? | به سرور دیگری در همین مکان منتقل شود؟ |
| `switchServer.body` | For when your current server is the problem - blocked, slow, or unreliable. We move your key to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | برای وقتی که مشکل از سرور فعلی شماست: مسدود، کند یا ناپایدار است. ما کلیدتان را به سرور دیگری در همین مکان منتقل می‌کنیم؛ لینک اشتراک شما همان می‌ماند، پس لازم نیست چیزی را دوباره وارد کنید. |
| `switchServer.bodyWithServer` | For when your current server is the problem - blocked, slow, or unreliable. We move your key off {server} to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | برای وقتی که مشکل از سرور فعلی شماست: مسدود، کند یا ناپایدار است. ما کلیدتان را از {server} به سرور دیگری در همین مکان منتقل می‌کنیم؛ لینک اشتراک شما همان می‌ماند، پس لازم نیست چیزی را دوباره وارد کنید. |
| `switchServer.reasonLegend` | What's wrong with your current server? | سرور فعلی شما چه مشکلی دارد؟ |
| `switchServer.reasonSlow` | It's slow | کند است |
| `switchServer.reasonBlocked` | It's blocked where I am | در محل من مسدود است |
| `switchServer.reasonDisconnects` | It keeps disconnecting | مدام قطع می‌شود |
| `switchServer.reasonOther` | Something else | چیز دیگری |
| `switchServer.point1` | Your apps pick up the new server on their next refresh | برنامه‌هایتان سرور جدید را در به‌روزرسانی بعدی می‌گیرند |
| `switchServer.point2` | Your account and the data you have left are unchanged | حساب شما و حجم باقی‌مانده‌تان تغییری نمی‌کند |
| `switchServer.point3` | If your key has to be recreated on another server, your devices reconnect and register again | اگر لازم باشد کلیدتان روی سرور دیگری از نو ساخته شود، دستگاه‌هایتان دوباره وصل و ثبت می‌شوند |
| `switchServer.confirm` | Move my key | کلیدم را منتقل کن |
| `switchServer.working` | Moving… | در حال انتقال… |
| `switchServer.done` | Your key has moved to a different server. | کلید شما به سرور دیگری منتقل شد. |
| `switchServer.failed` | Could not move your key | انتقال کلید شما ناموفق بود |
| `switchServer.vsNewKey` | If the subscription URL itself stopped working everywhere, or you think someone else has it, use "Create a new key" instead - that replaces the URL. | اگر خود لینک اشتراک همه‌جا از کار افتاده، یا فکر می‌کنید کس دیگری آن را دارد، به‌جای این کار از «ساخت کلید جدید» استفاده کنید. آن گزینه لینک را عوض می‌کند. |
| `switchServer.actionIn` | Switch server in {location} | تغییر سرور در {location} |
| `switchServer.titleIn` | Move to another server in {location}? | به سرور دیگری در {location} منتقل شود؟ |
| `switchServer.vsLocation` | Want to connect from a different city instead? Use "Switch location". | می‌خواهید از شهر دیگری وصل شوید؟ از «تغییر مکان» استفاده کنید. |

## `returnQuestion` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `returnQuestion.title` | Welcome back. One quick question | خوش برگشتید. یک سؤال کوتاه |
| `returnQuestion.question` | You have not used this key for a while. What was the main reason? | مدتی از این کلید استفاده نکرده‌اید. دلیل اصلی چه بود؟ |
| `returnQuestion.answer.couldNotConnect` | I could not get it to connect | نتوانستم وصلش کنم |
| `returnQuestion.answer.stoppedWorking` | It stopped working or kept dropping | از کار افتاد یا مدام قطع می‌شد |
| `returnQuestion.answer.tooSlow` | It was too slow | خیلی کند بود |
| `returnQuestion.answer.noNeed` | I did not need a VPN for a while | مدتی به VPN نیاز نداشتم |
| `returnQuestion.answer.preferOther` | It worked, but I prefer another VPN | کار می‌کرد، اما VPN دیگری را ترجیح می‌دهم |
| `returnQuestion.answer.notSureSafe` | I was not sure it was safe | مطمئن نبودم امن باشد |
| `returnQuestion.answer.other` | Something else | چیز دیگری |
| `returnQuestion.send` | Send answer | ارسال پاسخ |
| `returnQuestion.skip` | Skip | رد کردن |
| `returnQuestion.privacy` | You do not have to answer. We only add your answer to a weekly count. It is not saved with your account. | مجبور نیستید پاسخ دهید. پاسخ شما فقط به یک شمارش هفتگی اضافه می‌شود. همراه حساب شما ذخیره نمی‌شود. |
| `returnQuestion.failed` | Your answer was not sent. Please try again. | پاسخ شما ارسال نشد. لطفاً دوباره تلاش کنید. |
| `returnQuestion.thanksTitle` | Thank you | سپاسگزاریم |
| `returnQuestion.thanksBody` | Your answer was counted. | پاسخ شما شمرده شد. |
| `returnQuestion.helpBody` | If it still does not work, here are some steps to try. | اگر هنوز کار نمی‌کند، چند راه برای امتحان کردن اینجا هست. |
| `returnQuestion.helpAction` | Get help connecting | کمک برای اتصال |

## `report` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `report.action` | Report issue | گزارش مشکل |
| `report.title` | Report a connection problem | گزارش مشکل اتصال |
| `report.body` | Tell us what's going wrong. Nothing about your key or account changes. | به ما بگویید چه مشکلی پیش آمده است. هیچ چیزی در کلید یا حساب شما تغییر نمی‌کند. |
| `report.reasonLegend` | What's the problem? | مشکل چیست؟ |
| `report.connectionLegend` | Which connection were you using? | از کدام اتصال استفاده می‌کردید؟ |
| `report.connectionUnsure` | Not sure | مطمئن نیستم |
| `report.connectionTwoEntriesHint` | Your app has two entries for each address. If the one marked Encrypted does not connect, try the other one before you report. | برنامهٔ شما برای هر آدرس دو مورد دارد. اگر موردی که با «Encrypted» (رمزگذاری‌شده) مشخص شده وصل نمی‌شود، پیش از گزارش، مورد دیگر را امتحان کنید. |
| `report.reasonCantConnect` | I can't connect at all | اصلاً نمی‌توانم وصل شوم |
| `report.reasonSlow` | It connects, but it's very slow | وصل می‌شود، اما خیلی کند است |
| `report.reasonDisconnects` | It keeps disconnecting | مدام قطع می‌شود |
| `report.reasonBlockedSite` | A site or app won't load through the VPN | یک سایت یا برنامه با VPN باز نمی‌شود |
| `report.reasonAppProblem` | The VPN app itself is giving me trouble | خود برنامهٔ VPN مشکل دارد |
| `report.reasonOther` | Something else | چیز دیگری |
| `report.tellUsMore` | Need to tell us more? Email us: | می‌خواهید بیشتر توضیح دهید؟ به ما ایمیل بزنید: |
| `report.nothingChanges` | Reporting changes nothing on your account. If you need a fix right now, try "Switch server" or "Create a new key". | گزارش دادن هیچ چیزی را در حساب شما تغییر نمی‌دهد. اگر همین حالا راه‌حل می‌خواهید، «تغییر سرور» یا «ساخت کلید جدید» را امتحان کنید. |
| `report.confirm` | Send report | ارسال گزارش |
| `report.working` | Sending… | در حال ارسال… |
| `report.done` | Report sent | گزارش ارسال شد |
| `report.doneBody` | Thank you. Reports like this show us where things are breaking. If you need a fix right now, try "Switch server". | سپاسگزاریم. این گزارش‌ها به ما نشان می‌دهند مشکل کجاست. اگر همین حالا راه‌حل می‌خواهید، «تغییر سرور» را امتحان کنید. |
| `report.failed` | Could not send the report | ارسال گزارش ناموفق بود |

## `telemetry` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `telemetry.sendLabel` | Include connection details | جزئیات اتصال هم فرستاده شود |
| `telemetry.sendExplainer` | This helps us see patterns, like one network or region blocking us. Only the values shown below are sent. They are not tied to your account, and your IP address is never included. | این به ما کمک می‌کند الگوها را ببینیم، مثلاً اینکه یک شبکه یا منطقه ما را مسدود می‌کند. فقط مقدارهایی که پایین نشان داده شده‌اند فرستاده می‌شوند. آن‌ها به حساب شما وصل نیستند و آدرس IP شما هرگز همراهشان نیست. |
| `telemetry.countryLabel` | Country | کشور |
| `telemetry.cityLabel` | City | شهر |
| `telemetry.asnLabel` | Network (ASN) | شبکه (ASN) |
| `telemetry.notSet` | Not set | تعیین نشده |
| `telemetry.editHint` | Check these before sending. If you are connected to FreeSocks right now, they may show our server's network instead of yours. Fix anything that looks wrong, or clear it. | پیش از ارسال، این‌ها را بررسی کنید. اگر همین حالا به FreeSocks وصل هستید، ممکن است به‌جای شبکهٔ شما، شبکهٔ سرور ما را نشان دهند. هر چیزی را که اشتباه به نظر می‌رسد درست یا پاک کنید. |

## `direct` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `direct.coinLabel` | Coin and network | ارز و شبکه |
| `direct.coinHint` | Pick the network your wallet or exchange will send on. You pay on this page; you are not sent anywhere else. | شبکه‌ای را انتخاب کنید که کیف پول یا صرافی شما پول را روی آن می‌فرستد. در همین صفحه پرداخت می‌کنید؛ به جای دیگری فرستاده نمی‌شوید. |
| `direct.title` | Send your payment | پرداخت خود را بفرستید |
| `direct.waiting` | Waiting for your payment. This page updates by itself. | منتظر پرداخت شما هستیم. این صفحه خودش به‌روز می‌شود. |
| `direct.timeLeft` | Time left | زمان باقی‌مانده |
| `direct.methodLabel` | Payment method | روش پرداخت |
| `direct.sendExactly` | Send exactly {amount} {unit} on {network}. | دقیقاً {amount} {unit} روی شبکهٔ {network} بفرستید. |
| `direct.networkWarning` | Send only on {network}. Money sent on any other network is lost. | فقط روی شبکهٔ {network} بفرستید. پولی که روی هر شبکهٔ دیگری فرستاده شود از دست می‌رود. |
| `direct.lightningOnly` | Pay this invoice from a Lightning wallet. | این صورت‌حساب را از یک کیف پول لایتنینگ پرداخت کنید. |
| `direct.amountLabel` | Amount ({unit}) | مبلغ ({unit}) |
| `direct.addressLabel` | {network} address | آدرس {network} |
| `direct.invoiceLabel` | Lightning invoice | صورت‌حساب لایتنینگ |
| `direct.memoLabel` | Memo / tag | ممو / تگ |
| `direct.memoWarning` | Include this memo (also called tag or destination tag). Without it the payment cannot be matched to you. | این ممو (Memo) را حتماً وارد کنید (به آن تگ یا تگ مقصد هم می‌گویند). بدون آن نمی‌توان پرداخت را به شما مربوط کرد. |
| `direct.copyLabel` | Copy {what} | کپی {what} |
| `direct.qrAddressOnly` | QR has the address only. Enter the amount yourself. | کد QR فقط آدرس را دارد. مبلغ را خودتان وارد کنید. |
| `direct.qrWithAmount` | QR includes the amount. | کد QR مبلغ را هم دارد. |
| `direct.seenBody` | We have seen your payment. It activates automatically once it confirms. | پرداخت شما را دیده‌ایم. پس از تأیید، به‌طور خودکار فعال می‌شود. |
| `direct.showDetails` | Show payment details | نمایش جزئیات پرداخت |
| `direct.expiredTitle` | This payment address has expired | مهلت این آدرس پرداخت تمام شده است |
| `direct.expiredBody` | Don't send anything to it. Start again to get a fresh address and amount. | چیزی به آن نفرستید. از نو شروع کنید تا آدرس و مبلغ تازه‌ای بگیرید. |
| `direct.startAgain` | Start again | شروع از نو |
| `direct.hostedFallback` | Prefer the payment provider's own page? | صفحهٔ خود ارائه‌دهندهٔ پرداخت را ترجیح می‌دهید؟ |
| `direct.hostedFallbackLink` | Open it instead | به‌جای این، آن را باز کنید |
| `direct.lightning` | Lightning | لایتنینگ |
| `direct.bitcoinOnchain` | Bitcoin (on-chain) | بیت‌کوین (روی زنجیره) |
| `direct.allCoins` | All coins | همهٔ ارزها |
| `direct.needsMemo` | needs memo | ممو لازم دارد |
| `direct.coinsLoading` | Loading coins… | در حال بارگذاری ارزها… |
| `direct.searchLabel` | Search coins | جست‌وجوی ارز |
| `direct.searchPlaceholder` | Search {count} coins by name or network | جست‌وجو در {count} ارز با نام یا شبکه |
| `direct.noMatch` | No coin matches. Try the coin's name, like USDT, or its network, like Tron. | ارزی پیدا نشد. نام ارز، مانند USDT، یا شبکهٔ آن، مانند Tron، را امتحان کنید. |
| `direct.pickedCoin` | Selected: {coin} on {network} | انتخاب‌شده: {coin} روی {network} |

## `bot` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `bot.closed` | The FreeSocks gift shop is closed right now. You can still get FreeSocks on our website: {site} | فروشگاه هدیهٔ FreeSocks در حال حاضر بسته است. همچنان می‌توانید FreeSocks را از وب‌سایت ما بگیرید: {site} |
| `bot.welcome` | Buy FreeSocks membership gift codes here.<br><br>Each code adds membership to any FreeSocks account. Redeem it in the app under Account, then Redeem a code. This bot never asks for your account number.<br><br>The official FreeSocks bot is the one linked from {site} | کدهای هدیهٔ عضویت FreeSocks را اینجا بخرید.<br><br>هر کد به هر حساب FreeSocks عضویت اضافه می‌کند. در برنامه به «حساب من» بروید و بعد «استفاده از کد» را بزنید. این ربات هرگز شمارهٔ حساب شما را نمی‌پرسد.<br><br>ربات رسمی FreeSocks همانی است که لینکش در این سایت است: {site} |
| `bot.buttonBuy` | Buy gift codes | خرید کد هدیه |
| `bot.buttonPrivacy` | What this bot stores | این ربات چه چیزی ذخیره می‌کند |
| `bot.buttonLanguage` | Language | زبان |
| `bot.buttonBack` | Back | بازگشت |
| `bot.chooseLanguage` | Choose a language. | یک زبان انتخاب کنید. |
| `bot.chooseDuration` | How long should each code last? | هر کد چه مدت عضویت بدهد؟ |
| `bot.chooseQuantity` | How many codes? | چند کد؟ |
| `bot.durationOne` | 1 month | ۱ ماه |
| `bot.durationMany` | {months} months | {months} ماه |
| `bot.starsAmount` | {stars} Stars | {stars} ستاره |
| `bot.orderSummary` | {quantity} x {duration} gift codes | {quantity} کد هدیه، هر کدام {duration} |
| `bot.failed` | This payment did not go through. Start a new one with /buy. | این پرداخت انجام نشد. با /buy یک پرداخت تازه شروع کنید. |
| `bot.orderNotFound` | That order was not found. Start a new one with /buy. | آن سفارش پیدا نشد. با /buy یک سفارش تازه شروع کنید. |
| `bot.codesTitle` | Your FreeSocks gift codes: | کدهای هدیهٔ FreeSocks شما: |
| `bot.codesHelp` | Each code gives {duration} of FreeSocks membership. Redeem it in the app: Account, then Redeem a code. A code works once, and anyone who has it can use it, so share them carefully.<br><br>Save them now, then tap the button below to delete this message from the chat. | هر کد {duration} عضویت FreeSocks می‌دهد. برای استفاده، در برنامه به «حساب من» بروید و بعد «استفاده از کد» را بزنید. هر کد فقط یک بار کار می‌کند و هر کسی که آن را داشته باشد می‌تواند از آن استفاده کند، پس با احتیاط به دیگران بدهید.<br><br>همین حالا آن‌ها را ذخیره کنید و بعد دکمهٔ پایین را بزنید تا این پیام از گفت‌وگو حذف شود. |
| `bot.buttonSaved` | Saved, delete this message | ذخیره کردم، این پیام را حذف کن |
| `bot.buttonRedeem` | Redeem on the website | استفاده از کد در وب‌سایت |
| `bot.codesGone` | These codes were already shown. If you lost them, contact support and quote order {ref}. | این کدها قبلاً نشان داده شده‌اند. اگر آن‌ها را گم کرده‌اید، با پشتیبانی تماس بگیرید و شمارهٔ سفارش {ref} را بگویید. |
| `bot.deleted` | Deleted. Thank you for supporting FreeSocks. | حذف شد. از حمایت شما از FreeSocks سپاسگزاریم. |
| `bot.orderRef` | Order {ref} | سفارش {ref} |
| `bot.starsTitle` | FreeSocks gift codes | کدهای هدیهٔ FreeSocks |
| `bot.starsDescription` | {quantity} x {duration} of FreeSocks membership, as gift codes. | {quantity} کد هدیهٔ عضویت FreeSocks، هر کدام {duration}. |
| `bot.starsLabel` | Gift codes | کدهای هدیه |
| `bot.starsRefused` | This order can no longer be paid. Start a new one with /buy. | این سفارش دیگر قابل پرداخت نیست. با /buy یک سفارش تازه شروع کنید. |
| `bot.privacy` | What this bot stores: for each message Telegram tells it your chat, your Telegram name and your app language. It keeps none of that. It stores only the order (length, number of codes, price and status) under a random reference. The codes are not linked to you or to any FreeSocks account.<br><br>Telegram keeps this chat on its own servers, so delete the codes message once you have saved the codes. Payments are made in Telegram Stars, through Telegram. | آنچه این ربات ذخیره می‌کند: با هر پیام، Telegram گفت‌وگوی شما، نام شما در Telegram و زبان برنامهٔ شما را به ربات می‌گوید. ربات هیچ‌کدام را نگه نمی‌دارد. فقط سفارش (مدت، تعداد کدها، قیمت و وضعیت) را با یک شناسهٔ تصادفی ذخیره می‌کند. کدها به شما یا به هیچ حساب FreeSocks وصل نیستند.<br><br>سرویس Telegram این گفت‌وگو را روی سرورهای خودش نگه می‌دارد، پس وقتی کدها را ذخیره کردید، پیام کدها را حذف کنید. پرداخت‌ها با Telegram Stars و از طریق Telegram انجام می‌شود. |
| `bot.help` | /buy: buy gift codes<br>/terms: terms of sale<br>/paysupport: help with a payment<br>/language: change the language<br>/privacy: what this bot stores<br><br>Redeem codes in the app or on the website: Account, then Redeem a code. | خرید کد هدیه: /buy<br>شرایط فروش: /terms<br>کمک برای پرداخت: /paysupport<br>تغییر زبان: /language<br>این ربات چه چیزی ذخیره می‌کند: /privacy<br><br>برای استفاده از کدها، در برنامه یا وب‌سایت به «حساب من» بروید و بعد «استفاده از کد» را بزنید. |
| `bot.rateLimited` | Too many requests. Wait a minute and try again. | درخواست‌ها زیاد است. یک دقیقه صبر کنید و دوباره تلاش کنید. |
| `bot.error` | Something went wrong. Try again in a moment. | مشکلی پیش آمد. کمی بعد دوباره تلاش کنید. |
| `bot.unknown` | Use the buttons, or send /buy to start. | از دکمه‌ها استفاده کنید، یا برای شروع /buy را بفرستید. |
| `bot.unavailable` | This is not for sale right now. Start again with /buy. | این در حال حاضر فروخته نمی‌شود. با /buy از نو شروع کنید. |
| `bot.commandBuy` | Buy gift codes | خرید کد هدیه |
| `bot.commandLanguage` | Change the language | تغییر زبان |
| `bot.commandPrivacy` | What this bot stores | این ربات چه چیزی ذخیره می‌کند |
| `bot.commandHelp` | Help | راهنما |
| `bot.buttonAccept` | I accept, pay {amount} | می‌پذیرم، پرداخت {amount} |
| `bot.buttonTerms` | Terms | شرایط |
| `bot.termsAsk` | Before you pay, read the terms of sale below. The button accepts them and opens a Telegram Stars invoice. | پیش از پرداخت، شرایط فروش را در پایین بخوانید. با زدن دکمه، شرایط را می‌پذیرید و یک صورت‌حساب Telegram Stars باز می‌شود. |
| `bot.terms` | Terms of sale<br><br>1. You are buying gift codes. Each code adds the stated length of FreeSocks membership to the account it is redeemed on.<br>2. Anyone who has a code can redeem it, once. Keep codes private until you use or give them.<br>3. Codes are shown in this chat as soon as the payment is confirmed. If we cannot deliver them, a Stars payment is refunded in full.<br>4. Codes that were delivered cannot be refunded or exchanged. For a payment problem, use /paysupport.<br>5. FreeSocks is provided as it is. Your network may limit how well it works. | شرایط فروش<br><br>1. شما کد هدیه می‌خرید. هر کد، مدت اعلام‌شدهٔ عضویت FreeSocks را به حسابی که کد در آن استفاده شود اضافه می‌کند.<br>2. هر کسی که کد را داشته باشد می‌تواند یک بار از آن استفاده کند. کدها را تا وقتی استفاده کنید یا به کسی بدهید، خصوصی نگه دارید.<br>3. کدها به محض تأیید پرداخت در همین گفت‌وگو نشان داده می‌شوند. اگر نتوانیم آن‌ها را تحویل دهیم، مبلغ پرداخت‌شده با Telegram Stars کامل برگردانده می‌شود.<br>4. کدهایی که تحویل داده شده‌اند پس گرفته یا تعویض نمی‌شوند و مبلغ آن‌ها برگردانده نمی‌شود. برای مشکل پرداخت از /paysupport استفاده کنید.<br>5. سرویس FreeSocks همان‌طور که هست ارائه می‌شود. شبکهٔ شما ممکن است کارکرد آن را محدود کند. |
| `bot.termsMore` | Full terms: {url} | شرایط کامل: {url} |
| `bot.paySupport` | Payment problem? Write to {email} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | مشکل پرداخت دارید؟ به {email} بنویسید و شناسهٔ سفارش خود را بگویید (همان ۸ نویسه‌ای که این ربات نشانتان داد). پشتیبانی Telegram و @BotSupport نمی‌توانند دربارهٔ خریدهای این ربات کمک کنند. |
| `bot.paySupportSite` | Payment problem? Contact us through {site} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | مشکل پرداخت دارید؟ از طریق {site} با ما تماس بگیرید و شناسهٔ سفارش خود را بگویید (همان ۸ نویسه‌ای که این ربات نشانتان داد). پشتیبانی Telegram و @BotSupport نمی‌توانند دربارهٔ خریدهای این ربات کمک کنند. |
| `bot.starsNotFulfilled` | We could not fulfil this order, so your Stars were refunded in full. | نتوانستیم این سفارش را انجام دهیم، پس ستاره‌های شما کامل برگردانده شد. |
| `bot.starsRefundFailed` | We could not fulfil this order and will return your Stars. Use /paysupport and quote order {ref}. | نتوانستیم این سفارش را انجام دهیم و ستاره‌های شما را برمی‌گردانیم. از /paysupport استفاده کنید و شناسهٔ سفارش {ref} را بگویید. |
| `bot.commandTerms` | Terms of sale | شرایط فروش |
| `bot.commandPaySupport` | Help with a payment | کمک برای پرداخت |
| `bot.orderPrice` | Price: {amount} | قیمت: {amount} |
| `bot.priceChanged` | The price changed. Here is the current price; nothing was charged. | قیمت تغییر کرده است. قیمت فعلی این است؛ چیزی از شما کم نشد. |
| `bot.deleteFailed` | Telegram could not delete the message just now. Tap the button again in a moment. | الان Telegram نتوانست پیام را حذف کند. کمی بعد دوباره دکمه را بزنید. |
| `bot.deleteYourself` | Telegram no longer lets the bot delete that message. Please delete it yourself. | دیگر Telegram به ربات اجازه نمی‌دهد آن پیام را حذف کند. لطفاً خودتان حذفش کنید. |

## `telegramShop` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `telegramShop.title` | Buy gift codes on Telegram | خرید کد هدیه در Telegram |
| `telegramShop.body` | Our Telegram bot sells FreeSocks membership gift codes, paid in Telegram Stars. Each code adds membership to any FreeSocks account, so you can keep it or give it away. | ربات Telegram ما کدهای هدیهٔ عضویت FreeSocks را می‌فروشد و پرداخت با Telegram Stars است. هر کد به هر حساب FreeSocks عضویت اضافه می‌کند، پس می‌توانید آن را نگه دارید یا به کسی بدهید. |
| `telegramShop.officialLabel` | Our only official bot | تنها ربات رسمی ما |
| `telegramShop.officialNote` | It is linked only from this site, and it never asks for your account number. Ignore any other bot that uses our name. | لینک آن فقط در همین سایت است و هرگز شمارهٔ حساب شما را نمی‌پرسد. به هر ربات دیگری که از نام ما استفاده می‌کند توجه نکنید. |
| `telegramShop.copyHandle` | Copy the bot's username | کپی نام کاربری ربات |
| `telegramShop.openApp` | Open in Telegram | باز کردن در Telegram |
| `telegramShop.openWeb` | Open t.me link | باز کردن لینک t.me |
| `telegramShop.stepsTitle` | How it works | چگونه کار می‌کند |
| `telegramShop.step1` | Open the bot and choose a length and how many codes you want. | ربات را باز کنید و مدت و تعداد کدهایی را که می‌خواهید انتخاب کنید. |
| `telegramShop.step2` | Accept the terms and pay with Telegram Stars. Your codes appear in the chat. | شرایط را بپذیرید و با Telegram Stars پرداخت کنید. کدهای شما در گفت‌وگو ظاهر می‌شوند. |
| `telegramShop.step3` | Redeem a code in FreeSocks: Account, then Redeem a code. | در FreeSocks از کد استفاده کنید: «حساب من» و بعد «استفاده از کد». |
| `telegramShop.privacy` | Telegram sees that you paid. The bot keeps no chat, and the codes are not linked to you or to your Telegram account. | سرویس Telegram می‌بیند که پرداخت کرده‌اید. ربات هیچ گفت‌وگویی را نگه نمی‌دارد و کدها به شما یا حساب Telegram شما وصل نیستند. |
| `telegramShop.compact` | You can also buy gift codes for Telegram Stars in our official bot. | در ربات رسمی ما هم می‌توانید با Telegram Stars کد هدیه بخرید. |

## `switchLocation` — Miscellaneous strings.

| Key | English | Persian (فارسی) |
| --- | --- | --- |
| `switchLocation.action` | Switch location | تغییر مکان |
| `switchLocation.title` | Switch location | تغییر مکان |
| `switchLocation.body` | Pick where your key connects from. Your subscription URL stays the same, so there is nothing to re-import: your apps pick up the new location on their next refresh. | انتخاب کنید کلیدتان از کجا وصل شود. لینک اشتراک شما همان می‌ماند، پس لازم نیست چیزی را دوباره وارد کنید: برنامه‌هایتان مکان جدید را در به‌روزرسانی بعدی می‌گیرند. |
| `switchLocation.legend` | Move my key to | کلیدم را منتقل کن به |
| `switchLocation.current` | You are here | اینجا هستید |
| `switchLocation.point1` | Your account and the data you have left are unchanged | حساب شما و حجم باقی‌مانده‌تان تغییری نمی‌کند |
| `switchLocation.point2` | Your devices reconnect and register again | دستگاه‌هایتان دوباره وصل و ثبت می‌شوند |
| `switchLocation.confirm` | Move my key | کلیدم را منتقل کن |
| `switchLocation.working` | Moving… | در حال انتقال… |
| `switchLocation.done` | Your key has moved to {location}. | کلید شما به {location} منتقل شد. |
| `switchLocation.failed` | Could not move your key | انتقال کلید شما ناموفق بود |
| `switchLocation.noOther` | There is no other location to move to right now. | در حال حاضر مکان دیگری برای انتقال نیست. |
| `switchLocation.memberTitle` | Choosing your location is part of membership | انتخاب مکان بخشی از عضویت است |
| `switchLocation.memberBody` | Members can move their key to any of our locations, whenever they like. | اعضا هر زمان بخواهند می‌توانند کلیدشان را به هر یک از مکان‌های ما منتقل کنند. |
| `switchLocation.memberBodyFrom` | Your free key stays in {location}. Members can move their key to any of our locations, whenever they like. | کلید رایگان شما در {location} می‌ماند. اعضا هر زمان بخواهند می‌توانند کلیدشان را به هر یک از مکان‌های ما منتقل کنند. |
| `switchLocation.memberLocations` | Members can also use: {list} | اعضا از این‌ها هم می‌توانند استفاده کنند: {list} |
| `switchLocation.memberCta` | See membership | دیدن عضویت |
| `switchLocation.serverAlt` | Is your server blocked or slow? Switching to another server in the same location is free. | سرور شما مسدود یا کند است؟ رفتن به سرور دیگری در همین مکان رایگان است. |
| `switchLocation.serverAltCta` | Switch server instead | به‌جای این، سرور را عوض کنید |
