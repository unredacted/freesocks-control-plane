# FreeSocks translation review — Arabic (العربية)

Generated from `messages/en.json` (source of truth) vs `messages/ar.json`.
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

- Edit the **"Arabic (العربية)" column** (or add a correction below a row). Rows marked
  ⚠️ MISSING have no translation yet.


## `faq` — The landing-page FAQ (questions + answers).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `faq.title` | Frequently asked questions | الأسئلة الشائعة |
| `faq.tabGeneral` | General | عام |
| `faq.tabThreat` | What we protect you from | ممَّ نحميك |
| `faq.contactPrefix` | For anything else, email | لأي استفسار آخر، راسلنا على |
| `faq.contactSuffix` | and include your Support ID. | واذكر معرّف الدعم الخاص بك. |
| `faq.q1.question` | What is FreeSocks? | ما هو FreeSocks؟ |
| `faq.q1.answer` | A free VPN service that helps people in heavily-censored regions reach the open internet. It's operated by Unredacted, a US 501(c)(3) nonprofit. | خدمة VPN مجانية تساعد الناس في المناطق الخاضعة لرقابة مشددة على الوصول إلى الإنترنت المفتوح. تديرها Unredacted، وهي منظمة أمريكية غير ربحية 501(c)(3). |
| `faq.q2.question` | Is it really free? | هل هو مجاني حقاً؟ |
| `faq.q2.answer` | Yes. A free account gives you a working VPN. A paid FreeSocks membership lifts the limits and helps fund free access for others. | نعم. يمنحك الحساب المجاني خدمة VPN تعمل بالفعل. أما عضوية FreeSocks المدفوعة فترفع القيود وتساعد في تمويل الوصول المجاني للآخرين. |
| `faq.q3.question` | Do I need to give an email or password? | هل أحتاج إلى إدخال بريد إلكتروني أو كلمة مرور؟ |
| `faq.q3.answer` | No. You pass a one-time human check and we generate a 32-digit account number - that's your only credential. We never ask for an email, phone number, or name. | لا. تجتاز تحققًا بشريًا لمرة واحدة، ثم ننشئ لك رقم حساب مكوّنًا من 32 رقمًا، وهو كل ما تحتاجه لتسجيل الدخول. لا نطلب منك أبدًا بريدًا إلكترونيًا أو رقم هاتف أو اسمًا. |
| `faq.q4.question` | What if I lose my account number? | ماذا لو فقدت رقم حسابي؟ |
| `faq.q4.answer` | It's the only way back into your account and we can't recover it (we store only a hashed version), so save it in a password manager when you create it. If you lose it, just create a new free account. | رقم حسابك هو الطريقة الوحيدة للعودة إلى حسابك، ولا يمكننا استعادته (نخزّن فقط بصمة مشفّرة منه)، لذا احفظه في مدير كلمات المرور عند إنشائه. إذا فقدته، فما عليك سوى إنشاء حساب مجاني جديد. |
| `faq.q5.question` | How do I connect? | كيف يمكنني الاتصال؟ |
| `faq.q5.answer` | Get your key, install the app we suggest for your device, and add your key to it. Your account page shows the app and each step for Android, iPhone, Windows, macOS and Linux. | احصل على مفتاحك، وثبّت التطبيق الذي نقترحه لجهازك، ثم أضف مفتاحك إليه. تعرض لك صفحة حسابك التطبيق وكل خطوة على أندرويد وآيفون وويندوز وماك ولينكس. |
| `faq.q6.question` | What do you log about me? | ماذا تسجّلون عني؟ |
| `faq.q6.answer` | As little as possible: only a hashed version of your account number - never your email, name, or IP address - and no logs of the sites you visit or the traffic you send. | أقل قدر ممكن: بصمة مشفّرة فقط من رقم حسابك، وليس بريدك الإلكتروني أو اسمك أو عنوان IP الخاص بك أبدًا، ولا نحتفظ بأي سجلات للمواقع التي تزورها أو البيانات التي ترسلها. |
| `faq.q7.question` | The link is blocked where I am. What can I do? | الرابط محجوب في مكاني. ماذا أفعل؟ |
| `faq.q7.answer` | On your account page, open "Trouble connecting?". It can move your key to another server, switch you to another way to connect, or give you a mirror link served from a different host that may not be blocked. | في صفحة حسابك، افتح "تواجه مشكلة في الاتصال؟". يمكنك من هناك نقل مفتاحك إلى خادم آخر، أو التبديل إلى طريقة اتصال أخرى، أو الحصول على رابط مرآة من مضيف آخر قد لا يكون محجوبًا. |
| `faq.q8.question` | Can I buy a membership for someone else? | هل يمكنني شراء عضوية لشخص آخر؟ |
| `faq.q8.answer` | Yes - on your account page use "Buy codes to share" to purchase membership codes you can give to friends or family. Each one works on any account and doesn't affect yours. | نعم. في صفحة حسابك، استخدم "اشترِ رموزًا للمشاركة" لشراء رموز عضوية يمكنك إهداؤها لأصدقائك أو عائلتك. يعمل كل رمز على أي حساب ولا يؤثر على حسابك. |
| `faq.q9.question` | Can I pay anonymously? | هل يمكنني الدفع دون كشف هويتي؟ |
| `faq.q9.answer` | Yes. You can pay with cryptocurrency - Bitcoin, or Monero and Zcash for the most privacy - with no account, email, or card. Your membership activates automatically once the payment confirms. | نعم. يمكنك الدفع بالعملات المشفّرة: بيتكوين، أو مونيرو وزيكاش لأعلى قدر من الخصوصية، دون حساب أو بريد إلكتروني أو بطاقة. تُفعَّل عضويتك تلقائيًا بمجرد تأكيد الدفع. |
| `faq.q10.question` | Do you own your servers, or rent them? | هل تملكون خوادمكم أم تستأجرونها؟ |
| `faq.q10.answer` | We own our hardware and run it ourselves. Plenty of VPN companies rent theirs from datacenters or cloud hosts, which puts the machine your traffic passes through in someone else's hands - they can be pressured to hand it over, or just quietly copy what is on it. That is a line we are not willing to cross, so we buy and run our own equipment instead. It costs more and we grow slower because of it, but it is the only way the privacy promises on this page actually mean anything. | نملك أجهزتنا ونشغّلها بأنفسنا. كثير من شركات VPN تستأجر خوادمها من مراكز بيانات أو مزوّدي استضافة سحابية، فيصبح الجهاز الذي تمرّ عبره بياناتك في يد طرف آخر، يمكن الضغط عليه لتسليمه، أو قد ينسخ ما عليه بصمت. هذا خطّ لا نقبل تجاوزه، لذلك نشتري معداتنا ونشغّلها بأنفسنا. يكلّفنا ذلك أكثر وينمو عملنا ببطء بسببه، لكنه الطريقة الوحيدة التي تجعل وعود الخصوصية في هذه الصفحة تعني شيئًا حقًا. |
| `faq.q11.question` | My app says "encryption: none". Is my connection encrypted? | يعرض تطبيقي "encryption: none". هل اتصالي مشفّر؟ |
| `faq.q11.answer` | Yes. Your app always encrypts the connection with TLS 1.3. The "encryption" field is for an optional extra layer inside that connection, and "none" only means that extra layer is off. On REALITY and Hysteria connections the TLS runs from your app to our server, so the extra layer is not needed. On connections that pass through a CDN, the TLS ends at the CDN: apps that support the extra layer get an entry with it on (a long value starting with "mlkem768x25519plus"), so the CDN cannot read what is inside, while an entry that shows "none" there is readable by the CDN. Many current apps also use a post-quantum key exchange, which protects recorded traffic from future quantum computers. | نعم. يشفّر تطبيقك الاتصال دائمًا باستخدام TLS 1.3. حقل "encryption" يخص طبقة إضافية اختيارية داخل هذا الاتصال، وقيمة "none" تعني فقط أن هذه الطبقة الإضافية غير مفعّلة. في اتصالات REALITY وHysteria يمتد تشفير TLS من تطبيقك إلى خادمنا، فلا حاجة إلى الطبقة الإضافية. أما في الاتصالات التي تمر عبر شبكة CDN فينتهي تشفير TLS عند شبكة CDN: التطبيقات التي تدعم الطبقة الإضافية تحصل على إدخال مفعّلة فيه (قيمة طويلة تبدأ بـ "mlkem768x25519plus")، فلا تستطيع شبكة CDN قراءة ما بداخله، بينما تستطيع قراءة الإدخال الذي يعرض "none" هناك. كما تستخدم كثير من التطبيقات الحالية تبادل مفاتيح مقاومًا للحوسبة الكمومية، وهو يحمي البيانات المسجّلة اليوم من الحواسيب الكمومية في المستقبل. |

## `threat` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `threat.subtitle` | An honest look at what this service can and cannot do. Security tools that overpromise get people hurt, so here is exactly where the lines are. | نظرة صادقة على ما تستطيع هذه الخدمة فعله وما لا تستطيع. أدوات الأمان التي تَعِد بأكثر مما تقدّمه تُلحق الضرر بالناس، لذلك نحدد هنا موضع الخطوط بدقة. |
| `threat.q1.question` | What does FreeSocks protect me from? | ممَّ يحميني FreeSocks؟ |
| `threat.q1.answer` | FreeSocks tunnels your traffic through an encrypted VPN connection, so your ISP, mobile carrier, school, or workplace network cannot see which sites you visit or block them. It is built for getting past censorship and for keeping the network you are on from watching what you do. | يمرّر FreeSocks بياناتك عبر اتصال VPN مشفّر، فلا يستطيع مزوّد خدمة الإنترنت أو مشغّل الهاتف المحمول أو شبكة المدرسة أو العمل رؤية المواقع التي تزورها أو حجبها. صُمّم لتجاوز الرقابة ولمنع الشبكة التي تتصل منها من مراقبة ما تفعله. |
| `threat.q2.question` | What does FreeSocks NOT protect me from? | ممَّ لا يحميني FreeSocks؟ |
| `threat.q2.answer` | It does not make you anonymous to sites you sign in to: if you log in to an account, that site knows who you are. It cannot protect a device that is already compromised (spyware, a managed work profile, someone with physical access). And a powerful adversary that can watch traffic at many points on the internet may still correlate patterns. If your safety depends on strong anonymity, use Tor and follow specialist guidance for your situation. | لا يجعلك مجهولًا لدى المواقع التي تسجّل الدخول إليها: إذا سجّلت الدخول إلى حساب، فذلك الموقع يعرف من أنت. ولا يمكنه حماية جهاز مخترق أصلًا (برمجيات تجسس، أو ملف عمل مُدار، أو شخص لديه وصول فعلي إلى جهازك). كما أن خصمًا قويًا يراقب حركة المرور في نقاط كثيرة من الإنترنت قد يظل قادرًا على ربط الأنماط ببعضها. إذا كانت سلامتك تعتمد على إخفاء هوية قوي، فاستخدم Tor واتبع إرشادات المتخصصين المناسبة لحالتك. |
| `threat.q3.question` | Can FreeSocks see my traffic? | هل يستطيع FreeSocks رؤية بياناتي؟ |
| `threat.q3.answer` | Your traffic exits through our servers, so treat us like any exit: sites you use over HTTPS (almost all of the modern web) stay encrypted end to end and we cannot read their contents. We configure our servers to keep no connection logs, no visited-site logs, and no source IPs, and the control plane never stores your IP address at all. | تخرج بياناتك عبر خوادمنا، لذا تعامل معنا كأي نقطة خروج: المواقع التي تستخدمها عبر HTTPS (وهي غالبية الويب الحديث) تبقى مشفّرة من الطرف إلى الطرف ولا نستطيع قراءة محتواها. نضبط خوادمنا بحيث لا تحتفظ بأي سجلات اتصال ولا سجلات للمواقع المُزارة ولا عناوين IP المصدر، ولا تخزّن منظومة التحكم عنوان IP الخاص بك إطلاقًا. |
| `threat.q4.question` | What happens if a FreeSocks server is seized or compromised? | ماذا يحدث إذا صودر أحد خوادم FreeSocks أو اختُرق؟ |
| `threat.q4.answer` | There is nothing identifying on it. Servers hold no names, emails, IPs, or traffic history, because we never collect those in the first place. Access keys can be revoked and reissued quickly, and we can rotate infrastructure without losing accounts. | لا يوجد عليه ما يكشف هوية أحد. لا تحتفظ الخوادم بأسماء أو بريد إلكتروني أو عناوين IP أو سجل لحركة البيانات، لأننا لا نجمعها أصلًا. ويمكن إلغاء مفاتيح الوصول وإعادة إصدارها بسرعة، كما يمكننا استبدال البنية التحتية دون فقدان الحسابات. |
| `threat.q5.question` | Can my government or ISP tell that I am using FreeSocks? | هل تستطيع حكومتي أو مزوّد الإنترنت معرفة أنني أستخدم FreeSocks؟ |
| `threat.q5.answer` | Sometimes censors can detect that circumvention traffic is in use even when they cannot read it. Our transports are designed to look like ordinary encrypted web traffic, and Internet Freedom Mode routes through infrastructure that is expensive to block. Still, whether use is detectable, and what the consequences are, varies by country. Weigh your local risk. | يمكن للرقيب أحيانًا اكتشاف استخدام حركة مرور لتجاوز الحجب حتى دون قراءتها. صُمّمت بروتوكولات النقل لدينا لتبدو كحركة ويب مشفّرة عادية، ويوجّه وضع حرية الإنترنت الاتصال عبر بنية تحتية يكلّف حجبها الكثير. ومع ذلك، فإن إمكانية اكتشاف الاستخدام وعواقبه تختلف من بلد إلى آخر. قدِّر المخاطر في بلدك بنفسك. |
| `threat.q6.question` | Why should I believe any of this? | لماذا أصدّق أيًّا من هذا؟ |
| `threat.q6.answer` | The control plane is open source, so anyone can read exactly what it stores and check that there is no place a name, email, or IP address could even go. Claims that depend on server configuration (like disabled logging) are documented and enforced by the same code. You still have to trust the operator for the parts you cannot see, as with every VPN; our approach is to minimize what there is to trust. | منظومة التحكم مفتوحة المصدر، فيستطيع أي شخص الاطلاع على ما تخزّنه بالضبط والتأكد من عدم وجود أي مكان يمكن أن يذهب إليه اسم أو بريد إلكتروني أو عنوان IP. أما الادعاءات التي تعتمد على إعداد الخوادم (مثل تعطيل السجلات) فهي موثّقة ويفرضها الكود نفسه. ويظل عليك أن تثق بالمشغّل في الأجزاء التي لا يمكنك رؤيتها، كما هو الحال مع كل خدمة VPN؛ ونهجنا هو تقليل ما يتطلب الثقة إلى أدنى حد. |
| `threat.q7.question` | Do payments link my identity to my browsing? | هل تربط المدفوعات هويتي بتصفحي؟ |
| `threat.q7.answer` | Membership is optional, and payment is handled by outside processors: we never store the payer's name, email, or address, and an order is tied to your account only through an opaque reference. Cryptocurrency options (including Monero) exist for people who do not want a card trail at all. | العضوية اختيارية، وتعالج المدفوعات جهات دفع خارجية: لا نخزّن أبدًا اسم الدافع أو بريده الإلكتروني أو عنوانه، ولا يرتبط الطلب بحسابك إلا عبر مرجع مبهَم. وتتوفر خيارات العملات المشفّرة (بما فيها مونيرو) لمن لا يريد أي أثر لبطاقة على الإطلاق. |

## `common` — Shared buttons/labels (copy, download, close, working…) used across every page.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `common.copy` | Copy | نسخ |
| `common.copied` | Copied to clipboard | تم النسخ إلى الحافظة |
| `common.copyFailed` | Copy failed - select the text and copy it manually | فشل النسخ. حدّد النص وانسخه يدويًا |
| `common.download` | Download | تنزيل |
| `common.cancel` | Cancel | إلغاء |
| `common.close` | Close | إغلاق |
| `common.retry` | Retry | إعادة المحاولة |
| `common.loading` | Loading… | جارٍ التحميل… |
| `common.working` | Working… | جارٍ التنفيذ… |
| `common.reload` | Reload | إعادة التحميل |
| `common.language` | Language | اللغة |
| `common.deviceCount [countPlural=one]` | 1 device | جهاز واحد |
| `common.deviceCount [countPlural=other]` | {count} devices | {count} جهاز |

## `nav` — The site header: navigation buttons, menu, language/theme controls.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `nav.getAccount` | Get a free account | احصل على حساب مجاني |
| `nav.signIn` | Sign in | تسجيل الدخول |
| `nav.account` | My account | حسابي |
| `nav.menu` | Menu | القائمة |
| `nav.home` | FreeSocks home | الصفحة الرئيسية لـ FreeSocks |
| `nav.darkTheme` | Switch to dark theme | التبديل إلى المظهر الداكن |
| `nav.lightTheme` | Switch to light theme | التبديل إلى المظهر الفاتح |

## `captcha` — The proof-of-work human check widget states.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `captcha.initial` | I'm human | أنا إنسان |
| `captcha.verifying` | Verifying… | جارٍ التحقق… |
| `captcha.solved` | Verified | تم التحقق |
| `captcha.error` | Check failed - retry | فشل التحقق. أعد المحاولة |
| `captcha.failedTitle` | Couldn't complete the human check. | تعذّر إكمال التحقق البشري. |
| `captcha.failedBody` | The check runs on your device and didn't finish. This is usually a network problem, not something you did wrong. | يجري هذا التحقق على جهازك ولم يكتمل. عادةً ما تكون هذه مشكلة في الشبكة، وليست خطأً منك. |
| `captcha.failedTip1` | Wait a moment, then try again | انتظر لحظة ثم حاول مرة أخرى |
| `captcha.failedTip2` | Try a different network - or a VPN if sites are blocked where you are | جرّب شبكة أخرى، أو استخدم VPN إذا كانت المواقع محجوبة في مكانك |
| `captcha.failedTip3` | Still stuck? Try a private/incognito window or turn off browser extensions | ما زالت المشكلة قائمة؟ جرّب نافذة تصفح خاص أو عطّل إضافات المتصفح |

## `reveal` — The save-your-account-number modal (the 32-digit sign-in number is shown ONCE; users must download it and paste it back to verify). The single most safety-critical copy in the product.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `reveal.title` | Save your account number | احفظ رقم حسابك |
| `reveal.subtitle` | You need this number to sign in again. There is no email or password, and we can't get it back for you. | تحتاج إلى هذا الرقم لتسجيل الدخول مرة أخرى. لا يوجد بريد إلكتروني أو كلمة مرور، ولا يمكننا استعادته لك. |
| `reveal.cannotRecover` | We cannot recover it for you - not even support can. | لا يمكننا استعادته لك، ولا حتى الدعم الفني. |
| `reveal.saveHint` | Keep it in your notes, a password manager, or on paper somewhere private. | احتفظ به في ملاحظاتك، أو في مدير كلمات المرور، أو على ورقة في مكان خاص. |
| `reveal.continue` | Continue | متابعة |
| `reveal.savedConfirmed` | Account number saved and verified | تم حفظ رقم الحساب والتحقق منه |
| `reveal.downloadFilename` | freesocks-account-number.txt | freesocks-account-number.txt |
| `reveal.leaveWarning` | Your account number is still on screen. If you leave now without saving it, you will not be able to sign in again. | رقم حسابك ما زال على الشاشة. إذا غادرت الآن دون حفظه، فلن تتمكن من تسجيل الدخول مرة أخرى. |
| `reveal.saveFile` | Save as a file | حفظ كملف |
| `reveal.copiedHint` | Copied. Paste it into your notes or a password manager now, before you copy anything else. | تم النسخ. الصقه الآن في ملاحظاتك أو في مدير كلمات المرور، قبل أن تنسخ أي شيء آخر. |
| `reveal.savedCheckbox` | I saved my number where I can find it again | حفظت رقمي في مكان يمكنني العثور عليه فيه لاحقًا |
| `reveal.notSavedHere` | You haven't saved or copied it here. If you wrote down all 32 digits, press Continue again. | لم تحفظه أو تنسخه هنا. إذا كتبت الأرقام الـ 32 كلها، فاضغط "متابعة" مرة أخرى. |

## `support` — The support-ID line (a non-secret handle for contacting support).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `support.label` | Support ID | معرّف الدعم |
| `support.hint` | Share this if you contact us. It is NOT your sign-in number and grants no access. | شارك هذا إذا تواصلت معنا. إنه ليس رقم تسجيل دخولك ولا يمنح أي وصول. |
| `support.copyAria` | Copy your support ID | انسخ معرّف الدعم |
| `support.emailUs` | Email us: | راسلنا عبر البريد: |
| `support.getAccountLine` | Questions or problems? Email us at | أسئلة أو مشكلات؟ راسلنا عبر البريد على |

## `login` — The sign-in page (account number + optional passkey).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `login.title` | Sign in with your account number | سجّل الدخول برقم حسابك |
| `login.subtitle` | Enter the 32-digit account number you saved. It's the only way to sign in - there's no email or password to recover. | أدخل رقم الحساب المكوّن من 32 رقمًا الذي حفظته. إنه الطريقة الوحيدة لتسجيل الدخول: لا يوجد بريد إلكتروني أو كلمة مرور للاستعادة. |
| `login.label` | Account number | رقم الحساب |
| `login.show` | Show | إظهار |
| `login.hide` | Hide | إخفاء |
| `login.submit` | Sign in | تسجيل الدخول |
| `login.submitting` | Signing in… | جارٍ تسجيل الدخول… |
| `login.noAccount` | Don't have an account number yet? | ليس لديك رقم حساب بعد؟ |
| `login.getOne` | Get a free account | احصل على حساب مجاني |
| `login.failed` | Sign-in failed | فشل تسجيل الدخول |
| `login.success` | Signed in | تم تسجيل الدخول |
| `login.credentialManagement` | Sign in again to manage your account number or passkeys. | سجّل الدخول مجددًا لإدارة رقم حسابك أو مفاتيح المرور. |
| `login.sessionExpired` | Please sign in again - your session may have ended. | يرجى تسجيل الدخول مرة أخرى، فربما انتهت جلستك. |
| `login.popBroken` | Your browser can't secure this session because Web Workers are blocked or unavailable. Enable them (check your browser's privacy settings) or try a different browser, then sign in again. | لا يمكن لمتصفحك تأمين هذه الجلسة لأن Web Workers محظورة أو غير متاحة. فعِّلها (راجع إعدادات الخصوصية في متصفحك) أو جرِّب متصفحًا آخر، ثم سجِّل الدخول مجددًا. |
| `login.digitProgress` | {count} of {total} digits entered | {count} من {total} رقمًا تم إدخالها |
| `login.or` | or | أو |

## `passkey` — Optional passkey (Face ID / fingerprint) sign-in management.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `passkey.title` | Passkeys | مفاتيح المرور |
| `passkey.desc` | Sign in with Face ID, Touch ID, a security key, or your password manager - no account number to type. | سجّل الدخول عبر Face ID أو Touch ID أو مفتاح أمان أو مدير كلمات المرور، دون كتابة رقم الحساب. |
| `passkey.warning` | Heads-up: a passkey saved on your phone or in your browser may sync to your Apple or Google account, which can link this anonymous account to that identity. Use a hardware security key, or skip passkeys, if that matters to you. | تنبيه: مفتاح المرور المحفوظ على هاتفك أو في متصفحك قد يُزامَن مع حساب Apple أو Google لديك، مما قد يربط هذا الحساب المجهول بتلك الهوية. استخدم مفتاح أمان فعليًا، أو تجاوز مفاتيح المرور، إذا كان ذلك يهمّك. |
| `passkey.unsupported` | This device or browser doesn't support passkeys. | هذا الجهاز أو المتصفح لا يدعم مفاتيح المرور. |
| `passkey.none` | No passkeys yet. Your account number still signs you in. | لا مفاتيح مرور بعد. ما زال بإمكانك تسجيل الدخول برقم حسابك. |
| `passkey.add` | Add a passkey | إضافة مفتاح مرور |
| `passkey.adding` | Adding… | جارٍ الإضافة… |
| `passkey.added` | Passkey added | تمت إضافة مفتاح المرور |
| `passkey.addFailed` | Couldn't add the passkey | تعذّرت إضافة مفتاح المرور |
| `passkey.remove` | Remove | إزالة |
| `passkey.removed` | Passkey removed | تمت إزالة مفتاح المرور |
| `passkey.removeFailed` | Couldn't remove the passkey | تعذّرت إزالة مفتاح المرور |
| `passkey.deviceLabelLabel` | Device name (optional) | اسم الجهاز (اختياري) |
| `passkey.deviceLabelPlaceholder` | e.g. My phone | مثال: هاتفي |
| `passkey.addedOn` | Added {date} | أُضيف {date} |
| `passkey.lastUsed` | last used {date} | آخر استخدام {date} |
| `passkey.signIn` | Sign in with a passkey | تسجيل الدخول بمفتاح مرور |
| `passkey.signingIn` | Authenticating… | جارٍ التحقق… |
| `passkey.signInFailed` | Passkey sign-in failed | فشل تسجيل الدخول بمفتاح المرور |
| `passkey.notNow` | Not now | ليس الآن |

## `account` — The signed-in /account dashboard: connection, membership, codes, security tabs.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `account.title` | Your account | حسابك |
| `account.tierLabel` | Your plan | خطتك |
| `account.statusActive` | Active | نشط |
| `account.statusGrace` | Expiring soon | ينتهي قريبًا |
| `account.statusDisabled` | Disabled | معطّل |
| `account.regenerate` | Create a new key | إنشاء مفتاح جديد |
| `account.switchBackend` | Switch server type | تغيير نوع الخادم |
| `account.rotate` | Change account number | تغيير رقم الحساب |
| `account.signOut` | Sign out | تسجيل الخروج |
| `account.redeemTitle` | Have a membership code? | لديك رمز عضوية؟ |
| `account.redeemPlaceholder` | FSM-XXXX-XXXX-XXXX | FSM-XXXX-XXXX-XXXX |
| `account.redeemSubmit` | Redeem code | استخدام الرمز |
| `account.redeemSuccess` | Redeemed - you're now on {tier} for {days} more days. | تم استخدام الرمز. أنت الآن على {tier} لمدة {days} يومًا إضافيًا. |
| `account.redeemFailed` | That code is not valid, or has already been used. | هذا الرمز غير صالح أو تم استخدامه من قبل. |
| `account.redeemAriaLabel` | Membership code | رمز العضوية |
| `account.switchTo` | Switch to {label} | التبديل إلى {label} |
| `account.devicesTitle` | Connected devices | الأجهزة المتصلة |
| `account.lastSeen` | Last seen {date} | آخر اتصال {date} |
| `account.noSubTitle` | No key yet | لا يوجد مفتاح بعد |
| `account.noSubBody` | Create your key to get a link you can use in any compatible VPN app. | أنشئ مفتاحك لتحصل على رابط يمكنك استخدامه في أي تطبيق VPN متوافق. |
| `account.createSub` | Get my key | احصل على مفتاحي |
| `account.creating` | Creating your key… | جارٍ إنشاء مفتاحك… |
| `account.rotateTitle` | Change your account number? | تغيير رقم الحساب؟ |
| `account.rotateBody` | A new 32-digit number is generated and shown once. Your current number stops working immediately. Anyone who has it loses access. Do this if your number may have leaked. All passkeys on the account will be removed, and other sessions will be signed out. | سيتم إنشاء رقم جديد مكوّن من 32 رقمًا وعرضه مرة واحدة فقط. يتوقف رقمك الحالي عن العمل فورًا، ويفقد أي شخص يملكه إمكانية الوصول. افعل هذا إذا كنت تظن أن رقمك تسرّب. ستتم إزالة جميع مفاتيح المرور من الحساب، وسيتم تسجيل الخروج من الجلسات الأخرى. |
| `account.rotateConfirm` | Yes, change it | نعم، غيّره |
| `account.rotateReplaceKey` | Also replace my key | استبدل مفتاحي أيضًا |
| `account.rotateReplaceKeyHint` | Recommended if your number leaked: anyone who saw your key's link loses it too. You will need to re-import the new key on each device. The old link works for 24 more hours. | يُنصح به إذا تسرّب رقمك: من رأى رابط مفتاحك يفقده أيضًا. ستحتاج إلى إعادة استيراد المفتاح الجديد على كل جهاز. يظل الرابط القديم يعمل لمدة 24 ساعة إضافية. |
| `account.rotating` | Rotating… | جارٍ التغيير… |
| `account.rotateFailedTitle` | Could not change the account number | تعذّر تغيير رقم الحساب |
| `account.refreshMembership` | Already paid? Check for my membership | دفعت بالفعل؟ تحقّق من عضويتي |
| `account.memberActiveTitle` | Membership active | العضوية نشطة |
| `account.memberActiveExpiry` | Active until {date} | نشطة حتى {date} |
| `account.noServers.title` | This connection mode has no servers right now | لا توجد خوادم لوضع الاتصال هذا حاليًا |
| `account.noServers.body` | Your app can't connect with this key as it is. Pick another connection mode, then refresh your key in the app. | لا يستطيع تطبيقك الاتصال بهذا المفتاح بوضعه الحالي. اختر وضع اتصال آخر، ثم حدّث مفتاحك في التطبيق. |
| `account.noServers.action` | Pick another connection mode | اختر وضع اتصال آخر |
| `account.udpUnavailable.title` | UDP connection unavailable right now | اتصال UDP غير متاح حاليًا |
| `account.udpUnavailable.body` | No server is answering your Hysteria connection right now. To stay connected, pick another connection mode, or copy your configuration again later. | لا يستجيب أي خادم لاتصال Hysteria لديك حاليًا. للبقاء متصلًا، اختر وضع اتصال آخر، أو انسخ إعدادك مرة أخرى لاحقًا. |
| `account.bundleUnavailable.title` | Some ways to connect are off right now | بعض طرق الاتصال متوقفة حاليًا |
| `account.bundleUnavailable.body` | Not available right now: {modes}. Your app uses the other ways meanwhile. Copy your configuration again later to get them back. | غير متاح حاليًا: {modes}. يستخدم تطبيقك الطرق الأخرى في هذه الأثناء. انسخ إعدادك مرة أخرى لاحقًا لاستعادتها. |
| `account.appNotice.oldTitle` | One of your apps is too old to connect | أحد تطبيقاتك قديم جدًا ولا يمكنه الاتصال |
| `account.appNotice.modeTitle` | One of your apps can't use this connection mode | أحد تطبيقاتك لا يدعم وضع الاتصال هذا |
| `account.appNotice.oldBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps and add your link to it. Your other apps are not affected. | جلب أحد التطبيقات رابطك خلال آخر 7 أيام، فوصلته رسالة بدلًا من الاتصال. ثبّت أحد التطبيقات المدعومة وأضف رابطك إليه. لا تتأثر تطبيقاتك الأخرى. |
| `account.appNotice.modeBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps, or pick another connection mode. | جلب أحد التطبيقات رابطك خلال آخر 7 أيام، فوصلته رسالة بدلًا من الاتصال. ثبّت أحد التطبيقات المدعومة، أو اختر وضع اتصال آخر. |
| `account.appNotice.action` | See supported apps | عرض التطبيقات المدعومة |
| `account.map.title` | Where your key lives | أين يوجد مفتاحك |
| `account.map.network` | One of {count} FreeSocks locations | واحد من مواقع FreeSocks، وعددها {count} |
| `account.map.aria` | Globe of FreeSocks server locations, highlighting yours | مجسّم للكرة الأرضية يعرض مواقع خوادم FreeSocks مع إبراز موقعك |
| `account.tab.connection` | Connection | الاتصال |
| `account.tab.membership` | Membership | العضوية |
| `account.tab.gifts` | Gifts & referrals | الهدايا والإحالات |
| `account.tab.security` | Security | الأمان |
| `account.refreshing` | Refreshing… | جارٍ التحديث… |
| `account.regenSuccessTitle` | New subscription URL generated | تم إنشاء رابط اشتراك جديد |
| `account.regenSuccessBody` | Re-import it on each of your devices. The old URL has stopped working; connections already set up keep working for 24 more hours. | أعد استيراده على كل أجهزتك. توقف الرابط القديم عن العمل؛ تظل الاتصالات المُعدّة مسبقاً تعمل لمدة 24 ساعة إضافية. |
| `account.regenFailedTitle` | Could not create a new key | تعذّر إنشاء مفتاح جديد |
| `account.switchSuccessTitle` | Switched to {tier} | تم التبديل إلى {tier} |
| `account.switchSuccessBody` | Check your account for the connection details for your new server type. | تجد في حسابك تفاصيل الاتصال الخاصة بنوع الخادم الجديد. |
| `account.switchFailedTitle` | Could not switch server type | تعذّر تبديل نوع الخادم |
| `account.refreshWelcome` | Welcome to {tier} | مرحبًا بك في {tier} |
| `account.refreshNoneTitle` | No active membership found yet | لم يتم العثور على عضوية نشطة بعد |
| `account.refreshNoneBody` | If you just paid, give it a moment and try again. | إذا كنت قد دفعت للتو، فانتظر لحظة وحاول مرة أخرى. |
| `account.refreshFailedTitle` | Could not refresh membership | تعذّر تحديث العضوية |
| `account.graceTitle` | Your account is in a grace period | حسابك في فترة سماح |
| `account.graceBody` | Your membership has lapsed, so this account will be limited soon. Renew - donate or redeem a membership code below - to keep your plan. | انتهت عضويتك، وسيُقيَّد هذا الحساب قريبًا. للحفاظ على خطتك، جدّدها: تبرّع أو استخدم رمز عضوية بالأسفل. |
| `account.graceRenewBody` | Your membership has lapsed, so this account will be limited soon. Renew to keep your plan. | انتهت عضويتك، وسيُقيَّد هذا الحساب قريبًا. جدّدها للحفاظ على خطتك. |
| `account.disabledTitle` | Your account is currently disabled | حسابك معطّل حاليًا |
| `account.disabledBody` | New keys and changes are paused on this account. Redeem a membership code below to reactivate it, or contact support and share your Support ID. | المفاتيح الجديدة والتغييرات متوقفة على هذا الحساب. استخدم رمز عضوية بالأسفل لإعادة تفعيله، أو تواصل مع الدعم وشارك معرّف الدعم الخاص بك. |
| `account.rotateHint` | Replace your 32-digit account number if it may have leaked - or, if you never saved it, rotate now to get a fresh one you can save. The old one stops working immediately. | استبدل رقم حسابك المكوّن من 32 رقمًا إذا كنت تظن أنه تسرّب. وإذا لم تحفظه أصلًا، فغيّره الآن لتحصل على رقم جديد يمكنك حفظه. يتوقف الرقم القديم عن العمل فورًا. |
| `account.section.membership.title` | Membership | العضوية |
| `account.section.membership.desc` | Your plan - upgrade, extend, or redeem a membership code. | خطتك: رقِّها أو مدّدها أو استخدم رمز عضوية. |
| `account.section.gifts.title` | Gifts & referrals | الهدايا والإحالات |
| `account.section.gifts.desc` | Buy codes to share, and invite people you trust. | اشترِ رموزًا لتشاركها، وادعُ من تثق بهم. |
| `account.section.codes.title` | Codes & gifts | رموز وهدايا |
| `account.section.codes.desc` | Redeem a membership code, or buy codes to share with others. | استخدم رمز العضوية، أو اشترِ رموزًا لمشاركتها مع الآخرين. |
| `account.section.security.title` | Account & security | الحساب والأمان |
| `account.section.security.desc` | Your support ID and account-number controls. | معرّف الدعم الخاص بك وخيارات رقم الحساب. |
| `account.deviceRevoke` | Revoke | إزالة |
| `account.deviceRevokedTitle` | Device revoked | تمت إزالة الجهاز |
| `account.deviceRevokedBody` | The slot is free. That device loses access until it re-imports your subscription. | أصبحت الخانة متاحة. يفقد هذا الجهاز إمكانية الوصول حتى يعيد استيراد اشتراكك. |
| `account.deviceRevokeFailedTitle` | Couldn't revoke the device | تعذّرت إزالة الجهاز |
| `account.deleteAccount.title` | Delete account | حذف الحساب |
| `account.deleteAccount.hint` | Delete this account and everything tied to it: your keys, mirror links and history. This cannot be undone. | احذف هذا الحساب وكل ما يرتبط به: مفاتيحك وروابط المرآة والسجل. لا يمكن التراجع عن ذلك. |
| `account.deleteAccount.button` | Delete account | حذف الحساب |
| `account.deleteAccount.dialogTitle` | Delete your account? | هل تريد حذف حسابك؟ |
| `account.deleteAccount.dialogBody` | Your keys stop working and are removed from our servers, with their mirror links. Your account number stops working. We cannot bring any of it back. | ستتوقف مفاتيحك عن العمل وستُحذف من خوادمنا مع روابط المرآة. سيتوقف رقم حسابك عن العمل. لا يمكننا استعادة أي شيء من ذلك. |
| `account.deleteAccount.paidWarning` | Your paid membership runs until {date}. Deleting the account ends it now. | عضويتك المدفوعة سارية حتى {date}. حذف الحساب ينهيها الآن. |
| `account.deleteAccount.signInAgain` | We may ask you to sign in again first, to make sure it is you. | قد نطلب منك تسجيل الدخول مرة أخرى أولًا للتأكد من أنك صاحب الحساب. |
| `account.deleteAccount.typeLabel` | Type {word} to confirm | اكتب {word} للتأكيد |
| `account.deleteAccount.word` | delete | حذف |
| `account.deleteAccount.confirm` | Delete my account | احذف حسابي |
| `account.deleteAccount.deleting` | Deleting… | جارٍ الحذف… |
| `account.deleteAccount.failedTitle` | Could not delete the account | تعذّر حذف الحساب |
| `account.deleteAccount.doneTitle` | Your account is deleted | تم حذف حسابك |
| `account.deleteAccount.doneBody` | Your keys will stop working shortly. This device is signed out. | ستتوقف مفاتيحك عن العمل قريبًا. تم تسجيل خروج هذا الجهاز. |

## `hero` — The subscription panel: the key/URL block, traffic + expiry stats, QR, status callouts.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `hero.titleDefault` | Your key | مفتاحك |
| `hero.urlLabelSubscription` | Your link | رابطك |
| `hero.urlLabelMirror` | Your mirror link | رابط المرآة الخاص بك |
| `hero.urlLabelAccessKey` | Access key | مفتاح الوصول |
| `hero.copyUrl` | Copy link | نسخ الرابط |
| `hero.copiedShort` | Copied | تم النسخ |
| `hero.qrShow` | QR | QR |
| `hero.qrHide` | Hide | إخفاء |
| `hero.scanPhone` | Scan with your phone | امسحه بهاتفك |
| `hero.scanOther` | Scan with another device | امسحه بجهاز آخر |
| `hero.importTitle` | Add to your app | أضف إلى تطبيقك |
| `hero.importPlain` | Plain link | رابط عادي |
| `hero.importOpenHint` | Tap to import on this device, or scan the code from your phone. | اضغط للاستيراد على هذا الجهاز، أو امسح الرمز من هاتفك. |
| `hero.scanFallback` | Scan the fallback on another device | امسح الرابط الاحتياطي بجهاز آخر |
| `hero.fallbackLabel` | Fallback link | رابط احتياطي |
| `hero.fallbackHint` | Use this if the main link gets blocked | استخدم هذا إذا حُجب الرابط الرئيسي |
| `hero.fallbackQrAria` | Show fallback link QR code | عرض رمز QR للرابط الاحتياطي |
| `hero.downloaded` | Downloaded {filename} | تم تنزيل {filename} |
| `hero.traffic` | Traffic | البيانات |
| `hero.unlimited` | Unlimited | غير محدود |
| `hero.configBelowNote` | Your full configuration is below - add the servers by hand. For privacy, the auto-updating subscription link isn't shown by default (your app would fetch it through a CDN). | إعدادك الكامل بالأسفل، فأضف الخوادم يدويًا. حفاظًا على الخصوصية، لا نعرض افتراضيًا رابط الاشتراك الذي يُحدَّث تلقائيًا (لأن تطبيقك سيجلبه عبر شبكة CDN). |
| `hero.showUrlAnyway` | Show the subscription link anyway | أظهر رابط الاشتراك رغم ذلك |
| `hero.urlDangerBody` | This link works in any app, but the app then downloads your configuration through a third-party CDN in plain text - the CDN operator can see your server details and that you use FreeSocks. That is exactly what this focus avoids. Use it only if your app cannot import the configuration below. | يعمل هذا الرابط في أي تطبيق، لكن التطبيق ينزّل إعدادك بعدها عبر شبكة CDN خارجية كنص صريح، فيستطيع مشغّل هذه الشبكة رؤية تفاصيل خادمك ومعرفة أنك تستخدم FreeSocks. وهذا بالضبط ما يتجنبه هذا الوضع. استخدمه فقط إذا كان تطبيقك لا يستطيع استيراد الإعداد بالأسفل. |
| `hero.usedSoFar` | {amount} used so far | {amount} مستخدمة حتى الآن |
| `hero.leftThisPeriod` | {amount} left this period. | {amount} متبقية لهذه الفترة. |
| `hero.nearlyOut` | Nearly out, only {amount} left this period. | أوشكت على النفاد: تبقّى {amount} فقط لهذه الفترة. |
| `hero.expires` | Expires | تاريخ الانتهاء |
| `hero.noExpiry` | No expiry | بلا انتهاء |
| `hero.validityLabel` | Validity | الصلاحية |
| `hero.staysActive` | Active while you use it | نشط ما دمت تستخدمه |
| `hero.idleNote` | Paused after {days} days of no use - sign in to reactivate. | يتوقف مؤقتًا بعد {days} يومًا من عدم الاستخدام. سجّل الدخول لإعادة تفعيله. |
| `hero.expiresToday` | Expires today | ينتهي اليوم |
| `hero.daysRemaining [countPlural=one]` | 1 day remaining | يوم واحد متبقٍ |
| `hero.daysRemaining [countPlural=other]` | {count} days remaining | {count} يوم متبقٍ |
| `hero.expiredDaysAgo [countPlural=one]` | Expired 1 day ago | انتهى منذ يوم واحد |
| `hero.expiredDaysAgo [countPlural=other]` | Expired {count} days ago | انتهى منذ {count} يوم |
| `hero.nodeUnknown` | Server status unknown | حالة الخادم غير معروفة |
| `hero.nodeStatusLink` | Network status | حالة الشبكة |
| `hero.relayRefreshSuggested` | New connection details are available. Update this subscription in your app to keep connecting. | تتوفر تفاصيل اتصال جديدة. حدّث هذا الاشتراك في تطبيقك ليستمر اتصالك. |
| `hero.manualRefreshApp` | {app} does not update by itself. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | لا يُحدَّث {app} تلقائيًا. حدّث هذا الاشتراك يدويًا في {app} الآن، أو انتقل إلى تطبيق موصى به يُحدَّث تلقائيًا. |
| `hero.manualRefreshAppOff` | We have new servers for you. Update your key in {app}, then disconnect and connect again. Or switch to an app that updates by itself. | لدينا خوادم جديدة لك. حدّث مفتاحك في {app}، ثم اقطع الاتصال واتصل من جديد. أو انتقل إلى تطبيق يُحدَّث تلقائيًا. |
| `hero.manualRefreshAppsLink` | See recommended apps | عرض التطبيقات الموصى بها |
| `hero.relayEntries` | Your app lists “{primary}” and “{backup}”. If one stops working, pick the other. | يعرض تطبيقك "{primary}" و"{backup}". إذا توقف أحدهما عن العمل، فاختر الآخر. |
| `hero.nodeOnlineHint` | Your server is online. If you can't connect, your network is probably blocking it. | خادمك يعمل. إذا لم تتمكن من الاتصال، فالأرجح أن شبكتك تحجبه. |
| `hero.nodeOfflineBody` | This server is offline. The problem is on our side, not your network. Try again in a few minutes, or create a new key. | هذا الخادم متوقف. المشكلة من جهتنا، وليست من شبكتك. أعد المحاولة بعد بضع دقائق، أو أنشئ مفتاحًا جديدًا. |
| `hero.keyLimited` | You've used all your data for this period. It resets automatically, or you can upgrade for more. | لقد استنفدت جميع بياناتك لهذه الفترة. ستتم إعادة ضبطها تلقائيًا، أو يمكنك الترقية للحصول على المزيد. |
| `hero.keyExpired` | This key has expired. Renew your membership or create a new key to reconnect. | انتهت صلاحية هذا المفتاح. جدد عضويتك أو أنشئ مفتاحًا جديدًا لإعادة الاتصال. |
| `hero.keyDisabled` | This key is currently disabled. If your membership lapsed, renew it; otherwise contact support with your support ID. | هذا المفتاح معطّل حاليًا. إذا انتهت عضويتك، فجدّدها، وإلا فتواصل مع الدعم واذكر معرّف الدعم الخاص بك. |
| `hero.resetsInDays [countPlural=one]` | Resets in 1 day | يُعاد ضبطه خلال يوم واحد |
| `hero.resetsInDays [countPlural=other]` | Resets in {count} days | يُعاد ضبطه خلال {count} يوم |

## `location` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `location.pickerLabel` | Server location | موقع الخادم |
| `location.auto` | Automatic (least busy) | تلقائي (الأقل ازدحامًا) |
| `location.offline` | offline | غير متصل |
| `location.pickerHint` | Where your config's server is. Automatic picks the least busy location; pick one yourself if it works better on your network. | مكان الخادم الذي يستخدمه إعدادك. يختار الخيار التلقائي الموقع الأقل ازدحامًا. اختر موقعًا بنفسك إذا كان يعمل بشكل أفضل على شبكتك. |
| `location.recommended` | Recommended for you | موصى به لك |
| `location.pickerHintRecommended` | Automatic tries the locations recommended for your country first. Pick one yourself if another works better on your network. | يجرّب الخيار التلقائي أولًا المواقع الموصى بها لبلدك. اختر موقعًا بنفسك إذا كان موقع آخر يعمل بشكل أفضل على شبكتك. |
| `location.membersOnly` | Members | للأعضاء |
| `location.current` | Current | الحالي |
| `location.lockedTitle` | {location} is for members | موقع {location} مخصص للأعضاء |
| `location.lockedBody` | Upgrade your membership to connect from {location}. Your key uses a location included in your plan until then. | رقِّ عضويتك للاتصال من {location}. حتى ذلك الحين، يستخدم مفتاحك موقعًا مشمولًا في خطتك. |
| `location.lockedCta` | See membership | عرض العضوية |
| `location.pickedLocked` | Members only | للأعضاء فقط |
| `location.keepsFirst` | Your free key stays in the location you picked first. Members can switch location at any time. | يبقى مفتاحك المجاني في الموقع الذي اخترته أول مرة. يمكن للأعضاء تغيير الموقع في أي وقت. |
| `location.autoShort` | Automatic | تلقائي |
| `location.autoHint` | Least busy | الأقل ازدحامًا |

## `usage` — The 30-day usage trend under the traffic stats.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `usage.show` | Show usage trend | عرض اتجاه الاستخدام |
| `usage.title` | Usage (last 30 days) | الاستخدام (آخر 30 يومًا) |
| `usage.total` | {amount} used in the last 30 days | {amount} مستخدمة في آخر 30 يومًا |
| `usage.unavailable` | Usage isn't available right now. | الاستخدام غير متاح حاليًا. |
| `usage.none` | No usage recorded yet. | لم يتم تسجيل أي استخدام حتى الآن. |
| `usage.panelTitle` | Usage & validity | الاستخدام والصلاحية |

## `regen` — The regenerate-subscription confirmation dialog.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `regen.title` | Create a new key? | إنشاء مفتاح جديد؟ |
| `regen.body` | For when your subscription URL itself is the problem - it stopped working everywhere, or you think someone else has it. Your current URL (ending …{suffix}) is replaced with a brand-new one, and the old one stops working right away. Connections already set up keep working for 24 hours, then the old key is deleted. | استخدم هذا عندما تكون المشكلة في رابط الاشتراك نفسه: توقف عن العمل في كل مكان، أو تظن أنه وصل إلى شخص آخر. يُستبدل رابطك الحالي (المنتهي بـ …{suffix}) برابط جديد تمامًا، ويتوقف القديم عن العمل فورًا. تستمر الاتصالات المُعدّة مسبقًا في العمل لمدة 24 ساعة، ثم يُحذف المفتاح القديم. |
| `regen.point1` | Your current key remains usable for the next 24 hours | يظل مفتاحك الحالي قابلاً للاستخدام خلال الـ 24 ساعة القادمة |
| `regen.point2` | You'll need to re-import the new URL in each of your devices | ستحتاج إلى إعادة استيراد الرابط الجديد على كل جهاز من أجهزتك |
| `regen.pointDevices [countPlural=one]` | You currently have 1 connected device - it will need the new URL | لديك حاليًا جهاز واحد متصل، وسيحتاج إلى الرابط الجديد |
| `regen.pointDevices [countPlural=other]` | You currently have {count} connected devices - they will all need the new URL | لديك حاليًا {count} جهاز متصل، وستحتاج كلها إلى الرابط الجديد |
| `regen.confirm` | Create new key | إنشاء مفتاح جديد |
| `regen.working` | Creating… | جارٍ الإنشاء… |
| `regen.vsSwitch` | Just need a different server? Use "Switch server" instead - your URL stays the same and there is nothing to re-import. | تحتاج إلى خادم آخر فقط؟ استخدم "تغيير الخادم" بدلًا من ذلك: يبقى رابطك كما هو ولا تحتاج إلى إعادة استيراد أي شيء. |

## `switch` — The switch-backend confirmation dialog.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `switch.title` | Switch to {to}? | التبديل إلى {to}؟ |
| `switch.body` | Your current {from} subscription is replaced with a new {to} one. | يُستبدل اشتراكك الحالي على {from} باشتراك جديد على {to}. |
| `switch.point1` | A new key is issued on the {to} backend | يُصدَر مفتاح جديد على {to} |
| `switch.point2` | When switching into Privacy Mode, copy the new configuration from your account. Other backend switches keep your subscription link. | عند التبديل إلى وضع الخصوصية، انسخ الإعداد الجديد من حسابك. أما عند التبديل بين أنواع الخوادم الأخرى فيبقى رابط اشتراكك كما هو. |
| `switch.point3` | The old key keeps working for 24 hours while your apps refresh | يستمر المفتاح القديم في العمل لمدة 24 ساعة ريثما تُحدَّث تطبيقاتك |
| `switch.confirm` | Switch to {to} | التبديل إلى {to} |
| `switch.working` | Switching… | جارٍ التبديل… |

## `get` — The /get-account sign-up flow: create account (step 1) and create subscription (step 2).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `get.badge` | Free account | حساب مجاني |
| `get.title` | Get a FreeSocks account | احصل على حساب FreeSocks |
| `get.progressAria` | Sign-up progress | تقدّم إنشاء الحساب |
| `get.progress.step1` | Create account | إنشاء الحساب |
| `get.progress.step2` | Save your number | حفظ رقمك |
| `get.progress.step3` | Get connected | الاتصال |
| `get.step1Title` | Create your account | أنشئ حسابك |
| `get.chooseBackend` | Choose a connection type | اختر نوع الاتصال |
| `get.backendAria` | Connection type | نوع الاتصال |
| `get.backendMultiProtocol` | VLESS (Xray) | VLESS (Xray) |
| `get.backendShadowsocks` | Shadowsocks via Outline | Shadowsocks عبر Outline |
| `get.createAccount` | Create my account | إنشاء حسابي |
| `get.freeAccountNote` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. Limited to {devices}. No email or password. | تبقى الحسابات المجانية نشطة ما دمت تستخدمها. بعد {days} يومًا من عدم الاستخدام تتوقف مؤقتًا حتى تسجّل الدخول من جديد. الحد الأقصى: {devices}. لا بريد إلكتروني ولا كلمة مرور. |
| `get.freeAccountNoteNoDevices` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. No email or password. | تبقى الحسابات المجانية نشطة ما دمت تستخدمها. بعد {days} يومًا من عدم الاستخدام تتوقف مؤقتًا حتى تسجّل الدخول من جديد. لا بريد إلكتروني ولا كلمة مرور. |
| `get.step3Title` | Get your key | احصل على مفتاحك |
| `get.step3Intro` | Your key is what connects your app to the VPN. Create it, then add it to your app. | مفتاحك هو ما يربط تطبيقك بشبكة VPN. أنشئه، ثم أضفه إلى تطبيقك. |
| `get.manageHintPrefix` | Manage your key anytime from | أدر مفتاحك في أي وقت من |
| `get.manageLinkLabel` | your account | حسابك |
| `get.subErrorSafePrefix` | Your account is safe. You can create your key later from | حسابك آمن. يمكنك إنشاء مفتاحك لاحقًا من |
| `get.subErrorSafeSuffix` | once a server is available. | عندما يتوفر خادم. |
| `get.createSubToastTitle` | Your key is ready | مفتاحك جاهز |
| `get.createSubToastBody` | Next, install an app and add your key to it. | الآن ثبّت تطبيقًا وأضف مفتاحك إليه. |
| `get.createAccountFailedTitle` | Could not create account | تعذّر إنشاء الحساب |
| `get.createSubFailedTitle` | Could not create your key | تعذّر إنشاء مفتاحك |
| `get.haveAccountPrefix` | Already have an account? | لديك حساب بالفعل؟ |
| `get.lostNumberHint` | Lost your account number before saving it? You can switch to a new one - | فقدت رقم حسابك قبل حفظه؟ يمكنك التبديل إلى رقم جديد: |
| `get.lostNumberLinkLabel` | change it from your account page | غيّره من صفحة حسابك |
| `get.redeemTitle` | Got a gift code? | هل لديك رمز هدية؟ |
| `get.redeemBody` | Redeem it now to upgrade your new account instantly. | استخدمه الآن لترقية حسابك الجديد فورًا. |
| `get.createFreeSub` | Get my free key | احصل على مفتاحي المجاني |
| `get.plansTitle` | What each plan includes | ما تشمله كل خطة |
| `get.plansSubtitle` | The free plan is yours already, and your key works either way. Membership is an optional upgrade that supports the network. | الخطة المجانية لك بالفعل، ومفتاحك يعمل في الحالتين. العضوية ترقية اختيارية تدعم الشبكة. |
| `get.spotlight.titleUnlimited` | No cap. Faster. More places to connect from. | بلا حد شهري. أسرع. ومواقع أكثر للاتصال منها. |
| `get.spotlight.title` | Faster, with more places to connect from. | أسرع، مع مواقع أكثر للاتصال منها. |
| `get.spotlight.bodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | بلا حد شهري، مع خوادم أسرع ومواقع أكثر للاختيار من بينها. كما يساعد ما تدفعه في إبقاء الحسابات المجانية تعمل. |
| `get.spotlight.body` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | خوادم أسرع ومواقع أكثر للاختيار من بينها. كما يساعد ما تدفعه في إبقاء الحسابات المجانية تعمل. |
| `get.spotlight.priceNote` | a month, paid ahead for the months you choose | شهريًا، تُدفع مقدمًا عن عدد الأشهر الذي تختاره |
| `get.spotlight.unlimited` | Unlimited bandwidth | نطاق ترددي غير محدود |
| `get.spotlight.freeCompare` | Free accounts get {gb} GB a month | تحصل الحسابات المجانية على {gb} غيغابايت شهريًا |
| `get.spotlight.cta` | Get a membership | احصل على عضوية |
| `get.spotlight.ctaNote` | The payment options open right here. | تظهر خيارات الدفع هنا مباشرة. |
| `get.nudge.titleCapped` | Your free key has {gb} GB a month. | حصة مفتاحك المجاني: {gb} غيغابايت شهريًا. |
| `get.nudge.title` | Want more from FreeSocks? | تريد المزيد من FreeSocks؟ |
| `get.nudge.bodyUnlimited` | A membership is unlimited, faster, and lets you pick other locations. | العضوية غير محدودة وأسرع، وتتيح لك اختيار مواقع أخرى. |
| `get.nudge.body` | A membership is faster and lets you pick other locations. | العضوية أسرع وتتيح لك اختيار مواقع أخرى. |
| `get.nudge.cta` | See membership | عرض العضوية |

## `tiers` — The plan-comparison cards (Free vs Membership limits).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `tiers.title` | Tiers | الخطط |
| `tiers.subtitle` | What each tier includes. | ما تشمله كل خطة. |
| `tiers.yourTier` | Your plan | خطتك |
| `tiers.gbPerMonth` | {gb} GB / month | {gb} غيغابايت / شهر |
| `tiers.upgradeCta` | Upgrade | ترقية |
| `tiers.recommended` | Recommended | موصى بها |
| `tiers.feature.fasterSpeeds` | Faster speeds | سرعات أعلى |
| `tiers.feature.alternateLocations` | Alternate locations | مواقع بديلة |
| `tiers.feature.mirrors` | Mirror links if the main one is blocked | روابط مرآة إذا حُجب الرابط الرئيسي |
| `tiers.feature.supportsFree` | Helps keep free accounts running | تساعد في إبقاء الحسابات المجانية تعمل |
| `tiers.builtIn.freeName` | Free | مجاني |
| `tiers.builtIn.freeBody` | Anonymous, captcha-gated access for users in censored regions | وصول مجهول الهوية للمستخدمين في المناطق الخاضعة للرقابة، بعد تحقق بشري فقط |
| `tiers.builtIn.memberName` | FreeSocks Membership | عضوية FreeSocks |
| `tiers.builtIn.memberBody` | Unlimited bandwidth and devices for FreeSocks supporters | بيانات وأجهزة غير محدودة لداعمي FreeSocks |

## `impact` — The donation-impact panel: bandwidth donated, free users helped, charts.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `impact.title` | Donations support Unredacted | التبرعات تدعم Unredacted |
| `impact.body` | Unredacted is a US 501(c)(3) nonprofit. FreeSocks is one of the projects it runs. Donations fund the work. See what that work is on the Unredacted site. | Unredacted منظمة أمريكية غير ربحية 501(c)(3). وFreeSocks أحد مشاريعها. التبرعات تموّل هذا العمل. اطّلع على تفاصيله في موقع Unredacted. |
| `impact.collectiveTitle` | Donation impact | أثر التبرعات |
| `impact.collectiveBody` | Donations made through FreeSocks raise every free user's bandwidth for at least {days} days from the day they're given. This is what the community's donations are doing right now. | ترفع التبرعات عبر FreeSocks النطاق الترددي لكل مستخدم مجاني لمدة {days} يومًا على الأقل من يوم التبرع. هذا ما تحققه تبرعات المجتمع الآن. |
| `impact.bonusThisMonth` | GB on every free account now | غيغابايت إضافية على كل حساب مجاني الآن |
| `impact.bonusThisMonthDetail` | on top of every free account's monthly allowance | فوق الحصة الشهرية لكل حساب مجاني |
| `impact.usersHelped` | free accounts reached | حسابات مجانية مستفيدة |
| `impact.usersHelpedDetail` | active free users whose allowance the bonus raises | مستخدمو الخطة المجانية النشطون الذين ترفع الإضافة حصتهم |
| `impact.dailyTitle` | Bandwidth added this month | النطاق الترددي المضاف هذا الشهر |
| `impact.dailyChartAria` | Bandwidth added to every free user by donations, day by day this month | النطاق الترددي الذي أضافته التبرعات لكل مستخدم مجاني، يومًا بيوم هذا الشهر |
| `impact.yourContribution` | Your contribution | مساهمتك |
| `impact.yourGiven` | You've given {amount} | لقد تبرعت بـ {amount} |
| `impact.yourGb` | That's about {gb} GB of extra bandwidth for free users | أي نحو {gb} غيغابايت من النطاق الترددي الإضافي للمستخدمين المجانيين |
| `impact.yourCount [countPlural=one]` | across 1 donation | عبر تبرع واحد |
| `impact.yourCount [countPlural=other]` | across {count} donations | عبر {count} تبرع |
| `impact.empty` | No donations yet this month - the first one starts the counter. | لا تبرعات بعد هذا الشهر. أول تبرع يشغّل العدّاد. |
| `impact.externalNote` | This counter tracks donations made through FreeSocks - they're the ones that raise free users' bandwidth. | يحسب هذا العدّاد التبرعات التي تتم عبر FreeSocks، فهي التي ترفع النطاق الترددي للمستخدمين المجانيين. |
| `impact.aboutUnredacted` | About Unredacted | عن Unredacted |
| `impact.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount to help keep it running - a donation also raises the bandwidth every free user gets. | FreeSocks مجاني للجميع وتموّله التبرعات. تبرّع بأي مبلغ للمساعدة في إبقائه يعمل، فكل تبرع يرفع أيضًا النطاق الترددي الذي يحصل عليه كل مستخدم مجاني. |
| `impact.giftsTitle` | Recent donations | أحدث التبرعات |
| `impact.giftActiveUntil` | Boosting free users until {date} | يعزّز حصة المستخدمين المجانيين حتى {date} |

## `donate` — The donation card + amount picker (donations add bandwidth for all free users).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `donate.addTitle` | Add a donation | أضف تبرعًا |
| `donate.addSubtitle` | Chip in to help keep FreeSocks free for everyone. | ساهم للمساعدة في إبقاء FreeSocks مجانيًا للجميع. |
| `donate.standaloneTitle` | Donate to FreeSocks | تبرّع لـ FreeSocks |
| `donate.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount - your gift raises every free user's bandwidth for the next {days} days. | FreeSocks مجاني للجميع وتموّله التبرعات. تبرّع بأي مبلغ: يرفع تبرعك النطاق الترددي لكل مستخدم مجاني لمدة {days} يومًا. |
| `donate.amountLabel` | Amount | المبلغ |
| `donate.none` | No thanks | لا شكرًا |
| `donate.custom` | Custom | مخصص |
| `donate.customPlaceholder` | Other amount | مبلغ آخر |
| `donate.impact` | Adds about {gb} GB to every free user | يضيف نحو {gb} غيغابايت لكل مستخدم مجاني |
| `donate.bonusActive` | Donations have added {gb} GB to every free user’s allowance right now. | أضافت التبرعات {gb} غيغابايت إلى حصة كل مستخدم مجاني في الوقت الحالي. |
| `donate.minNote` | Minimum {amount} | الحد الأدنى {amount} |
| `donate.give` | Donate {amount} | تبرّع بـ {amount} |
| `donate.giving` | Starting… | جارٍ البدء… |
| `donate.startFailed` | Couldn't start the donation | تعذّر بدء التبرع |
| `donate.badge` | Donor | متبرع |
| `donate.badgeTooltip` | Thank you for supporting FreeSocks | شكرًا لدعمك FreeSocks |
| `donate.thanksTitle` | You're a FreeSocks donor | أنت الآن من متبرعي FreeSocks |
| `donate.thanksBody` | Thank you - your support helps keep FreeSocks free for everyone. | شكرًا لك. دعمك يساعد في إبقاء FreeSocks مجانيًا للجميع. |
| `donate.pageTitle` | Donate | تبرّع |
| `donate.pageIntro` | FreeSocks is free for everyone, funded by donations. Every gift raises every free user's bandwidth for the next {days} days. | FreeSocks مجاني للجميع وتموّله التبرعات. كل تبرع يرفع النطاق الترددي لكل مستخدم مجاني لمدة {days} يومًا. |
| `donate.signInTitle` | Sign in and donate | سجّل الدخول وتبرّع |
| `donate.signInBody` | Your gift is recorded on your account: you earn the donor badge and can see your giving history. | يُسجَّل تبرعك في حسابك: تحصل على شارة المتبرع ويمكنك رؤية سجل تبرعاتك. |
| `donate.signInInstead` | Have an account? Sign in to donate instead | لديك حساب؟ سجّل الدخول للتبرع من خلاله |
| `donate.anonTitle` | Donate anonymously | تبرّع دون كشف هويتك |
| `donate.anonBody` | No account needed. Your gift funds the shared bandwidth pool just the same - it simply is not recorded anywhere. | لا حاجة إلى حساب. يموّل تبرعك النطاق الترددي المشترك بالقدر نفسه، لكنه لا يُسجَّل في أي مكان. |
| `donate.anonNote` | Anonymous donation: not linked to any account, so no donor badge or giving history. Keep your receipt from the payment page - it is your only record. | تبرع مجهول: لا يرتبط بأي حساب، لذلك لا توجد شارة متبرع ولا سجل تبرعات. احتفظ بالإيصال من صفحة الدفع، فهو سجلّك الوحيد. |
| `donate.paidTitle` | Thank you! | شكرًا لك! |
| `donate.paidBody` | Your donation is in. Every free user's bandwidth is raised for the next {days} days because of it. | وصل تبرعك. بفضله ارتفع النطاق الترددي لكل مستخدم مجاني لمدة {days} يومًا. |
| `donate.orderFailedBody` | The payment did not complete - nothing was charged, or the payment page expired. You can try again below. | لم يكتمل الدفع: لم يُخصم أي مبلغ، أو انتهت صلاحية صفحة الدفع. يمكنك المحاولة مرة أخرى بالأسفل. |
| `donate.orderUnderpaidBody` | Your payment arrived, but short of the amount, often because an exchange took its withdrawal fee out of it. We will review it by hand. Thank you for giving. | وصل المبلغ الذي دفعته ناقصًا، وغالبًا ما يحدث ذلك لأن منصة التداول خصمت منه رسوم السحب. سنراجعه يدويًا. شكرًا لتبرعك. |
| `donate.unavailable` | Donations are not available right now. Please check back later. | التبرعات غير متاحة حاليًا. يرجى العودة لاحقًا. |

## `referral` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `referral.fieldLabel` | Referral code (optional) | رمز الإحالة (اختياري) |
| `referral.fieldHint` | Have a code from a friend? You each get bonus membership days when you upgrade. | لديك رمز من صديق؟ يحصل كلٌّ منكما على أيام عضوية إضافية عند الترقية. |
| `referral.fieldPlaceholder` | FSR-XXXX-XXXX | FSR-XXXX-XXXX |
| `referral.applied` | Referral applied — bonus days are yours when you upgrade. | تم تطبيق الإحالة. أيامك الإضافية بانتظارك عند الترقية. |
| `referral.cardTitle` | Referrals | الإحالات |
| `referral.cardBody` | Share your link. When someone signs up with it and becomes a member, you each get bonus days — theirs right away, yours after {vestingDays} days. | شارك رابطك. عندما يسجّل شخص عبره ويصبح عضوًا، يحصل كلٌّ منكما على أيام إضافية: يحصل هو على أيامه فورًا، وتحصل أنت على أيامك بعد {vestingDays} يومًا. |
| `referral.copyLink` | Copy invite link | نسخ رابط الدعوة |
| `referral.codeLabel` | Your code | رمزك |
| `referral.statsInvited` | Signed up | سجّلوا |
| `referral.statsConverted` | Became members | أصبحوا أعضاء |
| `referral.statsPending` | Not yet members | ليسوا أعضاء بعد |
| `referral.statsDays` | Bonus days earned | الأيام الإضافية المكتسبة |

## `qr` — QR-code helper labels.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `qr.ariaLabel` | QR code for the subscription URL | رمز QR لرابط الاشتراك |
| `qr.failed` | Couldn't generate the QR code. | تعذّر إنشاء رمز QR. |

## `app` — App-level chrome (skip link, page titles).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `app.skipToContent` | Skip to content | تخطَّ إلى المحتوى |
| `app.notFound` | Not found | غير موجود |
| `app.goHome` | Go home | العودة إلى الرئيسية |
| `app.adminLoadFailedTitle` | Couldn't load the admin console | تعذر تحميل لوحة تحكم المسؤول |
| `app.adminLoadFailedBody` | The network request for this section failed. Reload to retry. | فشل طلب الشبكة لهذا القسم. أعد تحميل الصفحة للمحاولة مرة أخرى. |
| `app.notifications` | Notifications | الإشعارات |

## `footer` — The site footer (nonprofit line, terms/privacy links).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `footer.operatedPrefix` | Operated by | يديره |
| `footer.operatedSuffix` | , a US 501(c)(3) nonprofit | ، منظمة أمريكية غير ربحية 501(c)(3) |
| `footer.viewSource` | View source | عرض المصدر |
| `footer.terms` | Terms of Service | شروط الخدمة |
| `footer.privacy` | Privacy Policy | سياسة الخصوصية |
| `footer.transparency` | Transparency Report | تقرير الشفافية |
| `footer.socialX` | FreeSocks on X | FreeSocks على X |
| `footer.socialMastodon` | FreeSocks on Mastodon | FreeSocks على Mastodon |
| `footer.socialBluesky` | FreeSocks on Bluesky | FreeSocks على Bluesky |
| `footer.support` | Support | الدعم |
| `footer.telegramShop` | Gift codes on Telegram | رموز الهدايا على Telegram |

## `renew` — Expiring/expired membership callouts and renewal prompts.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `renew.expiringTitle` | Your membership is expiring soon | عضويتك على وشك الانتهاء |
| `renew.expiredTitle` | Your membership has expired | انتهت عضويتك |
| `renew.body` | FreeSocks is community-funded - donations keep it running. To renew your membership, donate or contact us for a membership code. | FreeSocks مموّل من المجتمع، والتبرعات تبقيه يعمل. لتجديد عضويتك، تبرّع أو تواصل معنا للحصول على رمز عضوية. |
| `renew.renewBody` | Renew now to keep your membership. | جدّد الآن للحفاظ على عضويتك. |
| `renew.renewBodyDonation` | Renew now to keep your membership. When you renew, you can also add an optional donation to help free users. | جدّد الآن للحفاظ على عضويتك. يمكنك عند التجديد إضافة تبرع اختياري لمساعدة المستخدمين المجانيين. |
| `renew.expiredRenewBody` | Renew to get your membership back. | جدّد لاستعادة عضويتك. |
| `renew.expiredRenewBodyDonation` | Renew to get your membership back. When you renew, you can also add an optional donation to help free users. | جدّد لاستعادة عضويتك. يمكنك عند التجديد إضافة تبرع اختياري لمساعدة المستخدمين المجانيين. |
| `renew.donate` | Donate | تبرّع |
| `renew.contact` | Contact us | تواصل معنا |
| `renew.lapsedBody` | You're on the free tier now. Renew below to restore your membership. | أنت الآن على الخطة المجانية. جدِّد من الأسفل لاستعادة عضويتك. |
| `renew.renewCta` | Renew membership | تجديد العضوية |

## `upgrade` — The paid-membership purchase panel (payment method, duration, totals).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `upgrade.title` | Upgrade to a FreeSocks membership | الترقية إلى عضوية FreeSocks |
| `upgrade.extendTitle` | Extend your membership | مدّد عضويتك |
| `upgrade.extendStacks` | Time you add stacks on top of your current end date. | تُضاف المدة الجديدة إلى تاريخ الانتهاء الحالي. |
| `upgrade.subtitle` | Unlimited bandwidth and devices. Choose a length and how to pay. | نطاق ترددي وأجهزة غير محدودة. اختر المدة وطريقة الدفع. |
| `upgrade.subtitleNoDevices` | Unlimited bandwidth. Choose a length and how to pay. | نطاق ترددي غير محدود. اختر المدة وطريقة الدفع. |
| `upgrade.compareBandwidth` | Bandwidth per month | النطاق الترددي شهريًا |
| `upgrade.compareDevices` | Devices | الأجهزة |
| `upgrade.durationLabel` | Membership length | مدة العضوية |
| `upgrade.cryptoMinNote` | Crypto payments start at {months} months - shorter terms fall below the network minimum. Pick another method for shorter terms. | تبدأ مدفوعات العملات المشفّرة من {months} أشهر، لأن المدد الأقصر أقل من الحد الأدنى للشبكة. اختر طريقة أخرى للمدد الأقصر. |
| `upgrade.months [countPlural=one]` | 1 month | شهر واحد |
| `upgrade.months [countPlural=other]` | {count} months | {count} شهر |
| `upgrade.perMonth` | {price}/mo | {price}/شهر |
| `upgrade.fromPerMonth` | From {price}/month | ابتداءً من {price}/شهر |
| `upgrade.benefitsShort` | Unlimited bandwidth and devices | نطاق ترددي وأجهزة غير محدودة |
| `upgrade.benefitsShortNoDevices` | Unlimited bandwidth | نطاق ترددي غير محدود |
| `upgrade.save` | save {pct}% | وفّر {pct}٪ |
| `upgrade.methodLabel` | Payment method | طريقة الدفع |
| `upgrade.payNowpayments` | Cryptocurrency | العملات المشفرة |
| `upgrade.payNowpaymentsHint` | Bitcoin, Monero, Zcash & more | بيتكوين ومونيرو وزيكاش والمزيد |
| `upgrade.payNowpaymentsBadge` | Private | يحفظ الخصوصية |
| `upgrade.cryptoPrivacyNote` | No account, email, or card needed - pay privately. Monero and Zcash offer the most privacy. | لا حاجة إلى حساب أو بريد إلكتروني أو بطاقة، فادفع بخصوصية. يوفر مونيرو وزيكاش أعلى قدر من الخصوصية. |
| `upgrade.exchangeFeeNote` | Paying from an exchange? Many take their withdrawal fee out of the amount they send. Add the fee so the full amount shown arrives. | تدفع من منصة تداول؟ كثير منها يخصم رسوم السحب من المبلغ المُرسَل. أضف الرسوم كي يصل المبلغ المعروض كاملًا. |
| `upgrade.payBtcpay` | Bitcoin | بيتكوين |
| `upgrade.payBtcpayHint` | On-chain or Lightning | على السلسلة أو لايتنينغ |
| `upgrade.payBtcpayBadge` | No intermediary | بدون وسيط |
| `upgrade.payStripe` | Card | بطاقة |
| `upgrade.payStripeHint` | Credit or debit card | بطاقة ائتمان أو خصم |
| `upgrade.payPaypal` | PayPal | باي بال |
| `upgrade.payPaypalHint` | PayPal balance or card | رصيد باي بال أو بطاقة |
| `upgrade.total` | Total {price} | الإجمالي {price} |
| `upgrade.continue` | Continue to payment | المتابعة إلى الدفع |
| `upgrade.starting` | Starting checkout… | جارٍ بدء الدفع… |
| `upgrade.startFailed` | Could not start checkout | تعذّر بدء الدفع |
| `upgrade.noStoreNote` | We never see your card or wallet, and store no payment details. | لا نرى بطاقتك أو محفظتك أبدًا، ولا نخزّن أي تفاصيل دفع. |
| `upgrade.confirmingTitle` | Confirming your payment… | جارٍ تأكيد دفعتك… |
| `upgrade.confirmingBody` | Crypto can take a few minutes to confirm. You can leave this page - your membership activates automatically. | قد يستغرق تأكيد العملات المشفّرة بضع دقائق. يمكنك مغادرة هذه الصفحة، فستُفعّل عضويتك تلقائيًا. |
| `upgrade.paidTitle` | Membership active | العضوية مفعّلة |
| `upgrade.paidBody` | Thank you! Your membership is now active. | شكرًا لك! عضويتك مفعّلة الآن. |
| `upgrade.failedTitle` | Payment not completed | لم يكتمل الدفع |
| `upgrade.failedBody` | Your payment did not go through, or the checkout expired. You can try again. | لم تتم عملية الدفع، أو انتهت صلاحية الجلسة. يمكنك المحاولة مرة أخرى. |
| `upgrade.underpaidTitle` | Your payment arrived short | وصل المبلغ الذي دفعته ناقصًا |
| `upgrade.underpaidBody` | We received less than the price, often because an exchange took its withdrawal fee out of the amount it sent. Your money is not lost: contact support and share your Support ID, and we will sort it out. | استلمنا أقل من السعر، وغالبًا ما يحدث ذلك لأن منصة التداول خصمت رسوم السحب من المبلغ الذي أرسلته. لم تضِع أموالك: تواصل مع الدعم وشارك معرّف الدعم الخاص بك، وسنحل الأمر. |
| `upgrade.bankSlowNote` | Card is the fastest way to pay. Paying from a bank account can take a week or longer to clear, so please use a card if you can. | البطاقة أسرع طريقة للدفع. قد يستغرق الدفع من حساب بنكي أسبوعًا أو أكثر حتى يكتمل، لذا يرجى استخدام بطاقة إن أمكن. |
| `upgrade.bankTitle` | Your payment is on its way | دفعتك في الطريق |
| `upgrade.bankWait` | Bank payments are slow. They often take a week, and sometimes longer. Please be patient: you don't need to pay again, and you can close this page. | الدفعات البنكية بطيئة. تستغرق غالبًا أسبوعًا، وأحيانًا أكثر. نرجو منك الصبر: لا تحتاج إلى الدفع مرة أخرى، ويمكنك إغلاق هذه الصفحة. |
| `upgrade.bankThenSelf` | Your membership time is added by itself once the payment clears. | تُضاف مدة عضويتك تلقائيًا بمجرد اكتمال الدفع. |
| `upgrade.bankThenGift` | Your gift codes appear on your account page once the payment clears. Check back every few days, because the codes are only shown there for two weeks. | تظهر رموز الهدايا في صفحة حسابك بمجرد اكتمال الدفع. عُد للتحقق كل بضعة أيام، لأن الرموز تُعرض هناك لمدة أسبوعين فقط. |
| `upgrade.bankThenDonation` | Your donation is counted by itself once the payment clears. | يُحتسب تبرعك تلقائيًا بمجرد اكتمال الدفع. |
| `upgrade.bankVerify` | If you get an email asking you to confirm your bank account, please do it soon, or the payment will be canceled. | إذا وصلك بريد إلكتروني يطلب منك تأكيد حسابك البنكي، فيرجى تأكيده قريبًا، وإلا ستُلغى الدفعة. |
| `upgrade.cardReachHint` | If the payment page doesn't load, connect with your free FreeSocks key first, then try again. | إذا لم تُفتح صفحة الدفع، فاتصل أولًا باستخدام مفتاح FreeSocks المجاني، ثم أعد المحاولة. |

## `gift` — Gift membership codes: buying, revealing (show-once), and redeeming.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `gift.title` | Buy codes to share | اشترِ رموزًا للمشاركة |
| `gift.subtitle` | Purchase membership codes to give to friends or family. Each works on any account and never touches yours. | اشترِ رموز عضوية لتوزيعها على الأصدقاء أو العائلة. كل رمز يعمل على أي حساب ولا يؤثر على حسابك الخاص. |
| `gift.quantityLabel` | How many | العدد |
| `gift.buy` | Buy codes | شراء الرموز |
| `gift.starting` | Starting checkout… | جارٍ بدء الدفع… |
| `gift.startFailed` | Could not start checkout | تعذّر بدء الدفع |
| `gift.boughtTitle` | Codes you've bought | الرموز التي اشتريتها |
| `gift.boughtEmpty` | You haven't bought any codes yet. | لم تقم بشراء أي رموز حتى الآن. |
| `gift.statusAvailable` | Available | متاح |
| `gift.statusRedeemed` | Redeemed | تم الاستخدام |
| `gift.statusRevoked` | Revoked | ملغى |
| `gift.redeemedOn` | Redeemed {date} | استُخدم {date} |
| `gift.copyAll` | Copy all | انسخ الكل |
| `gift.reveal.title` | Save these codes now | احفظ هذه الرموز الآن |
| `gift.reveal.body` | Copy and share each code. For security we show them only once - afterwards you will see only a prefix. | انسخ كل رمز وشاركه. لأسباب أمنية، نعرض الرموز مرة واحدة فقط، وبعدها لن ترى سوى بداية كل رمز. |
| `gift.reveal.ack` | I have saved these codes | لقد حفظت هذه الرموز |
| `gift.reveal.saved` | I've saved them | لقد حفظتها |
| `gift.reveal.leaveWarning` | Your codes are still on screen. If you leave now without saving them, you will not be able to see them again. | لا تزال رموزك معروضة على الشاشة. إذا غادرت الآن دون حفظها، فلن تتمكن من رؤيتها مرة أخرى. |

## `error` — API error messages shown to members.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `error.offline` | You appear to be offline. Check your connection and try again. | يبدو أنك غير متصل. تحقق من اتصالك وأعد المحاولة. |
| `error.rateLimited` | Too many attempts. Please wait a minute and try again. | محاولات كثيرة جدًا. انتظر دقيقة وأعد المحاولة. |
| `error.backendUnavailable` | No VPN server is available right now. Your account is safe - try creating your key again in a few minutes. | لا يوجد خادم VPN متاح حاليًا. حسابك آمن. حاول إنشاء مفتاحك مرة أخرى بعد بضع دقائق. |
| `error.configUnavailable` | Your configuration cannot be shown right now. Your app keeps the one it has; try again in a few minutes. | لا يمكن عرض إعدادك حاليًا. يحتفظ تطبيقك بالإعداد الموجود لديه. أعد المحاولة بعد بضع دقائق. |
| `error.generic` | Something went wrong. Please try again. | حدث خطأ ما. يرجى المحاولة مرة أخرى. |
| `error.captchaFailed` | The human check failed. Please complete it and try again. | فشل التحقق البشري. أكمله وأعد المحاولة. |
| `error.captchaUnconfigured` | The service is temporarily unavailable. Please try again in a few minutes. | الخدمة غير متاحة مؤقتًا. يرجى المحاولة مرة أخرى بعد بضع دقائق. |
| `error.renderTitle` | Something went wrong | حدث خطأ ما |
| `error.renderBody` | The page failed to render. This is a bug in the app, and refreshing usually fixes it. If it keeps happening, please report it. | لم يتم تحميل الصفحة. هذا خلل في التطبيق، وعادةً ما يُحلّ بتحديث الصفحة. إذا استمرّ حدوث ذلك، يُرجى الإبلاغ عنه. |
| `error.reloadPage` | Reload page | إعادة تحميل الصفحة |
| `error.tryAgain` | Try again | حاول مرة أخرى |
| `error.sessionExpired` | Your session has ended. Please sign in again. | انتهت جلستك. يرجى تسجيل الدخول مرة أخرى. |
| `error.invalidAccountId` | That account number wasn't recognized. Check it and try again. | لم يتم التعرف على رقم الحساب. يرجى التحقق منه والمحاولة مرة أخرى. |
| `error.codeInvalid` | That code can't be redeemed. Check it for typos and try again. | لا يمكن استخدام هذا الرمز. تحقق من وجود أخطاء إملائية وحاول مرة أخرى. |
| `error.changeInProgress` | Another change is already in progress - try again in a moment. | هناك تغيير آخر جارٍ بالفعل. حاول مرة أخرى بعد لحظات. |
| `error.backendDisabled` | That option is currently unavailable. | هذا الخيار غير متاح حاليًا. |
| `error.noPeerTier` | Switching isn't available for your plan yet. | التبديل غير متاح لخطتك بعد. |
| `error.deviceNotFound` | That device is no longer on your account. | لم يعد هذا الجهاز مرتبطًا بحسابك. |
| `error.deviceUnsupported` | Your current server type doesn't support removing individual devices. | نوع الخادم الحالي لديك لا يدعم إزالة الأجهزة الفردية. |
| `error.billing` | The payment service couldn't process this. Please try again later. | لم تتمكن خدمة الدفع من معالجة هذه العملية. يرجى المحاولة مرة أخرى لاحقاً. |
| `error.serverError` | The server had a problem handling this. Please try again in a few minutes. | واجه الخادم مشكلة في معالجة هذا الطلب. يرجى المحاولة مرة أخرى بعد بضع دقائق. |
| `error.modeUnavailable` | Your current connection mode is no longer available. Switch to another mode first, then try again. | وضع الاتصال الحالي لم يعد متاحًا. بدّل إلى وضع آخر أولًا، ثم أعد المحاولة. |
| `error.noOtherServer` | There is no other server in this location right now. Please try again later. | لا يوجد خادم آخر في هذا الموقع حاليًا. يرجى المحاولة لاحقًا. |
| `error.switchServerUnsupported` | Switching servers is not available for this key. | تغيير الخادم غير متاح لهذا المفتاح. |
| `error.coinMinimum` | This amount is below that coin's minimum. Pick another coin or a longer term. | هذا المبلغ أقل من الحد الأدنى لهذه العملة. اختر عملة أخرى أو مدة أطول. |
| `error.coinUnavailable` | That coin isn't available right now. Pick another one. | هذه العملة غير متاحة حاليًا. اختر عملة أخرى. |
| `error.locationMembersOnly` | That location is for members. Upgrade your membership to use it. | هذا الموقع مخصص للأعضاء. رقِّ عضويتك لاستخدامه. |
| `error.locationSwitchMembership` | Changing your location is part of membership. | تغيير الموقع جزء من العضوية. |
| `error.locationUnavailable` | That location cannot take your key right now. Please try again later. | لا يمكن لهذا الموقع استقبال مفتاحك حاليًا. يرجى المحاولة لاحقًا. |
| `error.locationSame` | Your key is already in that location. | مفتاحك موجود في هذا الموقع بالفعل. |
| `error.accountDeletePaid` | This account has a paid membership. Reload the page and try again. | لهذا الحساب عضوية مدفوعة. أعد تحميل الصفحة وحاول مرة أخرى. |
| `error.networkUnknown` | We couldn't read your network address. Try again later, or contact support. | تعذّرت قراءة عنوان شبكتك. حاول مرة أخرى لاحقًا أو تواصل مع الدعم. |
| `error.signInAgain` | Sign in again to do this. | سجّل الدخول مرة أخرى للقيام بذلك. |
| `error.alreadySignedIn` | You are already signed in. Sign out before creating another account. | لقد سجّلت الدخول بالفعل. سجّل الخروج قبل إنشاء حساب آخر. |
| `error.noBetterLocation` | There is no better location for this key right now. | لا يوجد موقع أفضل لهذا المفتاح حاليًا. |
| `error.freeCapReached` | An account was already created from this network today. Sign in with your account number instead. | تم إنشاء حساب من هذه الشبكة اليوم. سجّل الدخول برقم حسابك بدلًا من ذلك. |
| `error.countryDayLimit` | You can change your country a few times a day. Try again later. | يمكنك تغيير بلدك بضع مرات في اليوم فقط. حاول مرة أخرى لاحقًا. |

## `setup` — The "set up your app" section: recommended VPN clients per platform, install steps.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `setup.title` | Set up your VPN app | إعداد تطبيق VPN |
| `setup.mirrorNotReady` | Imports your main link for now: your mirror link for this app is still being set up. Check back in a few minutes. | يستورد رابطك الرئيسي مؤقتًا: ما زال رابط المرآة لهذا التطبيق قيد الإعداد. عُد بعد بضع دقائق. |
| `setup.xhttpOnly` | Only apps that work with XHTTP are shown. To use a different app, pick another connection mode. | تظهر هنا فقط التطبيقات التي تعمل مع XHTTP. لاستخدام تطبيق آخر، اختر وضع اتصال آخر. |
| `setup.hysteriaOnly` | Only apps we have checked with Hysteria are shown. To use a different app, pick another connection mode. | تظهر هنا فقط التطبيقات التي جرّبناها مع Hysteria. لاستخدام تطبيق آخر، اختر وضع اتصال آخر. |
| `setup.hysteriaNoApps` | No app we have checked with Hysteria runs on this platform yet. To connect this device, pick another connection mode. | لا يعمل على هذا النظام بعد أي تطبيق جرّبناه مع Hysteria. لتوصيل هذا الجهاز، اختر وضع اتصال آخر. |
| `setup.noApps` | No recommended apps for this platform yet - use any compatible client and add your subscription manually. | لا توجد تطبيقات موصى بها لهذا النظام بعد. استخدم أي تطبيق متوافق وأضف اشتراكك يدويًا. |
| `setup.openSource` | Open source | مفتوح المصدر |
| `setup.ipv6Works` | IPv6 ready | يدعم IPv6 |
| `setup.ipv4Only` | IPv4 only | IPv4 فقط |
| `setup.proprietary` | Proprietary | مغلق المصدر |
| `setup.easeEasy` | Easy to use | سهل الاستخدام |
| `setup.easeAdvanced` | Advanced | متقدم |
| `setup.viewSource` | Source | المصدر |
| `setup.android` | Android | أندرويد |
| `setup.ios` | iPhone / iPad | آيفون / آيباد |
| `setup.windows` | Windows | ويندوز |
| `setup.desktop` | macOS / Linux | ماك / لينكس |
| `setup.step.import` | Open it, add a subscription / profile, and paste your link | افتحه، أضف اشتراكًا/ملفًا شخصيًا، والصق رابطك |
| `setup.step.importConfig` | Open it, choose to add servers manually, and enter the configuration shown below | افتحه، واختر إضافة الخوادم يدويًا، وأدخل الإعداد المعروض بالأسفل |
| `setup.noDeviceLimit` | no device limit | لا يوجد حد للأجهزة |
| `setup.hwidNote` | On a device-limited plan, turn on "device identification" (HWID) in the app's settings so your device is recognized. | إذا كانت خطتك محدودة الأجهزة، ففعّل "تحديد الجهاز" (HWID) في إعدادات التطبيق حتى يتم التعرف على جهازك. |
| `setup.linkKind.play` | Google Play | Google Play |
| `setup.linkKind.appStore` | App Store | App Store |
| `setup.clientDesc.hiddify` | The easiest all-round choice: one-tap import, a clean interface, and builds for every platform. | الخيار الأسهل عمومًا: استيراد بلمسة واحدة، وواجهة نظيفة، وإصدارات لكل منصة. |
| `setup.clientDesc.karing` | Feature-rich and honors your plan's device limit. Slightly busier than Hiddify, but works well everywhere. | غني بالميزات ويراعي حد الأجهزة في خطتك. واجهته أكثر ازدحامًا قليلًا من Hiddify، لكنه يعمل جيدًا في كل مكان. |
| `setup.clientDesc.anywhere` | A polished, easy client for Apple devices only: iPhone, iPad, Apple TV, and Mac. No Android, Windows, or Linux version. | تطبيق أنيق وسهل لأجهزة Apple فقط: آيفون وآيباد وApple TV وماك. لا توجد نسخة لأندرويد أو ويندوز أو لينكس. |
| `setup.clientDesc.singBox` | The reference app for the sing-box core. Powerful but minimal, so it's best if you are comfortable with technical settings. | التطبيق المرجعي لنواة sing-box. قوي لكن واجهته محدودة، لذا يناسبك إن كنت مرتاحًا للإعدادات التقنية. |
| `setup.clientDesc.v2rayng` | A long-standing, lightweight Android client with one-tap import. More utilitarian than Hiddify, but dependable. | تطبيق أندرويد عريق وخفيف مع استيراد بلمسة واحدة. عملي أكثر من Hiddify وأقل أناقة منه، لكن يمكن الاعتماد عليه. |
| `setup.clientDesc.v2rayn` | A powerful desktop app for advanced users. Import is manual, and links using encryption "none" can need a manual tweak. Prefer Hiddify if that sounds fiddly. | تطبيق سطح مكتب قوي للمستخدمين المتقدمين. الاستيراد يدوي، والروابط التي تستخدم تشفير "none" قد تحتاج إلى تعديل يدوي. فضّل Hiddify إذا بدا ذلك معقدًا. |
| `setup.clientDesc.clash` | Clash Verge, a popular desktop app with strong routing rules. Some versions reject VLESS subscription links; if yours won't import, use Hiddify or v2rayN instead. | Clash Verge تطبيق سطح مكتب شائع بقواعد توجيه قوية. بعض الإصدارات ترفض روابط اشتراك VLESS؛ إذا لم يستورد رابطك، استخدم Hiddify أو v2rayN بدلًا منه. |
| `setup.clientDesc.flclash` | A clean, cross-platform Clash-family app. Import by pasting your subscription link (no one-tap import). | تطبيق نظيف من عائلة Clash يعمل عبر المنصات. الاستيراد بلصق رابط اشتراكك (لا يوجد استيراد بلمسة واحدة). |
| `setup.clientDesc.clashMetaForAndroid` | The Android app from the team behind the Clash (mihomo) core. Imports with one tap. | تطبيق أندرويد من الفريق الذي يطوّر نواة Clash (mihomo). استيراد بلمسة واحدة. |
| `setup.clientDesc.mihomoParty` | A friendly desktop app for the Clash (mihomo) core. Paste your subscription link to import. | تطبيق سطح مكتب سهل الاستخدام لنواة Clash (mihomo). الصق رابط اشتراكك للاستيراد. |
| `setup.clientDesc.throne` | An advanced desktop client that honors your plan's device limit, with solid Linux support. Expect manual setup. | تطبيق سطح مكتب متقدم يراعي حد الأجهزة في خطتك، مع دعم جيد للينكس. توقّع إعدادًا يدويًا. |
| `setup.clientDesc.shadowrocket` | A paid, closed-source iOS app that is popular and reliable. Worth using if you already own it; the open-source apps above do the same job for free. | تطبيق iOS مدفوع ومغلق المصدر، شائع وموثوق. يستحق الاستخدام إن كنت تملكه أصلًا؛ وتطبيقات المصدر المفتوح بالأعلى تؤدي المهمة نفسها مجانًا. |
| `setup.clientDesc.outline` | The simplest experience there is: paste your access key and connect. Only works with Outline (Shadowsocks) access keys. | أبسط تجربة ممكنة: الصق مفتاح الوصول واتصل. يعمل فقط مع مفاتيح وصول Outline (Shadowsocks). |
| `setup.notRecommended.title` | Not recommended | غير موصى بها |
| `setup.notRecommended.intro` | These apps don't pick up our new servers on their own. After we change servers they stop connecting until you refresh them. | هذه التطبيقات لا تلتقط خوادمنا الجديدة تلقائيًا. بعد أن نغيّر الخوادم تتوقف عن الاتصال حتى تحدّثها. |
| `setup.notRecommended.refreshOffTitle` | Need an update from you | تحتاج إلى تحديث منك |
| `setup.notRecommended.refreshOffBody` | When one of these stops connecting, update your key in the app, then disconnect and connect again. | عندما يتوقف أحدها عن الاتصال، حدّث مفتاحك في التطبيق، ثم اقطع الاتصال واتصل من جديد. |
| `setup.notRecommended.manualOnlyTitle` | Need a manual refresh | تحتاج إلى تحديث يدوي |
| `setup.notRecommended.manualOnlyBody` | When it stops connecting, open the app and refresh your subscription. | عندما يتوقف عن الاتصال، افتح التطبيق وحدّث اشتراكك. |
| `setup.notRecommended.unverifiedTitle` | Not checked yet | لم نتحقق منها بعد |
| `setup.notRecommended.unverifiedBody` | We haven't confirmed it picks up new servers on its own. When it stops connecting, refresh your subscription in the app. | لم نتأكد من أنه يلتقط الخوادم الجديدة تلقائيًا. عندما يتوقف عن الاتصال، حدّث اشتراكك في التطبيق. |
| `setup.notRecommended.noneRecommended` | None of the apps for this device update your key by themselves. You can still use one: read its note below. | لا يوجد لهذا الجهاز تطبيق يحدّث مفتاحك تلقائيًا. ما زال بإمكانك استخدام أحدها: اقرأ الملاحظة الخاصة به بالأسفل. |
| `setup.fixSteps.hiddify` | Stopped connecting? Open Hiddify and tap the round arrow next to FreeSocks. | توقف الاتصال؟ افتح Hiddify واضغط السهم الدائري بجانب FreeSocks. |
| `setup.fixSteps.singBox` | Stopped connecting? In sing-box, tap the square button to stop. Under Profiles, tap the round arrow, then tap the play button. | توقف الاتصال؟ في sing-box، اضغط الزر المربع للإيقاف. في صفحة "ملفات التعريف" (Profiles) اضغط السهم الدائري، ثم اضغط زر التشغيل. |
| `setup.fixSteps.clashMetaForAndroid` | Stopped connecting? Tap Running to stop. Open Profile and tap the round arrows at the top. Go back and tap Tap to start. | توقف الاتصال؟ اضغط "Running" (قيد التشغيل) للإيقاف. افتح "Profile" (الملف الشخصي) واضغط الأسهم الدائرية في الأعلى. ارجع واضغط "Tap to start" (اضغط للبدء). |
| `setup.fixSteps.flclash` | Stopped connecting? Tap the power button to stop. Tap the round arrow next to Profile, then tap the power button again. | توقف الاتصال؟ اضغط زر الطاقة للإيقاف. اضغط السهم الدائري بجانب "Profile" (الملف الشخصي)، ثم اضغط زر الطاقة مرة أخرى. |
| `setup.fixSteps.karing` | Stopped connecting? Open My Profiles and tap the cloud next to the date. Go back, tap the shield to disconnect, then tap it again. | توقف الاتصال؟ افتح "ملفات التعريف الخاصة بي" واضغط السحابة بجانب التاريخ. ارجع واضغط الدرع لقطع الاتصال، ثم اضغطه مرة أخرى. |
| `setup.fixSteps.outline` | Stopped connecting? Tap Disconnect, then Connect. | توقف الاتصال؟ اضغط "قطع الاتصال"، ثم "اتصال". |
| `setup.fixSteps.v2rayng` | Stopped connecting? Open v2rayNG and tap the round arrow next to FreeSocks. Then tap the square button to stop, and tap it again to start. | توقف الاتصال؟ افتح v2rayNG واضغط السهم الدائري بجانب FreeSocks. ثم اضغط الزر المربع للإيقاف، واضغطه مرة أخرى للبدء. |
| `setup.fixSteps.v2rayn` | Stopped connecting? In v2rayN, open Subscription Group and choose Update subscriptions without proxy. | توقف الاتصال؟ في v2rayN، افتح "مجموعة الاشتراكات" واختر "تحديث الاشتراكات دون وكيل". |
| `setup.autoUpdate.v2rayn` | To let v2rayN update by itself, open Subscription Group, then Subscription group settings. Click your key, choose Edit, and type 60 next to Automatic update interval (minutes). | ليُحدَّث v2rayN تلقائيًا، افتح "مجموعة الاشتراكات"، ثم "إعدادات مجموعة الاشتراكات". انقر على مفتاحك، واختر "تعديل"، واكتب 60 بجانب "الفاصل الزمني للتحديث التلقائي (بالدقائق)". |
| `setup.pick.intro` | Install one of these apps, then add your key to it. If it stops connecting, disconnect, update your key in the app, then connect again. | ثبّت أحد هذه التطبيقات، ثم أضف مفتاحك إليه. إذا توقف عن الاتصال، فاقطع الاتصال، وحدّث مفتاحك في التطبيق، ثم اتصل من جديد. |
| `setup.pick.ourPick` | Our pick for {platform} | اختيارنا على {platform} |
| `setup.pick.installApp` | Install {app} | ثبّت {app} |
| `setup.pick.installFrom` | Get it on {store} | احصل عليه من {store} |
| `setup.pick.addKey` | Add your key | أضف مفتاحك |
| `setup.pick.addTo` | Add to {app} | إضافة إلى {app} |
| `setup.pick.pasteHint` | Open the app, add a subscription and paste your key. | افتح التطبيق، وأضف اشتراكًا، والصق مفتاحك. |
| `setup.pick.pasteHintV2rayn` | Click inside the v2rayN window and press Ctrl+V. Then open Subscription Group and choose Update subscriptions without proxy. Click your server and press Enter. | انقر داخل نافذة v2rayN واضغط Ctrl+V. ثم افتح "مجموعة الاشتراكات" واختر "تحديث الاشتراكات دون وكيل". انقر على خادمك واضغط Enter. |
| `setup.pick.copyKey` | Copy key | نسخ المفتاح |
| `setup.pick.keyCopied` | Copied | تم النسخ |
| `setup.pick.showQr` | Show QR code | عرض رمز QR |
| `setup.pick.hideQr` | Hide QR code | إخفاء رمز QR |
| `setup.pick.qrHint` | Scan with the phone you want to set up. It opens {app} and adds your key. | امسحه بالهاتف الذي تريد إعداده. يفتح {app} ويضيف مفتاحك. |
| `setup.pick.connect` | Open {app} and tap Connect | افتح {app} واضغط زر الاتصال |
| `setup.pick.about` | About {app} | عن {app} |
| `setup.pick.otherApps` | Other apps that work | تطبيقات أخرى تعمل |
| `setup.pick.noDeviceId` | This app doesn't identify your device, so each launch can use up one of your device slots. | لا يعرّف هذا التطبيق جهازك، لذلك قد يستهلك كل تشغيل له خانة من خانات الأجهزة المتاحة لك. |
| `setup.pick.installBlocked` | Doesn't open for you? | لا يفتح لديك؟ |
| `setup.pick.installGithub` | Download from GitHub | تنزيل من GitHub |
| `setup.pick.installApk` | Download the app | تنزيل التطبيق |
| `setup.pick.installWebsite` | Go to the download page | الانتقال إلى صفحة التنزيل |
| `setup.pick.introRawConfig` | Install one of these apps, then add the configuration from this page to it. | ثبّت أحد هذه التطبيقات، ثم أضف إليه الإعداد الموجود في هذه الصفحة. |
| `setup.store.tryOther` | Not in your App Store? Try one of the other apps below. | غير موجود في App Store لديك؟ جرّب أحد التطبيقات الأخرى بالأسفل. |
| `setup.store.noneTitle` | Get the app from another country's App Store | احصل على التطبيق من App Store في بلد آخر |
| `setup.store.noneBody` | The App Store in {country} doesn't have these apps, but App Stores in other countries do. You can install one with a second Apple Account. An Android phone or a computer doesn't need one: pick it above. | لا تتوفر هذه التطبيقات في App Store في {country}، لكنها متوفرة في متاجر App Store في بلدان أخرى. يمكنك تثبيت أحدها باستخدام حساب Apple ثانٍ. لا يحتاج هاتف أندرويد أو الكمبيوتر إلى ذلك: اختره بالأعلى. |
| `setup.store.howTitle` | Show me how | أرني الطريقة |
| `setup.store.howCreate` | Create a second Apple Account and choose another country for it: | أنشئ حساب Apple ثانيًا واختر له بلدًا آخر: |
| `setup.store.howKeepMain` | Leave the country of your main account as it is, because it can be hard to change back. | اترك بلد حسابك الرئيسي كما هو، فقد يصعب إرجاعه بعد تغييره. |
| `setup.store.howSignIn` | On your iPhone or iPad, open Settings, tap your name, then Media & Purchases, and sign out there. Then sign in to the App Store with the second account. Your iCloud stays on your main account. | على الآيفون أو الآيباد، افتح "الإعدادات"، واضغط اسمك، ثم "الوسائط والمشتريات"، وسجّل الخروج من هناك. ثم سجّل الدخول إلى App Store بالحساب الثاني. يبقى iCloud على حسابك الرئيسي. |
| `setup.store.howInstall` | Install the app with the steps below. To update it later, sign in to the App Store with the second account again. | ثبّت التطبيق باتباع الخطوات بالأسفل. لتحديثه لاحقًا، سجّل الدخول إلى App Store بالحساب الثاني مرة أخرى. |
| `setup.store.howWarning` | Only use an account you made yourself. Someone who shares or sells an account can take it back, and can lock your phone if you use it for iCloud. | استخدم فقط حسابًا أنشأته بنفسك. من يشارك حسابًا أو يبيعه يمكنه استرجاعه، ويمكنه قفل هاتفك إذا استخدمت ذلك الحساب مع iCloud. |
| `setup.store.haveOne` | Already have {apps}? Find it below and start at step 2. | لديك {apps} بالفعل؟ ابحث عن تطبيقك بالأسفل وابدأ من الخطوة 2. |
| `setup.store.missingTitle` | Not in the App Store in {country} | غير متوفرة في App Store في {country} |
| `setup.store.missingBody` | Already have one? Open it here and start at step 2. To install one, you need an Apple Account from another country. | لديك أحدها بالفعل؟ افتحه هنا وابدأ من الخطوة 2. لتثبيت أحدها، تحتاج إلى حساب Apple من بلد آخر. |

## `mirror` — The "trouble connecting? try a mirror" fallback flow.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `mirror.disclosure` | Trouble connecting? | تواجه مشكلة في الاتصال؟ |
| `mirror.explainer` | If your normal subscription link won't connect where you are, add a mirror link below. It serves the same key from a different host that may not be blocked. | إذا كان رابط الاشتراك العادي لا يتصل في مكانك، أضِف رابط مرآة أدناه. يقدّم المفتاح نفسه من مضيف آخر قد لا يكون محجوبًا. |
| `mirror.unavailable` | Mirrors aren't available on this deployment right now - there are no mirror links to add. | المرايا غير متاحة على هذا الموقع حاليًا، فلا توجد روابط مرآة لإضافتها. |
| `mirror.addedLabel` | Your mirror links | روابط المرآة الخاصة بك |
| `mirror.addYoursHint` | Add the link for your app as an extra subscription, then try connecting. | أضف الرابط المناسب لتطبيقك كاشتراك إضافي، ثم حاول الاتصال. |
| `mirror.formatMost` | For most apps | لمعظم التطبيقات |
| `mirror.formatFor` | For {apps} | للاستخدام مع {apps} |
| `mirror.regionLabel` | Your region | منطقتك |
| `mirror.regionGlobal` | Global (any region) | عالمي (أي منطقة) |
| `mirror.regionNotStored` | Used only to pick a nearby mirror - it isn't stored. | يُستخدم فقط لاختيار مرآة قريبة، ولا يتم تخزينه. |
| `mirror.getButton` | Get a mirror link | احصل على رابط مرآة |
| `mirror.tryAnother` | Try another mirror | جرّب مرآة أخرى |
| `mirror.working` | Working… | جارٍ التنفيذ… |
| `mirror.capped` | You've added the maximum number of mirrors. | لقد أضفت الحد الأقصى من المرايا. |
| `mirror.exhausted` | No more mirrors are available for your region right now. | لا تتوفر مرايا أخرى لمنطقتك حاليًا. |
| `mirror.noSubscription` | Create your key first, then you can add a mirror. | أنشئ مفتاحك أولًا، ثم يمكنك إضافة مرآة. |
| `mirror.failed` | Couldn't add a mirror just now. Please try again in a minute. | تعذّرت إضافة مرآة الآن. يرجى المحاولة مرة أخرى بعد دقيقة. |
| `mirror.removeAll` | Remove all mirrors | إزالة كل المرايا |
| `mirror.errorToast` | Couldn't add a mirror | تعذّرت إضافة مرآة |
| `mirror.removedToast` | Mirrors removed | تمت إزالة المرايا |
| `mirror.quickLabel` | First, try moving servers | أولًا، جرّب الانتقال إلى خادم آخر |
| `mirror.quickHint` | A blocked or overloaded server is the most common cause. Switching keeps your link the same; picking a new location creates a new key. | الخادم المحجوب أو المزدحم هو السبب الأكثر شيوعًا. تغيير الخادم يُبقي رابطك كما هو، أما اختيار موقع جديد فينشئ مفتاحًا جديدًا. |
| `mirror.pickLocation` | Pick a different location | اختر موقعًا آخر |
| `mirror.countryHelp` | A mirror link is a fixed copy of your settings, so it can't tell where you are. Tell us, and we'll set it up for that country. | رابط المرآة نسخة ثابتة من إعداداتك، لذلك لا يمكنه معرفة مكانك. أخبرنا ببلدك، وسنُعدّه له. |
| `mirror.setFor` | Your mirror links are set up for {country}. | روابط المرآة الخاصة بك مُعدّة لهذا البلد: {country}. |
| `mirror.setForNone` | Your mirror links aren't set up for any country. | روابط المرآة الخاصة بك غير مُعدّة لأي بلد. |
| `mirror.notSetPrompt` | Your mirror links aren't set up for a country. Pick yours so they work better there. | روابط المرآة الخاصة بك غير مُعدّة لبلد معيّن. اختر بلدك كي تعمل فيه بشكل أفضل. |
| `mirror.willUpdate` | Your mirror links will update in a few minutes. Your app picks it up at its next refresh. | ستُحدَّث روابط المرآة الخاصة بك خلال بضع دقائق. يلتقط تطبيقك التغيير عند تحديثه التالي. |
| `mirror.saveCountry` | Save | حفظ |
| `mirror.modeLabel` | Try another way to connect | جرّب طريقة اتصال أخرى |
| `mirror.modeHint` | It reaches our servers in a different way, so it can work where yours is blocked. Your link stays the same. | تصل إلى خوادمنا بطريقة مختلفة، فقد تعمل حيث تُحجب طريقتك الحالية. يبقى رابطك كما هو. |
| `mirror.modeHintRaw` | It reaches our servers in a different way, so it can work where yours is blocked. After you switch, you add a link to your app. | تصل إلى خوادمنا بطريقة مختلفة، فقد تعمل حيث تُحجب طريقتك الحالية. بعد التبديل، تضيف رابطًا إلى تطبيقك. |
| `mirror.modeAction` | Switch to {mode} | التبديل إلى {mode} |

## `mirrorSuggest` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `mirrorSuggest.title` | The main link may be blocked in {country} | قد يكون الرابط الرئيسي محجوبًا في {country} |
| `mirrorSuggest.body` | Your app fetches your key from our main website, and networks in {country} often block it. A mirror link serves the same key from a different host that is harder to block. | يجلب تطبيقك مفتاحك من موقعنا الرئيسي على الويب، وكثيرًا ما تحجبه الشبكات في {country}. يقدّم رابط المرآة المفتاح نفسه من مضيف آخر حجبه أصعب. |
| `mirrorSuggest.recommend` | We recommend adding a mirror link to your app instead of the main link. | نوصي بإضافة رابط مرآة إلى تطبيقك بدلًا من الرابط الرئيسي. |
| `mirrorSuggest.create` | Create a mirror link | إنشاء رابط مرآة |
| `mirrorSuggest.chooseLabel` | Which link should your app use? | أي رابط ينبغي أن يستخدمه تطبيقك؟ |
| `mirrorSuggest.optionMirror` | Mirror link | رابط المرآة |
| `mirrorSuggest.optionMirrorHint` | Served from another host, harder to block. | يُقدَّم من مضيف آخر، وحجبه أصعب. |
| `mirrorSuggest.optionMain` | Main link | الرابط الرئيسي |
| `mirrorSuggest.optionMainHint` | Served from our main website. | يُقدَّم من موقعنا الرئيسي على الويب. |
| `mirrorSuggest.recommended` | Recommended | موصى به |
| `mirrorSuggest.chooseHint` | Copy, download, the QR code and the app buttons below use the link you pick. Clash and sing-box apps read the mirror in their own format: use the link under each one below. | يستخدم النسخ والتنزيل ورمز QR وأزرار التطبيقات بالأسفل الرابط الذي تختاره. تقرأ تطبيقات Clash وsing-box المرآة بصيغتها الخاصة: استخدم الرابط الموجود تحت كل منها بالأسفل. |

## `rawconfig` — The raw-configuration viewer (privacy mode delivers config text, not a URL).

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `rawconfig.disclosure` | Show raw configuration | إظهار الإعداد الخام |
| `rawconfig.title` | Your configuration | إعدادك |
| `rawconfig.explainer` | Your full VPN configuration, fetched over an encrypted channel so it never crosses a CDN in plain text. Copy it into your app by hand instead of using a subscription link. | إعداد VPN الكامل الخاص بك، يُجلب عبر قناة مشفّرة فلا يمر أبدًا عبر شبكة CDN كنص صريح. انسخه يدويًا إلى تطبيقك بدلًا من استخدام رابط الاشتراك. |
| `rawconfig.addHint` | Paste these server entries into your VPN app manually. | الصق إدخالات الخوادم هذه يدويًا في تطبيق VPN لديك. |
| `rawconfig.confirmTitle` | Show the raw configuration? | إظهار الإعداد الخام؟ |
| `rawconfig.confirmBody` | These connection details are a snapshot and can change at any time, so a copied configuration may stop working without warning. In Freedom Mode, your subscription link is the best way to connect - it updates automatically when servers change. | تفاصيل الاتصال هذه لقطة من الوضع الحالي وقد تتغير في أي وقت، لذلك قد يتوقف الإعداد المنسوخ عن العمل دون إنذار. في وضع حرية الإنترنت، رابط اشتراكك هو أفضل طريقة للاتصال، لأنه يُحدَّث تلقائيًا عند تغيّر الخوادم. |
| `rawconfig.confirmCta` | Show configuration | إظهار الإعداد |

## `advanced` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `advanced.disclosure` | Advanced settings | الإعدادات المتقدمة |
| `advanced.someOn` | Changed | معدّلة |
| `advanced.explainer` | Options for the configuration your apps download through your subscription link and mirror links. They apply to Clash and Mihomo apps such as Clash Verge, FlClash, Clash Meta for Android, Clash Party and Stash. | خيارات للإعداد الذي تنزّله تطبيقاتك عبر رابط اشتراكك وروابط المرآة. تنطبق على تطبيقات Clash وMihomo مثل Clash Verge وFlClash وClash Meta for Android وClash Party وStash. |
| `advanced.confirmTitle` | Change advanced settings? | تغيير الإعدادات المتقدمة؟ |
| `advanced.confirmBody` | These settings change the configuration your apps download. Leave them as they are unless you know you need them: the wrong setting can stop websites from loading while you are connected. | تغيّر هذه الخيارات الإعداد الذي تنزّله تطبيقاتك. اتركها كما هي ما لم تكن متأكدًا من حاجتك إليها: قد يمنع الخيار الخاطئ تحميل المواقع أثناء اتصالك. |
| `advanced.confirmCta` | Show advanced settings | إظهار الإعدادات المتقدمة |
| `advanced.ownResolver.label` | I run my own DNS resolver | أشغّل محلّل DNS خاصًا بي |
| `advanced.ownResolver.help` | For a DNS resolver on this device, such as dnscrypt-proxy. Your app then answers name lookups with real addresses instead of placeholder ones, so your resolver never keeps an address that stops working. | لمن لديه محلّل DNS على هذا الجهاز، مثل dnscrypt-proxy. عندها يجيب تطبيقك عن استعلامات الأسماء بعناوين حقيقية بدلًا من عناوين مؤقتة بديلة، فلا يحتفظ محلّلك أبدًا بعنوان يتوقف عن العمل. |
| `advanced.ownResolver.appHint` | Your app's own TUN setting still sends DNS (port 53) through the VPN. Apps such as FlClash and Clash Verge set this DNS hijack in their own settings, not in this configuration. | ما زال إعداد TUN في تطبيقك نفسه يرسل طلبات DNS (المنفذ 53) عبر VPN. تضبط تطبيقات مثل FlClash وClash Verge اعتراض DNS هذا في إعداداتها الخاصة، وليس في هذا الإعداد. |
| `advanced.applyHint` | Changes reach your app the next time it updates your subscription. To apply them sooner, wait a minute after saving, then update the subscription in your app. | تصل التغييرات إلى تطبيقك في المرة التالية التي يحدّث فيها اشتراكك. لتطبيقها قبل ذلك، انتظر دقيقة بعد الحفظ، ثم حدّث الاشتراك في تطبيقك. |
| `advanced.saved` | Advanced settings saved | تم حفظ الإعدادات المتقدمة |

## `region` — The "Where are you connecting from?" question (account page, sign-up, mirror request). On the account page a "Why we ask" dropdown lists `whyNames`..`whyPlace` as bullet points under `whyUse`, so they are lowercase fragments.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `region.title` | Where are you connecting from? | من أين تتصل؟ |
| `region.help` | Leave this on Automatic unless connecting is unreliable. | اترك هذا على "تلقائي" ما لم يكن الاتصال غير مستقر. |
| `region.why` | Why we ask | لماذا نسأل |
| `region.whyUse` | We use it only to choose what works where you are: | نستخدمه فقط لاختيار ما يعمل في مكانك: |
| `region.whyNames` | the website names your key uses | أسماء مواقع الويب التي يستخدمها مفتاحك |
| `region.whyAddresses` | the addresses it connects to first | العناوين التي يتصل بها أولًا |
| `region.whyMode` | the connection mode we suggest | وضع الاتصال الذي نقترحه |
| `region.whyPlace` | where a new key is placed, if you pick a country | مكان إنشاء المفتاح الجديد، إذا اخترت بلدًا |
| `region.whyApps` | the apps we suggest for an iPhone (each country has its own App Store) | التطبيقات التي نقترحها للآيفون (لكل بلد متجر App Store خاص به) |
| `region.whyKept` | It is kept with your key, deleted with it, and never shared. | يُحفظ مع مفتاحك، ويُحذف معه، ولا يُشارَك أبدًا. |
| `region.whyDetect` | On Automatic, we keep the country we guess from your connection and forget it {days} days after we last see you there. | عند اختيار "تلقائي"، نحتفظ بالبلد الذي نخمّنه من اتصالك، وننساه بعد {days} يومًا من آخر مرة نراك فيها هناك. |
| `region.automatic` | Automatic | تلقائي |
| `region.elsewhere` | Somewhere else, or I'd rather not say | مكان آخر، أو أفضّل عدم الإفصاح |
| `region.guessed` | We think you're connecting from {country}. | نعتقد أنك تتصل من {country}. |
| `region.chosen` | You told us you're connecting from {country}. | أخبرتنا أنك تتصل من {country}. |
| `region.chosenElsewhere` | You opted out: we do not use your location. | اخترت عدم المشاركة: لا نستخدم موقعك. |
| `region.change` | Change | تغيير |
| `region.saved` | Saved. Refresh your app to pick up the change. | تم الحفظ. حدّث تطبيقك ليلتقط التغيير. |
| `region.failed` | That did not save. Try again. | لم يتم الحفظ. حاول مرة أخرى. |
| `region.tooOften` | You can change your country a few times a day. Try again tomorrow. | يمكنك تغيير بلدك بضع مرات في اليوم. حاول مرة أخرى غدًا. |
| `region.exitFaster` | From {country}, {location} is usually faster than where your key is now. | من {country}، عادةً ما يكون {location} أسرع من الموقع الحالي لمفتاحك. |
| `region.exitMove` | Move my key there | انقل مفتاحي إلى هناك |
| `region.exitConfirm` | Your key moves there once. Your link stays the same, so there is nothing to import again, and you stay on Automatic. | يُنقل مفتاحك إلى هناك مرة واحدة. يبقى رابطك كما هو، فلا تحتاج إلى استيراد أي شيء من جديد، وتبقى على "تلقائي". |
| `region.exitMoveNow` | Move it | انقله |
| `region.exitMoved` | Your key moved. Refresh your app to pick up the change. | تم نقل مفتاحك. حدّث تطبيقك ليلتقط التغيير. |
| `region.exitFailed` | Your key did not move. Try again later. | لم يُنقل مفتاحك. حاول مرة أخرى لاحقًا. |
| `region.signupHelp` | We use this to give you server names and addresses that work in your country. It's saved with your key, never shared, and you can change it any time on your account page. | نستخدم هذا لنعطيك أسماء خوادم وعناوين تعمل في بلدك. يُحفظ مع مفتاحك، ولا يُشارَك أبدًا، ويمكنك تغييره في أي وقت من صفحة حسابك. |
| `region.choose` | Choose one | اختر واحدًا |
| `region.prefilled` | We filled this in from your connection. Change it if it's wrong. | ملأنا هذا الحقل بناءً على اتصالك. غيّره إذا كان خاطئًا. |
| `region.required` | Choose where you're connecting from, or pick Somewhere else. | اختر المكان الذي تتصل منه، أو اختر "مكان آخر". |
| `region.alsoMirrors` | This also shapes your mirror links. | يؤثر هذا أيضًا على روابط المرآة الخاصة بك. |
| `region.automaticMirrorWarn` | Automatic doesn't apply to mirror links. They won't be set up for any country. | لا ينطبق "تلقائي" على روابط المرآة. لن تُعدّ لأي بلد. |

## `delivery` — The connection-mode picker: "Beat censorship" (for censored countries) vs "Maximum privacy" (for open internet), plus the switch-confirmation dialog.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `delivery.privacyWarnTitle` | {mode} probably won't connect from {country} | على الأرجح لن يتصل {mode} من {country} |
| `delivery.privacyWarnBody` | It isn't made to get past blocking. {freedom} is. | لم يُصمَّم لتجاوز الحجب. أما {freedom} فمصمَّم لذلك. |
| `delivery.privacyWarnUse` | Use {freedom} | استخدم {freedom} |
| `delivery.privacyWarnStay` | Stay on {freedom} | ابقَ على {freedom} |
| `delivery.privacyWarnAnyway` | Use {mode} anyway | استخدم {mode} رغم ذلك |
| `delivery.leaveRawBody` | This moves your key to {label}. The configuration in your app will stop working, so add your subscription link to your app after you switch. | ينقل هذا مفتاحك إلى {label}. سيتوقف الإعداد الموجود في تطبيقك عن العمل، لذلك أضف رابط اشتراكك إلى تطبيقك بعد التبديل. |
| `delivery.leaveRawSuccess` | The configuration in your app no longer works. Add your subscription link to your app instead. | لم يعد الإعداد الموجود في تطبيقك يعمل. أضف رابط اشتراكك إلى تطبيقك بدلًا منه. |
| `delivery.privateSwitchBody` | By default, your old links cannot fetch the new configuration. Copy it from your account to each device after switching. | افتراضيًا، لا يمكن لروابطك القديمة جلب الإعداد الجديد. بعد التبديل، انسخه من حسابك إلى كل جهاز. |
| `delivery.keepUnsealedUrls` | Keep my existing links and mirrors. Anyone with a link, including a service that saw it, can then fetch my new configuration without signing in. | الاحتفاظ بروابطي ومراياي الحالية. عندها يمكن لأي شخص لديه رابط، بما في ذلك أي خدمة اطّلعت عليه، جلب إعدادي الجديد دون تسجيل الدخول. |
| `delivery.privateSwitchSuccess` | Copy the new configuration from your account to each device. Your previous subscription links cannot fetch it. | انسخ الإعداد الجديد من حسابك إلى كل جهاز. لا يمكن لروابط اشتراكك السابقة جلبه. |
| `delivery.title` | Connection mode | وضع الاتصال |
| `delivery.subtitle` | Not sure? Keep the one that's already picked. Saved on this device only, and you can change it anytime. | لست متأكدًا؟ أبقِ الخيار المحدد مسبقًا. يُحفظ على هذا الجهاز فقط، ويمكنك تغييره في أي وقت. |
| `delivery.subtitleServer` | If you have trouble connecting, a different choice can help. Your link stays the same. | إذا واجهت مشكلة في الاتصال، فقد يساعدك خيار آخر. يبقى رابطك كما هو. |
| `delivery.subtitleSignup` | Not sure? Keep the one that's already picked. You can change it anytime. | لست متأكدًا؟ أبقِ الخيار المحدد مسبقًا. يمكنك تغييره في أي وقت. |
| `delivery.freedomTitle` | Freedom Mode | وضع حرية الإنترنت |
| `delivery.freedomAudience` | Gets past blocking. Pick this if websites, apps or VPNs are blocked where you are. | يتجاوز الحجب. اختره إذا كانت المواقع أو التطبيقات أو خدمات VPN محجوبة في مكانك. |
| `delivery.freedomBody` | Made to keep connecting on networks that try to stop it. | مصمَّم لمواصلة الاتصال على الشبكات التي تحاول منعه. |
| `delivery.freedomWsTitle` | WebSocket | WebSocket |
| `delivery.freedomWsBody` | A good first choice. It works in every app we list. | خيار أول جيد. يعمل في كل التطبيقات التي نعرضها. |
| `delivery.freedomRealityTitle` | REALITY | REALITY |
| `delivery.freedomRealityBody` | Harder to block. Try it when WebSocket doesn't connect. You copy the configuration into your app by hand. | حجبه أصعب. جرّبه عندما لا يتصل WebSocket. تنسخ الإعداد إلى تطبيقك يدويًا. |
| `delivery.freedomRealityLinkBody` | Harder to block. Try it when WebSocket doesn't connect. | حجبه أصعب. جرّبه عندما لا يتصل WebSocket. |
| `delivery.freedomAutoTitle` | Automatic | تلقائي |
| `delivery.freedomAutoBody` | Your app tries each way to connect and uses one that works. | يجرّب تطبيقك كل طرق الاتصال ويستخدم طريقة تعمل. |
| `delivery.bundleIncludes` | Includes {modes}. | يشمل: {modes}. |
| `delivery.bundleHint` | If one stops working, pick another in your app. | إذا توقف أحدها عن العمل، فاختر آخر في تطبيقك. |
| `delivery.freedomXhttpTitle` | XHTTP | XHTTP |
| `delivery.freedomXhttpBody` | One more to try when the others get cut off. It needs an up-to-date Hiddify, v2rayNG, v2rayN, Throne or Clash app. It doesn't work in sing-box or Karing. | خيار إضافي تجرّبه عندما تنقطع الخيارات الأخرى. يحتاج إلى إصدار حديث من Hiddify أو v2rayNG أو v2rayN أو Throne أو أحد تطبيقات Clash. لا يعمل في sing-box أو Karing. |
| `delivery.privacyTitle` | Privacy Mode | وضع الخصوصية |
| `delivery.privacyAudience` | More privacy where the internet is open. Not made to get past blocking. | خصوصية أكبر حيث الإنترنت مفتوح. لم يُصمَّم لتجاوز الحجب. |
| `delivery.privacyBody` | You share one address with everyone else in this mode, so your traffic blends in with theirs. Your configuration stays off other companies' servers. | تتشارك عنوانًا واحدًا مع كل من يستخدم هذا الوضع، فتختلط بياناتك ببياناتهم. ويبقى إعدادك بعيدًا عن خوادم الشركات الأخرى. |
| `delivery.privacyRealityTitle` | REALITY | REALITY |
| `delivery.privacyRealityBody` | Connects straight to our server, with no delivery network (CDN) in between. | يتصل مباشرة بخادمنا، دون شبكة توصيل محتوى (CDN) بينهما. |
| `delivery.privacyHysteriaTitle` | Hysteria | Hysteria |
| `delivery.privacyHysteriaBody` | Can be quicker on Wi-Fi and mobile data. Some networks block it: if it doesn't connect, pick REALITY. | قد يكون أسرع على Wi-Fi وبيانات الهاتف. تحجبه بعض الشبكات: إذا لم يتصل، فاختر REALITY. |
| `delivery.transportLabel` | How your app connects | كيف يتصل تطبيقك |
| `delivery.recommendedForYou` | Recommended for you | موصى به لك |
| `delivery.alsoRecommended` | Also recommended | موصى به أيضًا |
| `delivery.unavailable` | Not available yet | غير متوفر بعد |
| `delivery.currentUnavailable` | Currently unavailable | غير متاح حاليًا |
| `delivery.confirmTitle` | Switch to "{label}"? | التبديل إلى "{label}"؟ |
| `delivery.confirmBody` | This moves your existing key to the {label} servers, keeping the same subscription URL. Your apps keep working and pick up the new servers on their next refresh. | ينقل هذا مفتاحك الحالي إلى خوادم {label} مع الإبقاء على رابط الاشتراك نفسه. تستمر تطبيقاتك في العمل وتلتقط الخوادم الجديدة عند تحديثها التالي. |
| `delivery.confirmPoint1` | Your key moves to the {label} servers - same subscription URL, nothing to re-import | يُنقل مفتاحك إلى خوادم {label}: رابط الاشتراك نفسه، ولا حاجة إلى إعادة استيراد أي شيء |
| `delivery.confirmPoint2` | Takes effect within a minute - reconnect in your app if it doesn't refresh on its own | يسري التغيير خلال دقيقة. أعد الاتصال من تطبيقك إذا لم يُحدَّث تلقائيًا |
| `delivery.confirmPoint3` | Using the raw config? Copy the new one after switching | تستخدم الإعداد الخام؟ انسخ الإعداد الجديد بعد التبديل |
| `delivery.confirmPointDevices [countPlural=one]` | Your 1 connected device will reconnect to the new servers | سيعيد جهازك المتصل الاتصال بالخوادم الجديدة |
| `delivery.confirmPointDevices [countPlural=other]` | Your {count} connected devices will reconnect to the new servers | ستعيد أجهزتك المتصلة ({count}) الاتصال بالخوادم الجديدة |
| `delivery.confirm` | Switch mode | تبديل الوضع |
| `delivery.working` | Switching… | جارٍ التبديل… |
| `delivery.switchSuccessTitle` | Switched to "{label}" | تم التبديل إلى "{label}" |
| `delivery.switchSuccessBody` | Same subscription URL - your apps will pick up the new servers on their next refresh. | رابط الاشتراك نفسه. ستلتقط تطبيقاتك الخوادم الجديدة عند تحديثها التالي. |
| `delivery.switchFailedTitle` | Could not switch mode | تعذّر تبديل الوضع |
| `delivery.detailsToggle` | More details | مزيد من التفاصيل |
| `delivery.transportHint` | If the one picked doesn't connect, try the next. | إذا لم يتصل الخيار المحدد، فجرّب التالي. |

## `home` — The public landing page: hero, feature sections, impact section, FAQ intros.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `home.sections.faq` | FAQ | الأسئلة الشائعة |
| `home.sections.about` | About | حول |
| `home.impact.cta` | Make a donation | قدّم تبرعًا |
| `home.impact.allowanceTitle` | What every free account gets this month | ما يحصل عليه كل حساب مجاني هذا الشهر |
| `home.impact.allowanceDonations` | Added by donations | أضافته التبرعات |
| `home.impact.bonusGb` | +{gb} GB | {gb} غيغابايت إضافية |
| `home.hero.variants.freedom` | A VPN for freedom | شبكة VPN للحرية |
| `home.hero.variants.dissidents` | A VPN for dissidents | شبكة VPN للمعارضين |
| `home.hero.variants.privacy` | A VPN for privacy | شبكة VPN للخصوصية |
| `home.hero.variants.world` | A VPN for the world | شبكة VPN للعالم |
| `home.hero.subtitle` | FreeSocks is built to defeat Internet censorship. Sign up without an email or password, get your key, and connect. Memberships come with {limits}. | صُمّم FreeSocks للتغلب على الرقابة على الإنترنت. أنشئ حسابًا دون بريد إلكتروني أو كلمة مرور، واحصل على مفتاحك، واتصل. تشمل العضوية: {limits}. |
| `home.hero.impactNote` | Donations made through FreeSocks directly power free users: every donation buys real bandwidth for people in censored countries, right away. | التبرعات عبر FreeSocks تدعم المستخدمين المجانيين مباشرة: كل تبرع يشتري نطاقًا تردديًا حقيقيًا للناس في البلدان الخاضعة للرقابة، فورًا. |
| `home.hero.impactLink` | See the impact | اطّلع على الأثر |
| `home.hero.appLine` | You connect with a free app, such as {apps}. We show you which one to install and how to set it up. | تتصل عبر تطبيق مجاني، مثل {apps}. نوضح لك أي تطبيق تثبّته وكيف تُعدّه. |
| `home.cta.getMembership` | Get a membership | احصل على عضوية |
| `home.freeCard.title` | Free tier | الخطة المجانية |
| `home.privacy.title` | What we store | ما نخزنه |
| `home.privacy.subtitle` | FreeSocks is built to know as little about you as possible. | تم تصميم FreeSocks بحيث لا يعرف عنك إلا أقل قدر ممكن. |
| `home.privacy.point1` | We store only a hashed version of your account number - never the number itself. | نخزّن فقط بصمة مشفّرة من رقم حسابك، وليس الرقم نفسه أبدًا. |
| `home.privacy.point2` | No email, phone number, or name. We never ask for them. | لا بريد إلكتروني ولا رقم هاتف ولا اسم. لا نطلبها أبدًا. |
| `home.privacy.point3` | No logs of the sites you visit or the traffic you send - and we don't store your IP address, on our servers or the VPN nodes. | لا سجلات للمواقع التي تزورها أو البيانات التي ترسلها، ولا نخزّن عنوان IP الخاص بك، لا على خوادمنا ولا على خوادم VPN. |
| `home.privacy.point4` | We store no payment details - you pay on the provider's own page, and the provider never sees your account or VPN subscription. | لا نخزّن أي تفاصيل دفع. تدفع على صفحة مزوّد الدفع نفسه، ولا يرى المزوّد حسابك أو اشتراك VPN الخاص بك أبدًا. |
| `home.how.title` | How it works | كيف يعمل؟ |
| `home.how.cta` | Try it now | جرّبه الآن |
| `home.how.s1.title` | Create a free account | أنشئ حسابًا مجانيًا |
| `home.how.s1.body` | Pass a quick human check. You get a 32-digit account number to save: it's how you sign back in. | اجتز تحققًا بشريًا سريعًا. تحصل على رقم حساب مكوّن من 32 رقمًا لتحفظه: به تسجّل الدخول مرة أخرى. |
| `home.how.s2.title` | Get your key | احصل على مفتاحك |
| `home.how.s2.body` | Your key is what lets an app connect to FreeSocks. One button creates it. | مفتاحك هو ما يتيح للتطبيق الاتصال بـ FreeSocks. زر واحد ينشئه. |
| `home.how.s3.title` | Add it to a free app | أضفه إلى تطبيق مجاني |
| `home.how.s3.body` | Install the app we suggest for your phone or computer, add your key, and tap Connect. We show you each step. | ثبّت التطبيق الذي نقترحه لهاتفك أو جهاز الكمبيوتر، وأضف مفتاحك، واضغط زر الاتصال. نوضح لك كل خطوة. |
| `home.membership.title` | Membership | العضوية |
| `home.membership.lead` | Free covers the basics. | الخطة المجانية تغطي الأساسيات. |
| `home.membership.descriptionFallback` | A FreeSocks membership lifts every limit. | عضوية FreeSocks ترفع كل الحدود. |
| `home.membership.payNote` | Pay privately with Bitcoin, Monero, or Zcash - or use a card or PayPal. | ادفع بخصوصية باستخدام بيتكوين أو مونيرو أو زيكاش، أو استخدم بطاقة أو باي بال. |
| `home.limits.unlimitedBoth` | unlimited bandwidth and devices | نطاق ترددي وأجهزة غير محدودة |
| `home.limits.unlimitedBandwidth` | unlimited bandwidth | نطاق ترددي غير محدود |
| `home.limits.unlimitedDevices` | unlimited devices | أجهزة غير محدودة |
| `home.limits.bandwidthAndDevices` | {bandwidth} and {devices} | {bandwidth} و{devices} |
| `home.limits.upToDevices [countPlural=one]` | up to 1 device | جهاز واحد كحد أقصى |
| `home.limits.upToDevices [countPlural=other]` | up to {count} devices | حتى {count} جهاز |
| `home.donate.title` | Donations buy bandwidth for free users | التبرعات تشتري نطاقًا تردديًا للمستخدمين المجانيين |
| `home.support.heroLine` | Free accounts are paid for by donations and memberships. | التبرعات والعضويات هي التي تموّل الحسابات المجانية. |
| `home.support.heroLink` | Help keep it free | ساعد في إبقائه مجانيًا |
| `home.support.title` | Free accounts run on your support | الحسابات المجانية تعمل بفضل دعمك |
| `home.support.addMore` | Your donation adds more for everyone. | تبرعك يضيف المزيد للجميع. |
| `home.support.donateTitle` | Donate | تبرّع |
| `home.support.donateBody` | Every donation goes into a shared pool that raises this month's allowance for every free account. Give once, anonymously if you like. | يذهب كل تبرع إلى رصيد مشترك يرفع حصة هذا الشهر لكل حساب مجاني. تبرّع مرة واحدة، ودون كشف هويتك إن أردت. |
| `home.support.donateCta` | Donate now | تبرّع الآن |
| `home.support.donateLink` | See where it goes | اعرف أين يذهب تبرعك |
| `home.support.memberTitle` | Become a member | كن عضوًا |
| `home.support.memberBodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | بلا حد شهري، مع خوادم أسرع ومواقع أكثر للاختيار من بينها. كما يساعد ما تدفعه في إبقاء الحسابات المجانية تعمل. |
| `home.support.memberBody` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | خوادم أسرع ومواقع أكثر للاختيار من بينها. كما يساعد ما تدفعه في إبقاء الحسابات المجانية تعمل. |
| `home.support.perMonth` | a month | شهريًا |
| `home.locations.title` | Where our servers are | أين توجد خوادمنا |
| `home.locations.subtitle` | You pick a location when you create your key. Members can switch between all of them at any time. | تختار موقعًا عند إنشاء مفتاحك. يمكن للأعضاء التبديل بين جميع المواقع في أي وقت. |
| `home.locations.everyone` | Free and members | للحسابات المجانية والأعضاء |
| `home.locations.members` | Members only | للأعضاء فقط |
| `home.locations.statusLink` | Live network status | حالة الشبكة المباشرة |

## `hpke` — The HPKE "encrypted to this server" badge + verification panel.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `hpke.badgeActiveTitle` | Encrypted to this server with HPKE. Click to verify. | بياناتك مشفّرة لهذا الخادم باستخدام HPKE. انقر للتحقق. |
| `hpke.badgeWarnTitle` | Couldn't verify the encryption key. Click to verify out-of-band before entering your account number. | تعذّر التحقق من مفتاح التشفير. انقر للتحقق عبر قناة مستقلة قبل إدخال رقم حسابك. |
| `hpke.badgeActiveTitleAdmin` | Sensitive member and admin actions are HPKE-encrypted on this deployment. Click for details. | الإجراءات الحساسة للأعضاء والمسؤولين مشفّرة باستخدام HPKE على هذا الموقع. انقر للاطلاع على التفاصيل. |
| `hpke.badgeWarnTitleAdmin` | Couldn't verify this deployment's encryption key. Click for details and out-of-band verification. | تعذّر التحقق من مفتاح التشفير الخاص بهذا الموقع. انقر للاطلاع على التفاصيل والتحقق عبر قناة مستقلة. |
| `hpke.badgeOff` | TLS | TLS |
| `hpke.badgeOffTitle` | Standard TLS only. Extra HPKE body encryption isn't enabled on this deployment. | تشفير TLS القياسي فقط. تشفير HPKE الإضافي للمحتوى غير مفعّل على هذا الموقع. |
| `hpke.bannerWarn` | Couldn't verify the encryption key | تعذر التحقق من مفتاح التشفير |
| `hpke.bannerWarnDetail` | Don't enter your account number yet - verify this connection out-of-band first. | لا تُدخل رقم حسابك بعد. تحقق أولًا من هذا الاتصال عبر قناة مستقلة. |
| `hpke.verify` | Verify | تحقق |
| `hpke.verifyTitle` | Verify this connection | تحقق من هذا الاتصال |
| `hpke.verifyIntro` | FreeSocks seals your account number and VPN key to this server with HPKE, so a compromised CDN can't read them. These fingerprints identify the keys your browser is using - compare them against the values published out-of-band to be sure they haven't been swapped. | يشفّر FreeSocks رقم حسابك ومفتاح VPN الخاص بك لهذا الخادم باستخدام HPKE، فلا تستطيع شبكة CDN مخترقة قراءتهما. تحدد هذه البصمات المفاتيح التي يستخدمها متصفحك. قارنها بالقيم المنشورة عبر قناة مستقلة للتأكد من أنها لم تُستبدل. |
| `hpke.protectHeading` | What this protects | ما يحميه هذا |
| `hpke.protectScope` | Your account number and key are encrypted to this server with HPKE, so the network and any CDN in front of it can't read them. | رقم حسابك ومفتاحك مشفّران لهذا الخادم باستخدام HPKE، فلا تستطيع الشبكة ولا أي شبكة CDN أمامه قراءتهما. |
| `hpke.protectServerReads` | FreeSocks itself can read them to set up your account, so this protects you from the network in between, not from the server. | يستطيع FreeSocks نفسه قراءتهما لإعداد حسابك، لذا يحميك هذا من الشبكة الواقعة بينكما، وليس من الخادم. |
| `hpke.protectTunnel` | It's separate from your VPN connection, which is encrypted on its own. | وهذا منفصل عن اتصال VPN الخاص بك، فله تشفيره المستقل. |
| `hpke.protectAdmin` | On the admin dashboard, sensitive actions - creating API tokens, invites, and membership codes, and uploading backend, billing, or storage credentials - are HPKE-encrypted to this server too. Routine reads and settings use TLS, your passkey, and proof-of-possession. | في لوحة تحكم المسؤول، تُشفَّر الإجراءات الحساسة أيضًا لهذا الخادم باستخدام HPKE: إنشاء رموز API والدعوات ورموز العضوية، ورفع بيانات اعتماد الخوادم الخلفية أو الفوترة أو التخزين. أما عمليات القراءة والإعدادات المعتادة فتستخدم TLS ومفتاح المرور الخاص بك وإثبات الحيازة. |
| `hpke.fingerprintsHeading` | Key fingerprints | بصمات المفاتيح |
| `hpke.fpHpke` | Server key (HPKE / X-Wing) | مفتاح الخادم (HPKE / X-Wing) |
| `hpke.fpKid` | Key id | معرف المفتاح |
| `hpke.fpManifest` | Manifest key (Ed25519) | مفتاح البيان (Ed25519) |
| `hpke.fpManifestPq` | Manifest key (ML-DSA-65, post-quantum) | مفتاح البيان (ML-DSA-65، ما بعد الكم) |
| `hpke.fpSuite` | Cipher suite | مجموعة التشفير |
| `hpke.copy` | Copy | نسخ |
| `hpke.copied` | Copied | تم النسخ |
| `hpke.attestationHeading` | Live server attestation | مصادقة الخادم المباشرة |
| `hpke.attestationOk` | Verified - the server is attesting a valid key signed by the manifest key your app trusts. | تم التحقق. يقدّم الخادم مفتاحًا صالحًا موقّعًا بمفتاح البيان الذي يثق به تطبيقك. |
| `hpke.attestationEpoch` | Current key {kid}, expires {expiry}. | المفتاح الحالي {kid}، تنتهي صلاحيته {expiry}. |
| `hpke.attestationFail` | Could not verify the server's current key - a network problem, or a CDN tampering with the key endpoint. Verify out-of-band before continuing. | تعذّر التحقق من المفتاح الحالي للخادم: إما مشكلة في الشبكة، أو شبكة CDN تتلاعب بنقطة نهاية المفتاح. تحقق عبر قناة مستقلة قبل المتابعة. |
| `hpke.attestationUnreachable` | The live key check is temporarily unavailable. Your connection still uses the verified key built into the app. | التحقق المباشر من المفتاح غير متاح مؤقتًا. ما زال اتصالك يستخدم المفتاح المُتحقَّق منه والمدمج في التطبيق. |
| `hpke.attestationStale` | The server isn't publishing a current rotating key right now, so your connection is using the verified key built into the app. Nothing here suggests tampering. | لا ينشر الخادم حاليًا مفتاحًا متجددًا ساريًا، لذلك يستخدم اتصالك المفتاح المُتحقَّق منه والمدمج في التطبيق. لا شيء هنا يشير إلى تلاعب. |
| `hpke.attestationUnconfigured` | Live key checking isn't set up on this build. | لم يتم إعداد التحقق المباشر من المفاتيح في هذه النسخة. |
| `hpke.compareHeading` | How to verify | كيفية التحقق |
| `hpke.compareBody` | Compare the fingerprints above against the values published through a channel this server doesn't control. They must match. | قارن البصمات المذكورة أعلاه بالقيم المنشورة عبر قناة لا يتحكم بها هذا الخادم. يجب أن تتطابق. |
| `hpke.channelRelease` | Signed release notes | ملاحظات الإصدار الموقّعة |
| `hpke.channelSource` | Source code (rebuild to compare) | شفرة المصدر (أعد بناءها للمقارنة) |
| `hpke.channelOnion` | Tor mirror | مرآة Tor |
| `hpke.dnsHeading` | Verify via DNS | التحقق عبر نظام أسماء النطاقات (DNS) |
| `hpke.dnsBody` | Look the pin up yourself in a terminal, through your own DNS resolver - a path that doesn't run through this site or its CDN. The answer should contain the same fingerprints shown above. (If it returns nothing, the operator may not have published the record yet; use the signed release instead.) | ابحث عن البصمة بنفسك في نافذة أوامر، عبر محلّل DNS الخاص بك، وهو مسار لا يمر عبر هذا الموقع أو شبكة CDN الخاصة به. يجب أن تحتوي الإجابة على البصمات نفسها المعروضة أعلاه. (إذا لم تظهر أي نتيجة، فربما لم ينشر المشغّل السجل بعد. استخدم الإصدار الموقّع بدلًا من ذلك.) |
| `hpke.dnsCommand` | Run this in a terminal | شغّل هذا الأمر في نافذة أوامر |
| `hpke.dnsExpected` | It should return | يجب أن تكون النتيجة |
| `hpke.dnsCaveat` | Independent only if your DNS isn't run by the same company as the CDN; a DNSSEC-validating resolver is best. For full assurance, confirm the same values in the signed release too. | يكون هذا مستقلًا فقط إذا كانت الشركة التي تدير DNS لديك غير الشركة التي تدير شبكة CDN. والأفضل استخدام محلّل يتحقق من DNSSEC. ولضمان كامل، تأكد من القيم نفسها في الإصدار الموقّع أيضًا. |
| `hpke.verifierExtension` | A verifier browser extension that re-checks this build on every visit is planned, but not available yet. | نخطط لإضافة متصفح تعيد فحص هذه النسخة في كل زيارة، لكنها غير متاحة بعد. |
| `hpke.verifierExtensionInstall` | Install the verifier extension - it re-checks this build against the published one on every visit (the strongest protection against a tampered page). | ثبّت إضافة التحقق، فهي تعيد مقارنة هذه النسخة بالنسخة المنشورة في كل زيارة (أقوى حماية من صفحة تم التلاعب بها). |
| `hpke.caveat` | This in-page check is a convenience. A tampered page could lie about its own status, so the real proof comes from comparing these values somewhere outside this server, such as the DNS lookup above or a published release. | هذا الفحص داخل الصفحة لتسهيل الأمر عليك فقط. قد تكذب الصفحة التي تم التلاعب بها بشأن حالتها، لذا يأتي الدليل الحقيقي من مقارنة هذه القيم في مكان خارج هذا الخادم، مثل بحث DNS أعلاه أو إصدار منشور. |
| `hpke.close` | Close | إغلاق |

## `deviceRevoke` — The disconnect-a-device confirmation dialog.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `deviceRevoke.title` | Revoke this device? | إزالة هذا الجهاز؟ |
| `deviceRevoke.body` | The device ending …{suffix} will be disconnected and its slot freed. It can reconnect later by re-importing your subscription URL. | سيتم قطع اتصال الجهاز المنتهي بـ …{suffix} وتصبح خانته متاحة. يمكنه الاتصال لاحقًا من جديد بإعادة استيراد رابط اشتراكك. |
| `deviceRevoke.confirm` | Revoke device | إزالة الجهاز |
| `deviceRevoke.working` | Revoking… | جارٍ الإزالة… |

## `status` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `status.title` | Network status | حالة الشبكة |
| `status.updated` | Updated {time} | آخر تحديث {time} |
| `status.overallOk` | All locations are operating normally | جميع المواقع تعمل بشكل طبيعي |
| `status.overallPartial` | Some locations are having issues | بعض المواقع تواجه مشكلات |
| `status.overallMajor` | A major outage is in progress | هناك انقطاع كبير جارٍ |
| `status.configFetchDegraded` | Some apps can't update their settings right now. | بعض التطبيقات لا تستطيع تحديث إعداداتها الآن. |
| `status.configFetchOutage` | Apps can't update their settings right now. Your app keeps the settings it already has. | التطبيقات لا تستطيع تحديث إعداداتها الآن. يحتفظ تطبيقك بالإعدادات الموجودة لديه. |
| `status.unreachable` | We can't reach the service right now. | لا يمكننا الوصول إلى الخدمة الآن. |
| `status.staleData` | This page may be out of date. | قد تكون هذه الصفحة غير محدّثة. |
| `status.locationsTitle` | Locations | المواقع |
| `status.online` | Online | متصل |
| `status.offline` | Offline | غير متصل |
| `status.srOnline` | online | متصل |
| `status.srOffline` | offline | غير متصل |
| `status.loadQuiet` | Not busy | غير مزدحم |
| `status.loadBusy` | Busy | مزدحم |
| `status.loadCrowded` | Crowded | مزدحم جدًا |
| `status.locConfigFetchDegraded` | Some updates fail | بعض التحديثات تفشل |
| `status.locConfigFetchOutage` | Updates fail | التحديثات تفشل |
| `status.matrixTitle` | Availability in censored regions | التوفر في المناطق الخاضعة للرقابة |
| `status.matrixBody` | How well each connection mode works from specific countries, based on reports we receive. "Partial" means some networks or times of day block it. | مدى جودة عمل كل وضع اتصال من بلدان محددة، استنادًا إلى البلاغات التي تصلنا. "جزئي" يعني أن بعض الشبكات أو أوقات اليوم تحجبه. |
| `status.matrixAvailable` | Available | متاح |
| `status.matrixPartial` | Partial | جزئي |
| `status.matrixBlocked` | Blocked | محجوب |
| `status.matrixEmpty` | No country data published yet. | لا توجد بيانات بلدان منشورة بعد. |
| `status.incidentsTitle` | Incidents | الحوادث |
| `status.incidentsNone` | No incidents in the last 30 days. | لا حوادث في آخر 30 يومًا. |
| `status.incidentsOngoing` | Ongoing | جارٍ |
| `status.incidentsResolved` | Resolved {time} | حُلّ {time} |
| `status.incidentsStarted` | Started {time} | بدأ {time} |
| `status.incidentsGlobal` | All locations | جميع المواقع |
| `status.incidentsPast` | Past incidents | الحوادث السابقة |
| `status.report` | Report a problem | الإبلاغ عن مشكلة |

## `switchServer` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `switchServer.action` | Switch server | تغيير الخادم |
| `switchServer.title` | Move to another server in the same location? | الانتقال إلى خادم آخر في الموقع نفسه؟ |
| `switchServer.body` | For when your current server is the problem - blocked, slow, or unreliable. We move your key to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | استخدم هذا عندما تكون المشكلة في خادمك الحالي: محجوب أو بطيء أو غير مستقر. ننقل مفتاحك إلى خادم آخر في الموقع نفسه. يبقى رابط اشتراكك كما هو، فلا تحتاج إلى إعادة استيراد أي شيء. |
| `switchServer.bodyWithServer` | For when your current server is the problem - blocked, slow, or unreliable. We move your key off {server} to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | استخدم هذا عندما تكون المشكلة في خادمك الحالي: محجوب أو بطيء أو غير مستقر. ننقل مفتاحك من {server} إلى خادم آخر في الموقع نفسه. يبقى رابط اشتراكك كما هو، فلا تحتاج إلى إعادة استيراد أي شيء. |
| `switchServer.reasonLegend` | What's wrong with your current server? | ما مشكلة خادمك الحالي؟ |
| `switchServer.reasonSlow` | It's slow | بطيء |
| `switchServer.reasonBlocked` | It's blocked where I am | محجوب في مكاني |
| `switchServer.reasonDisconnects` | It keeps disconnecting | ينقطع باستمرار |
| `switchServer.reasonOther` | Something else | شيء آخر |
| `switchServer.point1` | Your apps pick up the new server on their next refresh | تلتقط تطبيقاتك الخادم الجديد عند تحديثها التالي |
| `switchServer.point2` | Your account and the data you have left are unchanged | لا يتغير حسابك ولا البيانات المتبقية لك |
| `switchServer.point3` | If your key has to be recreated on another server, your devices reconnect and register again | إذا لزم إنشاء مفتاحك من جديد على خادم آخر، فستعيد أجهزتك الاتصال والتسجيل |
| `switchServer.confirm` | Move my key | انقل مفتاحي |
| `switchServer.working` | Moving… | جارٍ النقل… |
| `switchServer.done` | Your key has moved to a different server. | تم نقل مفتاحك إلى خادم آخر. |
| `switchServer.failed` | Could not move your key | تعذّر نقل مفتاحك |
| `switchServer.vsNewKey` | If the subscription URL itself stopped working everywhere, or you think someone else has it, use "Create a new key" instead - that replaces the URL. | إذا توقف رابط الاشتراك نفسه عن العمل في كل مكان، أو كنت تظن أنه وصل إلى شخص آخر، فاستخدم "إنشاء مفتاح جديد" بدلًا من ذلك، فهو يستبدل الرابط. |
| `switchServer.actionIn` | Switch server in {location} | تغيير الخادم في {location} |
| `switchServer.titleIn` | Move to another server in {location}? | الانتقال إلى خادم آخر في {location}؟ |
| `switchServer.vsLocation` | Want to connect from a different city instead? Use "Switch location". | تريد الاتصال من مدينة أخرى؟ استخدم "تغيير الموقع". |

## `returnQuestion` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `returnQuestion.title` | Welcome back. One quick question | مرحبًا بعودتك. سؤال سريع واحد |
| `returnQuestion.question` | You have not used this key for a while. What was the main reason? | لم تستخدم هذا المفتاح منذ فترة. ما السبب الرئيسي؟ |
| `returnQuestion.answer.couldNotConnect` | I could not get it to connect | لم أتمكن من الاتصال به |
| `returnQuestion.answer.stoppedWorking` | It stopped working or kept dropping | توقف عن العمل أو ظل ينقطع |
| `returnQuestion.answer.tooSlow` | It was too slow | كان بطيئًا جدًا |
| `returnQuestion.answer.noNeed` | I did not need a VPN for a while | لم أحتج إلى VPN لفترة |
| `returnQuestion.answer.preferOther` | It worked, but I prefer another VPN | كان يعمل، لكنني أفضّل VPN آخر |
| `returnQuestion.answer.notSureSafe` | I was not sure it was safe | لم أكن متأكدًا من أنه آمن |
| `returnQuestion.answer.other` | Something else | شيء آخر |
| `returnQuestion.send` | Send answer | إرسال الإجابة |
| `returnQuestion.skip` | Skip | تخطَّ |
| `returnQuestion.privacy` | You do not have to answer. We only add your answer to a weekly count. It is not saved with your account. | لست مضطرًا إلى الإجابة. نضيف إجابتك إلى عدد أسبوعي فقط، ولا تُحفظ مع حسابك. |
| `returnQuestion.failed` | Your answer was not sent. Please try again. | لم تُرسَل إجابتك. يرجى المحاولة مرة أخرى. |
| `returnQuestion.thanksTitle` | Thank you | شكرًا لك |
| `returnQuestion.thanksBody` | Your answer was counted. | تم احتساب إجابتك. |
| `returnQuestion.helpBody` | If it still does not work, here are some steps to try. | إذا كان لا يزال لا يعمل، فإليك بعض الخطوات لتجربتها. |
| `returnQuestion.helpAction` | Get help connecting | مساعدة في الاتصال |

## `report` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `report.action` | Report issue | الإبلاغ عن مشكلة |
| `report.title` | Report a connection problem | الإبلاغ عن مشكلة في الاتصال |
| `report.body` | Tell us what's going wrong. Nothing about your key or account changes. | أخبرنا بما لا يعمل. لا يتغير شيء في مفتاحك أو حسابك. |
| `report.reasonLegend` | What's the problem? | ما المشكلة؟ |
| `report.connectionLegend` | Which connection were you using? | أي اتصال كنت تستخدم؟ |
| `report.connectionUnsure` | Not sure | لست متأكدًا |
| `report.connectionTwoEntriesHint` | Your app has two entries for each address. If the one marked Encrypted does not connect, try the other one before you report. | يعرض تطبيقك إدخالين لكل عنوان. إذا لم يتصل الإدخال الذي يحمل كلمة "Encrypted" (مشفّر)، فجرّب الآخر قبل الإبلاغ. |
| `report.reasonCantConnect` | I can't connect at all | لا أستطيع الاتصال إطلاقًا |
| `report.reasonSlow` | It connects, but it's very slow | يتصل، لكنه بطيء جدًا |
| `report.reasonDisconnects` | It keeps disconnecting | ينقطع باستمرار |
| `report.reasonBlockedSite` | A site or app won't load through the VPN | لا يُفتح موقع أو تطبيق عبر VPN |
| `report.reasonAppProblem` | The VPN app itself is giving me trouble | المشكلة في تطبيق VPN نفسه |
| `report.reasonOther` | Something else | شيء آخر |
| `report.tellUsMore` | Need to tell us more? Email us: | تريد إخبارنا بالمزيد؟ راسلنا عبر البريد: |
| `report.nothingChanges` | Reporting changes nothing on your account. If you need a fix right now, try "Switch server" or "Create a new key". | لا يغيّر الإبلاغ شيئًا في حسابك. إذا كنت تحتاج إلى حل الآن، فجرّب "تغيير الخادم" أو "إنشاء مفتاح جديد". |
| `report.confirm` | Send report | إرسال البلاغ |
| `report.working` | Sending… | جارٍ الإرسال… |
| `report.done` | Report sent | تم إرسال البلاغ |
| `report.doneBody` | Thank you. Reports like this show us where things are breaking. If you need a fix right now, try "Switch server". | شكرًا لك. تُظهر لنا مثل هذه البلاغات أين تقع الأعطال. إذا كنت تحتاج إلى حل الآن، فجرّب "تغيير الخادم". |
| `report.failed` | Could not send the report | تعذّر إرسال البلاغ |

## `telemetry` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `telemetry.sendLabel` | Include connection details | تضمين تفاصيل الاتصال |
| `telemetry.sendExplainer` | This helps us see patterns, like one network or region blocking us. Only the values shown below are sent. They are not tied to your account, and your IP address is never included. | يساعدنا هذا على رؤية الأنماط، مثل شبكة أو منطقة معيّنة تحجبنا. تُرسَل فقط القيم المعروضة بالأسفل. وهي غير مرتبطة بحسابك، ولا يُضمَّن عنوان IP الخاص بك أبدًا. |
| `telemetry.countryLabel` | Country | البلد |
| `telemetry.cityLabel` | City | المدينة |
| `telemetry.asnLabel` | Network (ASN) | الشبكة (ASN) |
| `telemetry.notSet` | Not set | غير محدد |
| `telemetry.editHint` | Check these before sending. If you are connected to FreeSocks right now, they may show our server's network instead of yours. Fix anything that looks wrong, or clear it. | راجع هذه القيم قبل الإرسال. إذا كنت متصلًا بـ FreeSocks الآن، فقد تعرض شبكة خادمنا بدلًا من شبكتك. صحّح أي شيء يبدو خاطئًا، أو امسحه. |

## `direct` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `direct.coinLabel` | Coin and network | العملة والشبكة |
| `direct.coinHint` | Pick the network your wallet or exchange will send on. You pay on this page; you are not sent anywhere else. | اختر الشبكة التي سترسل عليها محفظتك أو منصة التداول. تدفع في هذه الصفحة، ولا تُنقل إلى أي مكان آخر. |
| `direct.title` | Send your payment | أرسل دفعتك |
| `direct.waiting` | Waiting for your payment. This page updates by itself. | بانتظار دفعتك. تُحدَّث هذه الصفحة تلقائيًا. |
| `direct.timeLeft` | Time left | الوقت المتبقي |
| `direct.methodLabel` | Payment method | طريقة الدفع |
| `direct.sendExactly` | Send exactly {amount} {unit} on {network}. | أرسل {amount} {unit} بالضبط على شبكة {network}. |
| `direct.networkWarning` | Send only on {network}. Money sent on any other network is lost. | أرسل على شبكة {network} فقط. الأموال المُرسَلة على أي شبكة أخرى تضيع. |
| `direct.lightningOnly` | Pay this invoice from a Lightning wallet. | ادفع هذه الفاتورة من محفظة لايتنينغ. |
| `direct.amountLabel` | Amount ({unit}) | المبلغ ({unit}) |
| `direct.addressLabel` | {network} address | عنوان {network} |
| `direct.invoiceLabel` | Lightning invoice | فاتورة لايتنينغ |
| `direct.memoLabel` | Memo / tag | المذكرة / الوسم (Memo / Tag) |
| `direct.memoWarning` | Include this memo (also called tag or destination tag). Without it the payment cannot be matched to you. | أضف هذه المذكرة (Memo، وتُسمى أيضًا الوسم أو وسم الوجهة، Tag أو Destination Tag). من دونها لا يمكن ربط الدفعة بك. |
| `direct.copyLabel` | Copy {what} | نسخ: {what} |
| `direct.qrAddressOnly` | QR has the address only. Enter the amount yourself. | يحتوي رمز QR على العنوان فقط. أدخل المبلغ بنفسك. |
| `direct.qrWithAmount` | QR includes the amount. | يتضمن رمز QR المبلغ. |
| `direct.seenBody` | We have seen your payment. It activates automatically once it confirms. | رأينا دفعتك. يتم التفعيل تلقائيًا بمجرد تأكيدها. |
| `direct.showDetails` | Show payment details | عرض تفاصيل الدفع |
| `direct.expiredTitle` | This payment address has expired | انتهت صلاحية عنوان الدفع هذا |
| `direct.expiredBody` | Don't send anything to it. Start again to get a fresh address and amount. | لا ترسل أي شيء إليه. ابدأ من جديد للحصول على عنوان ومبلغ جديدين. |
| `direct.startAgain` | Start again | البدء من جديد |
| `direct.hostedFallback` | Prefer the payment provider's own page? | تفضّل صفحة مزوّد الدفع نفسه؟ |
| `direct.hostedFallbackLink` | Open it instead | افتحها بدلًا من ذلك |
| `direct.lightning` | Lightning | لايتنينغ |
| `direct.bitcoinOnchain` | Bitcoin (on-chain) | بيتكوين (على السلسلة) |
| `direct.allCoins` | All coins | كل العملات |
| `direct.needsMemo` | needs memo | تتطلب مذكرة |
| `direct.coinsLoading` | Loading coins… | جارٍ تحميل العملات… |
| `direct.searchLabel` | Search coins | البحث في العملات |
| `direct.searchPlaceholder` | Search {count} coins by name or network | ابحث بالاسم أو الشبكة (عدد العملات: {count}) |
| `direct.noMatch` | No coin matches. Try the coin's name, like USDT, or its network, like Tron. | لا توجد عملة مطابقة. جرّب اسم العملة، مثل USDT، أو شبكتها، مثل Tron. |
| `direct.pickedCoin` | Selected: {coin} on {network} | المحدد: {coin} على شبكة {network} |

## `bot` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `bot.closed` | The FreeSocks gift shop is closed right now. You can still get FreeSocks on our website: {site} | متجر هدايا FreeSocks مغلق حاليًا. ما زال بإمكانك الحصول على FreeSocks من موقعنا: {site} |
| `bot.welcome` | Buy FreeSocks membership gift codes here.<br><br>Each code adds membership to any FreeSocks account. Redeem it in the app under Account, then Redeem a code. This bot never asks for your account number.<br><br>The official FreeSocks bot is the one linked from {site} | اشترِ من هنا رموز هدايا لعضوية FreeSocks.<br><br>يضيف كل رمز عضوية إلى أي حساب FreeSocks. استخدمه في التطبيق من "حسابي"، ثم "استخدام الرمز". لا يطلب هذا البوت رقم حسابك أبدًا.<br><br>بوت FreeSocks الرسمي هو البوت الموجود رابطه في {site} |
| `bot.buttonBuy` | Buy gift codes | شراء رموز هدايا |
| `bot.buttonPrivacy` | What this bot stores | ما يخزّنه هذا البوت |
| `bot.buttonLanguage` | Language | اللغة |
| `bot.buttonBack` | Back | رجوع |
| `bot.chooseLanguage` | Choose a language. | اختر لغة. |
| `bot.chooseDuration` | How long should each code last? | ما المدة التي تريدها لكل رمز؟ |
| `bot.chooseQuantity` | How many codes? | كم رمزًا تريد؟ |
| `bot.durationOne` | 1 month | شهر واحد |
| `bot.durationMany` | {months} months | {months} شهر |
| `bot.starsAmount` | {stars} Stars | {stars} نجمة |
| `bot.orderSummary` | {quantity} x {duration} gift codes | رموز هدايا: {quantity} × {duration} |
| `bot.failed` | This payment did not go through. Start a new one with /buy. | لم تتم عملية الدفع هذه. ابدأ عملية جديدة عبر /buy. |
| `bot.orderNotFound` | That order was not found. Start a new one with /buy. | لم يُعثر على هذا الطلب. ابدأ طلبًا جديدًا عبر /buy. |
| `bot.codesTitle` | Your FreeSocks gift codes: | رموز هدايا FreeSocks الخاصة بك: |
| `bot.codesHelp` | Each code gives {duration} of FreeSocks membership. Redeem it in the app: Account, then Redeem a code. A code works once, and anyone who has it can use it, so share them carefully.<br><br>Save them now, then tap the button below to delete this message from the chat. | مدة عضوية FreeSocks في كل رمز: {duration}. استخدم الرمز في التطبيق: "حسابي"، ثم "استخدام الرمز". يعمل الرمز مرة واحدة، ويمكن لأي شخص يملكه أن يستخدمه، لذلك شارك الرموز بحذر.<br><br>احفظها الآن، ثم اضغط الزر بالأسفل لحذف هذه الرسالة من المحادثة. |
| `bot.buttonSaved` | Saved, delete this message | حفظتها، احذف هذه الرسالة |
| `bot.buttonRedeem` | Redeem on the website | استخدام الرمز على الموقع |
| `bot.codesGone` | These codes were already shown. If you lost them, contact support and quote order {ref}. | سبق عرض هذه الرموز. إذا فقدتها، فتواصل مع الدعم واذكر رقم الطلب {ref}. |
| `bot.deleted` | Deleted. Thank you for supporting FreeSocks. | تم الحذف. شكرًا لدعمك FreeSocks. |
| `bot.orderRef` | Order {ref} | الطلب {ref} |
| `bot.starsTitle` | FreeSocks gift codes | رموز هدايا FreeSocks |
| `bot.starsDescription` | {quantity} x {duration} of FreeSocks membership, as gift codes. | عضوية FreeSocks على شكل رموز هدايا: {quantity} × {duration}. |
| `bot.starsLabel` | Gift codes | رموز هدايا |
| `bot.starsRefused` | This order can no longer be paid. Start a new one with /buy. | لم يعد بالإمكان دفع ثمن هذا الطلب. ابدأ طلبًا جديدًا عبر /buy. |
| `bot.privacy` | What this bot stores: for each message Telegram tells it your chat, your Telegram name and your app language. It keeps none of that. It stores only the order (length, number of codes, price and status) under a random reference. The codes are not linked to you or to any FreeSocks account.<br><br>Telegram keeps this chat on its own servers, so delete the codes message once you have saved the codes. Payments are made in Telegram Stars, through Telegram. | ما يخزّنه هذا البوت: مع كل رسالة، يخبره Telegram بمحادثتك واسمك على Telegram ولغة تطبيقك. لا يحتفظ البوت بأي من ذلك. يخزّن الطلب فقط (المدة وعدد الرموز والسعر والحالة) تحت مرجع عشوائي. الرموز غير مرتبطة بك ولا بأي حساب FreeSocks.<br><br>يحتفظ Telegram بهذه المحادثة على خوادمه، لذلك احذف رسالة الرموز بعد حفظها. يتم الدفع باستخدام Telegram Stars، عبر Telegram. |
| `bot.help` | /buy: buy gift codes<br>/terms: terms of sale<br>/paysupport: help with a payment<br>/language: change the language<br>/privacy: what this bot stores<br><br>Redeem codes in the app or on the website: Account, then Redeem a code. | /buy: شراء رموز هدايا<br>/terms: شروط البيع<br>/paysupport: مساعدة في عملية دفع<br>/language: تغيير اللغة<br>/privacy: ما يخزّنه هذا البوت<br><br>استخدم الرموز في التطبيق أو على الموقع: "حسابي"، ثم "استخدام الرمز". |
| `bot.rateLimited` | Too many requests. Wait a minute and try again. | طلبات كثيرة جدًا. انتظر دقيقة وحاول مرة أخرى. |
| `bot.error` | Something went wrong. Try again in a moment. | حدث خطأ ما. حاول مرة أخرى بعد لحظات. |
| `bot.unknown` | Use the buttons, or send /buy to start. | استخدم الأزرار، أو أرسل /buy للبدء. |
| `bot.unavailable` | This is not for sale right now. Start again with /buy. | هذا غير معروض للبيع حاليًا. ابدأ من جديد عبر /buy. |
| `bot.commandBuy` | Buy gift codes | شراء رموز هدايا |
| `bot.commandLanguage` | Change the language | تغيير اللغة |
| `bot.commandPrivacy` | What this bot stores | ما يخزّنه هذا البوت |
| `bot.commandHelp` | Help | مساعدة |
| `bot.buttonAccept` | I accept, pay {amount} | أوافق وأدفع {amount} |
| `bot.buttonTerms` | Terms | الشروط |
| `bot.termsAsk` | Before you pay, read the terms of sale below. The button accepts them and opens a Telegram Stars invoice. | قبل أن تدفع، اقرأ شروط البيع بالأسفل. الضغط على الزر يعني قبولها ويفتح فاتورة Telegram Stars. |
| `bot.terms` | Terms of sale<br><br>1. You are buying gift codes. Each code adds the stated length of FreeSocks membership to the account it is redeemed on.<br>2. Anyone who has a code can redeem it, once. Keep codes private until you use or give them.<br>3. Codes are shown in this chat as soon as the payment is confirmed. If we cannot deliver them, a Stars payment is refunded in full.<br>4. Codes that were delivered cannot be refunded or exchanged. For a payment problem, use /paysupport.<br>5. FreeSocks is provided as it is. Your network may limit how well it works. | شروط البيع<br><br>1. أنت تشتري رموز هدايا. يضيف كل رمز مدة عضوية FreeSocks المذكورة إلى الحساب الذي يُستخدم عليه.<br>2. يمكن لأي شخص لديه رمز أن يستخدمه، مرة واحدة. أبقِ الرموز سرّية حتى تستخدمها أو تهديها.<br>3. تظهر الرموز في هذه المحادثة بمجرد تأكيد الدفع. إذا لم نتمكن من تسليمها، يُرد المبلغ المدفوع بالنجوم (Telegram Stars) كاملًا.<br>4. لا يمكن استرداد ثمن الرموز التي تم تسليمها، ولا يمكن استبدالها. إذا واجهت مشكلة في الدفع، فاستخدم /paysupport.<br>5. يُقدَّم FreeSocks كما هو. قد تحدّ شبكتك من جودة عمله. |
| `bot.termsMore` | Full terms: {url} | الشروط الكاملة: {url} |
| `bot.paySupport` | Payment problem? Write to {email} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | مشكلة في الدفع؟ راسلنا على {email} واذكر مرجع طلبك (الخانات الـ 8 التي عرضها لك هذا البوت). لا يستطيع دعم Telegram ولا @BotSupport المساعدة في المشتريات التي تتم في هذا البوت. |
| `bot.paySupportSite` | Payment problem? Contact us through {site} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | مشكلة في الدفع؟ تواصل معنا عبر {site} واذكر مرجع طلبك (الخانات الـ 8 التي عرضها لك هذا البوت). لا يستطيع دعم Telegram ولا @BotSupport المساعدة في المشتريات التي تتم في هذا البوت. |
| `bot.starsNotFulfilled` | We could not fulfil this order, so your Stars were refunded in full. | لم نتمكن من تنفيذ هذا الطلب، لذلك أُعيدت إليك نجومك كاملة. |
| `bot.starsRefundFailed` | We could not fulfil this order and will return your Stars. Use /paysupport and quote order {ref}. | لم نتمكن من تنفيذ هذا الطلب وسنعيد إليك نجومك. استخدم /paysupport واذكر الطلب {ref}. |
| `bot.commandTerms` | Terms of sale | شروط البيع |
| `bot.commandPaySupport` | Help with a payment | مساعدة في عملية دفع |
| `bot.orderPrice` | Price: {amount} | السعر: {amount} |
| `bot.priceChanged` | The price changed. Here is the current price; nothing was charged. | تغيّر السعر. هذا هو السعر الحالي، ولم يُخصم أي مبلغ. |
| `bot.deleteFailed` | Telegram could not delete the message just now. Tap the button again in a moment. | لم يتمكن Telegram من حذف الرسالة الآن. اضغط الزر مرة أخرى بعد لحظات. |
| `bot.deleteYourself` | Telegram no longer lets the bot delete that message. Please delete it yourself. | لم يعد Telegram يسمح للبوت بحذف هذه الرسالة. يرجى حذفها بنفسك. |

## `telegramShop` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `telegramShop.title` | Buy gift codes on Telegram | اشترِ رموز هدايا على Telegram |
| `telegramShop.body` | Our Telegram bot sells FreeSocks membership gift codes, paid in Telegram Stars. Each code adds membership to any FreeSocks account, so you can keep it or give it away. | يبيع بوت Telegram الخاص بنا رموز هدايا لعضوية FreeSocks، وتُدفع قيمتها باستخدام Telegram Stars. يضيف كل رمز عضوية إلى أي حساب FreeSocks، فيمكنك الاحتفاظ به أو إهداؤه. |
| `telegramShop.officialLabel` | Our only official bot | بوتنا الرسمي الوحيد |
| `telegramShop.officialNote` | It is linked only from this site, and it never asks for your account number. Ignore any other bot that uses our name. | رابطه موجود في هذا الموقع فقط، ولا يطلب رقم حسابك أبدًا. تجاهل أي بوت آخر يستخدم اسمنا. |
| `telegramShop.copyHandle` | Copy the bot's username | نسخ اسم مستخدم البوت |
| `telegramShop.openApp` | Open in Telegram | فتح في Telegram |
| `telegramShop.openWeb` | Open t.me link | فتح رابط t.me |
| `telegramShop.stepsTitle` | How it works | كيف يعمل |
| `telegramShop.step1` | Open the bot and choose a length and how many codes you want. | افتح البوت واختر المدة وعدد الرموز التي تريدها. |
| `telegramShop.step2` | Accept the terms and pay with Telegram Stars. Your codes appear in the chat. | وافق على الشروط وادفع باستخدام Telegram Stars. تظهر رموزك في المحادثة. |
| `telegramShop.step3` | Redeem a code in FreeSocks: Account, then Redeem a code. | استخدم الرمز في FreeSocks: "حسابي"، ثم "استخدام الرمز". |
| `telegramShop.privacy` | Telegram sees that you paid. The bot keeps no chat, and the codes are not linked to you or to your Telegram account. | يرى Telegram أنك دفعت. لا يحتفظ البوت بأي محادثة، والرموز غير مرتبطة بك أو بحسابك على Telegram. |
| `telegramShop.compact` | You can also buy gift codes for Telegram Stars in our official bot. | يمكنك أيضًا شراء رموز هدايا باستخدام Telegram Stars في بوتنا الرسمي. |

## `switchLocation` — Miscellaneous strings.

| Key | English | Arabic (العربية) |
| --- | --- | --- |
| `switchLocation.action` | Switch location | تغيير الموقع |
| `switchLocation.title` | Switch location | تغيير الموقع |
| `switchLocation.body` | Pick where your key connects from. Your subscription URL stays the same, so there is nothing to re-import: your apps pick up the new location on their next refresh. | اختر المكان الذي يتصل منه مفتاحك. يبقى رابط اشتراكك كما هو، فلا تحتاج إلى إعادة استيراد أي شيء: تلتقط تطبيقاتك الموقع الجديد عند تحديثها التالي. |
| `switchLocation.legend` | Move my key to | انقل مفتاحي إلى |
| `switchLocation.current` | You are here | أنت هنا |
| `switchLocation.point1` | Your account and the data you have left are unchanged | لا يتغير حسابك ولا البيانات المتبقية لك |
| `switchLocation.point2` | Your devices reconnect and register again | تعيد أجهزتك الاتصال والتسجيل |
| `switchLocation.confirm` | Move my key | انقل مفتاحي |
| `switchLocation.working` | Moving… | جارٍ النقل… |
| `switchLocation.done` | Your key has moved to {location}. | تم نقل مفتاحك إلى {location}. |
| `switchLocation.failed` | Could not move your key | تعذّر نقل مفتاحك |
| `switchLocation.noOther` | There is no other location to move to right now. | لا يوجد موقع آخر للانتقال إليه حاليًا. |
| `switchLocation.memberTitle` | Choosing your location is part of membership | اختيار الموقع جزء من العضوية |
| `switchLocation.memberBody` | Members can move their key to any of our locations, whenever they like. | يمكن للأعضاء نقل مفاتيحهم إلى أي من مواقعنا، متى أرادوا. |
| `switchLocation.memberBodyFrom` | Your free key stays in {location}. Members can move their key to any of our locations, whenever they like. | يبقى مفتاحك المجاني في {location}. يمكن للأعضاء نقل مفاتيحهم إلى أي من مواقعنا، متى أرادوا. |
| `switchLocation.memberLocations` | Members can also use: {list} | يمكن للأعضاء أيضًا استخدام: {list} |
| `switchLocation.memberCta` | See membership | عرض العضوية |
| `switchLocation.serverAlt` | Is your server blocked or slow? Switching to another server in the same location is free. | خادمك محجوب أو بطيء؟ الانتقال إلى خادم آخر في الموقع نفسه مجاني. |
| `switchLocation.serverAltCta` | Switch server instead | تغيير الخادم بدلًا من ذلك |
