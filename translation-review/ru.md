# FreeSocks translation review — Russian (Русский)

Generated from `messages/en.json` (source of truth) vs `messages/ru.json`.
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

- Edit the **"Russian (Русский)" column** (or add a correction below a row). Rows marked
  ⚠️ MISSING have no translation yet.


## `faq` — The landing-page FAQ (questions + answers). *(2 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `faq.title` | Frequently asked questions | Часто задаваемые вопросы |
| `faq.tabGeneral` | General | Общие |
| `faq.tabThreat` | What we protect you from | От чего мы вас защищаем |
| `faq.contactPrefix` | For anything else, email | По всем остальным вопросам пишите на |
| `faq.contactSuffix` | and include your Support ID. | и укажите свой ID для поддержки. |
| `faq.q1.question` | What is FreeSocks? | Что такое FreeSocks? |
| `faq.q1.answer` | A free VPN service that helps people in heavily-censored regions reach the open internet. It's operated by Unredacted, a US 501(c)(3) nonprofit. | Бесплатный прокси-сервис, помогающий людям в регионах с жесткой цензурой получить доступ к открытому интернету. Он управляется некоммерческой организацией Unredacted, зарегистрированной в США как 501(c)(3). |
| `faq.q2.question` | Is it really free? | Это действительно бесплатно? |
| `faq.q2.answer` | Yes. A free account gives you a working VPN. A paid FreeSocks membership lifts the limits and helps fund free access for others. | Да. Бесплатный аккаунт предоставляет вам работающий прокси. Платная подписка FreeSocks снимает ограничения и помогает финансировать бесплатный доступ для других пользователей. |
| `faq.q3.question` | Do I need to give an email or password? | Нужно ли указывать адрес электронной почты или пароль? |
| `faq.q3.answer` | No. You pass a one-time human check and we generate a 32-digit account number - that's your only credential. We never ask for an email, phone number, or name. | Нет. Вы проходите одноразовую проверку человеком, и мы генерируем 32-значный номер счета - это ваши единственные учетные данные. Мы никогда не запрашиваем адрес электронной почты, номер телефона или имя. |
| `faq.q4.question` | What if I lose my account number? | Что если я потеряю номер своего счета? |
| `faq.q4.answer` | It's the only way back into your account and we can't recover it (we store only a hashed version), so save it in a password manager when you create it. If you lose it, just create a new free account. | Это единственный способ восстановить доступ к вашей учетной записи, и мы не сможем ее восстановить (мы храним только хешированную версию), поэтому сохраните ее в менеджере паролей при создании. Если вы ее потеряете, просто создайте новую бесплатную учетную запись. |
| `faq.q5.question` | How do I connect? | Как мне подключиться? |
| `faq.q5.answer` | Create a subscription, copy its link (or scan the QR code), and add it to a compatible app. Your account page lists the recommended app for each platform (Android, iPhone, Windows, macOS / Linux). | Создайте подписку, скопируйте ссылку (или отсканируйте QR-код) и добавьте её в совместимое приложение, например, v2rayNG, Hiddify или Streisand. На странице вашей учетной записи будут перечислены рекомендуемые приложения для каждой платформы. |
| `faq.q6.question` | What do you log about me? | Что вы записываете обо мне? |
| `faq.q6.answer` | As little as possible: only a hashed version of your account number - never your email, name, or IP address - and no logs of the sites you visit or the traffic you send. | Минимум информации: только хешированная версия номера вашего счета - никогда не ваш адрес электронной почты или имя - и никаких журналов посещенных вами сайтов или трафика, который вы отправляете. |
| `faq.q7.question` | The link is blocked where I am. What can I do? | Ссылка заблокирована в моём регионе. Что я могу сделать? |
| `faq.q7.answer` | On your account page, open "Trouble connecting?" to get a mirror link served from a different host that may not be blocked. You can also set your delivery preference to favor staying connected. | На странице вашей учетной записи откройте раздел «Проблемы с подключением?», чтобы получить зеркальную ссылку с другого хоста, которая, возможно, не заблокирована. Вы также можете настроить параметры доставки таким образом, чтобы соединение оставалось стабильным. |
| `faq.q8.question` | Can I buy a membership for someone else? | Могу ли я приобрести абонемент для другого человека? |
| `faq.q8.answer` | Yes - on your account page use "Buy codes to share" to purchase membership codes you can give to friends or family. Each one works on any account and doesn't affect yours. | Да - на странице вашего аккаунта используйте кнопку «Купить коды для распространения», чтобы приобрести коды членства, которые вы можете передать друзьям или родственникам. Каждый из них работает на любом аккаунте и не влияет на ваш. |
| `faq.q9.question` | Can I pay anonymously? | Можно ли оплатить анонимно? |
| `faq.q9.answer` | Yes. You can pay with cryptocurrency - Bitcoin, or Monero and Zcash for the most privacy - with no account, email, or card. Your membership activates automatically once the payment confirms. | Да. Вы можете оплатить криптовалютой - Bitcoin, или Monero и Zcash для максимальной конфиденциальности - без учетной записи, электронной почты или карты. Ваша подписка активируется автоматически после подтверждения платежа. |
| `faq.q10.question` | Do you own your servers, or rent them? | У вас собственные серверы или арендованные? |
| `faq.q10.answer` | We own our hardware and run it ourselves. Plenty of VPN companies rent theirs from datacenters or cloud hosts, which puts the machine your traffic passes through in someone else's hands - they can be pressured to hand it over, or just quietly copy what is on it. That is a line we are not willing to cross, so we buy and run our own equipment instead. It costs more and we grow slower because of it, but it is the only way the privacy promises on this page actually mean anything. | Мы владеем своим оборудованием и обслуживаем его сами. Многие VPN-компании арендуют серверы в дата-центрах или у облачных провайдеров, и тогда машина, через которую проходит ваш трафик, оказывается в чужих руках - её могут заставить передать или просто незаметно скопировать всё, что на ней есть. Мы не готовы переступить эту черту, поэтому покупаем и обслуживаем собственное оборудование. Это дороже, и из-за этого мы растём медленнее, но только так обещания приватности на этой странице действительно что-то значат. |
| `faq.q11.question` | My app says "encryption: none". Is my connection encrypted? | ⚠️ **MISSING** |
| `faq.q11.answer` | Yes. Your app always encrypts the connection with TLS 1.3. The "encryption" field is for an optional extra layer inside that connection, and "none" only means that extra layer is off. On REALITY and Hysteria connections the TLS runs from your app to our server, so the extra layer is not needed. On connections that pass through a CDN, the TLS ends at the CDN: apps that support the extra layer get an entry with it on (a long value starting with "mlkem768x25519plus"), so the CDN cannot read what is inside, while an entry that shows "none" there is readable by the CDN. Many current apps also use a post-quantum key exchange, which protects recorded traffic from future quantum computers. | ⚠️ **MISSING** |

## `threat` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `threat.subtitle` | An honest look at what this service can and cannot do. Security tools that overpromise get people hurt, so here is exactly where the lines are. | Честный взгляд на то, что этот сервис может и чего не может. Инструменты безопасности, которые обещают слишком много, могут навредить людям, поэтому здесь точно указано, где проходят границы. |
| `threat.q1.question` | What does FreeSocks protect me from? | От чего FreeSocks меня защищает? |
| `threat.q1.answer` | FreeSocks tunnels your traffic through an encrypted VPN connection, so your ISP, mobile carrier, school, or workplace network cannot see which sites you visit or block them. It is built for getting past censorship and for keeping the network you are on from watching what you do. | FreeSocks направляет ваш трафик через зашифрованное VPN-соединение, поэтому ваш провайдер, мобильный оператор, школа или рабочая сеть не видят, какие сайты вы посещаете, и не могут их заблокировать. Сервис создан для обхода цензуры и для того, чтобы сеть, в которой вы находитесь, не следила за тем, что вы делаете. |
| `threat.q2.question` | What does FreeSocks NOT protect me from? | От чего FreeSocks НЕ защищает? |
| `threat.q2.answer` | It does not make you anonymous to sites you sign in to: if you log in to an account, that site knows who you are. It cannot protect a device that is already compromised (spyware, a managed work profile, someone with physical access). And a powerful adversary that can watch traffic at many points on the internet may still correlate patterns. If your safety depends on strong anonymity, use Tor and follow specialist guidance for your situation. | Он не делает вас анонимным для сайтов, на которых вы входите в аккаунт: если вы вошли, сайт знает, кто вы. Он не может защитить уже скомпрометированное устройство (шпионское ПО, управляемый рабочий профиль, кто-то с физическим доступом). А сильный противник, способный наблюдать трафик во многих точках интернета, всё ещё может сопоставить закономерности. Если ваша безопасность зависит от надёжной анонимности, используйте Tor и следуйте рекомендациям специалистов для вашей ситуации. |
| `threat.q3.question` | Can FreeSocks see my traffic? | Видит ли FreeSocks мой трафик? |
| `threat.q3.answer` | Your traffic exits through our servers, so treat us like any exit: sites you use over HTTPS (almost all of the modern web) stay encrypted end to end and we cannot read their contents. We configure our servers to keep no connection logs, no visited-site logs, and no source IPs, and the control plane never stores your IP address at all. | Ваш трафик выходит через наши серверы, поэтому относитесь к нам как к любой точке выхода: сайты, которые вы используете по HTTPS (почти весь современный интернет), остаются зашифрованными от начала до конца, и мы не можем прочитать их содержимое. Мы настраиваем серверы так, чтобы не вести журналы подключений, журналы посещённых сайтов и не хранить исходные IP-адреса, а панель управления вообще никогда не хранит ваш IP-адрес. |
| `threat.q4.question` | What happens if a FreeSocks server is seized or compromised? | Что будет, если сервер FreeSocks изымут или взломают? |
| `threat.q4.answer` | There is nothing identifying on it. Servers hold no names, emails, IPs, or traffic history, because we never collect those in the first place. Access keys can be revoked and reissued quickly, and we can rotate infrastructure without losing accounts. | На нём нет ничего, что могло бы вас идентифицировать. На серверах нет имён, адресов почты, IP-адресов и истории трафика, потому что мы их вообще не собираем. Ключи доступа можно быстро отозвать и перевыпустить, а инфраструктуру заменить без потери аккаунтов. |
| `threat.q5.question` | Can my government or ISP tell that I am using FreeSocks? | Могут ли власти или провайдер понять, что я пользуюсь FreeSocks? |
| `threat.q5.answer` | Sometimes censors can detect that circumvention traffic is in use even when they cannot read it. Our transports are designed to look like ordinary encrypted web traffic, and Internet Freedom Mode routes through infrastructure that is expensive to block. Still, whether use is detectable, and what the consequences are, varies by country. Weigh your local risk. | Иногда цензоры могут обнаружить сам факт использования трафика обхода блокировок, даже когда не могут его прочитать. Наши транспорты маскируются под обычный зашифрованный веб-трафик, а режим свободного интернета работает через инфраструктуру, которую дорого блокировать. Всё же то, заметно ли использование и каковы последствия, зависит от страны. Оцените свой местный риск. |
| `threat.q6.question` | Why should I believe any of this? | Почему мне стоит этому верить? |
| `threat.q6.answer` | The control plane is open source, so anyone can read exactly what it stores and check that there is no place a name, email, or IP address could even go. Claims that depend on server configuration (like disabled logging) are documented and enforced by the same code. You still have to trust the operator for the parts you cannot see, as with every VPN; our approach is to minimize what there is to trust. | Панель управления - открытый код, поэтому любой может прочитать, что именно она хранит, и убедиться, что в ней просто некуда записать имя, почту или IP-адрес. Утверждения, зависящие от настройки серверов (например, отключённые журналы), задокументированы и обеспечиваются тем же кодом. За то, чего вы не видите, вам всё равно придётся доверять оператору, как с любым VPN; наш подход - свести к минимуму то, чему нужно доверять. |
| `threat.q7.question` | Do payments link my identity to my browsing? | Связывают ли платежи мою личность с моими действиями в сети? |
| `threat.q7.answer` | Membership is optional, and payment is handled by outside processors: we never store the payer's name, email, or address, and an order is tied to your account only through an opaque reference. Cryptocurrency options (including Monero) exist for people who do not want a card trail at all. | Членство необязательно, а оплату обрабатывают внешние платёжные системы: мы никогда не храним имя, почту или адрес плательщика, и заказ связан с вашим аккаунтом только через непрозрачный идентификатор. Для тех, кто вообще не хочет оставлять карточный след, есть оплата криптовалютой (включая Monero). |

## `common` — Shared buttons/labels (copy, download, close, working…) used across every page.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `common.copy` | Copy | Копировать |
| `common.copied` | Copied to clipboard | Скопировано в буфер обмена |
| `common.copyFailed` | Copy failed - select the text and copy it manually | Не удалось скопировать - выделите текст и скопируйте вручную |
| `common.download` | Download | Скачать |
| `common.cancel` | Cancel | Отмена |
| `common.close` | Close | Закрыть |
| `common.retry` | Retry | Повторить |
| `common.loading` | Loading… | Загрузка… |
| `common.working` | Working… | Выполняется… |
| `common.reload` | Reload | Перезагрузить |
| `common.language` | Language | Язык |
| `common.deviceCount [countPlural=one]` | 1 device | 1 устройство |
| `common.deviceCount [countPlural=other]` | {count} devices | {count} устройств |

## `nav` — The site header: navigation buttons, menu, language/theme controls.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `nav.getAccount` | Get a free account | Получить бесплатный аккаунт |
| `nav.signIn` | Sign in | Войти |
| `nav.account` | My account | Мой аккаунт |
| `nav.menu` | Menu | Меню |
| `nav.home` | FreeSocks home | Главная FreeSocks |

## `captcha` — The proof-of-work human check widget states.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `captcha.initial` | I'm human | Я человек |
| `captcha.verifying` | Verifying… | Проверка… |
| `captcha.solved` | Verified | Проверено |
| `captcha.error` | Check failed - retry | Проверка не удалась - повторите |
| `captcha.failedTitle` | Couldn't complete the human check. | Не удалось пройти проверку. |
| `captcha.failedBody` | The check runs on your device and didn't finish. This is usually a network problem, not something you did wrong. | Проверка выполняется на вашем устройстве и не завершилась. Обычно это проблема с сетью, а не ваша ошибка. |
| `captcha.failedTip1` | Wait a moment, then try again | Подождите немного и попробуйте снова |
| `captcha.failedTip2` | Try a different network - or a VPN if sites are blocked where you are | Попробуйте другую сеть - или VPN/прокси, если сайты заблокированы в вашем регионе |
| `captcha.failedTip3` | Still stuck? Try a private/incognito window or turn off browser extensions | Всё ещё не работает? Откройте приватное окно или отключите расширения браузера |

## `reveal` — The save-your-account-number modal (the 32-digit sign-in number is shown ONCE; users must download it and paste it back to verify). The single most safety-critical copy in the product.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `reveal.title` | Save your account number now | Сохраните номер аккаунта сейчас |
| `reveal.subtitle` | This 32-digit number is the ONLY way to sign in again. There is no email or password to recover it. If you lose it, your account is gone for good. | Этот 32-значный номер - единственный способ снова войти. Нет ни почты, ни пароля для восстановления. Если вы его потеряете, аккаунт будет утрачен навсегда. |
| `reveal.cannotRecover` | We cannot recover it for you - not even support can. | Мы не сможем его восстановить - даже поддержка не сможет. |
| `reveal.saveHint` | Save it in a password manager, or write it down somewhere safe and private. | Сохраните его в менеджере паролей или запишите в надёжном личном месте. |
| `reveal.downloadRequired` | Download your account number to continue. Keep the file somewhere safe. | Скачайте номер аккаунта, чтобы продолжить. Храните файл в надёжном месте. |
| `reveal.continue` | Continue | Продолжить |
| `reveal.verifyTitle` | Confirm you saved it | Подтвердите, что вы его сохранили |
| `reveal.verifySubtitle` | Your account number is now hidden. Enter or paste it from the copy you just saved to confirm you can sign in later. | Номер аккаунта теперь скрыт. Введите или вставьте его из только что сохранённой копии, чтобы подтвердить, что вы сможете войти позже. |
| `reveal.verifyPlaceholder` | Paste your 32-digit account number | Вставьте свой 32-значный номер аккаунта |
| `reveal.verifyMismatch` | That doesn't match your account number. Check the copy you saved, or go back to see it again. | Это не совпадает с вашим номером аккаунта. Проверьте сохранённую копию или вернитесь назад, чтобы посмотреть его снова. |
| `reveal.back` | Back | Назад |
| `reveal.done` | I've saved it | Я сохранил |
| `reveal.savedConfirmed` | Account number saved and verified | Номер аккаунта сохранён и подтверждён |
| `reveal.downloadFilename` | freesocks-account-number.txt | freesocks-account-number.txt |
| `reveal.leaveWarning` | Your account number is still on screen. If you leave now without saving it, you will not be able to sign in again. | Номер аккаунта всё ещё на экране. Если вы уйдёте сейчас, не сохранив его, вы не сможете снова войти. |

## `support` — The support-ID line (a non-secret handle for contacting support).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `support.label` | Support ID | ID для поддержки |
| `support.hint` | Share this if you contact us. It is NOT your sign-in number and grants no access. | Сообщите его, если обращаетесь к нам. Это не номер для входа и не даёт доступа. |
| `support.copyAria` | Copy your support ID | Скопировать ID для поддержки |
| `support.emailUs` | Email us: | Напишите нам: |
| `support.getAccountLine` | Questions or problems? Email us at | Вопросы или проблемы? Напишите нам на |

## `login` — The sign-in page (account number + optional passkey).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `login.title` | Sign in with your account number | Войдите по номеру аккаунта |
| `login.subtitle` | Enter the 32-digit account number you saved. It's the only way to sign in - there's no email or password to recover. | Введите 32-значный номер аккаунта, который вы сохранили. Это единственный способ войти - нет почты или пароля для восстановления. |
| `login.label` | Account number | Номер аккаунта |
| `login.show` | Show | Показать |
| `login.hide` | Hide | Скрыть |
| `login.submit` | Sign in | Войти |
| `login.submitting` | Signing in… | Вход… |
| `login.noAccount` | Don't have an account number yet? | Ещё нет номера аккаунта? |
| `login.getOne` | Get a free account | Получить бесплатный аккаунт |
| `login.failed` | Sign-in failed | Не удалось войти |
| `login.success` | Signed in | Вы вошли |
| `login.credentialManagement` | Sign in again to manage your account number or passkeys. | Войдите ещё раз, чтобы управлять номером аккаунта или ключами доступа. |
| `login.sessionExpired` | Please sign in again - your session may have ended. | Пожалуйста, войдите снова - возможно, ваша сессия завершилась. |
| `login.popBroken` | Your browser can't secure this session because Web Workers are blocked or unavailable. Enable them (check your browser's privacy settings) or try a different browser, then sign in again. | Ваш браузер не может защитить эту сессию: Web Workers заблокированы или недоступны. Включите их (проверьте настройки приватности браузера) или используйте другой браузер, затем войдите снова. |
| `login.digitProgress` | {count} of {total} digits entered | {count} из {total} цифр введено |
| `login.or` | or | или |

## `passkey` — Optional passkey (Face ID / fingerprint) sign-in management.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `passkey.title` | Passkeys | Пасс-ключи |
| `passkey.desc` | Sign in with Face ID, Touch ID, a security key, or your password manager - no account number to type. | Входите через Face ID, Touch ID, аппаратный ключ безопасности или менеджер паролей - без ввода номера аккаунта. |
| `passkey.warning` | Heads-up: a passkey saved on your phone or in your browser may sync to your Apple or Google account, which can link this anonymous account to that identity. Use a hardware security key, or skip passkeys, if that matters to you. | Важно: пасс-ключ, сохранённый на телефоне или в браузере, может синхронизироваться с вашим аккаунтом Apple или Google, и это может связать этот анонимный аккаунт с вашей личностью. Если для вас это важно, используйте аппаратный ключ безопасности или не используйте пасс-ключи. |
| `passkey.unsupported` | This device or browser doesn't support passkeys. | Это устройство или браузер не поддерживает пасс-ключи. |
| `passkey.none` | No passkeys yet. Your account number still signs you in. | Пасс-ключей пока нет. Номер аккаунта по-прежнему позволяет войти. |
| `passkey.add` | Add a passkey | Добавить пасс-ключ |
| `passkey.adding` | Adding… | Добавление… |
| `passkey.added` | Passkey added | Пасс-ключ добавлен |
| `passkey.addFailed` | Couldn't add the passkey | Не удалось добавить пасс-ключ |
| `passkey.remove` | Remove | Удалить |
| `passkey.removed` | Passkey removed | Пасс-ключ удалён |
| `passkey.removeFailed` | Couldn't remove the passkey | Не удалось удалить пасс-ключ |
| `passkey.deviceLabelLabel` | Device name (optional) | Название устройства (необязательно) |
| `passkey.deviceLabelPlaceholder` | e.g. My phone | например, Мой телефон |
| `passkey.addedOn` | Added {date} | Добавлен {date} |
| `passkey.lastUsed` | last used {date} | последний вход {date} |
| `passkey.signIn` | Sign in with a passkey | Войти с пасс-ключом |
| `passkey.signingIn` | Authenticating… | Проверка… |
| `passkey.signInFailed` | Passkey sign-in failed | Не удалось войти с пасс-ключом |
| `passkey.notNow` | Not now | Не сейчас |

## `account` — The signed-in /account dashboard: connection, membership, codes, security tabs. *(14 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `account.title` | Your account | Ваш аккаунт |
| `account.tierLabel` | Your plan | Ваш план |
| `account.statusActive` | Active | Активен |
| `account.statusGrace` | Expiring soon | Скоро истекает |
| `account.statusDisabled` | Disabled | Истёк |
| `account.regenerate` | Create a new key | Создать новый ключ |
| `account.switchBackend` | Switch server type | Сменить тип сервера |
| `account.rotate` | Change account number | Сменить номер аккаунта |
| `account.signOut` | Sign out | Выйти |
| `account.redeemTitle` | Have a membership code? | Есть код членства? |
| `account.redeemPlaceholder` | FSM-XXXX-XXXX-XXXX | ФСМ-XXXX-XXXX-XXXX |
| `account.redeemSubmit` | Redeem code | Активировать код |
| `account.redeemSuccess` | Redeemed - you're now on {tier} for {days} more days. | Активировано - теперь у вас {tier} ещё на {days} дн. |
| `account.redeemFailed` | That code is not valid, or has already been used. | Этот код недействителен или уже использован. |
| `account.redeemAriaLabel` | Membership code | Код членства |
| `account.switchTo` | Switch to {label} | Перейти на {label} |
| `account.devicesTitle` | Connected devices | Подключённые устройства |
| `account.lastSeen` | Last seen {date} | Последняя активность {date} |
| `account.noSubTitle` | No key yet | Подписки пока нет |
| `account.noSubBody` | Create your key to get a link you can use in any compatible VPN app. | Создайте первую подписку, чтобы получить ссылку для любого совместимого VPN-клиента. |
| `account.createSub` | Get my key | Создать подписку |
| `account.creating` | Creating your key… | Создание… |
| `account.rotateTitle` | Change your account number? | Сменить номер аккаунта? |
| `account.rotateBody` | A new 32-digit number is generated and shown once. Your current number stops working immediately. Anyone who has it loses access. Do this if your number may have leaked. All passkeys on the account will be removed, and other sessions will be signed out. | Будет создан новый 32-значный номер, показанный только один раз. Текущий номер сразу перестанет работать - все, у кого он есть, потеряют доступ. Делайте это, если номер мог утечь. Все ключи доступа к аккаунту будут удалены, а остальные сеансы завершатся. |
| `account.rotateConfirm` | Yes, change it | Да, сменить |
| `account.rotating` | Rotating… | Смена… |
| `account.rotateFailedTitle` | Could not change the account number | Не удалось сменить номер аккаунта |
| `account.refreshMembership` | Already paid? Check for my membership | Уже оплатили? Проверить членство |
| `account.memberActiveTitle` | Membership active | Членство активно |
| `account.memberActiveExpiry` | Active until {date} | Активно до {date} |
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
| `account.tab.connection` | Connection | Подключение |
| `account.tab.membership` | Membership | Членство |
| `account.tab.gifts` | Gifts & referrals | Подарки и приглашения |
| `account.tab.security` | Security | Безопасность |
| `account.refreshing` | Refreshing… | Обновление… |
| `account.regenSuccessTitle` | New subscription URL generated | Создана новая ссылка подписки |
| `account.regenSuccessBody` | Re-import it on each of your devices. The old URL has stopped working; connections already set up keep working for 24 more hours. | Импортируйте её заново на каждом устройстве. Старая ссылка больше не работает; уже настроенные подключения продолжат работать ещё 24 часа. |
| `account.regenFailedTitle` | Could not create a new key | Не удалось создать новый ключ |
| `account.switchSuccessTitle` | Switched to {tier} | Вы перешли на {tier} |
| `account.switchSuccessBody` | Check your account for the connection details for your new server type. | ⚠️ **MISSING** |
| `account.switchFailedTitle` | Could not switch server type | Не удалось сменить тип сервера |
| `account.refreshWelcome` | Welcome to {tier} | Добро пожаловать в {tier} |
| `account.refreshNoneTitle` | No active membership found yet | Активное членство пока не найдено |
| `account.refreshNoneBody` | If you just paid, give it a moment and try again. | Если вы только что оплатили, подождите немного и повторите. |
| `account.refreshFailedTitle` | Could not refresh membership | Не удалось обновить членство |
| `account.graceTitle` | Your account is in a grace period | Аккаунт в льготном периоде |
| `account.graceBody` | Your membership has lapsed, so this account will be limited soon. Renew - donate or redeem a membership code below - to keep your plan. | Членство закончилось, и скоро аккаунт будет ограничен. Продлите его - пожертвуйте или активируйте код членства ниже - чтобы сохранить тариф. |
| `account.graceRenewBody` | Your membership has lapsed, so this account will be limited soon. Renew to keep your plan. | ⚠️ **MISSING** |
| `account.disabledTitle` | Your account is currently disabled | Аккаунт сейчас отключён |
| `account.disabledBody` | New keys and changes are paused on this account. Redeem a membership code below to reactivate it, or contact support and share your Support ID. | Новые ключи и изменения для этого аккаунта приостановлены. Активируйте код членства ниже, чтобы вернуть доступ, или напишите в поддержку, указав свой ID для поддержки. |
| `account.rotateHint` | Replace your 32-digit account number if it may have leaked - or, if you never saved it, rotate now to get a fresh one you can save. The old one stops working immediately. | Замените свой 32-значный номер счета, если произошла утечка данных. Старый номер перестанет работать немедленно. |
| `account.section.membership.title` | Membership | Членство |
| `account.section.membership.desc` | Your plan - upgrade, extend, or redeem a membership code. | Ваш план — обновление, продление или погашение кода участника. |
| `account.section.gifts.title` | Gifts & referrals | Подарки и приглашения |
| `account.section.gifts.desc` | Buy codes to share, and invite people you trust. | Купите коды в подарок и пригласите тех, кому доверяете. |
| `account.section.codes.title` | Codes & gifts | Коды и подарки |
| `account.section.codes.desc` | Redeem a membership code, or buy codes to share with others. | Активируйте промокод или купите коды, чтобы поделиться ими с другими. |
| `account.section.security.title` | Account & security | Учетная запись и безопасность |
| `account.section.security.desc` | Your support ID and account-number controls. | Ваш идентификатор службы поддержки и номер счета находятся под контролем. |
| `account.deviceRevoke` | Revoke | Отменить |
| `account.deviceRevokedTitle` | Device revoked | Устройство аннулировано |
| `account.deviceRevokedBody` | The slot is free. That device loses access until it re-imports your subscription. | Слот бесплатный. Это устройство потеряет доступ, пока не повторно не импортирует вашу подписку. |
| `account.deviceRevokeFailedTitle` | Couldn't revoke the device | Не удалось отозвать устройство. |
| `account.deleteAccount.title` | Delete account | Удаление аккаунта |
| `account.deleteAccount.hint` | Delete this account and everything tied to it: your keys, mirror links and history. This cannot be undone. | Удалить этот аккаунт и всё, что с ним связано: ключи, зеркальные ссылки и историю. Это нельзя отменить. |
| `account.deleteAccount.button` | Delete account | Удалить аккаунт |
| `account.deleteAccount.dialogTitle` | Delete your account? | Удалить аккаунт? |
| `account.deleteAccount.dialogBody` | Your keys stop working and are removed from our servers, with their mirror links. Your account number stops working. We cannot bring any of it back. | Ваши ключи перестанут работать и будут удалены с наших серверов вместе с зеркальными ссылками. Номер аккаунта перестанет работать. Мы не сможем ничего восстановить. |
| `account.deleteAccount.paidWarning` | Your paid membership runs until {date}. Deleting the account ends it now. | Ваше платное членство действует до {date}. При удалении аккаунта оно сразу закончится. |
| `account.deleteAccount.signInAgain` | We may ask you to sign in again first, to make sure it is you. | Возможно, сначала нужно будет снова войти, чтобы убедиться, что это вы. |
| `account.deleteAccount.typeLabel` | Type {word} to confirm | Введите {word} для подтверждения |
| `account.deleteAccount.word` | delete | удалить |
| `account.deleteAccount.confirm` | Delete my account | Удалить мой аккаунт |
| `account.deleteAccount.deleting` | Deleting… | Удаление… |
| `account.deleteAccount.failedTitle` | Could not delete the account | Не удалось удалить аккаунт |
| `account.deleteAccount.doneTitle` | Your account is deleted | Ваш аккаунт удалён |
| `account.deleteAccount.doneBody` | Your keys will stop working shortly. This device is signed out. | Ваши ключи скоро перестанут работать. На этом устройстве выполнен выход. |

## `hero` — The subscription panel: the key/URL block, traffic + expiry stats, QR, status callouts. *(10 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `hero.titleDefault` | Your key | Ваша подписка |
| `hero.urlLabelSubscription` | Your link | Ссылка подписки |
| `hero.urlLabelMirror` | Your mirror link | ⚠️ **MISSING** |
| `hero.urlLabelAccessKey` | Access key | Ключ доступа |
| `hero.tierLine` | Plan {tier} | Тариф {tier} |
| `hero.viaLine` | via {backend} | через {backend} |
| `hero.copyUrl` | Copy link | Копировать ссылку |
| `hero.copiedShort` | Copied | Скопировано |
| `hero.qrShow` | QR | QR |
| `hero.qrHide` | Hide | Скрыть |
| `hero.scanPhone` | Scan with your phone | Отсканируйте телефоном |
| `hero.scanOther` | Scan with another device | Отсканируйте другим устройством |
| `hero.importTitle` | Add to your app | Добавить в приложение |
| `hero.importPlain` | Plain link | Обычная ссылка |
| `hero.importOpenHint` | Tap to import on this device, or scan the code from your phone. | Нажмите, чтобы импортировать на этом устройстве, или отсканируйте код телефоном. |
| `hero.scanFallback` | Scan the fallback on another device | Отсканируйте резервную ссылку другим устройством |
| `hero.fallbackLabel` | Fallback link | Резервная ссылка |
| `hero.fallbackHint` | Use this if the main link gets blocked | Используйте её, если основную ссылку заблокируют |
| `hero.fallbackQrAria` | Show fallback link QR code | Показать QR-код резервной ссылки |
| `hero.downloaded` | Downloaded {filename} | Скачан файл {filename} |
| `hero.traffic` | Traffic | Трафик |
| `hero.unlimited` | Unlimited | Безлимит |
| `hero.configBelowNote` | Your full configuration is below - add the servers by hand. For privacy, the auto-updating subscription link isn't shown by default (your app would fetch it through a CDN). | Ваша полная конфигурация ниже - добавьте серверы вручную. Для приватности автообновляемая ссылка подписки по умолчанию не показывается (приложение получало бы её через CDN). |
| `hero.showUrlAnyway` | Show the subscription link anyway | Всё равно показать ссылку подписки |
| `hero.urlDangerBody` | This link works in any app, but the app then downloads your configuration through a third-party CDN in plain text - the CDN operator can see your server details and that you use FreeSocks. That is exactly what this focus avoids. Use it only if your app cannot import the configuration below. | Эта ссылка работает в любом приложении, но тогда приложение скачивает вашу конфигурацию через стороннюю CDN в открытом виде - оператор CDN может видеть данные вашего сервера и то, что вы пользуетесь FreeSocks. Именно этого избегает этот приоритет. Используйте её, только если ваше приложение не может импортировать конфигурацию ниже. |
| `hero.usedSoFar` | {amount} used so far | Использовано {amount} |
| `hero.leftThisPeriod` | {amount} left this period. | Осталось {amount} в этом периоде. |
| `hero.nearlyOut` | Nearly out, only {amount} left this period. | Почти исчерпано - осталось всего {amount} в этом периоде. |
| `hero.expires` | Expires | Истекает |
| `hero.noExpiry` | No expiry | Бессрочно |
| `hero.validityLabel` | Validity | ⚠️ **MISSING** |
| `hero.staysActive` | Active while you use it | ⚠️ **MISSING** |
| `hero.idleNote` | Paused after {days} days of no use - sign in to reactivate. | ⚠️ **MISSING** |
| `hero.expiresToday` | Expires today | Истекает сегодня |
| `hero.daysRemaining [countPlural=one]` | 1 day remaining | Осталось 1 день |
| `hero.daysRemaining [countPlural=other]` | {count} days remaining | Осталось {count} дней |
| `hero.expiredDaysAgo [countPlural=one]` | Expired 1 day ago | Истекла 1 день назад |
| `hero.expiredDaysAgo [countPlural=other]` | Expired {count} days ago | Истекла {count} дней назад |
| `hero.nodeOnline` | Node online | Узел в сети |
| `hero.nodeOffline` | Node offline | Узел не в сети |
| `hero.nodeUnknown` | Node status unknown | Статус узла неизвестен |
| `hero.nodeStatusLink` | Network status | Состояние сети |
| `hero.relayRefreshSuggested` | New connection details are available. Update this subscription in your app to keep connecting. | ⚠️ **MISSING** |
| `hero.manualRefreshApp` | {app} does not update by itself. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | ⚠️ **MISSING** |
| `hero.manualRefreshAppOff` | {app} does not update by itself unless you turn that on in its settings. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | ⚠️ **MISSING** |
| `hero.manualRefreshAppsLink` | See recommended apps | ⚠️ **MISSING** |
| `hero.relayEntry` | Your app lists it as “{name}”. | ⚠️ **MISSING** |
| `hero.relayEntries` | Your app lists “{primary}” and “{backup}”. If one stops working, pick the other. | ⚠️ **MISSING** |
| `hero.nodeOnlineHint` | The server behind your config is up and responding. If you still can't connect, your network or ISP is likely filtering it - try another connection mode or location. | Сервер вашей конфигурации работает и отвечает. Если подключиться всё равно не удаётся, скорее всего, ваша сеть или провайдер его фильтрует - попробуйте другой режим подключения или другую локацию. |
| `hero.nodeOfflineBody` | The server behind your config is currently offline. This is on our side, not your network. Try again in a few minutes, or create a new config (optionally in a different location). | Сервер вашей конфигурации сейчас не в сети. Проблема на нашей стороне, а не в вашей сети. Попробуйте снова через несколько минут или создайте новую конфигурацию (можно в другой локации). |
| `hero.keyLimited` | You've used all your data for this period. It resets automatically, or you can upgrade for more. | Вы использовали весь свой трафик за этот период. Он автоматически обнуляется, или вы можете приобрести более дорогой тарифный план. |
| `hero.keyExpired` | This key has expired. Renew your membership or create a new key to reconnect. | Срок действия этого ключа истек. Продлите свою подписку или создайте новый ключ для повторного подключения. |
| `hero.keyDisabled` | This key is currently disabled. If your membership lapsed, renew it; otherwise contact support with your support ID. | Этот ключ в настоящее время отключен. Если срок действия вашей подписки истек, продлите ее; в противном случае свяжитесь со службой поддержки, указав свой идентификатор службы поддержки. |
| `hero.resetsInDays [countPlural=one]` | Resets in 1 day | Сброс через 1 день |
| `hero.resetsInDays [countPlural=other]` | Resets in {count} days | Сбросы в {count} днях |

## `location` — Miscellaneous strings. *(11 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `location.pickerLabel` | Server location | Локация сервера |
| `location.auto` | Automatic (least busy) | Автоматически (наименее загруженная) |
| `location.offline` | offline | не в сети |
| `location.pickerHint` | Where your config's server is. Automatic picks the least busy location; pick one yourself if it works better on your network. | Где находится сервер вашей конфигурации. Автоматический выбор берёт наименее загруженную локацию; выберите сами, если в вашей сети так работает лучше. |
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

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `usage.show` | Show usage trend | Показать тенденцию использования |
| `usage.title` | Usage (last 30 days) | Использование (за последние 30 дней) |
| `usage.total` | {amount} used in the last 30 days | {amount} использовано за последние 30 дней |
| `usage.unavailable` | Usage isn't available right now. | В настоящий момент эта функция недоступна. |
| `usage.none` | No usage recorded yet. | Пока не зафиксировано ни одного случая использования. |
| `usage.panelTitle` | Usage & validity | ⚠️ **MISSING** |

## `regen` — The regenerate-subscription confirmation dialog. *(4 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `regen.title` | Create a new key? | ⚠️ **MISSING** |
| `regen.body` | For when your subscription URL itself is the problem - it stopped working everywhere, or you think someone else has it. Your current URL (ending …{suffix}) is replaced with a brand-new one, and the old one stops working right away. Connections already set up keep working for 24 hours, then the old key is deleted. | ⚠️ **MISSING** |
| `regen.point1` | Your current key remains usable for the next 24 hours | Текущий ключ продолжит работать ближайшие 24 часа |
| `regen.point2` | You'll need to re-import the new URL in each of your devices | Новую ссылку нужно будет заново импортировать на каждом устройстве |
| `regen.pointDevices [countPlural=one]` | You currently have 1 connected device - it will need the new URL | Сейчас подключено 1 устройство - всем понадобится новая ссылка |
| `regen.pointDevices [countPlural=other]` | You currently have {count} connected devices - they will all need the new URL | Сейчас подключено {count} устройств - всем понадобится новая ссылка |
| `regen.confirm` | Create new key | ⚠️ **MISSING** |
| `regen.working` | Creating… | Пересоздание… |
| `regen.vsSwitch` | Just need a different server? Use "Switch server" instead - your URL stays the same and there is nothing to re-import. | ⚠️ **MISSING** |

## `switch` — The switch-backend confirmation dialog. *(4 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `switch.title` | Switch to {to}? | Перейти на {to}? |
| `switch.body` | Your current {from} subscription is replaced with a new {to} one. | ⚠️ **MISSING** |
| `switch.point1` | A new key is issued on the {to} backend | ⚠️ **MISSING** |
| `switch.point2` | When switching into Privacy Mode, copy the new configuration from your account. Other backend switches keep your subscription link. | ⚠️ **MISSING** |
| `switch.point3` | The old key keeps working for 24 hours while your apps refresh | ⚠️ **MISSING** |
| `switch.confirm` | Switch to {to} | Перейти на {to} |
| `switch.working` | Switching… | Переход… |

## `get` — The /get-account sign-up flow: create account (step 1) and create subscription (step 2). *(19 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `get.badge` | Free account | Бесплатный аккаунт |
| `get.title` | Get a FreeSocks account | Получите аккаунт FreeSocks |
| `get.progressAria` | Sign-up progress | Прогресс регистрации |
| `get.progress.step1` | Create account | Создание аккаунта |
| `get.progress.step2` | Save your number | Сохраните номер |
| `get.progress.step3` | Get connected | Подключитесь |
| `get.step1Title` | Create your account | Создайте аккаунт |
| `get.chooseBackend` | Choose a connection type | Выберите тип сервера |
| `get.backendAria` | Connection type | Тип сервера |
| `get.backendMultiProtocol` | VLESS (Xray) | VLESS (Xray) |
| `get.backendShadowsocks` | Shadowsocks via Outline | Shadowsocks через Outline |
| `get.createAccount` | Create my account | Создать аккаунт |
| `get.freeAccountNote` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. Limited to {devices}. No email or password. | ⚠️ **MISSING** |
| `get.freeAccountNoteNoDevices` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. No email or password. | ⚠️ **MISSING** |
| `get.step3Title` | Get your key | Получите свой ключ |
| `get.step3Intro` | Your key is what connects your app to the VPN. Create it, then add it to your app. | Ключ - это то, что связывает ваше приложение с VPN. Создайте его и добавьте в приложение. |
| `get.manageHintPrefix` | Manage your key anytime from | Управляйте этой подпиской в любое время из |
| `get.manageLinkLabel` | your account | вашего аккаунта |
| `get.subErrorSafePrefix` | Your account is safe. You can create your key later from | Ваш аккаунт в безопасности. Подписку можно создать позже из |
| `get.subErrorSafeSuffix` | once a server is available. | когда сервер станет доступен. |
| `get.createSubToastTitle` | Your key is ready | Подписка создана |
| `get.createSubToastBody` | Copy the link into your VPN app, or scan the QR code. | Скопируйте ссылку в VPN-клиент или отсканируйте QR-код. |
| `get.createAccountFailedTitle` | Could not create account | Не удалось создать аккаунт |
| `get.createSubFailedTitle` | Could not create your key | Не удалось создать подписку |
| `get.haveAccountPrefix` | Already have an account? | Уже есть аккаунт? |
| `get.lostNumberHint` | Lost your account number before saving it? You can switch to a new one - | Потеряли номер аккаунта, не успев сохранить? Можно получить новый - |
| `get.lostNumberLinkLabel` | change it from your account page | смените его на странице аккаунта |
| `get.redeemTitle` | Got a gift code? | У вас есть подарочный код? |
| `get.redeemBody` | Redeem it now to upgrade your new account instantly. | Активируйте сейчас, чтобы мгновенно обновить свою учетную запись. |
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

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `tiers.title` | Tiers | Тарифы |
| `tiers.subtitle` | What each tier includes. | Что входит в каждый тариф. |
| `tiers.yourTier` | Your plan | Ваш тариф |
| `tiers.gbPerMonth` | {gb} GB / month | {gb} ГБ / месяц |
| `tiers.upgradeCta` | Upgrade | Оформить |
| `tiers.recommended` | Recommended | ⚠️ **MISSING** |
| `tiers.feature.fasterSpeeds` | Faster speeds | ⚠️ **MISSING** |
| `tiers.feature.alternateLocations` | Alternate locations | ⚠️ **MISSING** |
| `tiers.feature.mirrors` | Mirror links if the main one is blocked | ⚠️ **MISSING** |
| `tiers.feature.supportsFree` | Helps keep free accounts running | ⚠️ **MISSING** |

## `impact` — The donation-impact panel: bandwidth donated, free users helped, charts. *(6 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `impact.title` | Donations support Unredacted | Пожертвования поддерживают Unredacted |
| `impact.body` | Unredacted is a US 501(c)(3) nonprofit. FreeSocks is one of the projects it runs. Donations fund the work. See what that work is on the Unredacted site. | Unredacted - американская некоммерческая организация 501(c)(3). FreeSocks - один из её проектов. Работа финансируется пожертвованиями. Подробности - на сайте Unredacted. |
| `impact.collectiveTitle` | Donation impact | Вклад пожертвований |
| `impact.collectiveBody` | Donations made through FreeSocks raise every free user's bandwidth for at least {days} days from the day they're given. This is what the community's donations are doing right now. | Пожертвования, сделанные через FreeSocks, увеличивают месячный трафик каждого бесплатного пользователя в том месяце, в котором они сделаны. Вот что дают пожертвования сообщества прямо сейчас. |
| `impact.bonusThisMonth` | GB on every free account now | ГБ добавлено в этом месяце |
| `impact.bonusThisMonthDetail` | on top of every free account's monthly allowance | сверх месячной нормы каждого бесплатного аккаунта |
| `impact.usersHelped` | free accounts reached | охвачено бесплатных аккаунтов |
| `impact.usersHelpedDetail` | active free users whose allowance the bonus raises | активные бесплатные пользователи, чью норму увеличивает бонус |
| `impact.dailyTitle` | Bandwidth added this month | ⚠️ **MISSING** |
| `impact.dailyChartAria` | Bandwidth added to every free user by donations, day by day this month | ⚠️ **MISSING** |
| `impact.yourContribution` | Your contribution | Ваш вклад |
| `impact.yourGiven` | You've given {amount} | Вы пожертвовали {amount} |
| `impact.yourGb` | That's about {gb} GB of extra bandwidth for free users | Это примерно {gb} ГБ дополнительного трафика для бесплатных пользователей |
| `impact.yourCount [countPlural=one]` | across 1 donation | за 1 пожертвование |
| `impact.yourCount [countPlural=other]` | across {count} donations | за {count} пожертвований |
| `impact.empty` | No donations yet this month - the first one starts the counter. | В этом месяце пожертвований пока нет - первое запустит счётчик. |
| `impact.externalNote` | This counter tracks donations made through FreeSocks - they're the ones that raise free users' bandwidth. | ⚠️ **MISSING** |
| `impact.aboutUnredacted` | About Unredacted | Об Unredacted |
| `impact.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount to help keep it running - a donation also raises the bandwidth every free user gets. | ⚠️ **MISSING** |
| `impact.giftsTitle` | Recent donations | ⚠️ **MISSING** |
| `impact.giftActiveUntil` | Boosting free users until {date} | ⚠️ **MISSING** |

## `donate` — The donation card + amount picker (donations add bandwidth for all free users). *(14 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `donate.addTitle` | Add a donation | Добавить пожертвование |
| `donate.addSubtitle` | Chip in to help keep FreeSocks free for everyone. | Внесите вклад, чтобы FreeSocks оставался бесплатным для всех. |
| `donate.standaloneTitle` | Donate to FreeSocks | Поддержать FreeSocks |
| `donate.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount - your gift raises every free user's bandwidth for the next {days} days. | ⚠️ **MISSING** |
| `donate.amountLabel` | Amount | Сумма |
| `donate.none` | No thanks | Нет, спасибо |
| `donate.custom` | Custom | Своя сумма |
| `donate.customPlaceholder` | Other amount | Другая сумма |
| `donate.impact` | Adds about {gb} GB to every free user | Добавит примерно {gb} ГБ каждому бесплатному пользователю в этом месяце |
| `donate.bonusActive` | Donations have added {gb} GB to every free user’s allowance right now. | Пожертвования этого месяца добавили {gb} ГБ к месячной норме каждого бесплатного пользователя. |
| `donate.minNote` | Minimum {amount} | Минимум {amount} |
| `donate.give` | Donate {amount} | Пожертвовать {amount} |
| `donate.giving` | Starting… | Начинаем… |
| `donate.startFailed` | Couldn't start the donation | Не удалось начать пожертвование |
| `donate.badge` | Donor | Донор |
| `donate.badgeTooltip` | Thank you for supporting FreeSocks | Спасибо за поддержку FreeSocks |
| `donate.thanksTitle` | You're a FreeSocks donor | Вы - донор FreeSocks |
| `donate.thanksBody` | Thank you - your support helps keep FreeSocks free for everyone. | Спасибо - ваша поддержка помогает FreeSocks оставаться бесплатным для всех. |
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

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `referral.fieldLabel` | Referral code (optional) | Реферальный код (необязательно) |
| `referral.fieldHint` | Have a code from a friend? You each get bonus membership days when you upgrade. | Есть код от друга? Каждый из вас получит бонусные дни членства, когда вы оформите его. |
| `referral.fieldPlaceholder` | FSR-XXXX-XXXX | FSR-XXXX-XXXX |
| `referral.applied` | Referral applied — bonus days are yours when you upgrade. | Реферальный код применён - бонусные дни будут вашими при оформлении членства. |
| `referral.cardTitle` | Referrals | Приглашения |
| `referral.cardBody` | Share your link. When someone signs up with it and becomes a member, you each get bonus days — theirs right away, yours after {vestingDays} days. | Поделитесь своей ссылкой. Когда кто-то зарегистрируется по ней и станет членом, вы оба получите бонусные дни - он сразу, а вы через {vestingDays} дней. |
| `referral.copyLink` | Copy invite link | Копировать ссылку-приглашение |
| `referral.codeLabel` | Your code | Ваш код |
| `referral.statsInvited` | Signed up | Зарегистрировались |
| `referral.statsConverted` | Became members | Стали членами |
| `referral.statsPending` | Not yet members | Пока не члены |
| `referral.statsDays` | Bonus days earned | Заработано бонусных дней |

## `qr` — QR-code helper labels.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `qr.ariaLabel` | QR code for the subscription URL | QR-код ссылки подписки |
| `qr.failed` | Couldn't generate the QR code. | Не удалось сгенерировать QR-код. |

## `app` — App-level chrome (skip link, page titles).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `app.skipToContent` | Skip to content | Перейти к содержимому |
| `app.notFound` | Not found | Страница не найдена |
| `app.goHome` | Go home | На главную |
| `app.adminLoadFailedTitle` | Couldn't load the admin console | Не удалось загрузить консоль администратора. |
| `app.adminLoadFailedBody` | The network request for this section failed. Reload to retry. | Сетевой запрос к этому разделу не удался. Перезагрузите страницу, чтобы повторить попытку. |

## `footer` — The site footer (nonprofit line, terms/privacy links). *(1 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `footer.operatedPrefix` | Operated by | Управляется |
| `footer.operatedSuffix` | , a US 501(c)(3) nonprofit |  - американской некоммерческой организацией 501(c)(3) |
| `footer.viewSource` | View source | Исходный код |
| `footer.terms` | Terms of Service | Условия использования |
| `footer.privacy` | Privacy Policy | Политика конфиденциальности |
| `footer.transparency` | Transparency Report | Отчёт о прозрачности |
| `footer.socialX` | FreeSocks on X | FreeSocks в X |
| `footer.socialMastodon` | FreeSocks on Mastodon | FreeSocks в Mastodon |
| `footer.socialBluesky` | FreeSocks on Bluesky | FreeSocks в Bluesky |
| `footer.support` | Support | Поддержка |
| `footer.telegramShop` | Gift codes on Telegram | ⚠️ **MISSING** |

## `renew` — Expiring/expired membership callouts and renewal prompts. *(4 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `renew.expiringTitle` | Your membership is expiring soon | Ваше членство скоро истекает |
| `renew.expiredTitle` | Your membership has expired | Ваше членство истекло |
| `renew.body` | FreeSocks is community-funded - donations keep it running. To renew your membership, donate or contact us for a membership code. | FreeSocks существует на пожертвования. Чтобы продлить членство, сделайте пожертвование или свяжитесь с нами для получения кода членства. |
| `renew.renewBody` | Renew now to keep your membership. | ⚠️ **MISSING** |
| `renew.renewBodyDonation` | Renew now to keep your membership. When you renew, you can also add an optional donation to help free users. | ⚠️ **MISSING** |
| `renew.expiredRenewBody` | Renew to get your membership back. | ⚠️ **MISSING** |
| `renew.expiredRenewBodyDonation` | Renew to get your membership back. When you renew, you can also add an optional donation to help free users. | ⚠️ **MISSING** |
| `renew.donate` | Donate | Пожертвовать |
| `renew.contact` | Contact us | Связаться с нами |
| `renew.lapsedBody` | You're on the free tier now. Renew below to restore your membership. | Сейчас вы на бесплатном тарифе. Продлите ниже, чтобы восстановить членство. |
| `renew.renewCta` | Renew membership | Продлить членство |

## `upgrade` — The paid-membership purchase panel (payment method, duration, totals). *(5 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `upgrade.title` | Upgrade to a FreeSocks membership | Оформить членство FreeSocks |
| `upgrade.extendTitle` | Extend your membership | Продлить членство |
| `upgrade.extendStacks` | Time you add stacks on top of your current end date. | ⚠️ **MISSING** |
| `upgrade.subtitle` | Unlimited bandwidth and devices. Choose a length and how to pay. | Безлимитный трафик и устройства. Выберите срок и способ оплаты. |
| `upgrade.subtitleNoDevices` | Unlimited bandwidth. Choose a length and how to pay. | Безлимитный трафик. Выберите срок и способ оплаты. |
| `upgrade.compareBandwidth` | Bandwidth per month | Трафик в месяц |
| `upgrade.compareDevices` | Devices | Устройства |
| `upgrade.durationLabel` | Membership length | Срок членства |
| `upgrade.cryptoMinNote` | Crypto payments start at {months} months - shorter terms fall below the network minimum. Pick another method for shorter terms. | Оплата криптовалютой - от {months} мес.; более короткие сроки ниже сетевого минимума. Для коротких сроков выберите другой способ. |
| `upgrade.months [countPlural=one]` | 1 month | 1 мес. |
| `upgrade.months [countPlural=other]` | {count} months | {count} мес. |
| `upgrade.perMonth` | {price}/mo | {price}/мес |
| `upgrade.fromPerMonth` | From {price}/month | От {price}/мес |
| `upgrade.benefitsShort` | Unlimited bandwidth and devices | Безлимитный трафик и устройства |
| `upgrade.benefitsShortNoDevices` | Unlimited bandwidth | Безлимитный трафик |
| `upgrade.save` | save {pct}% | скидка {pct}% |
| `upgrade.methodLabel` | Payment method | Способ оплаты |
| `upgrade.payNowpayments` | Cryptocurrency | Криптовалюта |
| `upgrade.payNowpaymentsHint` | Bitcoin, Monero, Zcash & more | Bitcoin, Monero и другие |
| `upgrade.payNowpaymentsBadge` | Private | Частный |
| `upgrade.cryptoPrivacyNote` | No account, email, or card needed - pay privately. Monero and Zcash offer the most privacy. | Не требуется регистрация, электронная почта или банковская карта - оплата производится конфиденциально. Monero и Zcash обеспечивают максимальную конфиденциальность. |
| `upgrade.exchangeFeeNote` | Paying from an exchange? Many take their withdrawal fee out of the amount they send. Add the fee so the full amount shown arrives. | ⚠️ **MISSING** |
| `upgrade.payBtcpay` | Bitcoin | Bitcoin |
| `upgrade.payBtcpayHint` | On-chain or Lightning | Ончейн или Lightning |
| `upgrade.payBtcpayBadge` | No intermediary | Без посредников |
| `upgrade.payStripe` | Card | Карта |
| `upgrade.payStripeHint` | Credit or debit card | Кредитная или дебетовая карта |
| `upgrade.payPaypal` | PayPal | PayPal |
| `upgrade.payPaypalHint` | PayPal balance or card | Баланс PayPal или карта |
| `upgrade.total` | Total {price} | Итого {price} |
| `upgrade.continue` | Continue to payment | Перейти к оплате |
| `upgrade.starting` | Starting checkout… | Начинаем оплату… |
| `upgrade.startFailed` | Could not start checkout | Не удалось начать оплату |
| `upgrade.noStoreNote` | We never see your card or wallet, and store no payment details. | Мы никогда не храним вашу почту или платёжные данные. |
| `upgrade.confirmingTitle` | Confirming your payment… | Подтверждаем оплату… |
| `upgrade.confirmingBody` | Crypto can take a few minutes to confirm. You can leave this page - your membership activates automatically. | Подтверждение криптовалюты может занять несколько минут. Можете покинуть страницу - членство активируется автоматически. |
| `upgrade.paidTitle` | Membership active | Членство активно |
| `upgrade.paidBody` | Thank you! Your membership is now active. | Спасибо! Ваше членство теперь активно. |
| `upgrade.failedTitle` | Payment not completed | Оплата не завершена |
| `upgrade.failedBody` | Your payment did not go through, or the checkout expired. You can try again. | Платёж не прошёл или срок оплаты истёк. Вы можете попробовать снова. |
| `upgrade.underpaidTitle` | Your payment arrived short | ⚠️ **MISSING** |
| `upgrade.underpaidBody` | We received less than the price, often because an exchange took its withdrawal fee out of the amount it sent. Your money is not lost: contact support and share your Support ID, and we will sort it out. | ⚠️ **MISSING** |
| `upgrade.cardReachHint` | If the payment page doesn't load, connect with your free FreeSocks key first, then try again. | ⚠️ **MISSING** |

## `gift` — Gift membership codes: buying, revealing (show-once), and redeeming.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `gift.title` | Buy codes to share | Купите коды, чтобы поделиться ими. |
| `gift.subtitle` | Purchase membership codes to give to friends or family. Each works on any account and never touches yours. | Приобретите промокоды, чтобы подарить их друзьям или родственникам. Каждый из них работает на любом аккаунте и не затрагивает ваш. |
| `gift.quantityLabel` | How many | Сколько |
| `gift.buy` | Buy codes | Купить коды |
| `gift.starting` | Starting checkout… | Начало оформления заказа… |
| `gift.startFailed` | Could not start checkout | Не удалось начать оформление заказа. |
| `gift.boughtTitle` | Codes you've bought | Приобретенные вами коды |
| `gift.boughtEmpty` | You haven't bought any codes yet. | Вы ещё не приобрели ни одного кода. |
| `gift.statusAvailable` | Available | Доступный |
| `gift.statusRedeemed` | Redeemed | Искупленный |
| `gift.statusRevoked` | Revoked | Отменено |
| `gift.redeemedOn` | Redeemed {date} | Искуплено {date} |
| `gift.copyAll` | Copy all | Скопировать все |
| `gift.reveal.title` | Save these codes now | Сохраните эти коды прямо сейчас. |
| `gift.reveal.body` | Copy and share each code. For security we show them only once - afterwards you will see only a prefix. | Скопируйте и поделитесь каждым кодом. В целях безопасности мы показываем их только один раз - после этого вы будете видеть только префикс. |
| `gift.reveal.ack` | I have saved these codes | Я сохранил эти коды. |
| `gift.reveal.saved` | I've saved them | Я их сохранил. |
| `gift.reveal.leaveWarning` | Your codes are still on screen. If you leave now without saving them, you will not be able to see them again. | Ваши коды по-прежнему отображаются на экране. Если вы сейчас уйдете, не сохранив их, вы больше не сможете их увидеть. |

## `error` — API error messages shown to members. *(9 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `error.offline` | You appear to be offline. Check your connection and try again. | Похоже, вы офлайн. Проверьте подключение и повторите попытку. |
| `error.rateLimited` | Too many attempts. Please wait a minute and try again. | Слишком много попыток. Подождите минуту и повторите. |
| `error.backendUnavailable` | No VPN server is available right now. Your account is safe - try creating your key again in a few minutes. | Сейчас нет доступного прокси-сервера. Ваш аккаунт в безопасности - попробуйте создать ключ через несколько минут. |
| `error.configUnavailable` | Your configuration cannot be shown right now. Your app keeps the one it has; try again in a few minutes. | ⚠️ **MISSING** |
| `error.generic` | Something went wrong. Please try again. | Что-то пошло не так. Повторите попытку. |
| `error.captchaFailed` | The human check failed. Please complete it and try again. | Проверка не пройдена. Завершите её и повторите попытку. |
| `error.captchaUnconfigured` | The service is temporarily unavailable. Please try again in a few minutes. | Сервис временно недоступен. Пожалуйста, повторите попытку через несколько минут. |
| `error.renderTitle` | Something went wrong | Что-то пошло не так. |
| `error.renderBody` | The page failed to render. This is a bug in the app, and refreshing usually fixes it. If it keeps happening, please report it. | Страница не отобразилась. Это ошибка в приложении, и обычно её устраняют обновление страницы. Если это повторяется, пожалуйста, сообщите об этом. |
| `error.reloadPage` | Reload page | Перезагрузить страницу |
| `error.tryAgain` | Try again | Попробуйте еще раз |
| `error.sessionExpired` | Your session has ended. Please sign in again. | Ваша сессия завершилась. Пожалуйста, войдите снова. |
| `error.invalidAccountId` | That account number wasn't recognized. Check it and try again. | Номер счета не распознан. Проверьте его и попробуйте снова. |
| `error.codeInvalid` | That code can't be redeemed. Check it for typos and try again. | Этот код нельзя активировать. Проверьте его на наличие опечаток и попробуйте снова. |
| `error.changeInProgress` | Another change is already in progress - try again in a moment. | Уже идёт очередное изменение - попробуйте ещё раз через мгновение. |
| `error.backendDisabled` | That option is currently unavailable. | В настоящее время эта опция недоступна. |
| `error.noPeerTier` | Switching isn't available for your plan yet. | Смена тарифного плана пока недоступна. |
| `error.deviceNotFound` | That device is no longer on your account. | Это устройство больше не привязано к вашему аккаунту. |
| `error.deviceUnsupported` | Your current server type doesn't support removing individual devices. | Ваш текущий тип сервера не поддерживает удаление отдельных устройств. |
| `error.billing` | The payment service couldn't process this. Please try again later. | Платежная система не смогла обработать этот платеж. Пожалуйста, попробуйте позже. |
| `error.serverError` | The server had a problem handling this. Please try again in a few minutes. | Сервер столкнулся с проблемой при обработке этого запроса. Пожалуйста, попробуйте еще раз через несколько минут. |
| `error.modeUnavailable` | Your current connection mode is no longer available. Switch to another mode first, then try again. | Ваш текущий режим подключения больше недоступен. Сначала переключитесь на другой режим, затем повторите. |
| `error.noOtherServer` | There is no other server in this location right now. Please try again later. | ⚠️ **MISSING** |
| `error.switchServerUnsupported` | Switching servers is not available for this key. | ⚠️ **MISSING** |
| `error.coinMinimum` | This amount is below that coin's minimum. Pick another coin or a longer term. | ⚠️ **MISSING** |
| `error.coinUnavailable` | That coin isn't available right now. Pick another one. | ⚠️ **MISSING** |
| `error.locationMembersOnly` | That location is for members. Upgrade your membership to use it. | ⚠️ **MISSING** |
| `error.locationSwitchMembership` | Changing your location is part of membership. | ⚠️ **MISSING** |
| `error.locationUnavailable` | That location cannot take your key right now. Please try again later. | ⚠️ **MISSING** |
| `error.locationSame` | Your key is already in that location. | ⚠️ **MISSING** |
| `error.accountDeletePaid` | This account has a paid membership. Reload the page and try again. | У этого аккаунта есть платное членство. Обновите страницу и попробуйте снова. |

## `setup` — The "set up your app" section: recommended VPN clients per platform, install steps. *(36 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `setup.title` | Set up your VPN app | Настройте прокси-приложение |
| `setup.mirrorNotReady` | Imports your main link for now: your mirror link for this app is still being set up. Check back in a few minutes. | ⚠️ **MISSING** |
| `setup.xhttpOnly` | Only apps that work with XHTTP are shown. To use a different app, pick another connection mode. | ⚠️ **MISSING** |
| `setup.hysteriaOnly` | Only apps we have checked with Hysteria are shown. To use a different app, pick another connection mode. | ⚠️ **MISSING** |
| `setup.hysteriaNoApps` | No app we have checked with Hysteria runs on this platform yet. To connect this device, pick another connection mode. | ⚠️ **MISSING** |
| `setup.noApps` | No recommended apps for this platform yet - use any compatible client and add your subscription manually. | Для этой платформы пока нет рекомендуемых приложений - используйте любой совместимый клиент и добавьте подписку вручную. |
| `setup.openSource` | Open source | Открытый код |
| `setup.ipv6Works` | IPv6 ready | ⚠️ **MISSING** |
| `setup.ipv4Only` | IPv4 only | ⚠️ **MISSING** |
| `setup.proprietary` | Proprietary | Проприетарное |
| `setup.easeEasy` | Easy to use | Простое в использовании |
| `setup.easeAdvanced` | Advanced | Для продвинутых |
| `setup.viewSource` | Source | Исходный код |
| `setup.android` | Android | Android |
| `setup.ios` | iPhone / iPad | iPhone / iPad |
| `setup.windows` | Windows | Windows |
| `setup.desktop` | macOS / Linux | macOS / Linux |
| `setup.step.import` | Open it, add a subscription / profile, and paste your link | Откройте его, добавьте подписку/профиль и вставьте свою ссылку |
| `setup.step.importConfig` | Open it, choose to add servers manually, and enter the configuration shown below | Откройте программу, выберите добавление серверов вручную и введите приведенную ниже конфигурацию. |
| `setup.noDeviceLimit` | no device limit | без ограничений по устройствам |
| `setup.hwidNote` | On a device-limited plan, turn on "device identification" (HWID) in the app's settings so your device is recognized. | При использовании тарифного плана с ограниченным количеством устройств включите функцию "идентификации устройства" (HWID) в настройках приложения, чтобы ваше устройство было распознано. |
| `setup.linkKind.play` | Google Play | Google Play |
| `setup.linkKind.appStore` | App Store | App Store |
| `setup.clientDesc.hiddify` | The easiest all-round choice: one-tap import, a clean interface, and builds for every platform. | Самый простой универсальный выбор: импорт в одно нажатие, чистый интерфейс и сборки для всех платформ. |
| `setup.clientDesc.karing` | Feature-rich and honors your plan's device limit. Slightly busier than Hiddify, but works well everywhere. | Богат функциями и соблюдает лимит устройств вашего плана. Чуть перегружен по сравнению с Hiddify, но хорошо работает везде. |
| `setup.clientDesc.anywhere` | A polished, easy client for Apple devices only: iPhone, iPad, Apple TV, and Mac. No Android, Windows, or Linux version. | Отточенный и простой клиент только для устройств Apple: iPhone, iPad, Apple TV и Mac. Версий для Android, Windows и Linux нет. |
| `setup.clientDesc.singBox` | The reference app for the sing-box core. Powerful but minimal, so it's best if you are comfortable with technical settings. | Эталонное приложение на ядре sing-box. Мощное, но минималистичное - лучше подойдёт, если вы уверенно разбираетесь в технических настройках. |
| `setup.clientDesc.v2rayng` | A long-standing, lightweight Android client with one-tap import. More utilitarian than Hiddify, but dependable. | Давно существующий лёгкий клиент для Android с импортом в одно нажатие. Более утилитарный, чем Hiddify, но надёжный. |
| `setup.clientDesc.v2rayn` | A powerful desktop app for advanced users. Import is manual, and links using encryption "none" can need a manual tweak. Prefer Hiddify if that sounds fiddly. | Мощное настольное приложение для продвинутых пользователей. Импорт ручной, а ссылки с шифрованием "none" могут потребовать ручной правки. Если это звучит сложно, выберите Hiddify. |
| `setup.clientDesc.clash` | Clash Verge, a popular desktop app with strong routing rules. Some versions reject VLESS subscription links; if yours won't import, use Hiddify or v2rayN instead. | Clash Verge - популярное настольное приложение с мощными правилами маршрутизации. Некоторые версии не принимают ссылки подписки VLESS; если импорт не срабатывает, используйте Hiddify или v2rayN. |
| `setup.clientDesc.flclash` | A clean, cross-platform Clash-family app. Import by pasting your subscription link (no one-tap import). | Аккуратное кроссплатформенное приложение семейства Clash. Импорт вставкой ссылки подписки (импорта в одно нажатие нет). |
| `setup.clientDesc.clashMetaForAndroid` | The Android app from the team behind the Clash (mihomo) core. Imports with one tap. | ⚠️ **MISSING** |
| `setup.clientDesc.mihomoParty` | A friendly desktop app for the Clash (mihomo) core. Paste your subscription link to import. | Дружелюбное настольное приложение на ядре Clash (mihomo). Вставьте ссылку подписки для импорта. |
| `setup.clientDesc.throne` | An advanced desktop client that honors your plan's device limit, with solid Linux support. Expect manual setup. | Продвинутый настольный клиент, соблюдающий лимит устройств вашего плана, с хорошей поддержкой Linux. Настройка ручная. |
| `setup.clientDesc.shadowrocket` | A paid, closed-source iOS app that is popular and reliable. Worth using if you already own it; the open-source apps above do the same job for free. | Платное приложение для iOS с закрытым кодом, популярное и надёжное. Имеет смысл, если оно у вас уже есть; приложения с открытым кодом выше делают то же самое бесплатно. |
| `setup.clientDesc.outline` | The simplest experience there is: paste your access key and connect. Only works with Outline (Shadowsocks) access keys. | Максимально простой вариант: вставьте ключ доступа и подключитесь. Работает только с ключами доступа Outline (Shadowsocks). |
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

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `mirror.disclosure` | Trouble connecting? | Проблемы с подключением? |
| `mirror.explainer` | If your normal subscription link won't connect where you are, add a mirror link below. It serves the same key from a different host that may not be blocked. | Если обычная ссылка-подписка не подключается в вашем регионе, добавьте зеркальную ссылку ниже. Она отдаёт тот же ключ с другого хоста, который может быть не заблокирован. |
| `mirror.unavailable` | Mirrors aren't available on this deployment right now - there are no mirror links to add. | Зеркала сейчас недоступны на этом развёртывании — зеркальные ссылки добавить нельзя. |
| `mirror.addedLabel` | Your mirror links | Ваши зеркальные ссылки |
| `mirror.addYoursHint` | Add the link for your app as an extra subscription, then try connecting. | ⚠️ **MISSING** |
| `mirror.formatMost` | For most apps | ⚠️ **MISSING** |
| `mirror.formatFor` | For {apps} | ⚠️ **MISSING** |
| `mirror.regionLabel` | Your region | Ваш регион |
| `mirror.regionGlobal` | Global (any region) | Глобально (любой регион) |
| `mirror.regionNotStored` | Used only to pick a nearby mirror - it isn't stored. | Используется только для выбора ближайшего зеркала - не сохраняется. |
| `mirror.getButton` | Get a mirror link | Получить зеркальную ссылку |
| `mirror.tryAnother` | Try another mirror | Попробовать другое зеркало |
| `mirror.working` | Working… | Выполняется… |
| `mirror.capped` | You've added the maximum number of mirrors. | Вы добавили максимальное число зеркал. |
| `mirror.exhausted` | No more mirrors are available for your region right now. | Сейчас для вашего региона больше нет доступных зеркал. |
| `mirror.noSubscription` | Create your key first, then you can add a mirror. | Сначала создайте ключ, затем можно добавить зеркало. |
| `mirror.failed` | Couldn't add a mirror just now. Please try again in a minute. | ⚠️ **MISSING** |
| `mirror.removeAll` | Remove all mirrors | Удалить все зеркала |
| `mirror.errorToast` | Couldn't add a mirror | Не удалось добавить зеркало |
| `mirror.removedToast` | Mirrors removed | Зеркала удалены |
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

| Key | English | Russian (Русский) |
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

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `rawconfig.disclosure` | Show raw configuration | Показать необработанную конфигурацию |
| `rawconfig.title` | Your configuration | Ваша конфигурация |
| `rawconfig.explainer` | Your full VPN configuration, fetched over an encrypted channel so it never crosses a CDN in plain text. Copy it into your app by hand instead of using a subscription link. | Полная конфигурация вашего прокси, полученная по зашифрованному каналу - она никогда не проходит через CDN в открытом виде. Вставьте её в приложение вручную вместо ссылки-подписки. |
| `rawconfig.addHint` | Paste these server entries into your VPN app manually. | Вставьте эти серверные записи в ваше прокси-приложение вручную. |
| `rawconfig.confirmTitle` | Show the raw configuration? | ⚠️ **MISSING** |
| `rawconfig.confirmBody` | These connection details are a snapshot and can change at any time, so a copied configuration may stop working without warning. In Freedom Mode, your subscription link is the best way to connect - it updates automatically when servers change. | ⚠️ **MISSING** |
| `rawconfig.confirmCta` | Show configuration | ⚠️ **MISSING** |

## `advanced` — Miscellaneous strings. *(11 missing)*

| Key | English | Russian (Русский) |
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

| Key | English | Russian (Русский) |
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

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `delivery.privateSwitchBody` | By default, your old links cannot fetch the new configuration. Copy it from your account to each device after switching. | По умолчанию по старым ссылкам нельзя получить новую конфигурацию. После переключения скопируйте её из аккаунта на каждое устройство. |
| `delivery.keepUnsealedUrls` | Keep my existing links and mirrors. Anyone with a link, including a service that saw it, can then fetch my new configuration without signing in. | Сохранить мои ссылки и зеркала. Любой обладатель ссылки, включая сервис, которому она стала известна, сможет получить новую конфигурацию без входа в аккаунт. |
| `delivery.privateSwitchSuccess` | Copy the new configuration from your account to each device. Your previous subscription links cannot fetch it. | Скопируйте новую конфигурацию из аккаунта на каждое устройство. По прежним ссылкам подписки получить её нельзя. |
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
| `delivery.unavailable` | Not available yet | Пока недоступно |
| `delivery.currentUnavailable` | Currently unavailable | ⚠️ **MISSING** |
| `delivery.confirmTitle` | Switch to "{label}"? | Переключиться на " {label} "? |
| `delivery.confirmBody` | This moves your existing key to the {label} servers, keeping the same subscription URL. Your apps keep working and pick up the new servers on their next refresh. | ⚠️ **MISSING** |
| `delivery.confirmPoint1` | Your key moves to the {label} servers - same subscription URL, nothing to re-import | ⚠️ **MISSING** |
| `delivery.confirmPoint2` | Takes effect within a minute - reconnect in your app if it doesn't refresh on its own | Ваш текущий ключ продолжает работать в течение 24 часов, а затем удаляется. |
| `delivery.confirmPoint3` | Using the raw config? Copy the new one after switching | Вам потребуется повторно импортировать новый URL-адрес в каждый используемый вами VPN-клиент. |
| `delivery.confirmPointDevices [countPlural=one]` | Your 1 connected device will reconnect to the new servers | В данный момент у вас подключено 1 устройство; повторно импортируйте данные на него. |
| `delivery.confirmPointDevices [countPlural=other]` | Your {count} connected devices will reconnect to the new servers | В данный момент к вам подключено {count} устройств; повторно импортируйте данные на всех из них. |
| `delivery.confirm` | Switch mode | ⚠️ **MISSING** |
| `delivery.working` | Switching… | Переключение… |
| `delivery.switchSuccessTitle` | Switched to "{label}" | Переключено на " {label} " |
| `delivery.switchSuccessBody` | Same subscription URL - your apps will pick up the new servers on their next refresh. | Повторно импортируйте новый URL-адрес подписки на каждом устройстве. |
| `delivery.switchFailedTitle` | Could not switch mode | ⚠️ **MISSING** |
| `delivery.detailsToggle` | More details | ⚠️ **MISSING** |

## `home` — The public landing page: hero, feature sections, impact section, FAQ intros. *(23 missing)*

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `home.sections.faq` | FAQ | ЧаВо |
| `home.sections.about` | About | О нас |
| `home.impact.cta` | Make a donation | Сделать пожертвование |
| `home.impact.allowanceTitle` | What every free account gets this month | ⚠️ **MISSING** |
| `home.impact.allowanceDonations` | Added by donations | ⚠️ **MISSING** |
| `home.impact.bonusGb` | +{gb} GB | ⚠️ **MISSING** |
| `home.hero.variants.freedom` | A VPN for freedom | ⚠️ **MISSING** |
| `home.hero.variants.dissidents` | A VPN for dissidents | VPN для инакомыслящих |
| `home.hero.variants.privacy` | A VPN for privacy | VPN для приватности |
| `home.hero.variants.world` | A VPN for the world | VPN для всего мира |
| `home.hero.subtitle` | FreeSocks is built to defeat Internet censorship. No email or password is required to sign up, just an account ID. Your subscription URL works in most VPN clients, and memberships come with {limits}. | ⚠️ **MISSING** |
| `home.hero.impactNote` | Donations made through FreeSocks directly power free users: every donation buys real bandwidth for people in censored countries, right away. | Пожертвования через FreeSocks напрямую поддерживают бесплатных пользователей: каждое пожертвование покупает реальный трафик для людей в странах с цензурой уже в том же месяце. |
| `home.hero.impactLink` | See the impact | Посмотреть вклад |
| `home.cta.getMembership` | Get a membership | Оформите членство |
| `home.freeCard.title` | Free tier | Бесплатный уровень |
| `home.privacy.title` | What we store | Что мы храним |
| `home.privacy.subtitle` | FreeSocks is built to know as little about you as possible. | FreeSocks создан для того, чтобы знать о вас как можно меньше. |
| `home.privacy.point1` | We store only a hashed version of your account number - never the number itself. | Мы храним только хешированную версию номера вашего счета - сам номер никогда не сохраняется. |
| `home.privacy.point2` | No email, phone number, or name. We never ask for them. | Никакого адреса электронной почты, номера телефона или имени. Мы никогда их не запрашиваем. |
| `home.privacy.point3` | No logs of the sites you visit or the traffic you send - and we don't store your IP address, on our servers or the VPN nodes. | Никакой информации о посещаемых вами сайтах или об объеме трафика, который вы на них отправляете. |
| `home.privacy.point4` | We store no payment details - you pay on the provider's own page, and the provider never sees your account or VPN subscription. | Мы не храним никакие платежные данные - вы оплачиваете на странице самого провайдера, и провайдер никогда не видит вашу учетную запись или подписку на прокси. |
| `home.how.title` | How it works | Как это работает |
| `home.how.cta` | Try it now | Попробуйте прямо сейчас! |
| `home.how.s1.title` | Create a free account | Создайте бесплатный аккаунт |
| `home.how.s1.body` | Solve a quick human-check. You get a 32-digit account number to save: it is how you sign back in. | Пройдите быструю проверку на человека. Вам будет присвоен 32-значный номер счета для сохранения: именно по нему вы будете входить в систему. |
| `home.how.s2.title` | Create your subscription | Оформите подписку |
| `home.how.s2.body` | Once you are signed in, create a subscription URL, with a QR code for handoff to a phone. | После входа в систему создайте URL-адрес подписки с QR-кодом для передачи на телефон. |
| `home.how.s3.title` | Paste it into a VPN client | Вставьте это в VPN-клиент. |
| `home.how.s3.body` | Add the URL as a subscription in any compatible client. | Добавьте URL-адрес в качестве подписки в любом совместимом клиенте. |
| `home.membership.title` | Membership | Членство |
| `home.membership.lead` | Free covers the basics. | Бесплатная версия охватывает основные моменты. |
| `home.membership.descriptionFallback` | A FreeSocks membership lifts every limit. | Членство в FreeSocks снимает все ограничения. |
| `home.membership.payNote` | Pay privately with Bitcoin, Monero, or Zcash - or use a card or PayPal. | Оплачивайте криптовалютой (Bitcoin, Monero и другие), картой или PayPal. |
| `home.limits.unlimitedBoth` | unlimited bandwidth and devices | неограниченная пропускная способность и устройства |
| `home.limits.unlimitedBandwidth` | unlimited bandwidth | неограниченная пропускная способность |
| `home.limits.unlimitedDevices` | unlimited devices | неограниченное количество устройств |
| `home.limits.bandwidthAndDevices` | {bandwidth} and {devices} | {bandwidth} и {devices} |
| `home.limits.upToDevices [countPlural=one]` | up to 1 device | до 1 устройства |
| `home.limits.upToDevices [countPlural=other]` | up to {count} devices | до {count} устройств |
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

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `hpke.badgeActiveTitle` | Encrypted to this server with HPKE. Click to verify. | Зашифровано на этом сервере с помощью HPKE. Нажмите для проверки. |
| `hpke.badgeWarnTitle` | Couldn't verify the encryption key. Click to verify out-of-band before entering your account number. | Не удалось проверить ключ шифрования. Нажмите, чтобы подтвердить его внеполосным способом, прежде чем вводить номер счета. |
| `hpke.badgeActiveTitleAdmin` | Sensitive member and admin actions are HPKE-encrypted on this deployment. Click for details. | В этой версии системы конфиденциальные действия пользователей и администраторов шифруются с помощью HPKE. Нажмите для получения подробной информации. |
| `hpke.badgeWarnTitleAdmin` | Couldn't verify this deployment's encryption key. Click for details and out-of-band verification. | Не удалось проверить ключ шифрования этого развертывания. Нажмите для получения подробной информации и внеполосной проверки. |
| `hpke.badgeOff` | TLS | ТЛС |
| `hpke.badgeOffTitle` | Standard TLS only. Extra HPKE body encryption isn't enabled on this deployment. | Используется только стандартный TLS. Дополнительное шифрование тела запроса HPKE в данной конфигурации не включено. |
| `hpke.bannerWarn` | Couldn't verify the encryption key | Не удалось проверить ключ шифрования. |
| `hpke.bannerWarnDetail` | Don't enter your account number yet - verify this connection out-of-band first. | Пока не вводите номер своего счета - сначала проверьте это соединение внеполосным способом. |
| `hpke.verify` | Verify | Проверять |
| `hpke.verifyTitle` | Verify this connection | Проверьте это соединение. |
| `hpke.verifyIntro` | FreeSocks seals your account number and VPN key to this server with HPKE, so a compromised CDN can't read them. These fingerprints identify the keys your browser is using - compare them against the values published out-of-band to be sure they haven't been swapped. | FreeSocks защищает номер вашей учетной записи и ключ прокси-сервера с помощью HPKE, поэтому скомпрометированная CDN не сможет их прочитать. Эти «отпечатки» идентифицируют ключи, используемые вашим браузером - сравните их со значениями, опубликованными вне сети, чтобы убедиться, что они не были подменены. |
| `hpke.protectHeading` | What this protects | Что это защищает |
| `hpke.protectScope` | Your account number and key are encrypted to this server with HPKE, so the network and any CDN in front of it can't read them. | Номер вашего счета и ключ зашифрованы на этом сервере с помощью HPKE, поэтому сеть и любая CDN-сеть перед ним не смогут их прочитать. |
| `hpke.protectServerReads` | FreeSocks itself can read them to set up your account, so this protects you from the network in between, not from the server. | FreeSocks сам может считывать их для настройки вашей учетной записи, поэтому это защищает вас от сетевой защиты, а не от защиты сервера. |
| `hpke.protectTunnel` | It's separate from your VPN connection, which is encrypted on its own. | Это отдельная функция, не связанная с вашим VPN-соединением, которое шифруется самостоятельно. |
| `hpke.protectAdmin` | On the admin dashboard, sensitive actions - creating API tokens, invites, and membership codes, and uploading backend, billing, or storage credentials - are HPKE-encrypted to this server too. Routine reads and settings use TLS, your passkey, and proof-of-possession. | На панели администратора конфиденциальные действия - создание токенов API, приглашений и кодов членства, а также загрузка учетных данных для бэкэнда, выставления счетов или хранения данных - также шифруются HPKE на этом сервере. Для обычных операций чтения и настройки используется TLS, ваш пароль и подтверждение владения. |
| `hpke.fingerprintsHeading` | Key fingerprints | Ключевые отпечатки пальцев |
| `hpke.fpHpke` | Server key (HPKE / X-Wing) | Ключ сервера (HPKE / X-Wing) |
| `hpke.fpKid` | Key id | Идентификатор ключа |
| `hpke.fpManifest` | Manifest key (Ed25519) | Ключ манифеста (Ed25519) |
| `hpke.fpManifestPq` | Manifest key (ML-DSA-65, post-quantum) | Ключ манифеста (ML-DSA-65, постквантовый) |
| `hpke.fpSuite` | Cipher suite | Набор шифров |
| `hpke.copy` | Copy | Копия |
| `hpke.copied` | Copied | Скопировано |
| `hpke.attestationHeading` | Live server attestation | Аттестация работающего сервера |
| `hpke.attestationOk` | Verified - the server is attesting a valid key signed by the manifest key your app trusts. | Подтверждено - сервер подтверждает действительность ключа, подписанного ключом манифеста, которому доверяет ваше приложение. |
| `hpke.attestationEpoch` | Current key {kid}, expires {expiry}. | Текущий ключ {kid} , истекает {expiry} . |
| `hpke.attestationFail` | Could not verify the server's current key - a network problem, or a CDN tampering with the key endpoint. Verify out-of-band before continuing. | Не удалось проверить текущий ключ сервера - проблема в сети или CDN вмешивается в работу конечной точки ключа. Перед продолжением проверьте внеполосное соединение. |
| `hpke.attestationUnreachable` | The live key check is temporarily unavailable. Your connection still uses the verified key built into the app. | Функция проверки ключа в реальном времени временно недоступна. Ваше соединение по-прежнему использует проверенный ключ, встроенный в приложение. |
| `hpke.attestationStale` | The server isn't publishing a current rotating key right now, so your connection is using the verified key built into the app. Nothing here suggests tampering. | ⚠️ **MISSING** |
| `hpke.attestationUnconfigured` | Live key checking isn't set up on this build. | В этой сборке проверка работоспособности клавиатуры в реальном времени не настроена. |
| `hpke.compareHeading` | How to verify | Как проверить |
| `hpke.compareBody` | Compare the fingerprints above against the values published through a channel this server doesn't control. They must match. | Сравните приведенные выше отпечатки пальцев со значениями, опубликованными по каналу, который не контролируется этим сервером. Они должны совпадать. |
| `hpke.channelRelease` | Signed release notes | Подписанные примечания к выпуску |
| `hpke.channelSource` | Source code (rebuild to compare) | Исходный код (для сравнения пересоберите) |
| `hpke.channelOnion` | Tor mirror | Зеркало Тора |
| `hpke.dnsHeading` | Verify via DNS | Проверка через DNS |
| `hpke.dnsBody` | Look the pin up yourself in a terminal, through your own DNS resolver - a path that doesn't run through this site or its CDN. The answer should contain the same fingerprints shown above. (If it returns nothing, the operator may not have published the record yet; use the signed release instead.) | Найдите PIN-код самостоятельно в терминале, используя свой собственный DNS-сервер - путь, который не проходит через этот сайт или его CDN. Ответ должен содержать те же отпечатки, что и выше. (Если он ничего не возвращает, возможно, оператор еще не опубликовал запись; используйте вместо этого подписанный релиз.) |
| `hpke.dnsCommand` | Run this in a terminal | Выполните это в терминале. |
| `hpke.dnsExpected` | It should return | Оно должно вернуться |
| `hpke.dnsCaveat` | Independent only if your DNS isn't run by the same company as the CDN; a DNSSEC-validating resolver is best. For full assurance, confirm the same values in the signed release too. | Независимый сервер необходим только в том случае, если ваш DNS-сервер управляется не той же компанией, что и CDN; лучше всего использовать DNSSEC-проверяющий резолвер. Для полной уверенности подтвердите одинаковые значения и в подписанном релизе. |
| `hpke.verifierExtension` | A verifier browser extension that re-checks this build on every visit is planned, but not available yet. | Планируется выпуск расширения для браузера, которое будет повторно проверять эту сборку при каждом посещении, но пока оно недоступно. |
| `hpke.verifierExtensionInstall` | Install the verifier extension - it re-checks this build against the published one on every visit (the strongest protection against a tampered page). | Установите расширение для проверки - оно будет перепроверять эту сборку на соответствие опубликованной при каждом посещении (самая надежная защита от подделки страницы). |
| `hpke.caveat` | This in-page check is a convenience. A tampered page could lie about its own status, so the real proof comes from comparing these values somewhere outside this server, such as the DNS lookup above or a published release. | Эта проверка на странице - удобство. Подделанная страница может искажать свой собственный статус, поэтому реальное доказательство можно получить, сравнив эти значения с данными за пределами этого сервера, например, с результатами DNS-запроса, приведенного выше, или с опубликованным релизом. |
| `hpke.close` | Close | Закрывать |

## `deviceRevoke` — The disconnect-a-device confirmation dialog.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `deviceRevoke.title` | Revoke this device? | Отозвать это устройство? |
| `deviceRevoke.body` | The device ending …{suffix} will be disconnected and its slot freed. It can reconnect later by re-importing your subscription URL. | Устройство, оканчивающееся на … {suffix} будет отключено, и его слот освободится. Позже его можно будет повторно подключить, повторно импортировав URL-адрес вашей подписки. |
| `deviceRevoke.confirm` | Revoke device | Отменить устройство |
| `deviceRevoke.working` | Revoking… | Отмена… |

## `status` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `status.title` | Network status | Состояние сети |
| `status.updated` | Updated {time} | Обновлено {time} |
| `status.overallOk` | All locations are operating normally | Все локации работают нормально |
| `status.overallPartial` | Some locations are having issues | В некоторых локациях есть проблемы |
| `status.overallMajor` | A major outage is in progress | Идёт крупный сбой |
| `status.configFetchDegraded` | Some apps can't update their settings right now. | Некоторые приложения сейчас не могут обновить настройки. |
| `status.configFetchOutage` | Apps can't update their settings right now. Your app keeps the settings it already has. | Приложения сейчас не могут обновить настройки. Ваше приложение сохраняет уже полученные настройки. |
| `status.unreachable` | We can't reach the service right now. | Сейчас мы не можем связаться с сервисом. |
| `status.staleData` | This page may be out of date. | Данные на этой странице могут быть устаревшими. |
| `status.locationsTitle` | Locations | Локации |
| `status.online` | Online | В сети |
| `status.offline` | Offline | Не в сети |
| `status.srOnline` | online | в сети |
| `status.srOffline` | offline | не в сети |
| `status.loadQuiet` | Not busy | Свободно |
| `status.loadBusy` | Busy | Загружено |
| `status.loadCrowded` | Crowded | Переполнено |
| `status.locConfigFetchDegraded` | Some updates fail | Часть обновлений не проходит |
| `status.locConfigFetchOutage` | Updates fail | Обновления не проходят |
| `status.matrixTitle` | Availability in censored regions | Доступность в регионах с цензурой |
| `status.matrixBody` | How well each connection mode works from specific countries, based on reports we receive. "Partial" means some networks or times of day block it. | Насколько хорошо каждый режим подключения работает из конкретных стран, по полученным нами сообщениям. "Частично" означает, что некоторые сети или время суток его блокируют. |
| `status.matrixAvailable` | Available | Доступен |
| `status.matrixPartial` | Partial | Частично |
| `status.matrixBlocked` | Blocked | Заблокирован |
| `status.matrixEmpty` | No country data published yet. | Данные по странам пока не опубликованы. |
| `status.incidentsTitle` | Incidents | Инциденты |
| `status.incidentsNone` | No incidents in the last 30 days. | За последние 30 дней инцидентов не было. |
| `status.incidentsOngoing` | Ongoing | Продолжается |
| `status.incidentsResolved` | Resolved {time} | Решён {time} |
| `status.incidentsStarted` | Started {time} | Начался {time} |
| `status.incidentsGlobal` | All locations | Все локации |
| `status.incidentsPast` | Past incidents | Прошлые инциденты |
| `status.report` | Report a problem | Сообщить о проблеме |

## `switchServer` — Miscellaneous strings. *(20 missing)*

| Key | English | Russian (Русский) |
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

| Key | English | Russian (Русский) |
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

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `telemetry.sendLabel` | Include connection details | ⚠️ **MISSING** |
| `telemetry.sendExplainer` | This helps us see patterns, like one network or region blocking us. Only the values shown below are sent. They are not tied to your account, and your IP address is never included. | ⚠️ **MISSING** |
| `telemetry.countryLabel` | Country | ⚠️ **MISSING** |
| `telemetry.cityLabel` | City | ⚠️ **MISSING** |
| `telemetry.asnLabel` | Network (ASN) | ⚠️ **MISSING** |
| `telemetry.notSet` | Not set | ⚠️ **MISSING** |
| `telemetry.editHint` | Check these before sending. If you are connected to FreeSocks right now, they may show our server's network instead of yours. Fix anything that looks wrong, or clear it. | ⚠️ **MISSING** |

## `direct` — Miscellaneous strings. *(33 missing)*

| Key | English | Russian (Русский) |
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

| Key | English | Russian (Русский) |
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

| Key | English | Russian (Русский) |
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

| Key | English | Russian (Русский) |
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
