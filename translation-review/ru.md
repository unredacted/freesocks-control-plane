# FreeSocks translation review — Russian (Русский)

Generated from `messages/en.json` (source of truth) vs `messages/ru.json`.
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

- Edit the **"Russian (Русский)" column** (or add a correction below a row). Rows marked
  ⚠️ MISSING have no translation yet.


## `faq` — The landing-page FAQ (questions + answers).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `faq.title` | Frequently asked questions | Часто задаваемые вопросы |
| `faq.tabGeneral` | General | Общие |
| `faq.tabThreat` | What we protect you from | От чего мы вас защищаем |
| `faq.contactPrefix` | For anything else, email | По всем остальным вопросам пишите на |
| `faq.contactSuffix` | and include your Support ID. | и укажите свой ID для поддержки. |
| `faq.q1.question` | What is FreeSocks? | Что такое FreeSocks? |
| `faq.q1.answer` | A free VPN service that helps people in heavily-censored regions reach the open internet. It's operated by Unredacted, a US 501(c)(3) nonprofit. | Бесплатный VPN-сервис, который помогает людям в странах с жёсткой цензурой выходить в открытый интернет. Им управляет Unredacted, американская некоммерческая организация 501(c)(3). |
| `faq.q2.question` | Is it really free? | Это действительно бесплатно? |
| `faq.q2.answer` | Yes. A free account gives you a working VPN. A paid FreeSocks membership lifts the limits and helps fund free access for others. | Да. С бесплатным аккаунтом вы получаете работающий VPN. Платное членство FreeSocks снимает ограничения и помогает оплачивать бесплатный доступ для других. |
| `faq.q3.question` | Do I need to give an email or password? | Нужно ли указывать адрес электронной почты или пароль? |
| `faq.q3.answer` | No. You pass a one-time human check and we generate a 32-digit account number - that's your only credential. We never ask for an email, phone number, or name. | Нет. Вы один раз проходите проверку, что вы человек, и мы создаём 32-значный номер аккаунта. Кроме него, для входа ничего нет. Мы никогда не спрашиваем почту, номер телефона или имя. |
| `faq.q4.question` | What if I lose my account number? | Что если я потеряю номер аккаунта? |
| `faq.q4.answer` | It's the only way back into your account and we can't recover it (we store only a hashed version), so save it in a password manager when you create it. If you lose it, just create a new free account. | Это единственный способ снова войти в аккаунт, и мы не сможем восстановить номер (мы храним только его хеш), поэтому сохраните его в менеджере паролей, когда создаёте аккаунт. Если вы его потеряете, просто создайте новый бесплатный аккаунт. |
| `faq.q5.question` | How do I connect? | Как мне подключиться? |
| `faq.q5.answer` | Get your key, install the app we suggest for your device, and add your key to it. Your account page shows the app and each step for Android, iPhone, Windows, macOS and Linux. | Получите ключ, установите приложение, которое мы предлагаем для вашего устройства, и добавьте в него ключ. На странице аккаунта показано приложение и каждый шаг для Android, iPhone, Windows, macOS и Linux. |
| `faq.q6.question` | What do you log about me? | Что вы записываете обо мне? |
| `faq.q6.answer` | As little as possible: only a hashed version of your account number - never your email, name, or IP address - and no logs of the sites you visit or the traffic you send. | Как можно меньше: только хеш номера вашего аккаунта. Мы никогда не записываем вашу почту, имя или IP-адрес и не ведём журналов посещённых сайтов и отправленного трафика. |
| `faq.q7.question` | The link is blocked where I am. What can I do? | Ссылка заблокирована в моём регионе. Что я могу сделать? |
| `faq.q7.answer` | On your account page, open "Trouble connecting?". It can move your key to another server, switch you to another way to connect, or give you a mirror link served from a different host that may not be blocked. | На странице аккаунта откройте «Проблемы с подключением?». Там можно перенести ключ на другой сервер, выбрать другой способ подключения или получить зеркальную ссылку с другого хоста, который может быть не заблокирован. |
| `faq.q8.question` | Can I buy a membership for someone else? | Можно ли купить членство для другого человека? |
| `faq.q8.answer` | Yes - on your account page use "Buy codes to share" to purchase membership codes you can give to friends or family. Each one works on any account and doesn't affect yours. | Да. На странице аккаунта в разделе «Купить коды, чтобы поделиться» можно приобрести коды членства для друзей или родственников. Каждый код подходит для любого аккаунта и не влияет на ваш. |
| `faq.q9.question` | Can I pay anonymously? | Можно ли оплатить анонимно? |
| `faq.q9.answer` | Yes. You can pay with cryptocurrency - Bitcoin, or Monero and Zcash for the most privacy - with no account, email, or card. Your membership activates automatically once the payment confirms. | Да. Можно заплатить криптовалютой: Bitcoin, а для наибольшей приватности Monero или Zcash. Аккаунт, почта и карта для этого не нужны. Членство активируется автоматически, как только платёж подтвердится. |
| `faq.q10.question` | Do you own your servers, or rent them? | У вас собственные серверы или арендованные? |
| `faq.q10.answer` | We own our hardware and run it ourselves. Plenty of VPN companies rent theirs from datacenters or cloud hosts, which puts the machine your traffic passes through in someone else's hands - they can be pressured to hand it over, or just quietly copy what is on it. That is a line we are not willing to cross, so we buy and run our own equipment instead. It costs more and we grow slower because of it, but it is the only way the privacy promises on this page actually mean anything. | Мы владеем своим оборудованием и обслуживаем его сами. Многие VPN-компании арендуют серверы в дата-центрах или у облачных провайдеров, и тогда машина, через которую проходит ваш трафик, оказывается в чужих руках: её владельцев могут заставить передать её, или они могут просто незаметно скопировать всё, что на ней есть. Мы не готовы переступить эту черту, поэтому покупаем и обслуживаем собственное оборудование. Это дороже, и из-за этого мы растём медленнее, но только так обещания приватности на этой странице действительно что-то значат. |
| `faq.q11.question` | My app says "encryption: none". Is my connection encrypted? | В приложении написано «encryption: none». Моё соединение зашифровано? |
| `faq.q11.answer` | Yes. Your app always encrypts the connection with TLS 1.3. The "encryption" field is for an optional extra layer inside that connection, and "none" only means that extra layer is off. On REALITY and Hysteria connections the TLS runs from your app to our server, so the extra layer is not needed. On connections that pass through a CDN, the TLS ends at the CDN: apps that support the extra layer get an entry with it on (a long value starting with "mlkem768x25519plus"), so the CDN cannot read what is inside, while an entry that shows "none" there is readable by the CDN. Many current apps also use a post-quantum key exchange, which protects recorded traffic from future quantum computers. | Да. Приложение всегда шифрует соединение с помощью TLS 1.3. Поле «encryption» относится к необязательному дополнительному слою внутри этого соединения, а «none» означает только то, что этот слой выключен. В подключениях REALITY и Hysteria TLS действует от вашего приложения до нашего сервера, поэтому дополнительный слой не нужен. В подключениях через CDN шифрование TLS заканчивается на CDN. Приложения, которые поддерживают дополнительный слой, получают запись, где он включён (длинное значение, которое начинается с «mlkem768x25519plus»), и CDN не может прочитать, что внутри. Если же в такой записи указано «none», CDN может прочитать то, что внутри. Многие современные приложения также используют постквантовый обмен ключами: он защищает записанный трафик от будущих квантовых компьютеров. |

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
| `threat.q6.answer` | The control plane is open source, so anyone can read exactly what it stores and check that there is no place a name, email, or IP address could even go. Claims that depend on server configuration (like disabled logging) are documented and enforced by the same code. You still have to trust the operator for the parts you cannot see, as with every VPN; our approach is to minimize what there is to trust. | У панели управления открытый код, поэтому любой может прочитать, что именно она хранит, и убедиться, что в ней просто некуда записать имя, почту или IP-адрес. Утверждения, зависящие от настройки серверов (например, отключённые журналы), задокументированы и обеспечиваются тем же кодом. В том, чего вы не видите, вам всё равно придётся доверять оператору, как с любым VPN. Мы стараемся свести к минимуму то, чему нужно доверять. |
| `threat.q7.question` | Do payments link my identity to my browsing? | Связывают ли платежи мою личность с моими действиями в сети? |
| `threat.q7.answer` | Membership is optional, and payment is handled by outside processors: we never store the payer's name, email, or address, and an order is tied to your account only through an opaque reference. Cryptocurrency options (including Monero) exist for people who do not want a card trail at all. | Членство необязательно, а оплату обрабатывают внешние платёжные системы: мы никогда не храним имя, почту или адрес плательщика, и заказ связан с вашим аккаунтом только через непрозрачный идентификатор. Для тех, кто вообще не хочет оставлять карточный след, есть оплата криптовалютой (включая Monero). |

## `common` — Shared buttons/labels (copy, download, close, working…) used across every page.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `common.copy` | Copy | Копировать |
| `common.copied` | Copied to clipboard | Скопировано в буфер обмена |
| `common.copyFailed` | Copy failed - select the text and copy it manually | Не удалось скопировать. Выделите текст и скопируйте вручную |
| `common.download` | Download | Скачать |
| `common.cancel` | Cancel | Отмена |
| `common.close` | Close | Закрыть |
| `common.retry` | Retry | Повторить |
| `common.loading` | Loading… | Загрузка… |
| `common.working` | Working… | Выполняется… |
| `common.reload` | Reload | Перезагрузить |
| `common.language` | Language | Язык |
| `common.deviceCount [countPlural=one]` | 1 device | {count} устройство |
| `common.deviceCount [countPlural=other]` | {count} devices | {count} устройства |

## `nav` — The site header: navigation buttons, menu, language/theme controls.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `nav.getAccount` | Get a free account | Получить бесплатный аккаунт |
| `nav.signIn` | Sign in | Войти |
| `nav.account` | My account | Мой аккаунт |
| `nav.menu` | Menu | Меню |
| `nav.home` | FreeSocks home | Главная FreeSocks |
| `nav.darkTheme` | Switch to dark theme | Включить тёмную тему |
| `nav.lightTheme` | Switch to light theme | Включить светлую тему |

## `captcha` — The proof-of-work human check widget states.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `captcha.initial` | I'm human | Я человек |
| `captcha.verifying` | Verifying… | Проверка… |
| `captcha.solved` | Verified | Проверено |
| `captcha.error` | Check failed - retry | Проверка не удалась, повторите |
| `captcha.failedTitle` | Couldn't complete the human check. | Не удалось пройти проверку. |
| `captcha.failedBody` | The check runs on your device and didn't finish. This is usually a network problem, not something you did wrong. | Проверка выполняется на вашем устройстве и не завершилась. Обычно это проблема с сетью, а не ваша ошибка. |
| `captcha.failedTip1` | Wait a moment, then try again | Подождите немного и попробуйте снова |
| `captcha.failedTip2` | Try a different network - or a VPN if sites are blocked where you are | Попробуйте другую сеть или VPN, если сайты в вашем регионе заблокированы |
| `captcha.failedTip3` | Still stuck? Try a private/incognito window or turn off browser extensions | Всё ещё не работает? Откройте приватное окно или отключите расширения браузера |

## `reveal` — The save-your-account-number modal (the 32-digit sign-in number is shown ONCE; users must download it and paste it back to verify). The single most safety-critical copy in the product.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `reveal.title` | Save your account number | Сохраните номер аккаунта |
| `reveal.subtitle` | You need this number to sign in again. There is no email or password, and we can't get it back for you. | Этот номер нужен, чтобы снова войти. Нет ни почты, ни пароля, и мы не сможем восстановить номер для вас. |
| `reveal.cannotRecover` | We cannot recover it for you - not even support can. | Мы не сможем его восстановить, и поддержка тоже не сможет. |
| `reveal.saveHint` | Keep it in your notes, a password manager, or on paper somewhere private. | Храните его в заметках, в менеджере паролей или на бумаге в надёжном личном месте. |
| `reveal.continue` | Continue | Продолжить |
| `reveal.savedConfirmed` | Account number saved and verified | Номер аккаунта сохранён и подтверждён |
| `reveal.downloadFilename` | freesocks-account-number.txt | freesocks-account-number.txt |
| `reveal.leaveWarning` | Your account number is still on screen. If you leave now without saving it, you will not be able to sign in again. | Номер аккаунта всё ещё на экране. Если вы уйдёте сейчас, не сохранив его, вы не сможете снова войти. |
| `reveal.saveFile` | Save as a file | Сохранить как файл |
| `reveal.copiedHint` | Copied. Paste it into your notes or a password manager now, before you copy anything else. | Скопировано. Вставьте номер в заметки или менеджер паролей сейчас, пока не скопировали что-то ещё. |
| `reveal.savedCheckbox` | I saved my number where I can find it again | Номер сохранён там, где я смогу его найти |
| `reveal.notSavedHere` | You haven't saved or copied it here. If you wrote down all 32 digits, press Continue again. | Вы не сохранили и не скопировали номер здесь. Если вы записали все 32 цифры, нажмите «Продолжить» ещё раз. |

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
| `login.subtitle` | Enter the 32-digit account number you saved. It's the only way to sign in - there's no email or password to recover. | Введите 32-значный номер аккаунта, который вы сохранили. Это единственный способ войти: нет ни почты, ни пароля для восстановления. |
| `login.label` | Account number | Номер аккаунта |
| `login.show` | Show | Показать |
| `login.hide` | Hide | Скрыть |
| `login.submit` | Sign in | Войти |
| `login.submitting` | Signing in… | Вход… |
| `login.noAccount` | Don't have an account number yet? | Ещё нет номера аккаунта? |
| `login.getOne` | Get a free account | Получить бесплатный аккаунт |
| `login.failed` | Sign-in failed | Не удалось войти |
| `login.success` | Signed in | Вы вошли |
| `login.credentialManagement` | Sign in again to manage your account number or passkeys. | Войдите ещё раз, чтобы управлять номером аккаунта или пасс-ключами. |
| `login.sessionExpired` | Please sign in again - your session may have ended. | Пожалуйста, войдите снова. Возможно, ваша сессия завершилась. |
| `login.popBroken` | Your browser can't secure this session because Web Workers are blocked or unavailable. Enable them (check your browser's privacy settings) or try a different browser, then sign in again. | Ваш браузер не может защитить эту сессию: Web Workers заблокированы или недоступны. Включите их (проверьте настройки приватности браузера) или используйте другой браузер, затем войдите снова. |
| `login.digitProgress` | {count} of {total} digits entered | {count} из {total} цифр введено |
| `login.or` | or | или |

## `passkey` — Optional passkey (Face ID / fingerprint) sign-in management.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `passkey.title` | Passkeys | Пасс-ключи |
| `passkey.desc` | Sign in with Face ID, Touch ID, a security key, or your password manager - no account number to type. | Входите через Face ID, Touch ID, аппаратный ключ безопасности или менеджер паролей, без ввода номера аккаунта. |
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

## `account` — The signed-in /account dashboard: connection, membership, codes, security tabs.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `account.title` | Your account | Ваш аккаунт |
| `account.tierLabel` | Your plan | Ваш тариф |
| `account.statusActive` | Active | Активен |
| `account.statusGrace` | Expiring soon | Скоро истекает |
| `account.statusDisabled` | Disabled | Отключён |
| `account.regenerate` | Create a new key | Создать новый ключ |
| `account.switchBackend` | Switch server type | Сменить тип сервера |
| `account.rotate` | Change account number | Сменить номер аккаунта |
| `account.signOut` | Sign out | Выйти |
| `account.redeemTitle` | Have a membership code? | Есть код членства? |
| `account.redeemPlaceholder` | FSM-XXXX-XXXX-XXXX | FSM-XXXX-XXXX-XXXX |
| `account.redeemSubmit` | Redeem code | Активировать код |
| `account.redeemSuccess` | Redeemed - you're now on {tier} for {days} more days. | Активировано. Теперь у вас {tier} ещё на {days} дн. |
| `account.redeemFailed` | That code is not valid, or has already been used. | Этот код недействителен или уже использован. |
| `account.redeemAriaLabel` | Membership code | Код членства |
| `account.switchTo` | Switch to {label} | Перейти на {label} |
| `account.devicesTitle` | Connected devices | Подключённые устройства |
| `account.lastSeen` | Last seen {date} | Последняя активность {date} |
| `account.noSubTitle` | No key yet | Ключа пока нет |
| `account.noSubBody` | Create your key to get a link you can use in any compatible VPN app. | Создайте ключ, чтобы получить ссылку для любого совместимого VPN-приложения. |
| `account.createSub` | Get my key | Получить ключ |
| `account.creating` | Creating your key… | Создаём ключ… |
| `account.rotateTitle` | Change your account number? | Сменить номер аккаунта? |
| `account.rotateBody` | A new 32-digit number is generated and shown once. Your current number stops working immediately. Anyone who has it loses access. Do this if your number may have leaked. All passkeys on the account will be removed, and other sessions will be signed out. | Будет создан новый 32-значный номер, он показывается только один раз. Текущий номер сразу перестанет работать. Все, у кого он есть, потеряют доступ. Делайте это, если номер мог утечь. Все пасс-ключи аккаунта будут удалены, а остальные сеансы завершатся. |
| `account.rotateConfirm` | Yes, change it | Да, сменить |
| `account.rotateReplaceKey` | Also replace my key | Заодно заменить ключ |
| `account.rotateReplaceKeyHint` | Recommended if your number leaked: anyone who saw your key's link loses it too. You will need to re-import the new key on each device. The old link works for 24 more hours. | Рекомендуется, если номер мог утечь: тот, кто видел ссылку на ваш ключ, тоже потеряет доступ. Новый ключ нужно будет заново импортировать на каждом устройстве. Старая ссылка работает ещё 24 часа. |
| `account.rotating` | Rotating… | Смена… |
| `account.rotateFailedTitle` | Could not change the account number | Не удалось сменить номер аккаунта |
| `account.refreshMembership` | Already paid? Check for my membership | Уже оплатили? Проверить членство |
| `account.memberActiveTitle` | Membership active | Членство активно |
| `account.memberActiveExpiry` | Active until {date} | Активно до {date} |
| `account.noServers.title` | This connection mode has no servers right now | В этом режиме подключения сейчас нет серверов |
| `account.noServers.body` | Your app can't connect with this key as it is. Pick another connection mode, then refresh your key in the app. | Сейчас приложение не может подключиться с этим ключом. Выберите другой режим подключения, затем обновите ключ в приложении. |
| `account.noServers.action` | Pick another connection mode | Выбрать другой режим подключения |
| `account.udpUnavailable.title` | UDP connection unavailable right now | UDP-подключение сейчас недоступно |
| `account.udpUnavailable.body` | No server is answering your Hysteria connection right now. To stay connected, pick another connection mode, or copy your configuration again later. | Сейчас ни один сервер не отвечает на ваше подключение Hysteria. Чтобы оставаться на связи, выберите другой режим подключения или скопируйте конфигурацию ещё раз позже. |
| `account.bundleUnavailable.title` | Some ways to connect are off right now | Некоторые способы подключения сейчас отключены |
| `account.bundleUnavailable.body` | Not available right now: {modes}. Your app uses the other ways meanwhile. Copy your configuration again later to get them back. | Сейчас недоступно: {modes}. Пока что приложение использует другие способы. Чтобы вернуть недоступные, скопируйте конфигурацию ещё раз позже. |
| `account.appNotice.oldTitle` | One of your apps is too old to connect | Одно из ваших приложений слишком старое и не может подключиться |
| `account.appNotice.modeTitle` | One of your apps can't use this connection mode | Одно из ваших приложений не поддерживает этот режим подключения |
| `account.appNotice.oldBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps and add your link to it. Your other apps are not affected. | За последние 7 дней одно из приложений запросило вашу ссылку и вместо подключения получило сообщение. Установите одно из поддерживаемых приложений и добавьте в него ссылку. Других ваших приложений это не касается. |
| `account.appNotice.modeBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps, or pick another connection mode. | За последние 7 дней одно из приложений запросило вашу ссылку и вместо подключения получило сообщение. Установите одно из поддерживаемых приложений или выберите другой режим подключения. |
| `account.appNotice.action` | See supported apps | Поддерживаемые приложения |
| `account.map.title` | Where your key lives | Где находится ваш ключ |
| `account.map.network` | One of {count} FreeSocks locations | Одна из локаций FreeSocks (всего {count}) |
| `account.map.aria` | Globe of FreeSocks server locations, highlighting yours | Глобус с локациями серверов FreeSocks, ваша выделена |
| `account.tab.connection` | Connection | Подключение |
| `account.tab.membership` | Membership | Членство |
| `account.tab.gifts` | Gifts & referrals | Подарки и приглашения |
| `account.tab.security` | Security | Безопасность |
| `account.refreshing` | Refreshing… | Обновление… |
| `account.regenSuccessTitle` | New subscription URL generated | Создана новая ссылка подписки |
| `account.regenSuccessBody` | Re-import it on each of your devices. The old URL has stopped working; connections already set up keep working for 24 more hours. | Импортируйте её заново на каждом устройстве. Старая ссылка больше не работает; уже настроенные подключения продолжат работать ещё 24 часа. |
| `account.regenFailedTitle` | Could not create a new key | Не удалось создать новый ключ |
| `account.switchSuccessTitle` | Switched to {tier} | Вы перешли на {tier} |
| `account.switchSuccessBody` | Check your account for the connection details for your new server type. | Данные для подключения к новому типу сервера смотрите в своём аккаунте. |
| `account.switchFailedTitle` | Could not switch server type | Не удалось сменить тип сервера |
| `account.refreshWelcome` | Welcome to {tier} | Добро пожаловать в {tier} |
| `account.refreshNoneTitle` | No active membership found yet | Активное членство пока не найдено |
| `account.refreshNoneBody` | If you just paid, give it a moment and try again. | Если вы только что оплатили, подождите немного и повторите. |
| `account.refreshFailedTitle` | Could not refresh membership | Не удалось обновить членство |
| `account.graceTitle` | Your account is in a grace period | Аккаунт в льготном периоде |
| `account.graceBody` | Your membership has lapsed, so this account will be limited soon. Renew - donate or redeem a membership code below - to keep your plan. | Членство закончилось, и скоро аккаунт будет ограничен. Чтобы сохранить тариф, продлите членство: сделайте пожертвование или активируйте код членства ниже. |
| `account.graceRenewBody` | Your membership has lapsed, so this account will be limited soon. Renew to keep your plan. | Членство закончилось, и скоро аккаунт будет ограничен. Продлите его, чтобы сохранить тариф. |
| `account.disabledTitle` | Your account is currently disabled | Аккаунт сейчас отключён |
| `account.disabledBody` | New keys and changes are paused on this account. Redeem a membership code below to reactivate it, or contact support and share your Support ID. | Новые ключи и изменения для этого аккаунта приостановлены. Активируйте код членства ниже, чтобы вернуть доступ, или напишите в поддержку, указав свой ID для поддержки. |
| `account.rotateHint` | Replace your 32-digit account number if it may have leaked - or, if you never saved it, rotate now to get a fresh one you can save. The old one stops working immediately. | Замените 32-значный номер аккаунта, если он мог утечь. Если вы его так и не сохранили, смените его сейчас и сохраните новый. Старый номер сразу перестанет работать. |
| `account.section.membership.title` | Membership | Членство |
| `account.section.membership.desc` | Your plan - upgrade, extend, or redeem a membership code. | Ваш тариф: оформить или продлить членство, активировать код членства. |
| `account.section.gifts.title` | Gifts & referrals | Подарки и приглашения |
| `account.section.gifts.desc` | Buy codes to share, and invite people you trust. | Купите коды в подарок и пригласите тех, кому доверяете. |
| `account.section.codes.title` | Codes & gifts | Коды и подарки |
| `account.section.codes.desc` | Redeem a membership code, or buy codes to share with others. | Активируйте код членства или купите коды, чтобы поделиться ими с другими. |
| `account.section.security.title` | Account & security | Аккаунт и безопасность |
| `account.section.security.desc` | Your support ID and account-number controls. | Ваш ID для поддержки и управление номером аккаунта. |
| `account.deviceRevoke` | Revoke | Отключить |
| `account.deviceRevokedTitle` | Device revoked | Устройство отключено |
| `account.deviceRevokedBody` | The slot is free. That device loses access until it re-imports your subscription. | Место освободилось. Это устройство не получит доступ, пока заново не импортирует вашу подписку. |
| `account.deviceRevokeFailedTitle` | Couldn't revoke the device | Не удалось отключить устройство |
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

## `hero` — The subscription panel: the key/URL block, traffic + expiry stats, QR, status callouts.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `hero.titleDefault` | Your key | Ваш ключ |
| `hero.urlLabelSubscription` | Your link | Ваша ссылка |
| `hero.urlLabelMirror` | Your mirror link | Ваша зеркальная ссылка |
| `hero.urlLabelAccessKey` | Access key | Ключ доступа |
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
| `hero.configBelowNote` | Your full configuration is below - add the servers by hand. For privacy, the auto-updating subscription link isn't shown by default (your app would fetch it through a CDN). | Ваша полная конфигурация ниже: добавьте серверы вручную. Для приватности автообновляемая ссылка подписки по умолчанию не показывается (приложение получало бы её через CDN). |
| `hero.showUrlAnyway` | Show the subscription link anyway | Всё равно показать ссылку подписки |
| `hero.urlDangerBody` | This link works in any app, but the app then downloads your configuration through a third-party CDN in plain text - the CDN operator can see your server details and that you use FreeSocks. That is exactly what this focus avoids. Use it only if your app cannot import the configuration below. | Эта ссылка работает в любом приложении, но тогда приложение скачивает вашу конфигурацию через стороннюю CDN в открытом виде. Оператор CDN может видеть данные вашего сервера и то, что вы пользуетесь FreeSocks. Выбранный режим нужен как раз для того, чтобы этого избежать. Используйте ссылку, только если приложение не может импортировать конфигурацию ниже. |
| `hero.usedSoFar` | {amount} used so far | Использовано {amount} |
| `hero.leftThisPeriod` | {amount} left this period. | Осталось {amount} в этом периоде. |
| `hero.nearlyOut` | Nearly out, only {amount} left this period. | Почти исчерпано: осталось всего {amount} в этом периоде. |
| `hero.expires` | Expires | Истекает |
| `hero.noExpiry` | No expiry | Бессрочно |
| `hero.validityLabel` | Validity | Срок действия |
| `hero.staysActive` | Active while you use it | Активен, пока вы им пользуетесь |
| `hero.idleNote` | Paused after {days} days of no use - sign in to reactivate. | Приостанавливается, если не пользоваться {days} дн. Чтобы снова включить, войдите в аккаунт. |
| `hero.expiresToday` | Expires today | Истекает сегодня |
| `hero.daysRemaining [countPlural=one]` | 1 day remaining | Остался {count} день |
| `hero.daysRemaining [countPlural=other]` | {count} days remaining | Осталось {count} дня |
| `hero.expiredDaysAgo [countPlural=one]` | Expired 1 day ago | Истёк {count} день назад |
| `hero.expiredDaysAgo [countPlural=other]` | Expired {count} days ago | Истёк {count} дня назад |
| `hero.nodeUnknown` | Server status unknown | Состояние сервера неизвестно |
| `hero.nodeStatusLink` | Network status | Состояние сети |
| `hero.relayRefreshSuggested` | New connection details are available. Update this subscription in your app to keep connecting. | Появились новые данные для подключения. Обновите эту подписку в приложении, чтобы и дальше подключаться. |
| `hero.manualRefreshApp` | {app} does not update by itself. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | {app} не обновляется автоматически. Обновите эту подписку в {app} вручную сейчас или перейдите на рекомендуемое приложение, которое обновляется само. |
| `hero.manualRefreshAppOff` | We have new servers for you. Update your key in {app}, then disconnect and connect again. Or switch to an app that updates by itself. | У нас есть для вас новые серверы. Обновите ключ в {app}, затем отключитесь и подключитесь снова. Или перейдите на приложение, которое обновляется само. |
| `hero.manualRefreshAppsLink` | See recommended apps | Рекомендуемые приложения |
| `hero.relayEntries` | Your app lists “{primary}” and “{backup}”. If one stops working, pick the other. | В приложении есть записи «{primary}» и «{backup}». Если одна перестанет работать, выберите другую. |
| `hero.nodeOnlineHint` | Your server is online. If you can't connect, your network is probably blocking it. | Ваш сервер в сети. Если подключиться не удаётся, скорее всего, его блокирует ваша сеть. |
| `hero.nodeOfflineBody` | This server is offline. The problem is on our side, not your network. Try again in a few minutes, or create a new key. | Этот сервер не в сети. Проблема на нашей стороне, а не в вашей сети. Попробуйте снова через несколько минут или создайте новый ключ. |
| `hero.keyLimited` | You've used all your data for this period. It resets automatically, or you can upgrade for more. | Вы использовали весь трафик за этот период. Он обновится автоматически, или можно перейти на тариф с большим трафиком. |
| `hero.keyExpired` | This key has expired. Renew your membership or create a new key to reconnect. | Срок действия этого ключа истёк. Чтобы снова подключиться, продлите членство или создайте новый ключ. |
| `hero.keyDisabled` | This key is currently disabled. If your membership lapsed, renew it; otherwise contact support with your support ID. | Этот ключ сейчас отключён. Если членство закончилось, продлите его. В остальных случаях напишите в поддержку и укажите свой ID для поддержки. |
| `hero.resetsInDays [countPlural=one]` | Resets in 1 day | Обновится через {count} день |
| `hero.resetsInDays [countPlural=other]` | Resets in {count} days | Обновится через {count} дня |

## `location` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `location.pickerLabel` | Server location | Локация сервера |
| `location.auto` | Automatic (least busy) | Автоматически (наименее загруженная) |
| `location.offline` | offline | не в сети |
| `location.pickerHint` | Where your config's server is. Automatic picks the least busy location; pick one yourself if it works better on your network. | Где находится сервер вашей конфигурации. Автоматический выбор берёт наименее загруженную локацию; выберите сами, если в вашей сети так работает лучше. |
| `location.recommended` | Recommended for you | Рекомендуется для вас |
| `location.pickerHintRecommended` | Automatic tries the locations recommended for your country first. Pick one yourself if another works better on your network. | При автоматическом выборе сначала пробуются локации, рекомендованные для вашей страны. Выберите сами, если в вашей сети другая работает лучше. |
| `location.membersOnly` | Members | Для участников |
| `location.current` | Current | Текущая |
| `location.lockedTitle` | {location} is for members | Локация {location} доступна участникам |
| `location.lockedBody` | Upgrade your membership to connect from {location}. Your key uses a location included in your plan until then. | Чтобы подключаться через локацию {location}, оформите членство. До этого ваш ключ работает в локации, которая входит в ваш тариф. |
| `location.lockedCta` | See membership | Подробнее о членстве |
| `location.pickedLocked` | Members only | Только для участников |
| `location.keepsFirst` | Your free key stays in the location you picked first. Members can switch location at any time. | Бесплатный ключ остаётся в локации, которую вы выбрали сначала. Участники могут менять локацию в любое время. |
| `location.autoShort` | Automatic | Автоматически |
| `location.autoHint` | Least busy | Наименее загруженная |

## `usage` — The 30-day usage trend under the traffic stats.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `usage.show` | Show usage trend | Показать график трафика |
| `usage.title` | Usage (last 30 days) | Трафик (за последние 30 дней) |
| `usage.total` | {amount} used in the last 30 days | За последние 30 дней использовано {amount} |
| `usage.unavailable` | Usage isn't available right now. | Данные о трафике сейчас недоступны. |
| `usage.none` | No usage recorded yet. | Данных о трафике пока нет. |
| `usage.panelTitle` | Usage & validity | Трафик и срок действия |

## `regen` — The regenerate-subscription confirmation dialog.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `regen.title` | Create a new key? | Создать новый ключ? |
| `regen.body` | For when your subscription URL itself is the problem - it stopped working everywhere, or you think someone else has it. Your current URL (ending …{suffix}) is replaced with a brand-new one, and the old one stops working right away. Connections already set up keep working for 24 hours, then the old key is deleted. | Это нужно, если проблема в самой ссылке подписки: она перестала работать везде или вы думаете, что она есть у кого-то ещё. Текущая ссылка (заканчивается на …{suffix}) будет заменена совершенно новой, а старая сразу перестанет работать. Уже настроенные подключения будут работать ещё 24 часа, затем старый ключ будет удалён. |
| `regen.point1` | Your current key remains usable for the next 24 hours | Текущий ключ продолжит работать ближайшие 24 часа |
| `regen.point2` | You'll need to re-import the new URL in each of your devices | Новую ссылку нужно будет заново импортировать на каждом устройстве |
| `regen.pointDevices [countPlural=one]` | You currently have 1 connected device - it will need the new URL | Сейчас подключено {count} устройство: понадобится новая ссылка |
| `regen.pointDevices [countPlural=other]` | You currently have {count} connected devices - they will all need the new URL | Сейчас подключено {count} устройства: всем понадобится новая ссылка |
| `regen.confirm` | Create new key | Создать новый ключ |
| `regen.working` | Creating… | Создание… |
| `regen.vsSwitch` | Just need a different server? Use "Switch server" instead - your URL stays the same and there is nothing to re-import. | Нужен просто другой сервер? Нажмите «Сменить сервер»: ссылка останется прежней, и заново импортировать ничего не придётся. |

## `switch` — The switch-backend confirmation dialog.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `switch.title` | Switch to {to}? | Перейти на {to}? |
| `switch.body` | Your current {from} subscription is replaced with a new {to} one. | Ваша текущая подписка ({from}) будет заменена новой ({to}). |
| `switch.point1` | A new key is issued on the {to} backend | Новый ключ будет создан для типа сервера «{to}» |
| `switch.point2` | When switching into Privacy Mode, copy the new configuration from your account. Other backend switches keep your subscription link. | При переходе в режим приватности скопируйте новую конфигурацию из аккаунта. В остальных случаях при смене типа сервера ссылка подписки сохраняется. |
| `switch.point3` | The old key keeps working for 24 hours while your apps refresh | Старый ключ будет работать ещё 24 часа, пока ваши приложения обновляются |
| `switch.confirm` | Switch to {to} | Перейти на {to} |
| `switch.working` | Switching… | Переход… |

## `get` — The /get-account sign-up flow: create account (step 1) and create subscription (step 2).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `get.badge` | Free account | Бесплатный аккаунт |
| `get.title` | Get a FreeSocks account | Получите аккаунт FreeSocks |
| `get.progressAria` | Sign-up progress | Прогресс регистрации |
| `get.progress.step1` | Create account | Создание аккаунта |
| `get.progress.step2` | Save your number | Сохраните номер |
| `get.progress.step3` | Get connected | Подключитесь |
| `get.step1Title` | Create your account | Создайте аккаунт |
| `get.chooseBackend` | Choose a connection type | Выберите тип подключения |
| `get.backendAria` | Connection type | Тип подключения |
| `get.backendMultiProtocol` | VLESS (Xray) | VLESS (Xray) |
| `get.backendShadowsocks` | Shadowsocks via Outline | Shadowsocks через Outline |
| `get.createAccount` | Create my account | Создать аккаунт |
| `get.freeAccountNote` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. Limited to {devices}. No email or password. | Бесплатный аккаунт активен, пока вы им пользуетесь. Если не пользоваться {days} дн., он приостановится до следующего входа. Лимит: {devices}. Без почты и пароля. |
| `get.freeAccountNoteNoDevices` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. No email or password. | Бесплатный аккаунт активен, пока вы им пользуетесь. Если не пользоваться {days} дн., он приостановится до следующего входа. Без почты и пароля. |
| `get.step3Title` | Get your key | Получите свой ключ |
| `get.step3Intro` | Your key is what connects your app to the VPN. Create it, then add it to your app. | Ключ связывает ваше приложение с VPN. Создайте его и добавьте в приложение. |
| `get.manageHintPrefix` | Manage your key anytime from | Управлять ключом можно в любое время из |
| `get.manageLinkLabel` | your account | вашего аккаунта |
| `get.subErrorSafePrefix` | Your account is safe. You can create your key later from | Ваш аккаунт в безопасности. Ключ можно создать позже из |
| `get.subErrorSafeSuffix` | once a server is available. | когда сервер станет доступен. |
| `get.createSubToastTitle` | Your key is ready | Ваш ключ готов |
| `get.createSubToastBody` | Next, install an app and add your key to it. | Теперь установите приложение и добавьте в него ключ. |
| `get.createAccountFailedTitle` | Could not create account | Не удалось создать аккаунт |
| `get.createSubFailedTitle` | Could not create your key | Не удалось создать ключ |
| `get.haveAccountPrefix` | Already have an account? | Уже есть аккаунт? |
| `get.lostNumberHint` | Lost your account number before saving it? You can switch to a new one - | Потеряли номер аккаунта, не успев сохранить? Чтобы получить новый, |
| `get.lostNumberLinkLabel` | change it from your account page | смените его на странице аккаунта |
| `get.redeemTitle` | Got a gift code? | У вас есть подарочный код? |
| `get.redeemBody` | Redeem it now to upgrade your new account instantly. | Активируйте его сейчас, и новый аккаунт сразу получит членство. |
| `get.createFreeSub` | Get my free key | Получить бесплатный ключ |
| `get.plansTitle` | What each plan includes | Что входит в каждый тариф |
| `get.plansSubtitle` | The free plan is yours already, and your key works either way. Membership is an optional upgrade that supports the network. | Бесплатный тариф у вас уже есть, и ключ работает в любом случае. Членство оформляют по желанию: оно даёт больше и поддерживает сеть. |
| `get.spotlight.titleUnlimited` | No cap. Faster. More places to connect from. | Без лимита. Быстрее. Больше локаций для подключения. |
| `get.spotlight.title` | Faster, with more places to connect from. | Быстрее и с большим выбором локаций. |
| `get.spotlight.bodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | Без месячного лимита, более быстрые серверы и больше локаций на выбор. Ваша оплата также помогает поддерживать бесплатные аккаунты. |
| `get.spotlight.body` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | Более быстрые серверы и больше локаций на выбор. Ваша оплата также помогает поддерживать бесплатные аккаунты. |
| `get.spotlight.priceNote` | a month, paid ahead for the months you choose | в месяц, с оплатой вперёд за выбранное число месяцев |
| `get.spotlight.unlimited` | Unlimited bandwidth | Безлимитный трафик |
| `get.spotlight.freeCompare` | Free accounts get {gb} GB a month | В бесплатном аккаунте {gb} ГБ в месяц |
| `get.spotlight.cta` | Get a membership | Оформить членство |
| `get.spotlight.ctaNote` | The payment options open right here. | Способы оплаты откроются прямо здесь. |
| `get.nudge.titleCapped` | Your free key has {gb} GB a month. | В вашем бесплатном ключе {gb} ГБ в месяц. |
| `get.nudge.title` | Want more from FreeSocks? | Хотите от FreeSocks большего? |
| `get.nudge.bodyUnlimited` | A membership is unlimited, faster, and lets you pick other locations. | С членством нет лимита трафика, скорость выше и можно выбирать другие локации. |
| `get.nudge.body` | A membership is faster and lets you pick other locations. | С членством скорость выше и можно выбирать другие локации. |
| `get.nudge.cta` | See membership | Подробнее о членстве |

## `tiers` — The plan-comparison cards (Free vs Membership limits).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `tiers.title` | Tiers | Тарифы |
| `tiers.subtitle` | What each tier includes. | Что входит в каждый тариф. |
| `tiers.yourTier` | Your plan | Ваш тариф |
| `tiers.gbPerMonth` | {gb} GB / month | {gb} ГБ / месяц |
| `tiers.upgradeCta` | Upgrade | Оформить |
| `tiers.recommended` | Recommended | Рекомендуем |
| `tiers.feature.fasterSpeeds` | Faster speeds | Более высокая скорость |
| `tiers.feature.alternateLocations` | Alternate locations | Другие локации на выбор |
| `tiers.feature.mirrors` | Mirror links if the main one is blocked | Зеркальные ссылки, если основная заблокирована |
| `tiers.feature.supportsFree` | Helps keep free accounts running | Помогает поддерживать бесплатные аккаунты |
| `tiers.builtIn.freeName` | Free | Бесплатный |
| `tiers.builtIn.freeBody` | Anonymous, captcha-gated access for users in censored regions | Анонимный доступ для жителей регионов с цензурой, нужна только проверка, что вы человек |
| `tiers.builtIn.memberName` | FreeSocks Membership | Членство FreeSocks |
| `tiers.builtIn.memberBody` | Unlimited bandwidth and devices for FreeSocks supporters | Безлимитный трафик и устройства для тех, кто поддерживает FreeSocks |

## `impact` — The donation-impact panel: bandwidth donated, free users helped, charts.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `impact.title` | Donations support Unredacted | Пожертвования поддерживают Unredacted |
| `impact.body` | Unredacted is a US 501(c)(3) nonprofit. FreeSocks is one of the projects it runs. Donations fund the work. See what that work is on the Unredacted site. | Unredacted, американская некоммерческая организация 501(c)(3), ведёт несколько проектов, и FreeSocks один из них. Работа финансируется пожертвованиями. Подробнее о ней на сайте Unredacted. |
| `impact.collectiveTitle` | Donation impact | Вклад пожертвований |
| `impact.collectiveBody` | Donations made through FreeSocks raise every free user's bandwidth for at least {days} days from the day they're given. This is what the community's donations are doing right now. | Пожертвования через FreeSocks увеличивают трафик каждого бесплатного пользователя минимум на {days} дн. со дня пожертвования. Вот что пожертвования сообщества дают прямо сейчас. |
| `impact.bonusThisMonth` | GB on every free account now | ГБ сейчас на каждом бесплатном аккаунте |
| `impact.bonusThisMonthDetail` | on top of every free account's monthly allowance | сверх месячной нормы каждого бесплатного аккаунта |
| `impact.usersHelped` | free accounts reached | охвачено бесплатных аккаунтов |
| `impact.usersHelpedDetail` | active free users whose allowance the bonus raises | активные бесплатные пользователи, чью норму увеличивает бонус |
| `impact.dailyTitle` | Bandwidth added this month | Трафик, добавленный в этом месяце |
| `impact.dailyChartAria` | Bandwidth added to every free user by donations, day by day this month | Трафик, который пожертвования добавили каждому бесплатному пользователю, по дням этого месяца |
| `impact.yourContribution` | Your contribution | Ваш вклад |
| `impact.yourGiven` | You've given {amount} | Вы пожертвовали {amount} |
| `impact.yourGb` | That's about {gb} GB of extra bandwidth for free users | Это примерно {gb} ГБ дополнительного трафика для бесплатных пользователей |
| `impact.yourCount [countPlural=one]` | across 1 donation | за {count} пожертвование |
| `impact.yourCount [countPlural=other]` | across {count} donations | за {count} пожертвования |
| `impact.empty` | No donations yet this month - the first one starts the counter. | В этом месяце пожертвований пока нет. Первое запустит счётчик. |
| `impact.externalNote` | This counter tracks donations made through FreeSocks - they're the ones that raise free users' bandwidth. | Этот счётчик учитывает пожертвования, сделанные через FreeSocks: именно они увеличивают трафик бесплатных пользователей. |
| `impact.aboutUnredacted` | About Unredacted | Об Unredacted |
| `impact.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount to help keep it running - a donation also raises the bandwidth every free user gets. | FreeSocks бесплатен для всех и существует на пожертвования. Помочь ему работать можно любой суммой. Пожертвование также увеличивает трафик каждого бесплатного пользователя. |
| `impact.giftsTitle` | Recent donations | Недавние пожертвования |
| `impact.giftActiveUntil` | Boosting free users until {date} | Помогает бесплатным пользователям до {date} |

## `donate` — The donation card + amount picker (donations add bandwidth for all free users).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `donate.addTitle` | Add a donation | Добавить пожертвование |
| `donate.addSubtitle` | Chip in to help keep FreeSocks free for everyone. | Внесите вклад, чтобы FreeSocks оставался бесплатным для всех. |
| `donate.standaloneTitle` | Donate to FreeSocks | Поддержать FreeSocks |
| `donate.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount - your gift raises every free user's bandwidth for the next {days} days. | FreeSocks бесплатен для всех и существует на пожертвования. Подойдёт любая сумма: ваше пожертвование увеличит трафик каждого бесплатного пользователя на ближайшие {days} дн. |
| `donate.amountLabel` | Amount | Сумма |
| `donate.none` | No thanks | Нет, спасибо |
| `donate.custom` | Custom | Своя сумма |
| `donate.customPlaceholder` | Other amount | Другая сумма |
| `donate.impact` | Adds about {gb} GB to every free user | Добавит примерно {gb} ГБ каждому бесплатному пользователю |
| `donate.bonusActive` | Donations have added {gb} GB to every free user’s allowance right now. | Сейчас благодаря пожертвованиям к норме каждого бесплатного пользователя добавлено {gb} ГБ. |
| `donate.minNote` | Minimum {amount} | Минимум {amount} |
| `donate.give` | Donate {amount} | Пожертвовать {amount} |
| `donate.giving` | Starting… | Начинаем… |
| `donate.startFailed` | Couldn't start the donation | Не удалось начать пожертвование |
| `donate.badge` | Donor | Донор |
| `donate.badgeTooltip` | Thank you for supporting FreeSocks | Спасибо за поддержку FreeSocks |
| `donate.thanksTitle` | You're a FreeSocks donor | Вы донор FreeSocks |
| `donate.thanksBody` | Thank you - your support helps keep FreeSocks free for everyone. | Спасибо! Ваша поддержка помогает FreeSocks оставаться бесплатным для всех. |
| `donate.pageTitle` | Donate | Пожертвовать |
| `donate.pageIntro` | FreeSocks is free for everyone, funded by donations. Every gift raises every free user's bandwidth for the next {days} days. | FreeSocks бесплатен для всех и существует на пожертвования. Каждое пожертвование увеличивает трафик каждого бесплатного пользователя на ближайшие {days} дн. |
| `donate.signInTitle` | Sign in and donate | Войти и пожертвовать |
| `donate.signInBody` | Your gift is recorded on your account: you earn the donor badge and can see your giving history. | Пожертвование будет записано в вашем аккаунте: вы получите значок донора и сможете видеть историю пожертвований. |
| `donate.signInInstead` | Have an account? Sign in to donate instead | Есть аккаунт? Войдите, чтобы пожертвовать из него |
| `donate.anonTitle` | Donate anonymously | Пожертвовать анонимно |
| `donate.anonBody` | No account needed. Your gift funds the shared bandwidth pool just the same - it simply is not recorded anywhere. | Аккаунт не нужен. Ваше пожертвование точно так же пополнит общий запас трафика, просто оно нигде не будет записано. |
| `donate.anonNote` | Anonymous donation: not linked to any account, so no donor badge or giving history. Keep your receipt from the payment page - it is your only record. | Анонимное пожертвование не связано ни с одним аккаунтом, поэтому не будет ни значка донора, ни истории пожертвований. Сохраните квитанцию со страницы оплаты: это ваше единственное подтверждение. |
| `donate.paidTitle` | Thank you! | Спасибо! |
| `donate.paidBody` | Your donation is in. Every free user's bandwidth is raised for the next {days} days because of it. | Ваше пожертвование получено. Благодаря ему трафик каждого бесплатного пользователя увеличен на ближайшие {days} дн. |
| `donate.orderFailedBody` | The payment did not complete - nothing was charged, or the payment page expired. You can try again below. | Платёж не завершён: деньги не списаны или срок действия страницы оплаты истёк. Ниже можно попробовать снова. |
| `donate.orderUnderpaidBody` | Your payment arrived, but short of the amount, often because an exchange took its withdrawal fee out of it. We will review it by hand. Thank you for giving. | Ваш платёж пришёл, но сумма меньше нужной. Часто так бывает, когда биржа вычитает из неё комиссию за вывод. Мы проверим платёж вручную. Спасибо за пожертвование. |
| `donate.unavailable` | Donations are not available right now. Please check back later. | Сейчас пожертвования недоступны. Пожалуйста, зайдите позже. |

## `referral` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `referral.fieldLabel` | Referral code (optional) | Реферальный код (необязательно) |
| `referral.fieldHint` | Have a code from a friend? You each get bonus membership days when you upgrade. | Есть код от друга? Когда вы оформите членство, каждый из вас получит бонусные дни. |
| `referral.fieldPlaceholder` | FSR-XXXX-XXXX | FSR-XXXX-XXXX |
| `referral.applied` | Referral applied — bonus days are yours when you upgrade. | Реферальный код применён. Вы получите бонусные дни, когда оформите членство. |
| `referral.cardTitle` | Referrals | Приглашения |
| `referral.cardBody` | Share your link. When someone signs up with it and becomes a member, you each get bonus days — theirs right away, yours after {vestingDays} days. | Поделитесь своей ссылкой. Когда кто-то зарегистрируется по ней и станет участником, вы оба получите бонусные дни: новый участник сразу, а вы через {vestingDays} дн. |
| `referral.copyLink` | Copy invite link | Копировать ссылку-приглашение |
| `referral.codeLabel` | Your code | Ваш код |
| `referral.statsInvited` | Signed up | Зарегистрировались |
| `referral.statsConverted` | Became members | Стали участниками |
| `referral.statsPending` | Not yet members | Пока не участники |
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
| `app.adminLoadFailedTitle` | Couldn't load the admin console | Не удалось загрузить консоль администратора |
| `app.adminLoadFailedBody` | The network request for this section failed. Reload to retry. | Сетевой запрос к этому разделу не удался. Перезагрузите страницу, чтобы повторить попытку. |
| `app.notifications` | Notifications | Уведомления |

## `footer` — The site footer (nonprofit line, terms/privacy links).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `footer.operatedPrefix` | Operated by | Управляется |
| `footer.operatedSuffix` | , a US 501(c)(3) nonprofit | , американской некоммерческой организацией 501(c)(3) |
| `footer.viewSource` | View source | Исходный код |
| `footer.terms` | Terms of Service | Условия использования |
| `footer.privacy` | Privacy Policy | Политика конфиденциальности |
| `footer.transparency` | Transparency Report | Отчёт о прозрачности |
| `footer.socialX` | FreeSocks on X | FreeSocks в X |
| `footer.socialMastodon` | FreeSocks on Mastodon | FreeSocks в Mastodon |
| `footer.socialBluesky` | FreeSocks on Bluesky | FreeSocks в Bluesky |
| `footer.support` | Support | Поддержка |
| `footer.telegramShop` | Gift codes on Telegram | Подарочные коды в Telegram |

## `renew` — Expiring/expired membership callouts and renewal prompts.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `renew.expiringTitle` | Your membership is expiring soon | Ваше членство скоро истекает |
| `renew.expiredTitle` | Your membership has expired | Ваше членство истекло |
| `renew.body` | FreeSocks is community-funded - donations keep it running. To renew your membership, donate or contact us for a membership code. | FreeSocks живёт на средства сообщества и работает благодаря пожертвованиям. Чтобы продлить членство, сделайте пожертвование или напишите нам, чтобы получить код членства. |
| `renew.renewBody` | Renew now to keep your membership. | Продлите сейчас, чтобы сохранить членство. |
| `renew.renewBodyDonation` | Renew now to keep your membership. When you renew, you can also add an optional donation to help free users. | Продлите сейчас, чтобы сохранить членство. При продлении можно по желанию добавить пожертвование в помощь бесплатным пользователям. |
| `renew.expiredRenewBody` | Renew to get your membership back. | Продлите, чтобы вернуть членство. |
| `renew.expiredRenewBodyDonation` | Renew to get your membership back. When you renew, you can also add an optional donation to help free users. | Продлите, чтобы вернуть членство. При продлении можно по желанию добавить пожертвование в помощь бесплатным пользователям. |
| `renew.donate` | Donate | Пожертвовать |
| `renew.contact` | Contact us | Связаться с нами |
| `renew.lapsedBody` | You're on the free tier now. Renew below to restore your membership. | Сейчас вы на бесплатном тарифе. Продлите ниже, чтобы восстановить членство. |
| `renew.renewCta` | Renew membership | Продлить членство |

## `upgrade` — The paid-membership purchase panel (payment method, duration, totals).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `upgrade.title` | Upgrade to a FreeSocks membership | Оформить членство FreeSocks |
| `upgrade.extendTitle` | Extend your membership | Продлить членство |
| `upgrade.extendStacks` | Time you add stacks on top of your current end date. | Добавленное время прибавится к текущей дате окончания. |
| `upgrade.subtitle` | Unlimited bandwidth and devices. Choose a length and how to pay. | Безлимитный трафик и любое число устройств. Выберите срок и способ оплаты. |
| `upgrade.subtitleNoDevices` | Unlimited bandwidth. Choose a length and how to pay. | Безлимитный трафик. Выберите срок и способ оплаты. |
| `upgrade.compareBandwidth` | Bandwidth per month | Трафик в месяц |
| `upgrade.compareDevices` | Devices | Устройства |
| `upgrade.durationLabel` | Membership length | Срок членства |
| `upgrade.cryptoMinNote` | Crypto payments start at {months} months - shorter terms fall below the network minimum. Pick another method for shorter terms. | Криптовалютой можно оплатить срок от {months} мес., более короткие сроки ниже минимума сети. Для коротких сроков выберите другой способ. |
| `upgrade.months [countPlural=one]` | 1 month | {count} мес. |
| `upgrade.months [countPlural=other]` | {count} months | {count} мес. |
| `upgrade.perMonth` | {price}/mo | {price}/мес |
| `upgrade.fromPerMonth` | From {price}/month | От {price}/мес |
| `upgrade.benefitsShort` | Unlimited bandwidth and devices | Безлимитный трафик и любое число устройств |
| `upgrade.benefitsShortNoDevices` | Unlimited bandwidth | Безлимитный трафик |
| `upgrade.save` | save {pct}% | скидка {pct}% |
| `upgrade.methodLabel` | Payment method | Способ оплаты |
| `upgrade.payNowpayments` | Cryptocurrency | Криптовалюта |
| `upgrade.payNowpaymentsHint` | Bitcoin, Monero, Zcash & more | Bitcoin, Monero, Zcash и другие |
| `upgrade.payNowpaymentsBadge` | Private | Приватно |
| `upgrade.cryptoPrivacyNote` | No account, email, or card needed - pay privately. Monero and Zcash offer the most privacy. | Платите приватно: аккаунт, почта и карта не нужны. Больше всего приватности дают Monero и Zcash. |
| `upgrade.exchangeFeeNote` | Paying from an exchange? Many take their withdrawal fee out of the amount they send. Add the fee so the full amount shown arrives. | Платите с биржи? Многие биржи вычитают комиссию за вывод из отправляемой суммы. Добавьте комиссию, чтобы пришла вся указанная сумма. |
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
| `upgrade.noStoreNote` | We never see your card or wallet, and store no payment details. | Мы не видим вашу карту или кошелёк и не храним платёжные данные. |
| `upgrade.confirmingTitle` | Confirming your payment… | Подтверждаем оплату… |
| `upgrade.confirmingBody` | Crypto can take a few minutes to confirm. You can leave this page - your membership activates automatically. | Подтверждение криптовалюты может занять несколько минут. Можете покинуть страницу: членство активируется автоматически. |
| `upgrade.paidTitle` | Membership active | Членство активно |
| `upgrade.paidBody` | Thank you! Your membership is now active. | Спасибо! Ваше членство теперь активно. |
| `upgrade.failedTitle` | Payment not completed | Оплата не завершена |
| `upgrade.failedBody` | Your payment did not go through, or the checkout expired. You can try again. | Платёж не прошёл или срок оплаты истёк. Вы можете попробовать снова. |
| `upgrade.underpaidTitle` | Your payment arrived short | Пришла не вся сумма |
| `upgrade.underpaidBody` | We received less than the price, often because an exchange took its withdrawal fee out of the amount it sent. Your money is not lost: contact support and share your Support ID, and we will sort it out. | Мы получили меньше, чем стоит заказ. Часто так бывает, когда биржа вычитает комиссию за вывод из отправленной суммы. Ваши деньги не потеряны: напишите в поддержку и укажите свой ID для поддержки, и мы во всём разберёмся. |
| `upgrade.bankSlowNote` | Card is the fastest way to pay. Paying from a bank account can take a week or longer to clear, so please use a card if you can. | Быстрее всего оплатить картой. Платёж с банковского счёта может идти неделю или дольше, поэтому, если можете, платите картой. |
| `upgrade.bankTitle` | Your payment is on its way | Ваш платёж в пути |
| `upgrade.bankWait` | Bank payments are slow. They often take a week, and sometimes longer. Please be patient: you don't need to pay again, and you can close this page. | Банковские платежи идут медленно: часто неделю, а иногда и дольше. Пожалуйста, подождите. Платить ещё раз не нужно, и эту страницу можно закрыть. |
| `upgrade.bankThenSelf` | Your membership time is added by itself once the payment clears. | Время членства добавится само, как только платёж пройдёт. |
| `upgrade.bankThenGift` | Your gift codes appear on your account page once the payment clears. Check back every few days, because the codes are only shown there for two weeks. | Подарочные коды появятся на странице аккаунта, как только платёж пройдёт. Заглядывайте раз в несколько дней: коды показываются только там и только две недели. |
| `upgrade.bankThenDonation` | Your donation is counted by itself once the payment clears. | Пожертвование зачтётся само, как только платёж пройдёт. |
| `upgrade.bankVerify` | If you get an email asking you to confirm your bank account, please do it soon, or the payment will be canceled. | Если вам придёт письмо с просьбой подтвердить банковский счёт, сделайте это поскорее, иначе платёж будет отменён. |
| `upgrade.cardReachHint` | If the payment page doesn't load, connect with your free FreeSocks key first, then try again. | Если страница оплаты не загружается, сначала подключитесь со своим бесплатным ключом FreeSocks, затем попробуйте снова. |

## `gift` — Gift membership codes: buying, revealing (show-once), and redeeming.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `gift.title` | Buy codes to share | Купить коды, чтобы поделиться |
| `gift.subtitle` | Purchase membership codes to give to friends or family. Each works on any account and never touches yours. | Купите коды членства в подарок друзьям или родственникам. Каждый подходит для любого аккаунта и не затрагивает ваш. |
| `gift.quantityLabel` | How many | Сколько |
| `gift.buy` | Buy codes | Купить коды |
| `gift.starting` | Starting checkout… | Начинаем оплату… |
| `gift.startFailed` | Could not start checkout | Не удалось начать оплату |
| `gift.boughtTitle` | Codes you've bought | Купленные вами коды |
| `gift.boughtEmpty` | You haven't bought any codes yet. | Вы ещё не купили ни одного кода. |
| `gift.statusAvailable` | Available | Доступен |
| `gift.statusRedeemed` | Redeemed | Активирован |
| `gift.statusRevoked` | Revoked | Отозван |
| `gift.redeemedOn` | Redeemed {date} | Активирован {date} |
| `gift.copyAll` | Copy all | Скопировать все |
| `gift.reveal.title` | Save these codes now | Сохраните эти коды сейчас |
| `gift.reveal.body` | Copy and share each code. For security we show them only once - afterwards you will see only a prefix. | Скопируйте каждый код и поделитесь им. В целях безопасности мы показываем коды только один раз. Потом вы будете видеть только их начало. |
| `gift.reveal.ack` | I have saved these codes | Эти коды сохранены |
| `gift.reveal.saved` | I've saved them | Коды сохранены |
| `gift.reveal.leaveWarning` | Your codes are still on screen. If you leave now without saving them, you will not be able to see them again. | Ваши коды по-прежнему отображаются на экране. Если вы сейчас уйдете, не сохранив их, вы больше не сможете их увидеть. |

## `error` — API error messages shown to members.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `error.offline` | You appear to be offline. Check your connection and try again. | Похоже, вы офлайн. Проверьте подключение и повторите попытку. |
| `error.rateLimited` | Too many attempts. Please wait a minute and try again. | Слишком много попыток. Подождите минуту и повторите. |
| `error.backendUnavailable` | No VPN server is available right now. Your account is safe - try creating your key again in a few minutes. | Сейчас нет доступного VPN-сервера. Ваш аккаунт в безопасности. Попробуйте создать ключ ещё раз через несколько минут. |
| `error.configUnavailable` | Your configuration cannot be shown right now. Your app keeps the one it has; try again in a few minutes. | Сейчас не получается показать вашу конфигурацию. В приложении остаётся та, что уже есть. Попробуйте снова через несколько минут. |
| `error.generic` | Something went wrong. Please try again. | Что-то пошло не так. Повторите попытку. |
| `error.captchaFailed` | The human check failed. Please complete it and try again. | Проверка не пройдена. Завершите её и повторите попытку. |
| `error.captchaUnconfigured` | The service is temporarily unavailable. Please try again in a few minutes. | Сервис временно недоступен. Пожалуйста, повторите попытку через несколько минут. |
| `error.renderTitle` | Something went wrong | Что-то пошло не так |
| `error.renderBody` | The page failed to render. This is a bug in the app, and refreshing usually fixes it. If it keeps happening, please report it. | Страница не отобразилась. Это ошибка в приложении, и обычно помогает обновить страницу. Если она повторяется, пожалуйста, сообщите нам. |
| `error.reloadPage` | Reload page | Перезагрузить страницу |
| `error.tryAgain` | Try again | Попробовать снова |
| `error.sessionExpired` | Your session has ended. Please sign in again. | Ваша сессия завершилась. Пожалуйста, войдите снова. |
| `error.invalidAccountId` | That account number wasn't recognized. Check it and try again. | Номер аккаунта не распознан. Проверьте его и попробуйте снова. |
| `error.codeInvalid` | That code can't be redeemed. Check it for typos and try again. | Этот код нельзя активировать. Проверьте его на наличие опечаток и попробуйте снова. |
| `error.changeInProgress` | Another change is already in progress - try again in a moment. | Уже выполняется другое изменение. Попробуйте снова чуть позже. |
| `error.backendDisabled` | That option is currently unavailable. | В настоящее время эта опция недоступна. |
| `error.noPeerTier` | Switching isn't available for your plan yet. | Для вашего тарифа переключение пока недоступно. |
| `error.deviceNotFound` | That device is no longer on your account. | Это устройство больше не привязано к вашему аккаунту. |
| `error.deviceUnsupported` | Your current server type doesn't support removing individual devices. | Ваш текущий тип сервера не поддерживает удаление отдельных устройств. |
| `error.billing` | The payment service couldn't process this. Please try again later. | Платёжный сервис не смог это обработать. Пожалуйста, попробуйте позже. |
| `error.serverError` | The server had a problem handling this. Please try again in a few minutes. | Сервер столкнулся с проблемой при обработке этого запроса. Пожалуйста, попробуйте еще раз через несколько минут. |
| `error.modeUnavailable` | Your current connection mode is no longer available. Switch to another mode first, then try again. | Ваш текущий режим подключения больше недоступен. Сначала переключитесь на другой режим, затем повторите. |
| `error.noOtherServer` | There is no other server in this location right now. Please try again later. | Сейчас в этой локации нет другого сервера. Пожалуйста, попробуйте позже. |
| `error.switchServerUnsupported` | Switching servers is not available for this key. | Для этого ключа нельзя сменить сервер. |
| `error.coinMinimum` | This amount is below that coin's minimum. Pick another coin or a longer term. | Эта сумма меньше минимума для выбранной монеты. Выберите другую монету или более долгий срок. |
| `error.coinUnavailable` | That coin isn't available right now. Pick another one. | Эта монета сейчас недоступна. Выберите другую. |
| `error.locationMembersOnly` | That location is for members. Upgrade your membership to use it. | Эта локация для участников. Чтобы ею пользоваться, оформите членство. |
| `error.locationSwitchMembership` | Changing your location is part of membership. | Смена локации входит в членство. |
| `error.locationUnavailable` | That location cannot take your key right now. Please try again later. | Сейчас эта локация не может принять ваш ключ. Пожалуйста, попробуйте позже. |
| `error.locationSame` | Your key is already in that location. | Ваш ключ уже в этой локации. |
| `error.accountDeletePaid` | This account has a paid membership. Reload the page and try again. | У этого аккаунта есть платное членство. Обновите страницу и попробуйте снова. |
| `error.networkUnknown` | We couldn't read your network address. Try again later, or contact support. | Не удалось определить ваш сетевой адрес. Повторите попытку позже или обратитесь в поддержку. |
| `error.signInAgain` | Sign in again to do this. | Чтобы сделать это, войдите снова. |
| `error.alreadySignedIn` | You are already signed in. Sign out before creating another account. | Вы уже вошли. Выйдите, прежде чем создавать другой аккаунт. |
| `error.noBetterLocation` | There is no better location for this key right now. | Сейчас для этого ключа нет более подходящей локации. |
| `error.freeCapReached` | An account was already created from this network today. Sign in with your account number instead. | Сегодня из этой сети уже создавали аккаунт. Войдите по своему номеру аккаунта. |
| `error.countryDayLimit` | You can change your country a few times a day. Try again later. | Страну можно менять только несколько раз в день. Повторите попытку позже. |

## `setup` — The "set up your app" section: recommended VPN clients per platform, install steps.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `setup.title` | Set up your VPN app | Настройте VPN-приложение |
| `setup.mirrorNotReady` | Imports your main link for now: your mirror link for this app is still being set up. Check back in a few minutes. | Пока импортируется основная ссылка: зеркальная ссылка для этого приложения ещё готовится. Загляните через несколько минут. |
| `setup.xhttpOnly` | Only apps that work with XHTTP are shown. To use a different app, pick another connection mode. | Показаны только приложения, которые работают с XHTTP. Чтобы использовать другое приложение, выберите другой режим подключения. |
| `setup.hysteriaOnly` | Only apps we have checked with Hysteria are shown. To use a different app, pick another connection mode. | Показаны только приложения, которые мы проверили с Hysteria. Чтобы использовать другое приложение, выберите другой режим подключения. |
| `setup.hysteriaNoApps` | No app we have checked with Hysteria runs on this platform yet. To connect this device, pick another connection mode. | Для этой платформы пока нет приложений, которые мы проверили с Hysteria. Чтобы подключить это устройство, выберите другой режим подключения. |
| `setup.noApps` | No recommended apps for this platform yet - use any compatible client and add your subscription manually. | Для этой платформы пока нет рекомендуемых приложений. Используйте любое совместимое приложение и добавьте подписку вручную. |
| `setup.openSource` | Open source | Открытый код |
| `setup.ipv6Works` | IPv6 ready | Поддерживает IPv6 |
| `setup.ipv4Only` | IPv4 only | Только IPv4 |
| `setup.proprietary` | Proprietary | Проприетарное |
| `setup.easeEasy` | Easy to use | Простое в использовании |
| `setup.easeAdvanced` | Advanced | Для продвинутых |
| `setup.viewSource` | Source | Исходный код |
| `setup.android` | Android | Android |
| `setup.ios` | iPhone / iPad | iPhone / iPad |
| `setup.windows` | Windows | Windows |
| `setup.desktop` | macOS / Linux | macOS / Linux |
| `setup.step.import` | Open it, add a subscription / profile, and paste your link | Откройте его, добавьте подписку/профиль и вставьте свою ссылку |
| `setup.step.importConfig` | Open it, choose to add servers manually, and enter the configuration shown below | Откройте его, выберите добавление серверов вручную и введите конфигурацию, показанную ниже |
| `setup.noDeviceLimit` | no device limit | без ограничений по устройствам |
| `setup.hwidNote` | On a device-limited plan, turn on "device identification" (HWID) in the app's settings so your device is recognized. | Если в вашем тарифе есть лимит устройств, включите в настройках приложения «идентификацию устройства» (HWID), чтобы ваше устройство распознавалось. |
| `setup.linkKind.play` | Google Play | Google Play |
| `setup.linkKind.appStore` | App Store | App Store |
| `setup.clientDesc.hiddify` | The easiest all-round choice: one-tap import, a clean interface, and builds for every platform. | Самый простой универсальный выбор: импорт в одно нажатие, чистый интерфейс и сборки для всех платформ. |
| `setup.clientDesc.karing` | Feature-rich and honors your plan's device limit. Slightly busier than Hiddify, but works well everywhere. | Много функций, соблюдает лимит устройств вашего тарифа. Чуть перегружен по сравнению с Hiddify, но хорошо работает везде. |
| `setup.clientDesc.anywhere` | A polished, easy client for Apple devices only: iPhone, iPad, Apple TV, and Mac. No Android, Windows, or Linux version. | Отточенный и простой клиент только для устройств Apple: iPhone, iPad, Apple TV и Mac. Версий для Android, Windows и Linux нет. |
| `setup.clientDesc.singBox` | The reference app for the sing-box core. Powerful but minimal, so it's best if you are comfortable with technical settings. | Эталонное приложение на ядре sing-box. Мощное, но минималистичное, поэтому лучше подойдёт, если вы уверенно разбираетесь в технических настройках. |
| `setup.clientDesc.v2rayng` | A long-standing, lightweight Android client with one-tap import. More utilitarian than Hiddify, but dependable. | Давно существующий лёгкий клиент для Android с импортом в одно нажатие. Более утилитарный, чем Hiddify, но надёжный. |
| `setup.clientDesc.v2rayn` | A powerful desktop app for advanced users. Import is manual, and links using encryption "none" can need a manual tweak. Prefer Hiddify if that sounds fiddly. | Мощное настольное приложение для продвинутых пользователей. Импорт ручной, а ссылки с шифрованием "none" могут потребовать ручной правки. Если это звучит сложно, выберите Hiddify. |
| `setup.clientDesc.clash` | Clash Verge, a popular desktop app with strong routing rules. Some versions reject VLESS subscription links; if yours won't import, use Hiddify or v2rayN instead. | Популярное настольное приложение Clash Verge с мощными правилами маршрутизации. Некоторые версии не принимают ссылки подписки VLESS. Если импорт не срабатывает, используйте Hiddify или v2rayN. |
| `setup.clientDesc.flclash` | A clean, cross-platform Clash-family app. Import by pasting your subscription link (no one-tap import). | Аккуратное кроссплатформенное приложение семейства Clash. Импорт вставкой ссылки подписки (импорта в одно нажатие нет). |
| `setup.clientDesc.clashMetaForAndroid` | The Android app from the team behind the Clash (mihomo) core. Imports with one tap. | Приложение для Android от команды, которая создала ядро Clash (mihomo). Импорт в одно нажатие. |
| `setup.clientDesc.mihomoParty` | A friendly desktop app for the Clash (mihomo) core. Paste your subscription link to import. | Дружелюбное настольное приложение на ядре Clash (mihomo). Вставьте ссылку подписки для импорта. |
| `setup.clientDesc.throne` | An advanced desktop client that honors your plan's device limit, with solid Linux support. Expect manual setup. | Продвинутый настольный клиент, соблюдающий лимит устройств вашего тарифа, с хорошей поддержкой Linux. Настройка ручная. |
| `setup.clientDesc.shadowrocket` | A paid, closed-source iOS app that is popular and reliable. Worth using if you already own it; the open-source apps above do the same job for free. | Платное приложение для iOS с закрытым кодом, популярное и надёжное. Имеет смысл, если оно у вас уже есть; приложения с открытым кодом выше делают то же самое бесплатно. |
| `setup.clientDesc.outline` | The simplest experience there is: paste your access key and connect. Only works with Outline (Shadowsocks) access keys. | Максимально простой вариант: вставьте ключ доступа и подключитесь. Работает только с ключами доступа Outline (Shadowsocks). |
| `setup.notRecommended.title` | Not recommended | Не рекомендуем |
| `setup.notRecommended.intro` | These apps don't pick up our new servers on their own. After we change servers they stop connecting until you refresh them. | Эти приложения сами не узнают о наших новых серверах. Когда мы меняем серверы, они перестают подключаться, пока вы их не обновите. |
| `setup.notRecommended.refreshOffTitle` | Need an update from you | Нужно обновлять вам |
| `setup.notRecommended.refreshOffBody` | When one of these stops connecting, update your key in the app, then disconnect and connect again. | Если одно из них перестало подключаться, обновите ключ в приложении, затем отключитесь и подключитесь снова. |
| `setup.notRecommended.manualOnlyTitle` | Need a manual refresh | Нужно обновлять вручную |
| `setup.notRecommended.manualOnlyBody` | When it stops connecting, open the app and refresh your subscription. | Если приложение перестало подключаться, откройте его и обновите подписку. |
| `setup.notRecommended.unverifiedTitle` | Not checked yet | Ещё не проверено |
| `setup.notRecommended.unverifiedBody` | We haven't confirmed it picks up new servers on its own. When it stops connecting, refresh your subscription in the app. | Мы пока не убедились, что оно само узнаёт о новых серверах. Если оно перестало подключаться, обновите подписку в приложении. |
| `setup.notRecommended.noneRecommended` | None of the apps for this device update your key by themselves. You can still use one: read its note below. | Ни одно приложение для этого устройства не обновляет ключ само. Пользоваться ими всё равно можно: прочитайте примечание под приложением ниже. |
| `setup.fixSteps.hiddify` | Stopped connecting? Open Hiddify and tap the round arrow next to FreeSocks. | Перестало подключаться? Откройте Hiddify и нажмите круглую стрелку рядом с FreeSocks. |
| `setup.fixSteps.singBox` | Stopped connecting? In sing-box, tap the square button to stop. Under Profiles, tap the round arrow, then tap the play button. | Перестало подключаться? В sing-box нажмите квадратную кнопку, чтобы остановить. В разделе «Профили» нажмите круглую стрелку, затем кнопку запуска. |
| `setup.fixSteps.clashMetaForAndroid` | Stopped connecting? Tap Running to stop. Open Profile and tap the round arrows at the top. Go back and tap Tap to start. | Перестало подключаться? Нажмите «Запущен», чтобы остановить. Откройте «Профиль» и нажмите круглые стрелки вверху. Вернитесь назад и нажмите «Нажмите для запуска». |
| `setup.fixSteps.flclash` | Stopped connecting? Tap the power button to stop. Tap the round arrow next to Profile, then tap the power button again. | Перестало подключаться? Нажмите кнопку питания, чтобы остановить. Нажмите круглую стрелку рядом с «Профиль», затем снова кнопку питания. |
| `setup.fixSteps.karing` | Stopped connecting? Open My Profiles and tap the cloud next to the date. Go back, tap the shield to disconnect, then tap it again. | Перестало подключаться? Откройте «Профили» и нажмите облако рядом с датой. Вернитесь назад, нажмите щит, чтобы отключиться, затем нажмите его ещё раз. |
| `setup.fixSteps.outline` | Stopped connecting? Tap Disconnect, then Connect. | Перестало подключаться? Нажмите «Отключить», затем «Подключить». |
| `setup.fixSteps.v2rayng` | Stopped connecting? Open v2rayNG and tap the round arrow next to FreeSocks. Then tap the square button to stop, and tap it again to start. | Перестало подключаться? Откройте v2rayNG и нажмите круглую стрелку рядом с FreeSocks. Затем нажмите квадратную кнопку, чтобы остановить, и ещё раз, чтобы запустить. |
| `setup.fixSteps.v2rayn` | Stopped connecting? In v2rayN, open Subscription Group and choose Update subscriptions without proxy. | Перестало подключаться? В v2rayN откройте «Группа подписки» и выберите «Обновить все подписки без прокси». |
| `setup.autoUpdate.v2rayn` | To let v2rayN update by itself, open Subscription Group, then Subscription group settings. Click your key, choose Edit, and type 60 next to Automatic update interval (minutes). | Чтобы v2rayN обновлялся сам, откройте «Группа подписки», затем «Настройки групп подписки». Щёлкните свой ключ, выберите «Редактировать» и введите 60 рядом с «Интервал автоматического обновления в минутах». |
| `setup.pick.intro` | Install one of these apps, then add your key to it. If it stops connecting, disconnect, update your key in the app, then connect again. | Установите одно из этих приложений и добавьте в него ключ. Если оно перестанет подключаться, отключитесь, обновите ключ в приложении и подключитесь снова. |
| `setup.pick.ourPick` | Our pick for {platform} | Наш выбор для {platform} |
| `setup.pick.installApp` | Install {app} | Установите {app} |
| `setup.pick.installFrom` | Get it on {store} | Скачать в {store} |
| `setup.pick.addKey` | Add your key | Добавьте ключ |
| `setup.pick.addTo` | Add to {app} | Добавить в {app} |
| `setup.pick.pasteHint` | Open the app, add a subscription and paste your key. | Откройте приложение, добавьте подписку и вставьте ключ. |
| `setup.pick.pasteHintV2rayn` | Click inside the v2rayN window and press Ctrl+V. Then open Subscription Group and choose Update subscriptions without proxy. Click your server and press Enter. | Щёлкните внутри окна v2rayN и нажмите Ctrl+V. Затем откройте «Группа подписки» и выберите «Обновить все подписки без прокси». Щёлкните свой сервер и нажмите Enter. |
| `setup.pick.copyKey` | Copy key | Копировать ключ |
| `setup.pick.keyCopied` | Copied | Скопировано |
| `setup.pick.showQr` | Show QR code | Показать QR-код |
| `setup.pick.hideQr` | Hide QR code | Скрыть QR-код |
| `setup.pick.qrHint` | Scan with the phone you want to set up. It opens {app} and adds your key. | Отсканируйте код телефоном, который хотите настроить. Откроется {app}, и ключ добавится. |
| `setup.pick.connect` | Open {app} and tap Connect | Откройте {app} и нажмите «Подключить» |
| `setup.pick.about` | About {app} | О приложении {app} |
| `setup.pick.otherApps` | Other apps that work | Другие подходящие приложения |
| `setup.pick.noDeviceId` | This app doesn't identify your device, so each launch can use up one of your device slots. | Это приложение не сообщает, какое у вас устройство, поэтому каждый запуск может занимать ещё одно место в лимите устройств. |
| `setup.pick.installBlocked` | Doesn't open for you? | Не открывается? |
| `setup.pick.installGithub` | Download from GitHub | Скачать с GitHub |
| `setup.pick.installApk` | Download the app | Скачать приложение |
| `setup.pick.installWebsite` | Go to the download page | Перейти на страницу загрузки |
| `setup.pick.introRawConfig` | Install one of these apps, then add the configuration from this page to it. | Установите одно из этих приложений и добавьте в него конфигурацию с этой страницы. |
| `setup.store.tryOther` | Not in your App Store? Try one of the other apps below. | Нет в вашем App Store? Попробуйте одно из других приложений ниже. |
| `setup.store.noneTitle` | Get the app from another country's App Store | Установите приложение из App Store другой страны |
| `setup.store.noneBody` | The App Store in {country} doesn't have these apps, but App Stores in other countries do. You can install one with a second Apple Account. An Android phone or a computer doesn't need one: pick it above. | В App Store вашей страны ({country}) этих приложений нет, но они есть в App Store других стран. Приложение можно установить со вторым Аккаунтом Apple. Для телефона на Android или компьютера он не нужен: выберите это устройство выше. |
| `setup.store.howTitle` | Show me how | Показать, как это сделать |
| `setup.store.howCreate` | Create a second Apple Account and choose another country for it: | Создайте второй Аккаунт Apple и выберите для него другую страну: |
| `setup.store.howKeepMain` | Leave the country of your main account as it is, because it can be hard to change back. | Не меняйте страну основного аккаунта: вернуть её обратно бывает трудно. |
| `setup.store.howSignIn` | On your iPhone or iPad, open Settings, tap your name, then Media & Purchases, and sign out there. Then sign in to the App Store with the second account. Your iCloud stays on your main account. | На iPhone или iPad откройте «Настройки», нажмите своё имя, затем «Контент и покупки» и выйдите там из аккаунта. После этого войдите в App Store со вторым аккаунтом. iCloud останется на основном аккаунте. |
| `setup.store.howInstall` | Install the app with the steps below. To update it later, sign in to the App Store with the second account again. | Установите приложение по шагам ниже. Чтобы обновить его позже, снова войдите в App Store со вторым аккаунтом. |
| `setup.store.howWarning` | Only use an account you made yourself. Someone who shares or sells an account can take it back, and can lock your phone if you use it for iCloud. | Используйте только тот аккаунт, который создали сами. Тот, кто делится аккаунтом или продаёт его, может забрать его обратно, а если вы используете этот аккаунт для iCloud, может заблокировать ваш телефон. |
| `setup.store.haveOne` | Already have {apps}? Find it below and start at step 2. | Уже установлено одно из приложений ({apps})? Найдите его ниже и начните с шага 2. |
| `setup.store.missingTitle` | Not in the App Store in {country} | Нет в App Store этой страны: {country} |
| `setup.store.missingBody` | Already have one? Open it here and start at step 2. To install one, you need an Apple Account from another country. | Уже установили одно из них? Откройте его здесь и начните с шага 2. Чтобы установить приложение, нужен Аккаунт Apple другой страны. |

## `mirror` — The "trouble connecting? try a mirror" fallback flow.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `mirror.disclosure` | Trouble connecting? | Проблемы с подключением? |
| `mirror.explainer` | If your normal subscription link won't connect where you are, add a mirror link below. It serves the same key from a different host that may not be blocked. | Если обычная ссылка подписки не подключается там, где вы находитесь, добавьте зеркальную ссылку ниже. Она отдаёт тот же ключ с другого хоста, который может быть не заблокирован. |
| `mirror.unavailable` | Mirrors aren't available on this deployment right now - there are no mirror links to add. | Зеркала сейчас недоступны на этом сервисе, поэтому добавить зеркальную ссылку нельзя. |
| `mirror.addedLabel` | Your mirror links | Ваши зеркальные ссылки |
| `mirror.addYoursHint` | Add the link for your app as an extra subscription, then try connecting. | Добавьте ссылку для своего приложения как дополнительную подписку, затем попробуйте подключиться. |
| `mirror.formatMost` | For most apps | Для большинства приложений |
| `mirror.formatFor` | For {apps} | Для {apps} |
| `mirror.regionLabel` | Your region | Ваш регион |
| `mirror.regionGlobal` | Global (any region) | Глобально (любой регион) |
| `mirror.regionNotStored` | Used only to pick a nearby mirror - it isn't stored. | Используется только для выбора ближайшего зеркала и не сохраняется. |
| `mirror.getButton` | Get a mirror link | Получить зеркальную ссылку |
| `mirror.tryAnother` | Try another mirror | Попробовать другое зеркало |
| `mirror.working` | Working… | Выполняется… |
| `mirror.capped` | You've added the maximum number of mirrors. | Вы добавили максимальное число зеркал. |
| `mirror.exhausted` | No more mirrors are available for your region right now. | Сейчас для вашего региона больше нет доступных зеркал. |
| `mirror.noSubscription` | Create your key first, then you can add a mirror. | Сначала создайте ключ, затем можно добавить зеркало. |
| `mirror.failed` | Couldn't add a mirror just now. Please try again in a minute. | Сейчас не удалось добавить зеркало. Пожалуйста, попробуйте через минуту. |
| `mirror.removeAll` | Remove all mirrors | Удалить все зеркала |
| `mirror.errorToast` | Couldn't add a mirror | Не удалось добавить зеркало |
| `mirror.removedToast` | Mirrors removed | Зеркала удалены |
| `mirror.quickLabel` | First, try moving servers | Сначала попробуйте сменить сервер |
| `mirror.quickHint` | A blocked or overloaded server is the most common cause. Switching keeps your link the same; picking a new location creates a new key. | Самая частая причина: сервер заблокирован или перегружен. При смене сервера ссылка остаётся прежней, а при выборе новой локации создаётся новый ключ. |
| `mirror.pickLocation` | Pick a different location | Выбрать другую локацию |
| `mirror.countryHelp` | A mirror link is a fixed copy of your settings, so it can't tell where you are. Tell us, and we'll set it up for that country. | Зеркальная ссылка содержит неизменную копию ваших настроек, поэтому не может определить, где вы находитесь. Укажите страну, и мы настроим ссылку для неё. |
| `mirror.setFor` | Your mirror links are set up for {country}. | Ваши зеркальные ссылки настроены для этой страны: {country}. |
| `mirror.setForNone` | Your mirror links aren't set up for any country. | Ваши зеркальные ссылки не настроены ни для какой страны. |
| `mirror.notSetPrompt` | Your mirror links aren't set up for a country. Pick yours so they work better there. | Ваши зеркальные ссылки не настроены для конкретной страны. Выберите свою, чтобы они лучше там работали. |
| `mirror.willUpdate` | Your mirror links will update in a few minutes. Your app picks it up at its next refresh. | Зеркальные ссылки обновятся через несколько минут. Приложение получит изменения при следующем обновлении. |
| `mirror.saveCountry` | Save | Сохранить |
| `mirror.modeLabel` | Try another way to connect | Попробуйте другой способ подключения |
| `mirror.modeHint` | It reaches our servers in a different way, so it can work where yours is blocked. Your link stays the same. | Он связывается с нашими серверами иначе, поэтому может работать там, где ваш заблокирован. Ссылка останется прежней. |
| `mirror.modeHintRaw` | It reaches our servers in a different way, so it can work where yours is blocked. After you switch, you add a link to your app. | Он связывается с нашими серверами иначе, поэтому может работать там, где ваш заблокирован. После переключения нужно будет добавить ссылку в приложение. |
| `mirror.modeAction` | Switch to {mode} | Переключиться на «{mode}» |

## `mirrorSuggest` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `mirrorSuggest.title` | The main link may be blocked in {country} | Основная ссылка может быть заблокирована в этой стране: {country} |
| `mirrorSuggest.body` | Your app fetches your key from our main website, and networks in {country} often block it. A mirror link serves the same key from a different host that is harder to block. | Приложение получает ваш ключ с нашего основного сайта, а сети в вашей стране ({country}) часто его блокируют. Зеркальная ссылка отдаёт тот же ключ с другого хоста, который труднее заблокировать. |
| `mirrorSuggest.recommend` | We recommend adding a mirror link to your app instead of the main link. | Рекомендуем добавить в приложение зеркальную ссылку вместо основной. |
| `mirrorSuggest.create` | Create a mirror link | Создать зеркальную ссылку |
| `mirrorSuggest.chooseLabel` | Which link should your app use? | Какую ссылку использовать в приложении? |
| `mirrorSuggest.optionMirror` | Mirror link | Зеркальная ссылка |
| `mirrorSuggest.optionMirrorHint` | Served from another host, harder to block. | С другого хоста, труднее заблокировать. |
| `mirrorSuggest.optionMain` | Main link | Основная ссылка |
| `mirrorSuggest.optionMainHint` | Served from our main website. | С нашего основного сайта. |
| `mirrorSuggest.recommended` | Recommended | Рекомендуем |
| `mirrorSuggest.chooseHint` | Copy, download, the QR code and the app buttons below use the link you pick. Clash and sing-box apps read the mirror in their own format: use the link under each one below. | Копирование, скачивание, QR-код и кнопки приложений ниже используют выбранную ссылку. Приложения Clash и sing-box читают зеркало в собственном формате: берите ссылку под каждым из них ниже. |

## `rawconfig` — The raw-configuration viewer (privacy mode delivers config text, not a URL).

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `rawconfig.disclosure` | Show raw configuration | Показать необработанную конфигурацию |
| `rawconfig.title` | Your configuration | Ваша конфигурация |
| `rawconfig.explainer` | Your full VPN configuration, fetched over an encrypted channel so it never crosses a CDN in plain text. Copy it into your app by hand instead of using a subscription link. | Полная конфигурация вашего VPN, полученная по зашифрованному каналу, поэтому она никогда не проходит через CDN в открытом виде. Вставьте её в приложение вручную вместо ссылки подписки. |
| `rawconfig.addHint` | Paste these server entries into your VPN app manually. | Вставьте эти записи серверов в своё VPN-приложение вручную. |
| `rawconfig.confirmTitle` | Show the raw configuration? | Показать необработанную конфигурацию? |
| `rawconfig.confirmBody` | These connection details are a snapshot and can change at any time, so a copied configuration may stop working without warning. In Freedom Mode, your subscription link is the best way to connect - it updates automatically when servers change. | Эти данные для подключения верны только на текущий момент и могут измениться в любое время, поэтому скопированная конфигурация может перестать работать без предупреждения. В режиме свободного интернета лучше всего подключаться по ссылке подписки: она обновляется автоматически, когда серверы меняются. |
| `rawconfig.confirmCta` | Show configuration | Показать конфигурацию |

## `advanced` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `advanced.disclosure` | Advanced settings | Расширенные настройки |
| `advanced.someOn` | Changed | Изменено |
| `advanced.explainer` | Options for the configuration your apps download through your subscription link and mirror links. They apply to Clash and Mihomo apps such as Clash Verge, FlClash, Clash Meta for Android, Clash Party and Stash. | Параметры конфигурации, которую приложения скачивают по вашей ссылке подписки и зеркальным ссылкам. Они действуют для приложений Clash и Mihomo, таких как Clash Verge, FlClash, Clash Meta for Android, Clash Party и Stash. |
| `advanced.confirmTitle` | Change advanced settings? | Изменить расширенные настройки? |
| `advanced.confirmBody` | These settings change the configuration your apps download. Leave them as they are unless you know you need them: the wrong setting can stop websites from loading while you are connected. | Эти настройки меняют конфигурацию, которую скачивают ваши приложения. Не трогайте их, если не уверены, что они вам нужны: из-за неверной настройки сайты могут не открываться, пока вы подключены. |
| `advanced.confirmCta` | Show advanced settings | Показать расширенные настройки |
| `advanced.ownResolver.label` | I run my own DNS resolver | У меня свой DNS-резолвер |
| `advanced.ownResolver.help` | For a DNS resolver on this device, such as dnscrypt-proxy. Your app then answers name lookups with real addresses instead of placeholder ones, so your resolver never keeps an address that stops working. | Для DNS-резолвера на этом устройстве, например dnscrypt-proxy. Приложение будет отвечать на запросы имён настоящими адресами, а не условными, поэтому ваш резолвер не запомнит адрес, который перестанет работать. |
| `advanced.ownResolver.appHint` | Your app's own TUN setting still sends DNS (port 53) through the VPN. Apps such as FlClash and Clash Verge set this DNS hijack in their own settings, not in this configuration. | Собственная настройка TUN в приложении по-прежнему отправляет DNS (порт 53) через VPN. FlClash, Clash Verge и подобные приложения задают этот перехват DNS в своих настройках, а не в этой конфигурации. |
| `advanced.applyHint` | Changes reach your app the next time it updates your subscription. To apply them sooner, wait a minute after saving, then update the subscription in your app. | Изменения попадут в приложение, когда оно в следующий раз обновит подписку. Чтобы применить их раньше, подождите минуту после сохранения и обновите подписку в приложении. |
| `advanced.saved` | Advanced settings saved | Расширенные настройки сохранены |

## `region` — The "Where are you connecting from?" question (account page, sign-up, mirror request). On the account page a "Why we ask" dropdown lists `whyNames`..`whyPlace` as bullet points under `whyUse`, so they are lowercase fragments.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `region.title` | Where are you connecting from? | Откуда вы подключаетесь? |
| `region.help` | Leave this on Automatic unless connecting is unreliable. | Оставьте «Автоматически», если подключение работает стабильно. |
| `region.why` | Why we ask | Почему мы спрашиваем |
| `region.whyUse` | We use it only to choose what works where you are: | Ответ нужен нам только для того, чтобы выбрать то, что работает там, где вы находитесь: |
| `region.whyNames` | the website names your key uses | имена сайтов, которые использует ваш ключ |
| `region.whyAddresses` | the addresses it connects to first | адреса, к которым он подключается в первую очередь |
| `region.whyMode` | the connection mode we suggest | режим подключения, который мы предлагаем |
| `region.whyPlace` | where a new key is placed, if you pick a country | место для нового ключа, если вы выберете страну |
| `region.whyApps` | the apps we suggest for an iPhone (each country has its own App Store) | приложения, которые мы предлагаем для iPhone (в каждой стране свой App Store) |
| `region.whyKept` | It is kept with your key, deleted with it, and never shared. | Ответ хранится вместе с вашим ключом, удаляется вместе с ним и никогда никому не передаётся. |
| `region.whyDetect` | On Automatic, we keep the country we guess from your connection and forget it {days} days after we last see you there. | Если выбрано «Автоматически», мы храним страну, которую предполагаем по вашему подключению, и забываем её через {days} дн. после того, как в последний раз видели вас там. |
| `region.automatic` | Automatic | Автоматически |
| `region.elsewhere` | Somewhere else, or I'd rather not say | Другое место или не хочу говорить |
| `region.guessed` | We think you're connecting from {country}. | Похоже, вы подключаетесь из этой страны: {country}. |
| `region.chosen` | You told us you're connecting from {country}. | Вы указали, что подключаетесь из этой страны: {country}. |
| `region.chosenElsewhere` | You opted out: we do not use your location. | Вы отказались: мы не используем ваше местоположение. |
| `region.change` | Change | Изменить |
| `region.saved` | Saved. Refresh your app to pick up the change. | Сохранено. Обновите подписку в приложении, чтобы изменения вступили в силу. |
| `region.failed` | That did not save. Try again. | Не удалось сохранить. Попробуйте снова. |
| `region.tooOften` | You can change your country a few times a day. Try again tomorrow. | Страну можно менять несколько раз в день. Попробуйте снова завтра. |
| `region.exitFaster` | From {country}, {location} is usually faster than where your key is now. | Для вашей страны ({country}) локация {location} обычно быстрее той, где сейчас ваш ключ. |
| `region.exitMove` | Move my key there | Перенести ключ туда |
| `region.exitConfirm` | Your key moves there once. Your link stays the same, so there is nothing to import again, and you stay on Automatic. | Ключ будет перенесён туда один раз. Ссылка останется прежней, поэтому заново импортировать ничего не нужно, и у вас останется выбрано «Автоматически». |
| `region.exitMoveNow` | Move it | Перенести |
| `region.exitMoved` | Your key moved. Refresh your app to pick up the change. | Ключ перенесён. Обновите подписку в приложении, чтобы изменения вступили в силу. |
| `region.exitFailed` | Your key did not move. Try again later. | Ключ не перенесён. Попробуйте позже. |
| `region.signupHelp` | We use this to give you server names and addresses that work in your country. It's saved with your key, never shared, and you can change it any time on your account page. | Так мы сможем дать вам имена серверов и адреса, которые работают в вашей стране. Ответ хранится вместе с ключом, никому не передаётся, и его можно изменить в любое время на странице аккаунта. |
| `region.choose` | Choose one | Выберите вариант |
| `region.prefilled` | We filled this in from your connection. Change it if it's wrong. | Мы определили это по вашему подключению. Если неверно, измените. |
| `region.required` | Choose where you're connecting from, or pick Somewhere else. | Выберите, откуда вы подключаетесь, или укажите «Другое место». |
| `region.alsoMirrors` | This also shapes your mirror links. | Это влияет и на ваши зеркальные ссылки. |
| `region.automaticMirrorWarn` | Automatic doesn't apply to mirror links. They won't be set up for any country. | «Автоматически» не действует для зеркальных ссылок. Они не будут настроены ни для какой страны. |

## `delivery` — The connection-mode picker: "Beat censorship" (for censored countries) vs "Maximum privacy" (for open internet), plus the switch-confirmation dialog.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `delivery.privacyWarnTitle` | {mode} probably won't connect from {country} | {mode} вряд ли подключится из вашей страны ({country}) |
| `delivery.privacyWarnBody` | It isn't made to get past blocking. {freedom} is. | Он не предназначен для обхода блокировок. Для этого есть «{freedom}». |
| `delivery.privacyWarnUse` | Use {freedom} | Выбрать «{freedom}» |
| `delivery.privacyWarnStay` | Stay on {freedom} | Оставить «{freedom}» |
| `delivery.privacyWarnAnyway` | Use {mode} anyway | Всё равно выбрать «{mode}» |
| `delivery.leaveRawBody` | This moves your key to {label}. The configuration in your app will stop working, so add your subscription link to your app after you switch. | Ваш ключ перейдёт в режим «{label}». Конфигурация в приложении перестанет работать, поэтому после переключения добавьте в приложение ссылку подписки. |
| `delivery.leaveRawSuccess` | The configuration in your app no longer works. Add your subscription link to your app instead. | Конфигурация в приложении больше не работает. Вместо неё добавьте в приложение ссылку подписки. |
| `delivery.privateSwitchBody` | By default, your old links cannot fetch the new configuration. Copy it from your account to each device after switching. | По умолчанию по старым ссылкам нельзя получить новую конфигурацию. После переключения скопируйте её из аккаунта на каждое устройство. |
| `delivery.keepUnsealedUrls` | Keep my existing links and mirrors. Anyone with a link, including a service that saw it, can then fetch my new configuration without signing in. | Сохранить мои ссылки и зеркала. Любой обладатель ссылки, включая сервис, которому она стала известна, сможет получить новую конфигурацию без входа в аккаунт. |
| `delivery.privateSwitchSuccess` | Copy the new configuration from your account to each device. Your previous subscription links cannot fetch it. | Скопируйте новую конфигурацию из аккаунта на каждое устройство. По прежним ссылкам подписки получить её нельзя. |
| `delivery.title` | Connection mode | Режим подключения |
| `delivery.subtitle` | Not sure? Keep the one that's already picked. Saved on this device only, and you can change it anytime. | Не уверены? Оставьте тот, что уже выбран. Выбор сохраняется только на этом устройстве, и его можно изменить в любое время. |
| `delivery.subtitleServer` | If you have trouble connecting, a different choice can help. Your link stays the same. | Если подключиться не получается, может помочь другой вариант. Ссылка останется прежней. |
| `delivery.subtitleSignup` | Not sure? Keep the one that's already picked. You can change it anytime. | Не уверены? Оставьте тот, что уже выбран. Его можно изменить в любое время. |
| `delivery.freedomTitle` | Freedom Mode | Режим свободного интернета |
| `delivery.freedomAudience` | Gets past blocking. Pick this if websites, apps or VPNs are blocked where you are. | Обходит блокировки. Выберите его, если там, где вы находитесь, блокируют сайты, приложения или VPN. |
| `delivery.freedomBody` | Made to keep connecting on networks that try to stop it. | Создан, чтобы подключаться даже в сетях, которые пытаются этому помешать. |
| `delivery.freedomWsTitle` | WebSocket | WebSocket |
| `delivery.freedomWsBody` | A good first choice. It works in every app we list. | Хороший первый выбор. Работает во всех приложениях из нашего списка. |
| `delivery.freedomRealityTitle` | REALITY | REALITY |
| `delivery.freedomRealityBody` | Harder to block. Try it when WebSocket doesn't connect. You copy the configuration into your app by hand. | Труднее заблокировать. Попробуйте, если WebSocket не подключается. Конфигурацию нужно вставить в приложение вручную. |
| `delivery.freedomRealityLinkBody` | Harder to block. Try it when WebSocket doesn't connect. | Труднее заблокировать. Попробуйте, если WebSocket не подключается. |
| `delivery.freedomAutoTitle` | Automatic | Автоматически |
| `delivery.freedomAutoBody` | Your app tries each way to connect and uses one that works. | Приложение пробует каждый способ подключения и использует тот, который работает. |
| `delivery.bundleIncludes` | Includes {modes}. | Включает {modes}. |
| `delivery.bundleHint` | If one stops working, pick another in your app. | Если один способ перестанет работать, выберите в приложении другой. |
| `delivery.freedomXhttpTitle` | XHTTP | XHTTP |
| `delivery.freedomXhttpBody` | One more to try when the others get cut off. It needs an up-to-date Hiddify, v2rayNG, v2rayN, Throne or Clash app. It doesn't work in sing-box or Karing. | Ещё один вариант, если остальные обрываются. Нужна свежая версия Hiddify, v2rayNG, v2rayN, Throne или приложения Clash. Не работает в sing-box и Karing. |
| `delivery.privacyTitle` | Privacy Mode | Режим приватности |
| `delivery.privacyAudience` | More privacy where the internet is open. Not made to get past blocking. | Больше приватности там, где интернет открыт. Не предназначен для обхода блокировок. |
| `delivery.privacyBody` | You share one address with everyone else in this mode, so your traffic blends in with theirs. Your configuration stays off other companies' servers. | У вас один общий адрес со всеми, кто использует этот режим, поэтому ваш трафик сливается с чужим. Ваша конфигурация не попадает на серверы других компаний. |
| `delivery.privacyRealityTitle` | REALITY | REALITY |
| `delivery.privacyRealityBody` | Connects straight to our server, with no delivery network (CDN) in between. | Подключается прямо к нашему серверу, без сети доставки контента (CDN) между вами. |
| `delivery.privacyHysteriaTitle` | Hysteria | Hysteria |
| `delivery.privacyHysteriaBody` | Can be quicker on Wi-Fi and mobile data. Some networks block it: if it doesn't connect, pick REALITY. | Может быть быстрее по Wi-Fi и мобильной сети. Некоторые сети его блокируют: если не подключается, выберите REALITY. |
| `delivery.transportLabel` | How your app connects | Как подключается приложение |
| `delivery.recommendedForYou` | Recommended for you | Рекомендуется для вас |
| `delivery.alsoRecommended` | Also recommended | Тоже рекомендуем |
| `delivery.unavailable` | Not available yet | Пока недоступно |
| `delivery.currentUnavailable` | Currently unavailable | Сейчас недоступно |
| `delivery.confirmTitle` | Switch to "{label}"? | Переключиться на «{label}»? |
| `delivery.confirmBody` | This moves your existing key to the {label} servers, keeping the same subscription URL. Your apps keep working and pick up the new servers on their next refresh. | Ваш ключ перейдёт на серверы режима «{label}», а ссылка подписки останется прежней. Приложения продолжат работать и получат новые серверы при следующем обновлении. |
| `delivery.confirmPoint1` | Your key moves to the {label} servers - same subscription URL, nothing to re-import | Ключ перейдёт на серверы режима «{label}». Ссылка подписки та же, заново импортировать ничего не нужно |
| `delivery.confirmPoint2` | Takes effect within a minute - reconnect in your app if it doesn't refresh on its own | Вступит в силу в течение минуты. Если приложение не обновится само, переподключитесь в нём |
| `delivery.confirmPoint3` | Using the raw config? Copy the new one after switching | Используете необработанную конфигурацию? После переключения скопируйте новую |
| `delivery.confirmPointDevices [countPlural=one]` | Your 1 connected device will reconnect to the new servers | {count} подключённое устройство переподключится к новым серверам |
| `delivery.confirmPointDevices [countPlural=other]` | Your {count} connected devices will reconnect to the new servers | {count} подключённого устройства переподключатся к новым серверам |
| `delivery.confirm` | Switch mode | Сменить режим |
| `delivery.working` | Switching… | Переключение… |
| `delivery.switchSuccessTitle` | Switched to "{label}" | Переключено на «{label}» |
| `delivery.switchSuccessBody` | Same subscription URL - your apps will pick up the new servers on their next refresh. | Ссылка подписки та же. Приложения получат новые серверы при следующем обновлении. |
| `delivery.switchFailedTitle` | Could not switch mode | Не удалось сменить режим |
| `delivery.detailsToggle` | More details | Подробнее |
| `delivery.transportHint` | If the one picked doesn't connect, try the next. | Если выбранный способ не подключается, попробуйте следующий. |

## `home` — The public landing page: hero, feature sections, impact section, FAQ intros.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `home.sections.faq` | FAQ | Частые вопросы |
| `home.sections.about` | About | О нас |
| `home.impact.cta` | Make a donation | Сделать пожертвование |
| `home.impact.allowanceTitle` | What every free account gets this month | Что получает каждый бесплатный аккаунт в этом месяце |
| `home.impact.allowanceDonations` | Added by donations | Добавлено пожертвованиями |
| `home.impact.bonusGb` | +{gb} GB | +{gb} ГБ |
| `home.hero.variants.freedom` | A VPN for freedom | VPN для свободы |
| `home.hero.variants.dissidents` | A VPN for dissidents | VPN для инакомыслящих |
| `home.hero.variants.privacy` | A VPN for privacy | VPN для приватности |
| `home.hero.variants.world` | A VPN for the world | VPN для всего мира |
| `home.hero.subtitle` | FreeSocks is built to defeat Internet censorship. Sign up without an email or password, get your key, and connect. Memberships come with {limits}. | FreeSocks создан, чтобы преодолевать интернет-цензуру. Зарегистрируйтесь без почты и пароля, получите ключ и подключайтесь. Что даёт членство: {limits}. |
| `home.hero.impactNote` | Donations made through FreeSocks directly power free users: every donation buys real bandwidth for people in censored countries, right away. | Пожертвования через FreeSocks напрямую помогают бесплатным пользователям: каждое сразу оплачивает реальный трафик для людей в странах с цензурой. |
| `home.hero.impactLink` | See the impact | Посмотреть вклад |
| `home.hero.appLine` | You connect with a free app, such as {apps}. We show you which one to install and how to set it up. | Вы подключаетесь через бесплатное приложение, например {apps}. Мы покажем, какое установить и как его настроить. |
| `home.cta.getMembership` | Get a membership | Оформить членство |
| `home.freeCard.title` | Free tier | Бесплатный тариф |
| `home.privacy.title` | What we store | Что мы храним |
| `home.privacy.subtitle` | FreeSocks is built to know as little about you as possible. | FreeSocks создан для того, чтобы знать о вас как можно меньше. |
| `home.privacy.point1` | We store only a hashed version of your account number - never the number itself. | Мы храним только хеш номера вашего аккаунта и никогда не храним сам номер. |
| `home.privacy.point2` | No email, phone number, or name. We never ask for them. | Ни почты, ни номера телефона, ни имени. Мы никогда их не спрашиваем. |
| `home.privacy.point3` | No logs of the sites you visit or the traffic you send - and we don't store your IP address, on our servers or the VPN nodes. | Никаких журналов посещённых сайтов и отправленного трафика. Ваш IP-адрес мы тоже не храним ни на своих серверах, ни на VPN-узлах. |
| `home.privacy.point4` | We store no payment details - you pay on the provider's own page, and the provider never sees your account or VPN subscription. | Мы не храним платёжные данные. Вы платите на странице платёжного сервиса, и он никогда не видит ваш аккаунт или VPN-подписку. |
| `home.how.title` | How it works | Как это работает |
| `home.how.cta` | Try it now | Попробовать сейчас |
| `home.how.s1.title` | Create a free account | Создайте бесплатный аккаунт |
| `home.how.s1.body` | Pass a quick human check. You get a 32-digit account number to save: it's how you sign back in. | Пройдите быструю проверку, что вы человек. Вы получите 32-значный номер аккаунта. Сохраните его: по нему вы будете входить снова. |
| `home.how.s2.title` | Get your key | Получите ключ |
| `home.how.s2.body` | Your key is what lets an app connect to FreeSocks. One button creates it. | С помощью ключа приложение подключается к FreeSocks. Он создаётся одной кнопкой. |
| `home.how.s3.title` | Add it to a free app | Добавьте его в бесплатное приложение |
| `home.how.s3.body` | Install the app we suggest for your phone or computer, add your key, and tap Connect. We show you each step. | Установите приложение, которое мы предлагаем для вашего телефона или компьютера, добавьте ключ и нажмите «Подключить». Мы покажем каждый шаг. |
| `home.membership.title` | Membership | Членство |
| `home.membership.lead` | Free covers the basics. | Бесплатного тарифа хватает для основного. |
| `home.membership.descriptionFallback` | A FreeSocks membership lifts every limit. | Членство в FreeSocks снимает все ограничения. |
| `home.membership.payNote` | Pay privately with Bitcoin, Monero, or Zcash - or use a card or PayPal. | Платите приватно через Bitcoin, Monero или Zcash либо картой или через PayPal. |
| `home.limits.unlimitedBoth` | unlimited bandwidth and devices | безлимитный трафик и любое число устройств |
| `home.limits.unlimitedBandwidth` | unlimited bandwidth | безлимитный трафик |
| `home.limits.unlimitedDevices` | unlimited devices | любое число устройств |
| `home.limits.bandwidthAndDevices` | {bandwidth} and {devices} | {bandwidth} и {devices} |
| `home.limits.upToDevices [countPlural=one]` | up to 1 device | до {count} устройства |
| `home.limits.upToDevices [countPlural=other]` | up to {count} devices | до {count} устройств |
| `home.donate.title` | Donations buy bandwidth for free users | Пожертвования оплачивают трафик для бесплатных пользователей |
| `home.support.heroLine` | Free accounts are paid for by donations and memberships. | Бесплатные аккаунты оплачиваются пожертвованиями и членством. |
| `home.support.heroLink` | Help keep it free | Помогите сохранить сервис бесплатным |
| `home.support.title` | Free accounts run on your support | Бесплатные аккаунты работают благодаря вашей поддержке |
| `home.support.addMore` | Your donation adds more for everyone. | Ваше пожертвование добавит трафик для всех. |
| `home.support.donateTitle` | Donate | Сделать пожертвование |
| `home.support.donateBody` | Every donation goes into a shared pool that raises this month's allowance for every free account. Give once, anonymously if you like. | Каждое пожертвование идёт в общий запас и увеличивает норму этого месяца для каждого бесплатного аккаунта. Пожертвовать можно один раз и, если хотите, анонимно. |
| `home.support.donateCta` | Donate now | Пожертвовать сейчас |
| `home.support.donateLink` | See where it goes | Посмотреть, на что идут деньги |
| `home.support.memberTitle` | Become a member | Стать участником |
| `home.support.memberBodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | Без месячного лимита, более быстрые серверы и больше локаций на выбор. Ваша оплата также помогает поддерживать бесплатные аккаунты. |
| `home.support.memberBody` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | Более быстрые серверы и больше локаций на выбор. Ваша оплата также помогает поддерживать бесплатные аккаунты. |
| `home.support.perMonth` | a month | в месяц |
| `home.locations.title` | Where our servers are | Где находятся наши серверы |
| `home.locations.subtitle` | You pick a location when you create your key. Members can switch between all of them at any time. | Вы выбираете локацию, когда создаёте ключ. Участники могут переключаться между всеми локациями в любое время. |
| `home.locations.everyone` | Free and members | Для всех |
| `home.locations.members` | Members only | Только для участников |
| `home.locations.statusLink` | Live network status | Состояние сети сейчас |

## `hpke` — The HPKE "encrypted to this server" badge + verification panel.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `hpke.badgeActiveTitle` | Encrypted to this server with HPKE. Click to verify. | Зашифровано для этого сервера с помощью HPKE. Нажмите, чтобы проверить. |
| `hpke.badgeWarnTitle` | Couldn't verify the encryption key. Click to verify out-of-band before entering your account number. | Не удалось проверить ключ шифрования. Прежде чем вводить номер аккаунта, нажмите, чтобы проверить ключ по независимому каналу. |
| `hpke.badgeActiveTitleAdmin` | Sensitive member and admin actions are HPKE-encrypted on this deployment. Click for details. | На этом сервере важные действия участников и администраторов шифруются с помощью HPKE. Нажмите, чтобы узнать подробности. |
| `hpke.badgeWarnTitleAdmin` | Couldn't verify this deployment's encryption key. Click for details and out-of-band verification. | Не удалось проверить ключ шифрования этого сервера. Нажмите, чтобы узнать подробности и проверить его по независимому каналу. |
| `hpke.badgeOff` | TLS | TLS |
| `hpke.badgeOffTitle` | Standard TLS only. Extra HPKE body encryption isn't enabled on this deployment. | Только стандартный TLS. Дополнительное шифрование содержимого запросов с помощью HPKE на этом сервере не включено. |
| `hpke.bannerWarn` | Couldn't verify the encryption key | Не удалось проверить ключ шифрования |
| `hpke.bannerWarnDetail` | Don't enter your account number yet - verify this connection out-of-band first. | Пока не вводите номер аккаунта. Сначала проверьте это соединение по независимому каналу. |
| `hpke.verify` | Verify | Проверить |
| `hpke.verifyTitle` | Verify this connection | Проверьте это соединение |
| `hpke.verifyIntro` | FreeSocks seals your account number and VPN key to this server with HPKE, so a compromised CDN can't read them. These fingerprints identify the keys your browser is using - compare them against the values published out-of-band to be sure they haven't been swapped. | FreeSocks шифрует номер вашего аккаунта и VPN-ключ для этого сервера с помощью HPKE, поэтому взломанная CDN не сможет их прочитать. Эти отпечатки показывают, какие ключи использует ваш браузер. Сравните их со значениями, опубликованными по независимому каналу, чтобы убедиться, что ключи не подменили. |
| `hpke.protectHeading` | What this protects | Что это защищает |
| `hpke.protectScope` | Your account number and key are encrypted to this server with HPKE, so the network and any CDN in front of it can't read them. | Номер аккаунта и ключ шифруются для этого сервера с помощью HPKE, поэтому ни сеть, ни CDN перед сервером не могут их прочитать. |
| `hpke.protectServerReads` | FreeSocks itself can read them to set up your account, so this protects you from the network in between, not from the server. | Сам FreeSocks может их прочитать, чтобы настроить ваш аккаунт. Поэтому это защищает вас от сети между вами и сервером, но не от самого сервера. |
| `hpke.protectTunnel` | It's separate from your VPN connection, which is encrypted on its own. | Это не связано с вашим VPN-подключением: оно шифруется отдельно. |
| `hpke.protectAdmin` | On the admin dashboard, sensitive actions - creating API tokens, invites, and membership codes, and uploading backend, billing, or storage credentials - are HPKE-encrypted to this server too. Routine reads and settings use TLS, your passkey, and proof-of-possession. | В панели администратора важные действия (создание токенов API, приглашений и кодов членства, загрузка учётных данных бэкенда, оплаты или хранилища) тоже шифруются для этого сервера с помощью HPKE. Для обычного чтения и настроек используются TLS, ваш пасс-ключ и подтверждение владения ключом. |
| `hpke.fingerprintsHeading` | Key fingerprints | Отпечатки ключей |
| `hpke.fpHpke` | Server key (HPKE / X-Wing) | Ключ сервера (HPKE / X-Wing) |
| `hpke.fpKid` | Key id | Идентификатор ключа |
| `hpke.fpManifest` | Manifest key (Ed25519) | Ключ манифеста (Ed25519) |
| `hpke.fpManifestPq` | Manifest key (ML-DSA-65, post-quantum) | Ключ манифеста (ML-DSA-65, постквантовый) |
| `hpke.fpSuite` | Cipher suite | Набор шифров |
| `hpke.copy` | Copy | Копировать |
| `hpke.copied` | Copied | Скопировано |
| `hpke.attestationHeading` | Live server attestation | Проверка работающего сервера |
| `hpke.attestationOk` | Verified - the server is attesting a valid key signed by the manifest key your app trusts. | Проверено: сервер подтверждает действующий ключ, подписанный ключом манифеста, которому доверяет ваше приложение. |
| `hpke.attestationEpoch` | Current key {kid}, expires {expiry}. | Текущий ключ {kid}, истекает {expiry}. |
| `hpke.attestationFail` | Could not verify the server's current key - a network problem, or a CDN tampering with the key endpoint. Verify out-of-band before continuing. | Не удалось проверить текущий ключ сервера. Причина в проблеме с сетью, или CDN подменяет ответ с ключом. Прежде чем продолжить, проверьте ключ по независимому каналу. |
| `hpke.attestationUnreachable` | The live key check is temporarily unavailable. Your connection still uses the verified key built into the app. | Проверка текущего ключа временно недоступна. Ваше соединение по-прежнему использует проверенный ключ, встроенный в приложение. |
| `hpke.attestationStale` | The server isn't publishing a current rotating key right now, so your connection is using the verified key built into the app. Nothing here suggests tampering. | Сейчас сервер не публикует действующий сменный ключ, поэтому ваше соединение использует проверенный ключ, встроенный в приложение. Ничто здесь не указывает на вмешательство. |
| `hpke.attestationUnconfigured` | Live key checking isn't set up on this build. | В этой сборке проверка текущего ключа не настроена. |
| `hpke.compareHeading` | How to verify | Как проверить |
| `hpke.compareBody` | Compare the fingerprints above against the values published through a channel this server doesn't control. They must match. | Сравните отпечатки выше со значениями, опубликованными по каналу, который этот сервер не контролирует. Они должны совпадать. |
| `hpke.channelRelease` | Signed release notes | Подписанные примечания к выпуску |
| `hpke.channelSource` | Source code (rebuild to compare) | Исходный код (соберите сами и сравните) |
| `hpke.channelOnion` | Tor mirror | Зеркало в Tor |
| `hpke.dnsHeading` | Verify via DNS | Проверка через DNS |
| `hpke.dnsBody` | Look the pin up yourself in a terminal, through your own DNS resolver - a path that doesn't run through this site or its CDN. The answer should contain the same fingerprints shown above. (If it returns nothing, the operator may not have published the record yet; use the signed release instead.) | Найдите это значение сами в терминале через собственный DNS-резолвер: этот путь не проходит через наш сайт или его CDN. В ответе должны быть те же отпечатки, что и выше. (Если ответ пустой, возможно, оператор ещё не опубликовал запись. Тогда используйте подписанный релиз.) |
| `hpke.dnsCommand` | Run this in a terminal | Выполните это в терминале |
| `hpke.dnsExpected` | It should return | Ответ должен быть таким |
| `hpke.dnsCaveat` | Independent only if your DNS isn't run by the same company as the CDN; a DNSSEC-validating resolver is best. For full assurance, confirm the same values in the signed release too. | Такая проверка независима, только если ваш DNS обслуживает не та же компания, что и CDN. Лучше всего подойдёт резолвер с проверкой DNSSEC. Для полной уверенности сверьте те же значения и в подписанном релизе. |
| `hpke.verifierExtension` | A verifier browser extension that re-checks this build on every visit is planned, but not available yet. | Планируется выпуск расширения для браузера, которое будет повторно проверять эту сборку при каждом посещении, но пока оно недоступно. |
| `hpke.verifierExtensionInstall` | Install the verifier extension - it re-checks this build against the published one on every visit (the strongest protection against a tampered page). | Установите расширение для проверки: при каждом посещении оно сверяет эту сборку с опубликованной (самая надёжная защита от подменённой страницы). |
| `hpke.caveat` | This in-page check is a convenience. A tampered page could lie about its own status, so the real proof comes from comparing these values somewhere outside this server, such as the DNS lookup above or a published release. | Проверка на этой странице сделана для удобства. Подменённая страница может солгать о своём состоянии, поэтому настоящим доказательством будет только сравнение этих значений где-то вне этого сервера, например через DNS-запрос выше или опубликованный релиз. |
| `hpke.close` | Close | Закрыть |

## `deviceRevoke` — The disconnect-a-device confirmation dialog.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `deviceRevoke.title` | Revoke this device? | Отключить это устройство? |
| `deviceRevoke.body` | The device ending …{suffix} will be disconnected and its slot freed. It can reconnect later by re-importing your subscription URL. | Устройство, которое заканчивается на …{suffix}, будет отключено, и его место освободится. Позже оно сможет подключиться снова, если заново импортировать ссылку подписки. |
| `deviceRevoke.confirm` | Revoke device | Отключить устройство |
| `deviceRevoke.working` | Revoking… | Отключение… |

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

## `switchServer` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `switchServer.action` | Switch server | Сменить сервер |
| `switchServer.title` | Move to another server in the same location? | Перейти на другой сервер в той же локации? |
| `switchServer.body` | For when your current server is the problem - blocked, slow, or unreliable. We move your key to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | Это поможет, если проблема в текущем сервере: он заблокирован, медленный или работает нестабильно. Мы перенесём ваш ключ на другой сервер в той же локации. Ссылка подписки останется прежней, поэтому заново импортировать ничего не нужно. |
| `switchServer.bodyWithServer` | For when your current server is the problem - blocked, slow, or unreliable. We move your key off {server} to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | Это поможет, если проблема в текущем сервере: он заблокирован, медленный или работает нестабильно. Мы перенесём ваш ключ с сервера {server} на другой сервер в той же локации. Ссылка подписки останется прежней, поэтому заново импортировать ничего не нужно. |
| `switchServer.reasonLegend` | What's wrong with your current server? | Что не так с текущим сервером? |
| `switchServer.reasonSlow` | It's slow | Он медленный |
| `switchServer.reasonBlocked` | It's blocked where I am | Он заблокирован там, где я нахожусь |
| `switchServer.reasonDisconnects` | It keeps disconnecting | Соединение постоянно обрывается |
| `switchServer.reasonOther` | Something else | Другое |
| `switchServer.point1` | Your apps pick up the new server on their next refresh | Приложения получат новый сервер при следующем обновлении |
| `switchServer.point2` | Your account and the data you have left are unchanged | Аккаунт и оставшийся трафик не изменятся |
| `switchServer.point3` | If your key has to be recreated on another server, your devices reconnect and register again | Если ключ придётся заново создать на другом сервере, ваши устройства переподключатся и снова зарегистрируются |
| `switchServer.confirm` | Move my key | Перенести ключ |
| `switchServer.working` | Moving… | Переносим… |
| `switchServer.done` | Your key has moved to a different server. | Ваш ключ перенесён на другой сервер. |
| `switchServer.failed` | Could not move your key | Не удалось перенести ключ |
| `switchServer.vsNewKey` | If the subscription URL itself stopped working everywhere, or you think someone else has it, use "Create a new key" instead - that replaces the URL. | Если сама ссылка подписки перестала работать везде или вы думаете, что она есть у кого-то ещё, нажмите «Создать новый ключ»: тогда ссылка будет заменена. |
| `switchServer.actionIn` | Switch server in {location} | Сменить сервер в локации {location} |
| `switchServer.titleIn` | Move to another server in {location}? | Перейти на другой сервер в локации {location}? |
| `switchServer.vsLocation` | Want to connect from a different city instead? Use "Switch location". | Хотите подключаться через другой город? Нажмите «Сменить локацию». |

## `returnQuestion` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `returnQuestion.title` | Welcome back. One quick question | С возвращением. Один короткий вопрос |
| `returnQuestion.question` | You have not used this key for a while. What was the main reason? | Вы давно не пользовались этим ключом. Какая была главная причина? |
| `returnQuestion.answer.couldNotConnect` | I could not get it to connect | Не получалось подключиться |
| `returnQuestion.answer.stoppedWorking` | It stopped working or kept dropping | Перестало работать или постоянно обрывалось |
| `returnQuestion.answer.tooSlow` | It was too slow | Было слишком медленно |
| `returnQuestion.answer.noNeed` | I did not need a VPN for a while | Какое-то время VPN был мне не нужен |
| `returnQuestion.answer.preferOther` | It worked, but I prefer another VPN | Всё работало, но мне больше нравится другой VPN |
| `returnQuestion.answer.notSureSafe` | I was not sure it was safe | Были сомнения, что это безопасно |
| `returnQuestion.answer.other` | Something else | Другое |
| `returnQuestion.send` | Send answer | Отправить ответ |
| `returnQuestion.skip` | Skip | Пропустить |
| `returnQuestion.privacy` | You do not have to answer. We only add your answer to a weekly count. It is not saved with your account. | Отвечать не обязательно. Мы только прибавляем ваш ответ к недельному подсчёту. Он не сохраняется вместе с вашим аккаунтом. |
| `returnQuestion.failed` | Your answer was not sent. Please try again. | Ваш ответ не отправлен. Пожалуйста, попробуйте снова. |
| `returnQuestion.thanksTitle` | Thank you | Спасибо |
| `returnQuestion.thanksBody` | Your answer was counted. | Ваш ответ учтён. |
| `returnQuestion.helpBody` | If it still does not work, here are some steps to try. | Если всё ещё не работает, попробуйте эти шаги. |
| `returnQuestion.helpAction` | Get help connecting | Помощь с подключением |

## `report` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `report.action` | Report issue | Сообщить о проблеме |
| `report.title` | Report a connection problem | Сообщить о проблеме с подключением |
| `report.body` | Tell us what's going wrong. Nothing about your key or account changes. | Расскажите, что не работает. Ваш ключ и аккаунт никак не изменятся. |
| `report.reasonLegend` | What's the problem? | В чём проблема? |
| `report.connectionLegend` | Which connection were you using? | Какое подключение вы использовали? |
| `report.connectionUnsure` | Not sure | Не знаю |
| `report.connectionTwoEntriesHint` | Your app has two entries for each address. If the one marked Encrypted does not connect, try the other one before you report. | В приложении для каждого адреса есть две записи. Если запись с пометкой Encrypted («зашифровано») не подключается, попробуйте другую, прежде чем сообщать о проблеме. |
| `report.reasonCantConnect` | I can't connect at all | Совсем не удаётся подключиться |
| `report.reasonSlow` | It connects, but it's very slow | Подключается, но очень медленно |
| `report.reasonDisconnects` | It keeps disconnecting | Соединение постоянно обрывается |
| `report.reasonBlockedSite` | A site or app won't load through the VPN | Сайт или приложение не загружается через VPN |
| `report.reasonAppProblem` | The VPN app itself is giving me trouble | Проблема в самом VPN-приложении |
| `report.reasonOther` | Something else | Другое |
| `report.tellUsMore` | Need to tell us more? Email us: | Хотите рассказать подробнее? Напишите нам: |
| `report.nothingChanges` | Reporting changes nothing on your account. If you need a fix right now, try "Switch server" or "Create a new key". | Сообщение ничего не меняет в вашем аккаунте. Если решение нужно прямо сейчас, попробуйте «Сменить сервер» или «Создать новый ключ». |
| `report.confirm` | Send report | Отправить сообщение |
| `report.working` | Sending… | Отправка… |
| `report.done` | Report sent | Сообщение отправлено |
| `report.doneBody` | Thank you. Reports like this show us where things are breaking. If you need a fix right now, try "Switch server". | Спасибо. Такие сообщения показывают нам, где что-то ломается. Если решение нужно прямо сейчас, попробуйте «Сменить сервер». |
| `report.failed` | Could not send the report | Не удалось отправить сообщение |

## `telemetry` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `telemetry.sendLabel` | Include connection details | Добавить сведения о подключении |
| `telemetry.sendExplainer` | This helps us see patterns, like one network or region blocking us. Only the values shown below are sent. They are not tied to your account, and your IP address is never included. | Это помогает нам замечать закономерности, например что нас блокирует одна сеть или один регион. Отправляются только значения, показанные ниже. Они не связаны с вашим аккаунтом, и ваш IP-адрес никогда не включается. |
| `telemetry.countryLabel` | Country | Страна |
| `telemetry.cityLabel` | City | Город |
| `telemetry.asnLabel` | Network (ASN) | Сеть (ASN) |
| `telemetry.notSet` | Not set | Не указано |
| `telemetry.editHint` | Check these before sending. If you are connected to FreeSocks right now, they may show our server's network instead of yours. Fix anything that looks wrong, or clear it. | Проверьте эти данные перед отправкой. Если вы сейчас подключены к FreeSocks, здесь может быть указана сеть нашего сервера, а не ваша. Исправьте то, что выглядит неверно, или удалите. |

## `direct` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `direct.coinLabel` | Coin and network | Монета и сеть |
| `direct.coinHint` | Pick the network your wallet or exchange will send on. You pay on this page; you are not sent anywhere else. | Выберите сеть, через которую будет отправлять ваш кошелёк или биржа. Вы платите на этой странице и никуда больше не переходите. |
| `direct.title` | Send your payment | Отправьте платёж |
| `direct.waiting` | Waiting for your payment. This page updates by itself. | Ждём ваш платёж. Эта страница обновляется сама. |
| `direct.timeLeft` | Time left | Осталось времени |
| `direct.methodLabel` | Payment method | Способ оплаты |
| `direct.sendExactly` | Send exactly {amount} {unit} on {network}. | Отправьте ровно {amount} {unit} в сети {network}. |
| `direct.networkWarning` | Send only on {network}. Money sent on any other network is lost. | Отправляйте только в сети {network}. Деньги, отправленные в любой другой сети, будут потеряны. |
| `direct.lightningOnly` | Pay this invoice from a Lightning wallet. | Оплатите этот счёт из кошелька Lightning. |
| `direct.amountLabel` | Amount ({unit}) | Сумма ({unit}) |
| `direct.addressLabel` | {network} address | Адрес ({network}) |
| `direct.invoiceLabel` | Lightning invoice | Счёт Lightning |
| `direct.memoLabel` | Memo / tag | Мемо / тег |
| `direct.memoWarning` | Include this memo (also called tag or destination tag). Without it the payment cannot be matched to you. | Обязательно укажите это мемо (его также называют тегом или тегом назначения). Без него мы не сможем определить, что платёж ваш. |
| `direct.copyLabel` | Copy {what} | Скопировать: {what} |
| `direct.qrAddressOnly` | QR has the address only. Enter the amount yourself. | В QR-коде только адрес. Сумму введите сами. |
| `direct.qrWithAmount` | QR includes the amount. | В QR-коде уже указана сумма. |
| `direct.seenBody` | We have seen your payment. It activates automatically once it confirms. | Мы видим ваш платёж. Всё активируется автоматически, как только он подтвердится. |
| `direct.showDetails` | Show payment details | Показать данные для оплаты |
| `direct.expiredTitle` | This payment address has expired | Срок действия этого платёжного адреса истёк |
| `direct.expiredBody` | Don't send anything to it. Start again to get a fresh address and amount. | Ничего на него не отправляйте. Начните заново, чтобы получить новый адрес и сумму. |
| `direct.startAgain` | Start again | Начать заново |
| `direct.hostedFallback` | Prefer the payment provider's own page? | Удобнее на странице платёжного сервиса? |
| `direct.hostedFallbackLink` | Open it instead | Открыть её |
| `direct.lightning` | Lightning | Lightning |
| `direct.bitcoinOnchain` | Bitcoin (on-chain) | Bitcoin (ончейн) |
| `direct.allCoins` | All coins | Все монеты |
| `direct.needsMemo` | needs memo | нужно мемо |
| `direct.coinsLoading` | Loading coins… | Загружаем монеты… |
| `direct.searchLabel` | Search coins | Поиск монет |
| `direct.searchPlaceholder` | Search {count} coins by name or network | Поиск по названию или сети (монет: {count}) |
| `direct.noMatch` | No coin matches. Try the coin's name, like USDT, or its network, like Tron. | Ничего не найдено. Введите название монеты, например USDT, или её сеть, например Tron. |
| `direct.pickedCoin` | Selected: {coin} on {network} | Выбрано: {coin} в сети {network} |

## `bot` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `bot.closed` | The FreeSocks gift shop is closed right now. You can still get FreeSocks on our website: {site} | Магазин подарочных кодов FreeSocks сейчас закрыт. Получить FreeSocks по-прежнему можно на нашем сайте: {site} |
| `bot.welcome` | Buy FreeSocks membership gift codes here.<br><br>Each code adds membership to any FreeSocks account. Redeem it in the app under Account, then Redeem a code. This bot never asks for your account number.<br><br>The official FreeSocks bot is the one linked from {site} | Здесь можно купить подарочные коды членства FreeSocks.<br><br>Каждый код добавляет членство любому аккаунту FreeSocks. Активируйте его в приложении: «Мой аккаунт», затем «Активировать код». Этот бот никогда не спрашивает номер аккаунта.<br><br>Официальный бот FreeSocks только тот, на который ведёт ссылка с {site} |
| `bot.buttonBuy` | Buy gift codes | Купить подарочные коды |
| `bot.buttonPrivacy` | What this bot stores | Что хранит этот бот |
| `bot.buttonLanguage` | Language | Язык |
| `bot.buttonBack` | Back | Назад |
| `bot.chooseLanguage` | Choose a language. | Выберите язык. |
| `bot.chooseDuration` | How long should each code last? | На какой срок нужен каждый код? |
| `bot.chooseQuantity` | How many codes? | Сколько кодов? |
| `bot.durationOne` | 1 month | 1 месяц |
| `bot.durationMany` | {months} months | {months} мес. |
| `bot.starsAmount` | {stars} Stars | {stars} Telegram Stars |
| `bot.orderSummary` | {quantity} x {duration} gift codes | Подарочные коды: {quantity} x {duration} |
| `bot.failed` | This payment did not go through. Start a new one with /buy. | Этот платёж не прошёл. Начните новый: /buy |
| `bot.orderNotFound` | That order was not found. Start a new one with /buy. | Этот заказ не найден. Начните новый: /buy |
| `bot.codesTitle` | Your FreeSocks gift codes: | Ваши подарочные коды FreeSocks: |
| `bot.codesHelp` | Each code gives {duration} of FreeSocks membership. Redeem it in the app: Account, then Redeem a code. A code works once, and anyone who has it can use it, so share them carefully.<br><br>Save them now, then tap the button below to delete this message from the chat. | Каждый код даёт {duration} членства FreeSocks. Активируйте его в приложении: «Мой аккаунт», затем «Активировать код». Код срабатывает один раз, и использовать его может любой, у кого он есть, поэтому делитесь кодами осторожно.<br><br>Сохраните их сейчас, затем нажмите кнопку ниже, чтобы удалить это сообщение из чата. |
| `bot.buttonSaved` | Saved, delete this message | Коды сохранены, удалить сообщение |
| `bot.buttonRedeem` | Redeem on the website | Активировать на сайте |
| `bot.codesGone` | These codes were already shown. If you lost them, contact support and quote order {ref}. | Эти коды уже были показаны. Если вы их потеряли, напишите в поддержку и укажите заказ {ref}. |
| `bot.deleted` | Deleted. Thank you for supporting FreeSocks. | Удалено. Спасибо, что поддерживаете FreeSocks. |
| `bot.orderRef` | Order {ref} | Заказ {ref} |
| `bot.starsTitle` | FreeSocks gift codes | Подарочные коды FreeSocks |
| `bot.starsDescription` | {quantity} x {duration} of FreeSocks membership, as gift codes. | Членство FreeSocks в виде подарочных кодов: {quantity} x {duration} |
| `bot.starsLabel` | Gift codes | Подарочные коды |
| `bot.starsRefused` | This order can no longer be paid. Start a new one with /buy. | Этот заказ больше нельзя оплатить. Начните новый: /buy |
| `bot.privacy` | What this bot stores: for each message Telegram tells it your chat, your Telegram name and your app language. It keeps none of that. It stores only the order (length, number of codes, price and status) under a random reference. The codes are not linked to you or to any FreeSocks account.<br><br>Telegram keeps this chat on its own servers, so delete the codes message once you have saved the codes. Payments are made in Telegram Stars, through Telegram. | Что хранит этот бот: с каждым сообщением Telegram передаёт ему ваш чат, ваше имя в Telegram и язык приложения. Ничего из этого он не сохраняет. Он хранит только заказ (срок, число кодов, цену и статус) под случайным номером. Коды не связаны ни с вами, ни с каким-либо аккаунтом FreeSocks.<br><br>Telegram хранит этот чат на своих серверах, поэтому удалите сообщение с кодами, как только сохраните коды. Платежи проводятся в Telegram Stars, через Telegram. |
| `bot.help` | /buy: buy gift codes<br>/terms: terms of sale<br>/paysupport: help with a payment<br>/language: change the language<br>/privacy: what this bot stores<br><br>Redeem codes in the app or on the website: Account, then Redeem a code. | /buy: купить подарочные коды<br>/terms: условия продажи<br>/paysupport: помощь с платежом<br>/language: сменить язык<br>/privacy: что хранит этот бот<br><br>Активируйте коды в приложении или на сайте: «Мой аккаунт», затем «Активировать код». |
| `bot.rateLimited` | Too many requests. Wait a minute and try again. | Слишком много запросов. Подождите минуту и попробуйте снова. |
| `bot.error` | Something went wrong. Try again in a moment. | Что-то пошло не так. Попробуйте снова чуть позже. |
| `bot.unknown` | Use the buttons, or send /buy to start. | Используйте кнопки или отправьте /buy, чтобы начать. |
| `bot.unavailable` | This is not for sale right now. Start again with /buy. | Сейчас это не продаётся. Начните заново: /buy |
| `bot.commandBuy` | Buy gift codes | Купить подарочные коды |
| `bot.commandLanguage` | Change the language | Сменить язык |
| `bot.commandPrivacy` | What this bot stores | Что хранит этот бот |
| `bot.commandHelp` | Help | Помощь |
| `bot.buttonAccept` | I accept, pay {amount} | Принимаю, оплатить {amount} |
| `bot.buttonTerms` | Terms | Условия |
| `bot.termsAsk` | Before you pay, read the terms of sale below. The button accepts them and opens a Telegram Stars invoice. | Перед оплатой прочитайте условия продажи ниже. Нажимая кнопку, вы принимаете их и открываете счёт в Telegram Stars. |
| `bot.terms` | Terms of sale<br><br>1. You are buying gift codes. Each code adds the stated length of FreeSocks membership to the account it is redeemed on.<br>2. Anyone who has a code can redeem it, once. Keep codes private until you use or give them.<br>3. Codes are shown in this chat as soon as the payment is confirmed. If we cannot deliver them, a Stars payment is refunded in full.<br>4. Codes that were delivered cannot be refunded or exchanged. For a payment problem, use /paysupport.<br>5. FreeSocks is provided as it is. Your network may limit how well it works. | Условия продажи<br><br>1. Вы покупаете подарочные коды. Каждый код добавляет указанный срок членства FreeSocks аккаунту, на котором его активируют.<br>2. Активировать код может любой, у кого он есть, и только один раз. Никому не показывайте коды, пока не используете или не подарите их.<br>3. Коды появляются в этом чате сразу после подтверждения платежа. Если мы не сможем их выдать, платёж в Stars возвращается полностью.<br>4. Выданные коды нельзя вернуть или обменять. Если возникла проблема с платежом, используйте /paysupport.<br>5. FreeSocks предоставляется как есть. Ваша сеть может ограничивать качество его работы. |
| `bot.termsMore` | Full terms: {url} | Полные условия: {url} |
| `bot.paySupport` | Payment problem? Write to {email} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | Проблема с платежом? Напишите на {email} и укажите номер заказа (8 символов, которые показал вам этот бот). Поддержка Telegram и @BotSupport не могут помочь с покупками в этом боте. |
| `bot.paySupportSite` | Payment problem? Contact us through {site} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | Проблема с платежом? Свяжитесь с нами через {site} и укажите номер заказа (8 символов, которые показал вам этот бот). Поддержка Telegram и @BotSupport не могут помочь с покупками в этом боте. |
| `bot.starsNotFulfilled` | We could not fulfil this order, so your Stars were refunded in full. | Мы не смогли выполнить этот заказ, поэтому ваши Stars возвращены полностью. |
| `bot.starsRefundFailed` | We could not fulfil this order and will return your Stars. Use /paysupport and quote order {ref}. | Мы не смогли выполнить этот заказ и вернём ваши Stars. Используйте /paysupport и укажите заказ {ref}. |
| `bot.commandTerms` | Terms of sale | Условия продажи |
| `bot.commandPaySupport` | Help with a payment | Помощь с платежом |
| `bot.orderPrice` | Price: {amount} | Цена: {amount} |
| `bot.priceChanged` | The price changed. Here is the current price; nothing was charged. | Цена изменилась. Вот текущая цена, деньги не списаны. |
| `bot.deleteFailed` | Telegram could not delete the message just now. Tap the button again in a moment. | Сейчас Telegram не смог удалить сообщение. Нажмите кнопку ещё раз чуть позже. |
| `bot.deleteYourself` | Telegram no longer lets the bot delete that message. Please delete it yourself. | Telegram больше не позволяет боту удалить это сообщение. Пожалуйста, удалите его сами. |

## `telegramShop` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `telegramShop.title` | Buy gift codes on Telegram | Купить подарочные коды в Telegram |
| `telegramShop.body` | Our Telegram bot sells FreeSocks membership gift codes, paid in Telegram Stars. Each code adds membership to any FreeSocks account, so you can keep it or give it away. | Наш бот в Telegram продаёт подарочные коды членства FreeSocks за Telegram Stars. Каждый код добавляет членство любому аккаунту FreeSocks, поэтому его можно оставить себе или подарить. |
| `telegramShop.officialLabel` | Our only official bot | Наш единственный официальный бот |
| `telegramShop.officialNote` | It is linked only from this site, and it never asks for your account number. Ignore any other bot that uses our name. | Ссылка на него есть только на этом сайте, и он никогда не спрашивает номер аккаунта. Не доверяйте другим ботам, которые используют наше название. |
| `telegramShop.copyHandle` | Copy the bot's username | Скопировать имя бота |
| `telegramShop.openApp` | Open in Telegram | Открыть в Telegram |
| `telegramShop.openWeb` | Open t.me link | Открыть ссылку t.me |
| `telegramShop.stepsTitle` | How it works | Как это работает |
| `telegramShop.step1` | Open the bot and choose a length and how many codes you want. | Откройте бота и выберите срок и количество кодов. |
| `telegramShop.step2` | Accept the terms and pay with Telegram Stars. Your codes appear in the chat. | Примите условия и оплатите через Telegram Stars. Коды появятся в чате. |
| `telegramShop.step3` | Redeem a code in FreeSocks: Account, then Redeem a code. | Активируйте код в FreeSocks: «Мой аккаунт», затем «Активировать код». |
| `telegramShop.privacy` | Telegram sees that you paid. The bot keeps no chat, and the codes are not linked to you or to your Telegram account. | Telegram видит, что вы заплатили. Бот не хранит переписку, а коды не связаны ни с вами, ни с вашим аккаунтом Telegram. |
| `telegramShop.compact` | You can also buy gift codes for Telegram Stars in our official bot. | Подарочные коды можно также купить за Telegram Stars в нашем официальном боте. |

## `switchLocation` — Miscellaneous strings.

| Key | English | Russian (Русский) |
| --- | --- | --- |
| `switchLocation.action` | Switch location | Сменить локацию |
| `switchLocation.title` | Switch location | Сменить локацию |
| `switchLocation.body` | Pick where your key connects from. Your subscription URL stays the same, so there is nothing to re-import: your apps pick up the new location on their next refresh. | Выберите, через какую локацию подключается ваш ключ. Ссылка подписки останется прежней, поэтому заново импортировать ничего не нужно: приложения получат новую локацию при следующем обновлении. |
| `switchLocation.legend` | Move my key to | Перенести ключ в локацию |
| `switchLocation.current` | You are here | Вы здесь |
| `switchLocation.point1` | Your account and the data you have left are unchanged | Аккаунт и оставшийся трафик не изменятся |
| `switchLocation.point2` | Your devices reconnect and register again | Ваши устройства переподключатся и снова зарегистрируются |
| `switchLocation.confirm` | Move my key | Перенести ключ |
| `switchLocation.working` | Moving… | Переносим… |
| `switchLocation.done` | Your key has moved to {location}. | Ваш ключ перенесён в локацию {location}. |
| `switchLocation.failed` | Could not move your key | Не удалось перенести ключ |
| `switchLocation.noOther` | There is no other location to move to right now. | Сейчас нет другой локации, в которую можно перейти. |
| `switchLocation.memberTitle` | Choosing your location is part of membership | Выбор локации входит в членство |
| `switchLocation.memberBody` | Members can move their key to any of our locations, whenever they like. | Участники могут перенести ключ в любую из наших локаций, когда захотят. |
| `switchLocation.memberBodyFrom` | Your free key stays in {location}. Members can move their key to any of our locations, whenever they like. | Ваш бесплатный ключ остаётся в локации {location}. Участники могут перенести ключ в любую из наших локаций, когда захотят. |
| `switchLocation.memberLocations` | Members can also use: {list} | Участникам также доступны: {list} |
| `switchLocation.memberCta` | See membership | Подробнее о членстве |
| `switchLocation.serverAlt` | Is your server blocked or slow? Switching to another server in the same location is free. | Ваш сервер заблокирован или медленный? Перейти на другой сервер в той же локации можно бесплатно. |
| `switchLocation.serverAltCta` | Switch server instead | Сменить сервер |
