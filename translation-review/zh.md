# FreeSocks translation review — Chinese (中文)

Generated from `messages/en.json` (source of truth) vs `messages/zh.json`.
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

- Edit the **"Chinese (中文)" column** (or add a correction below a row). Rows marked
  ⚠️ MISSING have no translation yet.


## `faq` — The landing-page FAQ (questions + answers).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `faq.title` | Frequently asked questions | 常见问题解答 |
| `faq.tabGeneral` | General | 常规 |
| `faq.tabThreat` | What we protect you from | 我们为你防范什么 |
| `faq.contactPrefix` | For anything else, email | 如有其他问题，请发送邮件至 |
| `faq.contactSuffix` | and include your Support ID. | ，并附上你的支持 ID。 |
| `faq.q1.question` | What is FreeSocks? | FreeSocks 是什么？ |
| `faq.q1.answer` | A free VPN service that helps people in heavily-censored regions reach the open internet. It's operated by Unredacted, a US 501(c)(3) nonprofit. | 这是一项免费的 VPN 服务，帮助身处网络审查严格地区的人们访问开放的互联网。它由美国 501(c)(3) 非营利组织 Unredacted 运营。 |
| `faq.q2.question` | Is it really free? | 真的免费吗？ |
| `faq.q2.answer` | Yes. A free account gives you a working VPN. A paid FreeSocks membership lifts the limits and helps fund free access for others. | 是的。免费账户就能获得可用的 VPN。付费的 FreeSocks 会员可以解除限制，并帮助资助其他人免费使用。 |
| `faq.q3.question` | Do I need to give an email or password? | 我需要提供邮箱地址或密码吗？ |
| `faq.q3.answer` | No. You pass a one-time human check and we generate a 32-digit account number - that's your only credential. We never ask for an email, phone number, or name. | 不需要。你只需通过一次真人验证，我们就会生成一个 32 位账户号码，这是你唯一的凭证。我们绝不会索要电子邮件、电话号码或姓名。 |
| `faq.q4.question` | What if I lose my account number? | 如果我弄丢了账户号码怎么办？ |
| `faq.q4.answer` | It's the only way back into your account and we can't recover it (we store only a hashed version), so save it in a password manager when you create it. If you lose it, just create a new free account. | 账户号码是重新进入账户的唯一方式，我们无法为你找回它（我们只存储哈希版本），因此请在创建时把它保存到密码管理器中。如果弄丢了，只能创建一个新的免费账户。 |
| `faq.q5.question` | How do I connect? | 我该如何连接？ |
| `faq.q5.answer` | Get your key, install the app we suggest for your device, and add your key to it. Your account page shows the app and each step for Android, iPhone, Windows, macOS and Linux. | 获取你的密钥，安装我们为你的设备推荐的应用，然后把密钥添加进去。你的账户页面会显示适用于 Android、iPhone、Windows、macOS 和 Linux 的应用以及每个步骤。 |
| `faq.q6.question` | What do you log about me? | 你记录了我的哪些信息？ |
| `faq.q6.answer` | As little as possible: only a hashed version of your account number - never your email, name, or IP address - and no logs of the sites you visit or the traffic you send. | 尽可能少：只有你账户号码的哈希版本，绝不包括你的电子邮件、姓名或 IP 地址，也不记录你访问的网站或你发送的流量。 |
| `faq.q7.question` | The link is blocked where I am. What can I do? | 这个链接在我这里被封锁了，该怎么办？ |
| `faq.q7.answer` | On your account page, open "Trouble connecting?". It can move your key to another server, switch you to another way to connect, or give you a mirror link served from a different host that may not be blocked. | 在你的账户页面，打开“连接有问题？”。你可以在那里把密钥移到另一台服务器、换一种连接方式，或获取一个镜像链接。镜像链接由另一个主机提供，可能没有被封锁。 |
| `faq.q8.question` | Can I buy a membership for someone else? | 我可以为别人购买会员吗？ |
| `faq.q8.answer` | Yes - on your account page use "Buy codes to share" to purchase membership codes you can give to friends or family. Each one works on any account and doesn't affect yours. | 可以。在你的账户页面，使用“购买可分享的礼品码”购买会员礼品码，送给朋友或家人。每个礼品码都适用于任何账户，不会影响你的账户。 |
| `faq.q9.question` | Can I pay anonymously? | 我可以匿名支付吗？ |
| `faq.q9.answer` | Yes. You can pay with cryptocurrency - Bitcoin, or Monero and Zcash for the most privacy - with no account, email, or card. Your membership activates automatically once the payment confirms. | 可以。你可以用加密货币支付，无需账户、电子邮件或银行卡：可选比特币，或隐私性最高的门罗币和 Zcash。付款确认后，你的会员会自动激活。 |
| `faq.q10.question` | Do you own your servers, or rent them? | 你们的服务器是自有的还是租用的？ |
| `faq.q10.answer` | We own our hardware and run it ourselves. Plenty of VPN companies rent theirs from datacenters or cloud hosts, which puts the machine your traffic passes through in someone else's hands - they can be pressured to hand it over, or just quietly copy what is on it. That is a line we are not willing to cross, so we buy and run our own equipment instead. It costs more and we grow slower because of it, but it is the only way the privacy promises on this page actually mean anything. | 硬件归我们所有，并由我们自己运营。许多 VPN 公司从数据中心或云服务商租用服务器，这意味着你流量经过的机器掌握在他人手中：他们可能被迫交出机器，或悄悄复制上面的内容。这是我们不愿跨越的底线，所以我们自己购买并运营设备。这样成本更高，发展也更慢，但只有这样，本页上的隐私承诺才有真正的意义。 |
| `faq.q11.question` | My app says "encryption: none". Is my connection encrypted? | 我的应用显示“encryption: none”。我的连接加密了吗？ |
| `faq.q11.answer` | Yes. Your app always encrypts the connection with TLS 1.3. The "encryption" field is for an optional extra layer inside that connection, and "none" only means that extra layer is off. On REALITY and Hysteria connections the TLS runs from your app to our server, so the extra layer is not needed. On connections that pass through a CDN, the TLS ends at the CDN: apps that support the extra layer get an entry with it on (a long value starting with "mlkem768x25519plus"), so the CDN cannot read what is inside, while an entry that shows "none" there is readable by the CDN. Many current apps also use a post-quantum key exchange, which protects recorded traffic from future quantum computers. | 加密了。你的应用始终使用 TLS 1.3 加密连接。“encryption”这一项指的是该连接内部可选的额外加密层，“none”只表示这个额外加密层没有开启。在 REALITY 和 Hysteria 连接中，TLS 从你的应用直达我们的服务器，因此不需要额外加密层。在经过 CDN 的连接中，TLS 到 CDN 为止：支持额外加密层的应用会得到一个已开启该层的条目（一长串以“mlkem768x25519plus”开头的值），CDN 无法读取其中的内容；而在这类连接中显示“none”的条目，CDN 可以读取。许多新版应用还使用后量子密钥交换，可以防止被录下的流量将来遭量子计算机破解。 |

## `threat` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `threat.subtitle` | An honest look at what this service can and cannot do. Security tools that overpromise get people hurt, so here is exactly where the lines are. | 诚实地说明这项服务能做什么、不能做什么。夸大承诺的安全工具会害人，所以这里把界限一一讲清楚。 |
| `threat.q1.question` | What does FreeSocks protect me from? | FreeSocks 能保护我免受什么？ |
| `threat.q1.answer` | FreeSocks tunnels your traffic through an encrypted VPN connection, so your ISP, mobile carrier, school, or workplace network cannot see which sites you visit or block them. It is built for getting past censorship and for keeping the network you are on from watching what you do. | FreeSocks 通过加密的 VPN 连接传输你的流量，因此你的网络运营商、移动运营商、学校或公司网络无法看到你访问了哪些网站，也无法封锁它们。它的用途是绕过审查，并防止你所在的网络监视你的行为。 |
| `threat.q2.question` | What does FreeSocks NOT protect me from? | FreeSocks 不能保护我免受什么？ |
| `threat.q2.answer` | It does not make you anonymous to sites you sign in to: if you log in to an account, that site knows who you are. It cannot protect a device that is already compromised (spyware, a managed work profile, someone with physical access). And a powerful adversary that can watch traffic at many points on the internet may still correlate patterns. If your safety depends on strong anonymity, use Tor and follow specialist guidance for your situation. | 它无法让你对已登录的网站匿名：只要你登录了某个账户，该网站就知道你是谁。它也无法保护已经被入侵的设备（间谍软件、受管理的工作配置、能物理接触你设备的人）。此外，能在互联网多个节点观察流量的强大对手，仍可能通过流量模式进行关联分析。如果你的安全依赖强匿名，请使用 Tor，并遵循针对你情况的专业指导。 |
| `threat.q3.question` | Can FreeSocks see my traffic? | FreeSocks 能看到我的流量吗？ |
| `threat.q3.answer` | Your traffic exits through our servers, so treat us like any exit: sites you use over HTTPS (almost all of the modern web) stay encrypted end to end and we cannot read their contents. We configure our servers to keep no connection logs, no visited-site logs, and no source IPs, and the control plane never stores your IP address at all. | 你的流量从我们的服务器出口，所以请把我们当作任何出口节点看待：你通过 HTTPS 访问的网站（几乎是现代网络的全部）全程端到端加密，我们无法读取其内容。我们的服务器配置为不保留连接日志、不保留访问网站日志、不记录源 IP，控制面也从不存储你的 IP 地址。 |
| `threat.q4.question` | What happens if a FreeSocks server is seized or compromised? | 如果 FreeSocks 服务器被查扣或入侵，会发生什么？ |
| `threat.q4.answer` | There is nothing identifying on it. Servers hold no names, emails, IPs, or traffic history, because we never collect those in the first place. Access keys can be revoked and reissued quickly, and we can rotate infrastructure without losing accounts. | 上面没有任何能识别你身份的信息。服务器不保存姓名、邮箱、IP 或流量历史，因为我们从一开始就不收集这些。访问密钥可以被快速吊销并重新签发，我们也可以更换基础设施而不丢失账户。 |
| `threat.q5.question` | Can my government or ISP tell that I am using FreeSocks? | 我的政府或运营商能知道我在用 FreeSocks 吗？ |
| `threat.q5.answer` | Sometimes censors can detect that circumvention traffic is in use even when they cannot read it. Our transports are designed to look like ordinary encrypted web traffic, and Internet Freedom Mode routes through infrastructure that is expensive to block. Still, whether use is detectable, and what the consequences are, varies by country. Weigh your local risk. | 有时审查者即使读不到内容，也能检测出翻墙流量的存在。我们的传输协议在设计上模仿普通的加密网页流量，自由模式还会经过封锁代价高昂的基础设施。不过，使用是否可被检测、以及后果如何，因国家而异。请权衡你当地的风险。 |
| `threat.q6.question` | Why should I believe any of this? | 我为什么应该相信这些说法？ |
| `threat.q6.answer` | The control plane is open source, so anyone can read exactly what it stores and check that there is no place a name, email, or IP address could even go. Claims that depend on server configuration (like disabled logging) are documented and enforced by the same code. You still have to trust the operator for the parts you cannot see, as with every VPN; our approach is to minimize what there is to trust. | 控制面是开源的，任何人都可以查看它到底存储了什么，并确认其中根本没有能存放姓名、邮箱或 IP 地址的地方。依赖服务器配置的声明（比如禁用日志）都有文档记录，并由同一份代码强制执行。对于你看不到的部分，你仍然需要信任运营者，所有 VPN 都是如此；我们的做法是把需要信任的东西减到最少。 |
| `threat.q7.question` | Do payments link my identity to my browsing? | 付款会把我的身份和浏览记录关联起来吗？ |
| `threat.q7.answer` | Membership is optional, and payment is handled by outside processors: we never store the payer's name, email, or address, and an order is tied to your account only through an opaque reference. Cryptocurrency options (including Monero) exist for people who do not want a card trail at all. | 会员是可选项，支付由外部支付处理商经手：我们从不存储付款人的姓名、邮箱或地址，订单与你的账户之间只通过一个无含义的引用关联。加密货币选项（包括门罗币）适合不想留下任何银行卡痕迹的人。 |

## `common` — Shared buttons/labels (copy, download, close, working…) used across every page.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `common.copy` | Copy | 复制 |
| `common.copied` | Copied to clipboard | 已复制到剪贴板 |
| `common.copyFailed` | Copy failed - select the text and copy it manually | 复制失败，请选中文本手动复制 |
| `common.download` | Download | 下载 |
| `common.cancel` | Cancel | 取消 |
| `common.close` | Close | 关闭 |
| `common.retry` | Retry | 重试 |
| `common.loading` | Loading… | 加载中… |
| `common.working` | Working… | 处理中… |
| `common.reload` | Reload | 重新加载 |
| `common.language` | Language | 语言 |
| `common.deviceCount [countPlural=one]` | 1 device | 1 台设备 |
| `common.deviceCount [countPlural=other]` | {count} devices | {count} 台设备 |

## `nav` — The site header: navigation buttons, menu, language/theme controls.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `nav.getAccount` | Get a free account | 获取免费账户 |
| `nav.signIn` | Sign in | 登录 |
| `nav.account` | My account | 我的账户 |
| `nav.menu` | Menu | 菜单 |
| `nav.home` | FreeSocks home | FreeSocks 首页 |
| `nav.darkTheme` | Switch to dark theme | 切换到深色主题 |
| `nav.lightTheme` | Switch to light theme | 切换到浅色主题 |

## `captcha` — The proof-of-work human check widget states.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `captcha.initial` | I'm human | 我是真人 |
| `captcha.verifying` | Verifying… | 验证中… |
| `captcha.solved` | Verified | 已验证 |
| `captcha.error` | Check failed - retry | 验证失败，请重试 |
| `captcha.failedTitle` | Couldn't complete the human check. | 无法完成真人验证。 |
| `captcha.failedBody` | The check runs on your device and didn't finish. This is usually a network problem, not something you did wrong. | 该验证在你的设备上运行，但未能完成。这通常是网络问题，而不是你的错。 |
| `captcha.failedTip1` | Wait a moment, then try again | 稍等片刻，然后重试 |
| `captcha.failedTip2` | Try a different network - or a VPN if sites are blocked where you are | 换一个网络试试。如果你所在地区的网站被封锁，可使用 VPN |
| `captcha.failedTip3` | Still stuck? Try a private/incognito window or turn off browser extensions | 仍然无法通过？试试隐私/无痕窗口，或关闭浏览器扩展 |

## `reveal` — The save-your-account-number modal (the 32-digit sign-in number is shown ONCE; users must download it and paste it back to verify). The single most safety-critical copy in the product.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `reveal.title` | Save your account number | 保存你的账户号码 |
| `reveal.subtitle` | You need this number to sign in again. There is no email or password, and we can't get it back for you. | 再次登录时需要这个号码。没有电子邮件或密码，我们也无法为你找回它。 |
| `reveal.cannotRecover` | We cannot recover it for you - not even support can. | 我们无法为你找回它，支持团队也不行。 |
| `reveal.saveHint` | Keep it in your notes, a password manager, or on paper somewhere private. | 把它保存在备忘录或密码管理器中，或写在纸上并放在私密的地方。 |
| `reveal.continue` | Continue | 继续 |
| `reveal.savedConfirmed` | Account number saved and verified | 账户号码已保存并验证 |
| `reveal.downloadFilename` | freesocks-account-number.txt | freesocks-account-number.txt |
| `reveal.leaveWarning` | Your account number is still on screen. If you leave now without saving it, you will not be able to sign in again. | 你的账户号码仍显示在屏幕上。如果现在未保存就离开，你将无法再次登录。 |
| `reveal.saveFile` | Save as a file | 保存为文件 |
| `reveal.copiedHint` | Copied. Paste it into your notes or a password manager now, before you copy anything else. | 已复制。请现在就粘贴到备忘录或密码管理器中，然后再复制其他内容。 |
| `reveal.savedCheckbox` | I saved my number where I can find it again | 我已把号码保存在以后能找到的地方 |
| `reveal.notSavedHere` | You haven't saved or copied it here. If you wrote down all 32 digits, press Continue again. | 你还没有在这里保存或复制它。如果你已抄下全部 32 位数字，请再次点按“继续”。 |

## `support` — The support-ID line (a non-secret handle for contacting support).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `support.label` | Support ID | 支持 ID |
| `support.hint` | Share this if you contact us. It is NOT your sign-in number and grants no access. | 联系我们时请提供它。它不是你的登录号码，也不授予任何访问权限。 |
| `support.copyAria` | Copy your support ID | 复制你的支持 ID |
| `support.emailUs` | Email us: | 发送邮件给我们： |
| `support.getAccountLine` | Questions or problems? Email us at | 有疑问或遇到问题？请发送邮件至 |

## `login` — The sign-in page (account number + optional passkey).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `login.title` | Sign in with your account number | 使用账户号码登录 |
| `login.subtitle` | Enter the 32-digit account number you saved. It's the only way to sign in - there's no email or password to recover. | 输入你保存的 32 位账户号码。这是唯一的登录方式，没有可用于找回的电子邮件或密码。 |
| `login.label` | Account number | 账户号码 |
| `login.show` | Show | 显示 |
| `login.hide` | Hide | 隐藏 |
| `login.submit` | Sign in | 登录 |
| `login.submitting` | Signing in… | 登录中… |
| `login.noAccount` | Don't have an account number yet? | 还没有账户号码？ |
| `login.getOne` | Get a free account | 获取免费账户 |
| `login.failed` | Sign-in failed | 登录失败 |
| `login.success` | Signed in | 已登录 |
| `login.credentialManagement` | Sign in again to manage your account number or passkeys. | 请重新登录以管理账户号码或通行密钥。 |
| `login.sessionExpired` | Please sign in again - your session may have ended. | 请重新登录，你的会话可能已结束。 |
| `login.popBroken` | Your browser can't secure this session because Web Workers are blocked or unavailable. Enable them (check your browser's privacy settings) or try a different browser, then sign in again. | 你的浏览器无法保护此会话，因为 Web Workers 被阻止或不可用。请启用它（检查浏览器的隐私设置）或换用其他浏览器，然后重新登录。 |
| `login.digitProgress` | {count} of {total} digits entered | 已输入 {count} 位，共 {total} 位 |
| `login.or` | or | 或 |

## `passkey` — Optional passkey (Face ID / fingerprint) sign-in management.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `passkey.title` | Passkeys | 通行密钥 |
| `passkey.desc` | Sign in with Face ID, Touch ID, a security key, or your password manager - no account number to type. | 使用 Face ID、Touch ID、安全密钥或密码管理器登录，无需输入账户号码。 |
| `passkey.warning` | Heads-up: a passkey saved on your phone or in your browser may sync to your Apple or Google account, which can link this anonymous account to that identity. Use a hardware security key, or skip passkeys, if that matters to you. | 请注意：保存在手机或浏览器中的通行密钥可能会同步到你的 Apple 或 Google 账户，从而把这个匿名账户与该身份关联起来。如果你在意这一点，请使用硬件安全密钥，或不使用通行密钥。 |
| `passkey.unsupported` | This device or browser doesn't support passkeys. | 此设备或浏览器不支持通行密钥。 |
| `passkey.none` | No passkeys yet. Your account number still signs you in. | 还没有通行密钥。你的账户号码仍可用于登录。 |
| `passkey.add` | Add a passkey | 添加通行密钥 |
| `passkey.adding` | Adding… | 添加中… |
| `passkey.added` | Passkey added | 通行密钥已添加 |
| `passkey.addFailed` | Couldn't add the passkey | 无法添加通行密钥 |
| `passkey.remove` | Remove | 移除 |
| `passkey.removed` | Passkey removed | 通行密钥已移除 |
| `passkey.removeFailed` | Couldn't remove the passkey | 无法移除通行密钥 |
| `passkey.deviceLabelLabel` | Device name (optional) | 设备名称（可选） |
| `passkey.deviceLabelPlaceholder` | e.g. My phone | 例如：我的手机 |
| `passkey.addedOn` | Added {date} | 添加于 {date} |
| `passkey.lastUsed` | last used {date} | 最近使用 {date} |
| `passkey.signIn` | Sign in with a passkey | 使用通行密钥登录 |
| `passkey.signingIn` | Authenticating… | 验证中… |
| `passkey.signInFailed` | Passkey sign-in failed | 通行密钥登录失败 |
| `passkey.notNow` | Not now | 暂不 |

## `account` — The signed-in /account dashboard: connection, membership, codes, security tabs.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `account.title` | Your account | 你的账户 |
| `account.tierLabel` | Your plan | 你的套餐 |
| `account.statusActive` | Active | 有效 |
| `account.statusGrace` | Expiring soon | 即将到期 |
| `account.statusDisabled` | Disabled | 已停用 |
| `account.regenerate` | Create a new key | 创建新密钥 |
| `account.switchBackend` | Switch server type | 切换服务器类型 |
| `account.rotate` | Change account number | 更换账户号码 |
| `account.signOut` | Sign out | 退出登录 |
| `account.redeemTitle` | Have a membership code? | 有会员码？ |
| `account.redeemPlaceholder` | FSM-XXXX-XXXX-XXXX | FSM-XXXX-XXXX-XXXX |
| `account.redeemSubmit` | Redeem code | 兑换会员码 |
| `account.redeemSuccess` | Redeemed - you're now on {tier} for {days} more days. | 已兑换。你现在的套餐是 {tier}，还有 {days} 天。 |
| `account.redeemFailed` | That code is not valid, or has already been used. | 该码无效或已被使用。 |
| `account.redeemAriaLabel` | Membership code | 会员码 |
| `account.switchTo` | Switch to {label} | 切换到 {label} |
| `account.devicesTitle` | Connected devices | 已连接设备 |
| `account.lastSeen` | Last seen {date} | 最近活跃 {date} |
| `account.noSubTitle` | No key yet | 还没有密钥 |
| `account.noSubBody` | Create your key to get a link you can use in any compatible VPN app. | 创建你的密钥，获得一个可在任何兼容 VPN 应用中使用的链接。 |
| `account.createSub` | Get my key | 获取我的密钥 |
| `account.creating` | Creating your key… | 正在创建你的密钥… |
| `account.rotateTitle` | Change your account number? | 更换账户号码？ |
| `account.rotateBody` | A new 32-digit number is generated and shown once. Your current number stops working immediately. Anyone who has it loses access. Do this if your number may have leaked. All passkeys on the account will be removed, and other sessions will be signed out. | 将生成一个新的 32 位号码，并且只显示一次。当前号码会立即失效，持有它的任何人都会失去访问权限。如果你的号码可能已泄露，请执行此操作。账户上的所有通行密钥都会被移除，其他会话也会退出登录。 |
| `account.rotateConfirm` | Yes, change it | 是，更换 |
| `account.rotateReplaceKey` | Also replace my key | 同时更换我的密钥 |
| `account.rotateReplaceKeyHint` | Recommended if your number leaked: anyone who saw your key's link loses it too. You will need to re-import the new key on each device. The old link works for 24 more hours. | 如果号码已泄露，建议勾选：看到过你密钥链接的人也将无法再使用它。你需要在每台设备上重新导入新密钥。旧链接还能用 24 小时。 |
| `account.rotating` | Rotating… | 更换中… |
| `account.rotateFailedTitle` | Could not change the account number | 无法更换账户号码 |
| `account.refreshMembership` | Already paid? Check for my membership | 已付款？查询我的会员状态 |
| `account.memberActiveTitle` | Membership active | 会员有效 |
| `account.memberActiveExpiry` | Active until {date} | 有效期至 {date} |
| `account.noServers.title` | This connection mode has no servers right now | 此连接模式目前没有服务器 |
| `account.noServers.body` | Your app can't connect with this key as it is. Pick another connection mode, then refresh your key in the app. | 你的应用目前无法用这个密钥连接。请选择其他连接模式，然后在应用中刷新密钥。 |
| `account.noServers.action` | Pick another connection mode | 选择其他连接模式 |
| `account.udpUnavailable.title` | UDP connection unavailable right now | UDP 连接目前不可用 |
| `account.udpUnavailable.body` | No server is answering your Hysteria connection right now. To stay connected, pick another connection mode, or copy your configuration again later. | 目前没有服务器响应你的 Hysteria 连接。要保持连接，请选择其他连接模式，或稍后重新复制你的配置。 |
| `account.bundleUnavailable.title` | Some ways to connect are off right now | 部分连接方式目前已关闭 |
| `account.bundleUnavailable.body` | Not available right now: {modes}. Your app uses the other ways meanwhile. Copy your configuration again later to get them back. | 目前不可用：{modes}。在此期间，你的应用会使用其他方式。稍后重新复制你的配置，即可恢复这些方式。 |
| `account.appNotice.oldTitle` | One of your apps is too old to connect | 你有一个应用版本太旧，无法连接 |
| `account.appNotice.modeTitle` | One of your apps can't use this connection mode | 你有一个应用无法使用此连接模式 |
| `account.appNotice.oldBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps and add your link to it. Your other apps are not affected. | 过去 7 天内，有一个应用获取了你的链接，但收到的是一条提示，而不是可用的连接。请安装一个受支持的应用，并把你的链接添加进去。你的其他应用不受影响。 |
| `account.appNotice.modeBody` | An app that fetched your link in the last 7 days got a message in place of a connection. Install one of the supported apps, or pick another connection mode. | 过去 7 天内，有一个应用获取了你的链接，但收到的是一条提示，而不是可用的连接。请安装一个受支持的应用，或选择其他连接模式。 |
| `account.appNotice.action` | See supported apps | 查看受支持的应用 |
| `account.map.title` | Where your key lives | 你的密钥所在位置 |
| `account.map.network` | One of {count} FreeSocks locations | FreeSocks 共有 {count} 个位置，这是其中之一 |
| `account.map.aria` | Globe of FreeSocks server locations, highlighting yours | 显示 FreeSocks 服务器位置的地球仪，并突出显示你的位置 |
| `account.tab.connection` | Connection | 连接 |
| `account.tab.membership` | Membership | 会员 |
| `account.tab.gifts` | Gifts & referrals | 礼品与推荐 |
| `account.tab.security` | Security | 安全 |
| `account.refreshing` | Refreshing… | 刷新中… |
| `account.regenSuccessTitle` | New subscription URL generated | 已生成新的订阅链接 |
| `account.regenSuccessBody` | Re-import it on each of your devices. The old URL has stopped working; connections already set up keep working for 24 more hours. | 请在每台设备上重新导入。旧链接已失效；已设置好的连接还能用 24 小时。 |
| `account.regenFailedTitle` | Could not create a new key | 无法创建新密钥 |
| `account.switchSuccessTitle` | Switched to {tier} | 已切换到 {tier} |
| `account.switchSuccessBody` | Check your account for the connection details for your new server type. | 请在你的账户中查看新服务器类型的连接信息。 |
| `account.switchFailedTitle` | Could not switch server type | 无法切换服务器类型 |
| `account.refreshWelcome` | Welcome to {tier} | 欢迎加入 {tier} |
| `account.refreshNoneTitle` | No active membership found yet | 尚未找到有效会员 |
| `account.refreshNoneBody` | If you just paid, give it a moment and try again. | 如果你刚刚付款，请稍等片刻再试。 |
| `account.refreshFailedTitle` | Could not refresh membership | 无法刷新会员状态 |
| `account.graceTitle` | Your account is in a grace period | 你的账户处于宽限期 |
| `account.graceBody` | Your membership has lapsed, so this account will be limited soon. Renew - donate or redeem a membership code below - to keep your plan. | 你的会员已到期，此账户即将受限。要保留你的套餐，请续订：捐款，或在下方兑换会员码。 |
| `account.graceRenewBody` | Your membership has lapsed, so this account will be limited soon. Renew to keep your plan. | 你的会员已到期，此账户即将受限。请续订以保留你的套餐。 |
| `account.disabledTitle` | Your account is currently disabled | 你的账户当前已停用 |
| `account.disabledBody` | New keys and changes are paused on this account. Redeem a membership code below to reactivate it, or contact support and share your Support ID. | 此账户的新密钥与更改已暂停。请在下方兑换会员码以重新激活，或联系支持并提供你的支持 ID。 |
| `account.rotateHint` | Replace your 32-digit account number if it may have leaked - or, if you never saved it, rotate now to get a fresh one you can save. The old one stops working immediately. | 如果你的 32 位账户号码可能已泄露，请更换它。如果你从未保存过号码，也可以现在更换，获得一个可以保存的新号码。旧号码会立即失效。 |
| `account.section.membership.title` | Membership | 会员 |
| `account.section.membership.desc` | Your plan - upgrade, extend, or redeem a membership code. | 你的套餐：升级、续订或兑换会员码。 |
| `account.section.gifts.title` | Gifts & referrals | 礼品与推荐 |
| `account.section.gifts.desc` | Buy codes to share, and invite people you trust. | 购买可分享的礼品码，并邀请你信任的人。 |
| `account.section.codes.title` | Codes & gifts | 会员码与礼品 |
| `account.section.codes.desc` | Redeem a membership code, or buy codes to share with others. | 兑换会员码，或购买会员码与他人分享。 |
| `account.section.security.title` | Account & security | 账户与安全 |
| `account.section.security.desc` | Your support ID and account-number controls. | 你的支持 ID 和账户号码管理。 |
| `account.deviceRevoke` | Revoke | 移除 |
| `account.deviceRevokedTitle` | Device revoked | 设备已移除 |
| `account.deviceRevokedBody` | The slot is free. That device loses access until it re-imports your subscription. | 名额已释放。该设备将失去访问权限，直到重新导入你的订阅。 |
| `account.deviceRevokeFailedTitle` | Couldn't revoke the device | 无法移除该设备 |
| `account.deleteAccount.title` | Delete account | 删除账户 |
| `account.deleteAccount.hint` | Delete this account and everything tied to it: your keys, mirror links and history. This cannot be undone. | 删除此账户及与它相关的一切：密钥、镜像链接和记录。此操作无法撤销。 |
| `account.deleteAccount.button` | Delete account | 删除账户 |
| `account.deleteAccount.dialogTitle` | Delete your account? | 要删除你的账户吗？ |
| `account.deleteAccount.dialogBody` | Your keys stop working and are removed from our servers, with their mirror links. Your account number stops working. We cannot bring any of it back. | 你的密钥将停止工作，并连同镜像链接一起从我们的服务器上删除。你的账户号码将失效。我们无法恢复其中任何内容。 |
| `account.deleteAccount.paidWarning` | Your paid membership runs until {date}. Deleting the account ends it now. | 你的付费会员有效期至 {date}。删除账户会立即终止会员。 |
| `account.deleteAccount.signInAgain` | We may ask you to sign in again first, to make sure it is you. | 我们可能会先请你重新登录，以确认是你本人。 |
| `account.deleteAccount.typeLabel` | Type {word} to confirm | 输入 {word} 以确认 |
| `account.deleteAccount.word` | delete | 删除 |
| `account.deleteAccount.confirm` | Delete my account | 删除我的账户 |
| `account.deleteAccount.deleting` | Deleting… | 正在删除… |
| `account.deleteAccount.failedTitle` | Could not delete the account | 无法删除账户 |
| `account.deleteAccount.doneTitle` | Your account is deleted | 你的账户已删除 |
| `account.deleteAccount.doneBody` | Your keys will stop working shortly. This device is signed out. | 你的密钥很快将停止工作。此设备已退出登录。 |

## `hero` — The subscription panel: the key/URL block, traffic + expiry stats, QR, status callouts.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `hero.titleDefault` | Your key | 你的密钥 |
| `hero.urlLabelSubscription` | Your link | 你的链接 |
| `hero.urlLabelMirror` | Your mirror link | 你的镜像链接 |
| `hero.urlLabelAccessKey` | Access key | 访问密钥 |
| `hero.copyUrl` | Copy link | 复制链接 |
| `hero.copiedShort` | Copied | 已复制 |
| `hero.qrShow` | QR | 二维码 |
| `hero.qrHide` | Hide | 隐藏 |
| `hero.scanPhone` | Scan with your phone | 用手机扫描 |
| `hero.scanOther` | Scan with another device | 用另一台设备扫描 |
| `hero.importTitle` | Add to your app | 添加到你的应用 |
| `hero.importPlain` | Plain link | 纯链接 |
| `hero.importOpenHint` | Tap to import on this device, or scan the code from your phone. | 点按可在本设备导入，或用手机扫描二维码。 |
| `hero.scanFallback` | Scan the fallback on another device | 用另一台设备扫描备用链接 |
| `hero.fallbackLabel` | Fallback link | 备用链接 |
| `hero.fallbackHint` | Use this if the main link gets blocked | 主链接被封锁时使用 |
| `hero.fallbackQrAria` | Show fallback link QR code | 显示备用链接二维码 |
| `hero.downloaded` | Downloaded {filename} | 已下载 {filename} |
| `hero.traffic` | Traffic | 流量 |
| `hero.unlimited` | Unlimited | 不限量 |
| `hero.configBelowNote` | Your full configuration is below - add the servers by hand. For privacy, the auto-updating subscription link isn't shown by default (your app would fetch it through a CDN). | 你的完整配置在下方，请手动添加服务器。出于隐私考虑，默认不显示自动更新的订阅链接（你的应用会经过 CDN 获取它）。 |
| `hero.showUrlAnyway` | Show the subscription link anyway | 仍要显示订阅链接 |
| `hero.urlDangerBody` | This link works in any app, but the app then downloads your configuration through a third-party CDN in plain text - the CDN operator can see your server details and that you use FreeSocks. That is exactly what this focus avoids. Use it only if your app cannot import the configuration below. | 此链接在任何应用中都可用，但应用随后会通过第三方 CDN 以明文下载你的配置：CDN 运营者能看到你的服务器详情，以及你在使用 FreeSocks。这正是此模式要避免的。只有当你的应用无法导入下方配置时才使用它。 |
| `hero.usedSoFar` | {amount} used so far | 已使用 {amount} |
| `hero.leftThisPeriod` | {amount} left this period. | 本周期剩余 {amount}。 |
| `hero.nearlyOut` | Nearly out, only {amount} left this period. | 即将用尽，本周期仅剩 {amount}。 |
| `hero.expires` | Expires | 到期 |
| `hero.noExpiry` | No expiry | 永不过期 |
| `hero.validityLabel` | Validity | 有效期 |
| `hero.staysActive` | Active while you use it | 使用期间一直有效 |
| `hero.idleNote` | Paused after {days} days of no use - sign in to reactivate. | 连续 {days} 天未使用会暂停，登录即可重新激活。 |
| `hero.expiresToday` | Expires today | 今天到期 |
| `hero.daysRemaining [countPlural=one]` | 1 day remaining | 剩余 1 天 |
| `hero.daysRemaining [countPlural=other]` | {count} days remaining | 剩余 {count} 天 |
| `hero.expiredDaysAgo [countPlural=one]` | Expired 1 day ago | 已过期 1 天 |
| `hero.expiredDaysAgo [countPlural=other]` | Expired {count} days ago | 已过期 {count} 天 |
| `hero.nodeUnknown` | Server status unknown | 服务器状态未知 |
| `hero.nodeStatusLink` | Network status | 网络状态 |
| `hero.relayRefreshSuggested` | New connection details are available. Update this subscription in your app to keep connecting. | 有新的连接信息可用。请在你的应用中更新此订阅，以便继续连接。 |
| `hero.manualRefreshApp` | {app} does not update by itself. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | {app} 不会自动更新。请现在在 {app} 中手动更新此订阅，或换用一个能自动更新的推荐应用。 |
| `hero.manualRefreshAppOff` | We have new servers for you. Update your key in {app}, then disconnect and connect again. Or switch to an app that updates by itself. | 我们为你准备了新的服务器。请在 {app} 中更新你的密钥，然后断开并重新连接。你也可以换用一个能自动更新的应用。 |
| `hero.manualRefreshAppsLink` | See recommended apps | 查看推荐应用 |
| `hero.relayEntries` | Your app lists “{primary}” and “{backup}”. If one stops working, pick the other. | 你的应用中会列出“{primary}”和“{backup}”。如果其中一个无法使用，请选择另一个。 |
| `hero.nodeOnlineHint` | Your server is online. If you can't connect, your network is probably blocking it. | 你的服务器在线。如果无法连接，很可能是你的网络在封锁它。 |
| `hero.nodeOfflineBody` | This server is offline. The problem is on our side, not your network. Try again in a few minutes, or create a new key. | 此服务器已离线。问题出在我们这边，不是你的网络。请几分钟后重试，或创建一个新密钥。 |
| `hero.keyLimited` | You've used all your data for this period. It resets automatically, or you can upgrade for more. | 你本周期的流量已用完。流量会自动重置，你也可以升级以获得更多流量。 |
| `hero.keyExpired` | This key has expired. Renew your membership or create a new key to reconnect. | 此密钥已过期。请续订会员或创建新密钥以重新连接。 |
| `hero.keyDisabled` | This key is currently disabled. If your membership lapsed, renew it; otherwise contact support with your support ID. | 此密钥目前已停用。如果你的会员已到期，请续订；否则，请联系支持并提供你的支持 ID。 |
| `hero.resetsInDays [countPlural=one]` | Resets in 1 day | {count} 天后重置 |
| `hero.resetsInDays [countPlural=other]` | Resets in {count} days | {count} 天后重置 |

## `location` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `location.pickerLabel` | Server location | 服务器位置 |
| `location.auto` | Automatic (least busy) | 自动（最不繁忙） |
| `location.offline` | offline | 离线 |
| `location.pickerHint` | Where your config's server is. Automatic picks the least busy location; pick one yourself if it works better on your network. | 你的配置所在的服务器位置。“自动”会选择最不繁忙的位置；如果某个位置在你的网络上效果更好，也可以自行选择。 |
| `location.recommended` | Recommended for you | 为你推荐 |
| `location.pickerHintRecommended` | Automatic tries the locations recommended for your country first. Pick one yourself if another works better on your network. | “自动”会优先尝试为你所在国家/地区推荐的位置。如果其他位置在你的网络上效果更好，也可以自行选择。 |
| `location.membersOnly` | Members | 会员 |
| `location.current` | Current | 当前 |
| `location.lockedTitle` | {location} is for members | {location} 仅限会员使用 |
| `location.lockedBody` | Upgrade your membership to connect from {location}. Your key uses a location included in your plan until then. | 升级会员后即可从 {location} 连接。在此之前，你的密钥会使用你的套餐所包含的位置。 |
| `location.lockedCta` | See membership | 查看会员 |
| `location.pickedLocked` | Members only | 仅限会员 |
| `location.keepsFirst` | Your free key stays in the location you picked first. Members can switch location at any time. | 你的免费密钥会一直留在你最初选择的位置。会员可以随时切换位置。 |
| `location.autoShort` | Automatic | 自动 |
| `location.autoHint` | Least busy | 最不繁忙 |

## `usage` — The 30-day usage trend under the traffic stats.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `usage.show` | Show usage trend | 显示用量趋势 |
| `usage.title` | Usage (last 30 days) | 用量（过去 30 天） |
| `usage.total` | {amount} used in the last 30 days | 过去 30 天已使用 {amount} |
| `usage.unavailable` | Usage isn't available right now. | 目前无法显示用量。 |
| `usage.none` | No usage recorded yet. | 尚无用量记录。 |
| `usage.panelTitle` | Usage & validity | 用量与有效期 |

## `regen` — The regenerate-subscription confirmation dialog.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `regen.title` | Create a new key? | 创建新密钥？ |
| `regen.body` | For when your subscription URL itself is the problem - it stopped working everywhere, or you think someone else has it. Your current URL (ending …{suffix}) is replaced with a brand-new one, and the old one stops working right away. Connections already set up keep working for 24 hours, then the old key is deleted. | 适用于订阅链接本身有问题的情况：它在哪里都无法使用，或者你认为别人拿到了它。你当前的链接（结尾为 …{suffix}）会换成一个全新的链接，旧链接会立即失效。已设置好的连接还能用 24 小时，之后旧密钥会被删除。 |
| `regen.point1` | Your current key remains usable for the next 24 hours | 当前密钥在接下来的 24 小时内仍可使用 |
| `regen.point2` | You'll need to re-import the new URL in each of your devices | 你需要在每台设备上重新导入新链接 |
| `regen.pointDevices [countPlural=one]` | You currently have 1 connected device - it will need the new URL | 你当前有 {count} 台已连接设备，需要在每台设备上导入新链接 |
| `regen.pointDevices [countPlural=other]` | You currently have {count} connected devices - they will all need the new URL | 你当前有 {count} 台已连接设备，需要在每台设备上导入新链接 |
| `regen.confirm` | Create new key | 创建新密钥 |
| `regen.working` | Creating… | 创建中… |
| `regen.vsSwitch` | Just need a different server? Use "Switch server" instead - your URL stays the same and there is nothing to re-import. | 只是想换一台服务器？请改用“切换服务器”，你的链接保持不变，也无需重新导入。 |

## `switch` — The switch-backend confirmation dialog.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `switch.title` | Switch to {to}? | 切换到 {to}？ |
| `switch.body` | Your current {from} subscription is replaced with a new {to} one. | 你当前的 {from} 订阅会换成新的 {to} 订阅。 |
| `switch.point1` | A new key is issued on the {to} backend | 会在 {to} 服务器上签发一个新密钥 |
| `switch.point2` | When switching into Privacy Mode, copy the new configuration from your account. Other backend switches keep your subscription link. | 切换到隐私模式时，请从你的账户中复制新配置。切换到其他服务器类型时，你的订阅链接保持不变。 |
| `switch.point3` | The old key keeps working for 24 hours while your apps refresh | 旧密钥还能用 24 小时，供你的应用完成刷新 |
| `switch.confirm` | Switch to {to} | 切换到 {to} |
| `switch.working` | Switching… | 切换中… |

## `get` — The /get-account sign-up flow: create account (step 1) and create subscription (step 2).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `get.badge` | Free account | 免费账户 |
| `get.title` | Get a FreeSocks account | 获取 FreeSocks 账户 |
| `get.progressAria` | Sign-up progress | 注册进度 |
| `get.progress.step1` | Create account | 创建账户 |
| `get.progress.step2` | Save your number | 保存你的号码 |
| `get.progress.step3` | Get connected | 完成连接 |
| `get.step1Title` | Create your account | 创建你的账户 |
| `get.chooseBackend` | Choose a connection type | 选择连接类型 |
| `get.backendAria` | Connection type | 连接类型 |
| `get.backendMultiProtocol` | VLESS (Xray) | VLESS (Xray) |
| `get.backendShadowsocks` | Shadowsocks via Outline | 通过 Outline 的 Shadowsocks |
| `get.createAccount` | Create my account | 创建我的账户 |
| `get.freeAccountNote` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. Limited to {devices}. No email or password. | 只要你在使用，免费账户就一直有效；连续 {days} 天未使用会暂停，重新登录即可恢复。最多可用于 {devices}。无需电子邮件或密码。 |
| `get.freeAccountNoteNoDevices` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. No email or password. | 只要你在使用，免费账户就一直有效；连续 {days} 天未使用会暂停，重新登录即可恢复。无需电子邮件或密码。 |
| `get.step3Title` | Get your key | 获取你的密钥 |
| `get.step3Intro` | Your key is what connects your app to the VPN. Create it, then add it to your app. | 密钥是让你的应用连接到 VPN 的凭证。创建它，然后添加到你的应用中。 |
| `get.manageHintPrefix` | Manage your key anytime from | 随时管理你的密钥，前往 |
| `get.manageLinkLabel` | your account | 你的账户 |
| `get.subErrorSafePrefix` | Your account is safe. You can create your key later from | 你的账户是安全的。稍后可以创建密钥，前往 |
| `get.subErrorSafeSuffix` | once a server is available. | （等有服务器可用时）。 |
| `get.createSubToastTitle` | Your key is ready | 你的密钥已准备好 |
| `get.createSubToastBody` | Next, install an app and add your key to it. | 接下来，安装一个应用，并把你的密钥添加进去。 |
| `get.createAccountFailedTitle` | Could not create account | 无法创建账户 |
| `get.createSubFailedTitle` | Could not create your key | 无法创建你的密钥 |
| `get.haveAccountPrefix` | Already have an account? | 已有账户？ |
| `get.lostNumberHint` | Lost your account number before saving it? You can switch to a new one - | 保存前丢失了账户号码？可以换一个新号码： |
| `get.lostNumberLinkLabel` | change it from your account page | 在账户页面更换 |
| `get.redeemTitle` | Got a gift code? | 你有礼品码吗？ |
| `get.redeemBody` | Redeem it now to upgrade your new account instantly. | 现在兑换，你的新账户会立即升级。 |
| `get.createFreeSub` | Get my free key | 获取我的免费密钥 |
| `get.plansTitle` | What each plan includes | 各套餐包含的内容 |
| `get.plansSubtitle` | The free plan is yours already, and your key works either way. Membership is an optional upgrade that supports the network. | 免费套餐已经是你的了，无论是否升级，你的密钥都能使用。会员是可选的升级，同时也支持这个网络。 |
| `get.spotlight.titleUnlimited` | No cap. Faster. More places to connect from. | 没有上限，速度更快，可选位置更多。 |
| `get.spotlight.title` | Faster, with more places to connect from. | 速度更快，可选位置更多。 |
| `get.spotlight.bodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | 没有每月上限，服务器更快，可选位置更多。你的付款也会帮助维持免费账户的运行。 |
| `get.spotlight.body` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | 服务器更快，可选位置更多。你的付款也会帮助维持免费账户的运行。 |
| `get.spotlight.priceNote` | a month, paid ahead for the months you choose | 每月，按你选择的月数预付 |
| `get.spotlight.unlimited` | Unlimited bandwidth | 无限带宽 |
| `get.spotlight.freeCompare` | Free accounts get {gb} GB a month | 免费账户每月 {gb} GB |
| `get.spotlight.cta` | Get a membership | 加入会员 |
| `get.spotlight.ctaNote` | The payment options open right here. | 付款选项会直接在这里打开。 |
| `get.nudge.titleCapped` | Your free key has {gb} GB a month. | 你的免费密钥每月有 {gb} GB。 |
| `get.nudge.title` | Want more from FreeSocks? | 想从 FreeSocks 获得更多？ |
| `get.nudge.bodyUnlimited` | A membership is unlimited, faster, and lets you pick other locations. | 会员不限流量、速度更快，还可以选择其他位置。 |
| `get.nudge.body` | A membership is faster and lets you pick other locations. | 会员速度更快，还可以选择其他位置。 |
| `get.nudge.cta` | See membership | 查看会员 |

## `tiers` — The plan-comparison cards (Free vs Membership limits).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `tiers.title` | Tiers | 套餐 |
| `tiers.subtitle` | What each tier includes. | 各套餐包含的内容。 |
| `tiers.yourTier` | Your plan | 你的套餐 |
| `tiers.gbPerMonth` | {gb} GB / month | 每月 {gb} GB |
| `tiers.upgradeCta` | Upgrade | 升级 |
| `tiers.recommended` | Recommended | 推荐 |
| `tiers.feature.fasterSpeeds` | Faster speeds | 更快的速度 |
| `tiers.feature.alternateLocations` | Alternate locations | 更多可选位置 |
| `tiers.feature.mirrors` | Mirror links if the main one is blocked | 主链接被封锁时可用镜像链接 |
| `tiers.feature.supportsFree` | Helps keep free accounts running | 帮助维持免费账户的运行 |
| `tiers.builtIn.freeName` | Free | 免费 |
| `tiers.builtIn.freeBody` | Anonymous, captcha-gated access for users in censored regions | 面向受审查地区用户的匿名访问，只需通过真人验证 |
| `tiers.builtIn.memberName` | FreeSocks Membership | FreeSocks 会员 |
| `tiers.builtIn.memberBody` | Unlimited bandwidth and devices for FreeSocks supporters | 为 FreeSocks 支持者提供不限量的流量和设备 |

## `impact` — The donation-impact panel: bandwidth donated, free users helped, charts.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `impact.title` | Donations support Unredacted | 捐款支持 Unredacted |
| `impact.body` | Unredacted is a US 501(c)(3) nonprofit. FreeSocks is one of the projects it runs. Donations fund the work. See what that work is on the Unredacted site. | Unredacted 是美国 501(c)(3) 非营利组织，FreeSocks 是其运营的项目之一。捐款支持这项工作。详情请见 Unredacted 网站。 |
| `impact.collectiveTitle` | Donation impact | 捐款成效 |
| `impact.collectiveBody` | Donations made through FreeSocks raise every free user's bandwidth for at least {days} days from the day they're given. This is what the community's donations are doing right now. | 通过 FreeSocks 捐出的款项，会从捐出当天起提升每位免费用户的带宽，至少持续 {days} 天。以下是社区捐款当下正在产生的效果。 |
| `impact.bonusThisMonth` | GB on every free account now | 每个免费账户现在多出的 GB |
| `impact.bonusThisMonthDetail` | on top of every free account's monthly allowance | 在每个免费账户每月额度之上额外增加 |
| `impact.usersHelped` | free accounts reached | 惠及的免费账户 |
| `impact.usersHelpedDetail` | active free users whose allowance the bonus raises | 额度因此提升的活跃免费用户 |
| `impact.dailyTitle` | Bandwidth added this month | 本月增加的带宽 |
| `impact.dailyChartAria` | Bandwidth added to every free user by donations, day by day this month | 本月捐款每天为每位免费用户增加的带宽 |
| `impact.yourContribution` | Your contribution | 你的贡献 |
| `impact.yourGiven` | You've given {amount} | 你已捐出 {amount} |
| `impact.yourGb` | That's about {gb} GB of extra bandwidth for free users | 约为免费用户增加了 {gb} GB 带宽 |
| `impact.yourCount [countPlural=one]` | across 1 donation | 共 1 笔捐款 |
| `impact.yourCount [countPlural=other]` | across {count} donations | 共 {count} 笔捐款 |
| `impact.empty` | No donations yet this month - the first one starts the counter. | 本月还没有捐款，第一笔捐款会启动计数。 |
| `impact.externalNote` | This counter tracks donations made through FreeSocks - they're the ones that raise free users' bandwidth. | 这里只统计通过 FreeSocks 捐出的款项，提升免费用户带宽的正是这些捐款。 |
| `impact.aboutUnredacted` | About Unredacted | 关于 Unredacted |
| `impact.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount to help keep it running - a donation also raises the bandwidth every free user gets. | FreeSocks 对所有人免费，由捐款资助。捐多少都可以，帮助它继续运行。捐款还会提升每位免费用户获得的带宽。 |
| `impact.giftsTitle` | Recent donations | 最近的捐款 |
| `impact.giftActiveUntil` | Boosting free users until {date} | 为免费用户提升带宽，直到 {date} |

## `donate` — The donation card + amount picker (donations add bandwidth for all free users).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `donate.addTitle` | Add a donation | 添加一笔捐款 |
| `donate.addSubtitle` | Chip in to help keep FreeSocks free for everyone. | 出一份力，让 FreeSocks 一直对所有人免费。 |
| `donate.standaloneTitle` | Donate to FreeSocks | 捐款支持 FreeSocks |
| `donate.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount - your gift raises every free user's bandwidth for the next {days} days. | FreeSocks 对所有人免费，由捐款资助。捐多少都可以，你的捐款会在接下来的 {days} 天内提升每位免费用户的带宽。 |
| `donate.amountLabel` | Amount | 金额 |
| `donate.none` | No thanks | 不用了 |
| `donate.custom` | Custom | 自定义 |
| `donate.customPlaceholder` | Other amount | 其他金额 |
| `donate.impact` | Adds about {gb} GB to every free user | 为每位免费用户增加约 {gb} GB |
| `donate.bonusActive` | Donations have added {gb} GB to every free user’s allowance right now. | 目前，捐款已为每位免费用户的额度增加 {gb} GB。 |
| `donate.minNote` | Minimum {amount} | 最低 {amount} |
| `donate.give` | Donate {amount} | 捐赠 {amount} |
| `donate.giving` | Starting… | 正在开始… |
| `donate.startFailed` | Couldn't start the donation | 无法发起捐款 |
| `donate.badge` | Donor | 捐赠者 |
| `donate.badgeTooltip` | Thank you for supporting FreeSocks | 感谢你支持 FreeSocks |
| `donate.thanksTitle` | You're a FreeSocks donor | 你已是 FreeSocks 捐赠者 |
| `donate.thanksBody` | Thank you - your support helps keep FreeSocks free for everyone. | 谢谢，你的支持帮助 FreeSocks 一直对所有人免费。 |
| `donate.pageTitle` | Donate | 捐款 |
| `donate.pageIntro` | FreeSocks is free for everyone, funded by donations. Every gift raises every free user's bandwidth for the next {days} days. | FreeSocks 对所有人免费，由捐款资助。每一笔捐款都会在接下来的 {days} 天内提升每位免费用户的带宽。 |
| `donate.signInTitle` | Sign in and donate | 登录并捐款 |
| `donate.signInBody` | Your gift is recorded on your account: you earn the donor badge and can see your giving history. | 捐款会记录在你的账户中：你会获得捐赠者徽章，并可查看捐款记录。 |
| `donate.signInInstead` | Have an account? Sign in to donate instead | 已有账户？改为登录后捐款 |
| `donate.anonTitle` | Donate anonymously | 匿名捐款 |
| `donate.anonBody` | No account needed. Your gift funds the shared bandwidth pool just the same - it simply is not recorded anywhere. | 无需账户。你的捐款同样会注入共享带宽池，只是不会记录在任何地方。 |
| `donate.anonNote` | Anonymous donation: not linked to any account, so no donor badge or giving history. Keep your receipt from the payment page - it is your only record. | 匿名捐款：不与任何账户关联，因此没有捐赠者徽章或捐款记录。请保留付款页面的收据，它是你唯一的凭证。 |
| `donate.paidTitle` | Thank you! | 谢谢！ |
| `donate.paidBody` | Your donation is in. Every free user's bandwidth is raised for the next {days} days because of it. | 你的捐款已到账。因为它，每位免费用户的带宽会在接下来的 {days} 天内得到提升。 |
| `donate.orderFailedBody` | The payment did not complete - nothing was charged, or the payment page expired. You can try again below. | 付款未完成：没有扣款，或付款页面已过期。你可以在下方重试。 |
| `donate.orderUnderpaidBody` | Your payment arrived, but short of the amount, often because an exchange took its withdrawal fee out of it. We will review it by hand. Thank you for giving. | 你的付款已到账，但金额不足，这通常是因为交易所从中扣除了提币手续费。我们会人工核查。感谢你的捐款。 |
| `donate.unavailable` | Donations are not available right now. Please check back later. | 目前无法捐款。请稍后再来看看。 |

## `referral` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `referral.fieldLabel` | Referral code (optional) | 推荐码（可选） |
| `referral.fieldHint` | Have a code from a friend? You each get bonus membership days when you upgrade. | 有朋友给的推荐码？你升级时，你们各自都会获得额外的会员天数。 |
| `referral.fieldPlaceholder` | FSR-XXXX-XXXX | FSR-XXXX-XXXX |
| `referral.applied` | Referral applied — bonus days are yours when you upgrade. | 推荐码已应用，升级时你将获得额外天数。 |
| `referral.cardTitle` | Referrals | 推荐好友 |
| `referral.cardBody` | Share your link. When someone signs up with it and becomes a member, you each get bonus days — theirs right away, yours after {vestingDays} days. | 分享你的链接。当有人通过它注册并成为会员时，你们各自都会获得额外天数：对方立即到账，你的在 {vestingDays} 天后到账。 |
| `referral.copyLink` | Copy invite link | 复制邀请链接 |
| `referral.codeLabel` | Your code | 你的推荐码 |
| `referral.statsInvited` | Signed up | 已注册 |
| `referral.statsConverted` | Became members | 已成为会员 |
| `referral.statsPending` | Not yet members | 尚未成为会员 |
| `referral.statsDays` | Bonus days earned | 已获得的额外天数 |

## `qr` — QR-code helper labels.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `qr.ariaLabel` | QR code for the subscription URL | 订阅链接二维码 |
| `qr.failed` | Couldn't generate the QR code. | 无法生成二维码。 |

## `app` — App-level chrome (skip link, page titles).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `app.skipToContent` | Skip to content | 跳到主要内容 |
| `app.notFound` | Not found | 页面不存在 |
| `app.goHome` | Go home | 返回首页 |
| `app.adminLoadFailedTitle` | Couldn't load the admin console | 无法加载管理控制台 |
| `app.adminLoadFailedBody` | The network request for this section failed. Reload to retry. | 此部分的联网请求失败。请重新加载以重试。 |
| `app.notifications` | Notifications | 通知 |

## `footer` — The site footer (nonprofit line, terms/privacy links).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `footer.operatedPrefix` | Operated by | 运营方： |
| `footer.operatedSuffix` | , a US 501(c)(3) nonprofit | （美国 501(c)(3) 非营利组织） |
| `footer.viewSource` | View source | 查看源码 |
| `footer.terms` | Terms of Service | 服务条款 |
| `footer.privacy` | Privacy Policy | 隐私政策 |
| `footer.transparency` | Transparency Report | 透明度报告 |
| `footer.socialX` | FreeSocks on X | X 上的 FreeSocks |
| `footer.socialMastodon` | FreeSocks on Mastodon | Mastodon 上的 FreeSocks |
| `footer.socialBluesky` | FreeSocks on Bluesky | Bluesky 上的 FreeSocks |
| `footer.support` | Support | 支持 |
| `footer.telegramShop` | Gift codes on Telegram | 在 Telegram 上购买礼品码 |

## `renew` — Expiring/expired membership callouts and renewal prompts.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `renew.expiringTitle` | Your membership is expiring soon | 你的会员即将到期 |
| `renew.expiredTitle` | Your membership has expired | 你的会员已过期 |
| `renew.body` | FreeSocks is community-funded - donations keep it running. To renew your membership, donate or contact us for a membership code. | FreeSocks 由社区资助，靠捐款维持运行。要续订会员，请捐款或联系我们获取会员码。 |
| `renew.renewBody` | Renew now to keep your membership. | 现在续订，保留你的会员。 |
| `renew.renewBodyDonation` | Renew now to keep your membership. When you renew, you can also add an optional donation to help free users. | 现在续订，保留你的会员。续订时，你还可以自愿加上一笔捐款，帮助免费用户。 |
| `renew.expiredRenewBody` | Renew to get your membership back. | 续订即可恢复你的会员。 |
| `renew.expiredRenewBodyDonation` | Renew to get your membership back. When you renew, you can also add an optional donation to help free users. | 续订即可恢复你的会员。续订时，你还可以自愿加上一笔捐款，帮助免费用户。 |
| `renew.donate` | Donate | 捐款 |
| `renew.contact` | Contact us | 联系我们 |
| `renew.lapsedBody` | You're on the free tier now. Renew below to restore your membership. | 你现在使用的是免费套餐。在下方续订即可恢复你的会员。 |
| `renew.renewCta` | Renew membership | 续订会员 |

## `upgrade` — The paid-membership purchase panel (payment method, duration, totals).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `upgrade.title` | Upgrade to a FreeSocks membership | 升级到 FreeSocks 会员 |
| `upgrade.extendTitle` | Extend your membership | 续订你的会员 |
| `upgrade.extendStacks` | Time you add stacks on top of your current end date. | 新增的时长会从你当前的到期日往后累加。 |
| `upgrade.subtitle` | Unlimited bandwidth and devices. Choose a length and how to pay. | 无限带宽与设备。选择时长和支付方式。 |
| `upgrade.subtitleNoDevices` | Unlimited bandwidth. Choose a length and how to pay. | 无限带宽。选择时长和支付方式。 |
| `upgrade.compareBandwidth` | Bandwidth per month | 每月带宽 |
| `upgrade.compareDevices` | Devices | 设备 |
| `upgrade.durationLabel` | Membership length | 会员时长 |
| `upgrade.cryptoMinNote` | Crypto payments start at {months} months - shorter terms fall below the network minimum. Pick another method for shorter terms. | 加密货币支付最少 {months} 个月，更短的时长低于网络最低限额。如需更短的时长，请选择其他支付方式。 |
| `upgrade.months [countPlural=one]` | 1 month | 1 个月 |
| `upgrade.months [countPlural=other]` | {count} months | {count} 个月 |
| `upgrade.perMonth` | {price}/mo | {price}/月 |
| `upgrade.fromPerMonth` | From {price}/month | {price}/月起 |
| `upgrade.benefitsShort` | Unlimited bandwidth and devices | 无限带宽与设备 |
| `upgrade.benefitsShortNoDevices` | Unlimited bandwidth | 无限带宽 |
| `upgrade.save` | save {pct}% | 省 {pct}% |
| `upgrade.methodLabel` | Payment method | 支付方式 |
| `upgrade.payNowpayments` | Cryptocurrency | 加密货币 |
| `upgrade.payNowpaymentsHint` | Bitcoin, Monero, Zcash & more | 比特币、门罗币、Zcash 等 |
| `upgrade.payNowpaymentsBadge` | Private | 私密 |
| `upgrade.cryptoPrivacyNote` | No account, email, or card needed - pay privately. Monero and Zcash offer the most privacy. | 无需账户、电子邮件或银行卡，私密支付。门罗币和 Zcash 的隐私性最高。 |
| `upgrade.exchangeFeeNote` | Paying from an exchange? Many take their withdrawal fee out of the amount they send. Add the fee so the full amount shown arrives. | 从交易所付款？许多交易所会从发送金额中扣除提币手续费。请把手续费加上，确保到账的是所显示的全额。 |
| `upgrade.payBtcpay` | Bitcoin | 比特币 |
| `upgrade.payBtcpayHint` | On-chain or Lightning | 链上或闪电网络 |
| `upgrade.payBtcpayBadge` | No intermediary | 无中介 |
| `upgrade.payStripe` | Card | 银行卡 |
| `upgrade.payStripeHint` | Credit or debit card | 信用卡或借记卡 |
| `upgrade.payPaypal` | PayPal | PayPal |
| `upgrade.payPaypalHint` | PayPal balance or card | PayPal 余额或银行卡 |
| `upgrade.total` | Total {price} | 合计 {price} |
| `upgrade.continue` | Continue to payment | 继续付款 |
| `upgrade.starting` | Starting checkout… | 正在开始付款… |
| `upgrade.startFailed` | Could not start checkout | 无法开始付款 |
| `upgrade.noStoreNote` | We never see your card or wallet, and store no payment details. | 我们始终看不到你的银行卡或钱包，也不存储任何支付信息。 |
| `upgrade.confirmingTitle` | Confirming your payment… | 正在确认你的付款… |
| `upgrade.confirmingBody` | Crypto can take a few minutes to confirm. You can leave this page - your membership activates automatically. | 加密货币确认可能需要几分钟。你可以离开此页面，会员会自动激活。 |
| `upgrade.paidTitle` | Membership active | 会员已激活 |
| `upgrade.paidBody` | Thank you! Your membership is now active. | 谢谢！你的会员现已激活。 |
| `upgrade.failedTitle` | Payment not completed | 付款未完成 |
| `upgrade.failedBody` | Your payment did not go through, or the checkout expired. You can try again. | 你的付款未成功，或结账已过期。你可以重试。 |
| `upgrade.underpaidTitle` | Your payment arrived short | 你的付款金额不足 |
| `upgrade.underpaidBody` | We received less than the price, often because an exchange took its withdrawal fee out of the amount it sent. Your money is not lost: contact support and share your Support ID, and we will sort it out. | 我们收到的金额低于价格，这通常是因为交易所从发送金额中扣除了提币手续费。你的钱没有丢失：请联系支持并提供你的支持 ID，我们会处理好。 |
| `upgrade.bankSlowNote` | Card is the fastest way to pay. Paying from a bank account can take a week or longer to clear, so please use a card if you can. | 银行卡是最快的付款方式。从银行账户付款可能需要一周或更久才能到账，所以请尽量使用银行卡。 |
| `upgrade.bankTitle` | Your payment is on its way | 你的付款正在处理中 |
| `upgrade.bankWait` | Bank payments are slow. They often take a week, and sometimes longer. Please be patient: you don't need to pay again, and you can close this page. | 银行付款比较慢，通常需要一周，有时更久。请耐心等待：你无需再次付款，可以关闭此页面。 |
| `upgrade.bankThenSelf` | Your membership time is added by itself once the payment clears. | 付款到账后，会员时长会自动添加。 |
| `upgrade.bankThenGift` | Your gift codes appear on your account page once the payment clears. Check back every few days, because the codes are only shown there for two weeks. | 付款到账后，礼品码会显示在你的账户页面。请每隔几天回来看看，因为礼品码只在那里显示两周。 |
| `upgrade.bankThenDonation` | Your donation is counted by itself once the payment clears. | 付款到账后，你的捐款会自动计入。 |
| `upgrade.bankVerify` | If you get an email asking you to confirm your bank account, please do it soon, or the payment will be canceled. | 如果你收到要求确认银行账户的邮件，请尽快确认，否则付款会被取消。 |
| `upgrade.cardReachHint` | If the payment page doesn't load, connect with your free FreeSocks key first, then try again. | 如果付款页面无法加载，请先用你的免费 FreeSocks 密钥连接，然后重试。 |

## `gift` — Gift membership codes: buying, revealing (show-once), and redeeming.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `gift.title` | Buy codes to share | 购买可分享的礼品码 |
| `gift.subtitle` | Purchase membership codes to give to friends or family. Each works on any account and never touches yours. | 购买会员礼品码，送给朋友或家人。每个礼品码都适用于任何账户，绝不会影响你的账户。 |
| `gift.quantityLabel` | How many | 数量 |
| `gift.buy` | Buy codes | 购买礼品码 |
| `gift.starting` | Starting checkout… | 正在开始付款… |
| `gift.startFailed` | Could not start checkout | 无法开始付款 |
| `gift.boughtTitle` | Codes you've bought | 你购买的礼品码 |
| `gift.boughtEmpty` | You haven't bought any codes yet. | 你还没有购买任何礼品码。 |
| `gift.statusAvailable` | Available | 可用 |
| `gift.statusRedeemed` | Redeemed | 已兑换 |
| `gift.statusRevoked` | Revoked | 已撤销 |
| `gift.redeemedOn` | Redeemed {date} | 已于 {date} 兑换 |
| `gift.copyAll` | Copy all | 全部复制 |
| `gift.reveal.title` | Save these codes now | 立即保存这些礼品码 |
| `gift.reveal.body` | Copy and share each code. For security we show them only once - afterwards you will see only a prefix. | 复制并分享每个礼品码。出于安全考虑，我们只显示一次，之后你只能看到前缀。 |
| `gift.reveal.ack` | I have saved these codes | 我已保存这些礼品码 |
| `gift.reveal.saved` | I've saved them | 我已保存 |
| `gift.reveal.leaveWarning` | Your codes are still on screen. If you leave now without saving them, you will not be able to see them again. | 你的礼品码仍显示在屏幕上。如果现在未保存就离开，你将无法再次看到它们。 |

## `error` — API error messages shown to members.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `error.offline` | You appear to be offline. Check your connection and try again. | 你似乎已离线。请检查网络连接后重试。 |
| `error.rateLimited` | Too many attempts. Please wait a minute and try again. | 尝试次数过多。请等待一分钟后重试。 |
| `error.backendUnavailable` | No VPN server is available right now. Your account is safe - try creating your key again in a few minutes. | 目前没有可用的 VPN 服务器。你的账户是安全的，请几分钟后再尝试创建密钥。 |
| `error.configUnavailable` | Your configuration cannot be shown right now. Your app keeps the one it has; try again in a few minutes. | 目前无法显示你的配置。你的应用会保留已有的配置，请几分钟后重试。 |
| `error.generic` | Something went wrong. Please try again. | 出错了，请重试。 |
| `error.captchaFailed` | The human check failed. Please complete it and try again. | 真人验证失败。请完成验证后重试。 |
| `error.captchaUnconfigured` | The service is temporarily unavailable. Please try again in a few minutes. | 服务暂时不可用，请几分钟后重试。 |
| `error.renderTitle` | Something went wrong | 出问题了 |
| `error.renderBody` | The page failed to render. This is a bug in the app, and refreshing usually fixes it. If it keeps happening, please report it. | 页面渲染失败。这是应用的程序错误，通常刷新页面即可解决。如果问题持续出现，请报告给我们。 |
| `error.reloadPage` | Reload page | 重新加载页面 |
| `error.tryAgain` | Try again | 再试一次 |
| `error.sessionExpired` | Your session has ended. Please sign in again. | 你的会话已结束。请重新登录。 |
| `error.invalidAccountId` | That account number wasn't recognized. Check it and try again. | 无法识别该账户号码。请检查后重试。 |
| `error.codeInvalid` | That code can't be redeemed. Check it for typos and try again. | 该码无法兑换。请检查是否有输入错误，然后重试。 |
| `error.changeInProgress` | Another change is already in progress - try again in a moment. | 另一项更改正在进行中，请稍后重试。 |
| `error.backendDisabled` | That option is currently unavailable. | 该选项目前不可用。 |
| `error.noPeerTier` | Switching isn't available for your plan yet. | 你的套餐目前还不支持切换。 |
| `error.deviceNotFound` | That device is no longer on your account. | 该设备已不在你的账户中。 |
| `error.deviceUnsupported` | Your current server type doesn't support removing individual devices. | 你当前的服务器类型不支持移除单个设备。 |
| `error.billing` | The payment service couldn't process this. Please try again later. | 支付服务无法处理此笔交易。请稍后再试。 |
| `error.serverError` | The server had a problem handling this. Please try again in a few minutes. | 服务器处理此请求时出现问题，请几分钟后重试。 |
| `error.modeUnavailable` | Your current connection mode is no longer available. Switch to another mode first, then try again. | 你当前的连接模式已不可用。请先切换到其他模式，然后重试。 |
| `error.noOtherServer` | There is no other server in this location right now. Please try again later. | 此位置目前没有其他服务器。请稍后重试。 |
| `error.switchServerUnsupported` | Switching servers is not available for this key. | 此密钥不支持切换服务器。 |
| `error.coinMinimum` | This amount is below that coin's minimum. Pick another coin or a longer term. | 此金额低于该币种的最低限额。请选择其他币种或更长的时长。 |
| `error.coinUnavailable` | That coin isn't available right now. Pick another one. | 该币种目前不可用。请选择其他币种。 |
| `error.locationMembersOnly` | That location is for members. Upgrade your membership to use it. | 该位置仅限会员使用。升级会员后即可使用。 |
| `error.locationSwitchMembership` | Changing your location is part of membership. | 更改位置是会员功能。 |
| `error.locationUnavailable` | That location cannot take your key right now. Please try again later. | 该位置目前无法接收你的密钥。请稍后重试。 |
| `error.locationSame` | Your key is already in that location. | 你的密钥已经在该位置。 |
| `error.accountDeletePaid` | This account has a paid membership. Reload the page and try again. | 此账户有付费会员。请重新加载页面后重试。 |
| `error.networkUnknown` | We couldn't read your network address. Try again later, or contact support. | 无法读取你的网络地址。请稍后重试，或联系支持人员。 |
| `error.signInAgain` | Sign in again to do this. | 请重新登录后再执行此操作。 |
| `error.alreadySignedIn` | You are already signed in. Sign out before creating another account. | 你已登录。请先退出登录，再创建新账户。 |
| `error.noBetterLocation` | There is no better location for this key right now. | 目前没有更适合此密钥的位置。 |
| `error.freeCapReached` | An account was already created from this network today. Sign in with your account number instead. | 今天已有人通过此网络创建过账户。请改用你的账户号码登录。 |
| `error.countryDayLimit` | You can change your country a few times a day. Try again later. | 国家/地区每天只能更改几次。请稍后重试。 |

## `setup` — The "set up your app" section: recommended VPN clients per platform, install steps.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `setup.title` | Set up your VPN app | 设置你的 VPN 应用 |
| `setup.mirrorNotReady` | Imports your main link for now: your mirror link for this app is still being set up. Check back in a few minutes. | 目前会导入你的主链接：适用于此应用的镜像链接仍在设置中。请几分钟后再来看看。 |
| `setup.xhttpOnly` | Only apps that work with XHTTP are shown. To use a different app, pick another connection mode. | 仅显示支持 XHTTP 的应用。要使用其他应用，请选择其他连接模式。 |
| `setup.hysteriaOnly` | Only apps we have checked with Hysteria are shown. To use a different app, pick another connection mode. | 仅显示我们用 Hysteria 检查过的应用。要使用其他应用，请选择其他连接模式。 |
| `setup.hysteriaNoApps` | No app we have checked with Hysteria runs on this platform yet. To connect this device, pick another connection mode. | 在此平台上，还没有我们用 Hysteria 检查过的应用。要连接此设备，请选择其他连接模式。 |
| `setup.noApps` | No recommended apps for this platform yet - use any compatible client and add your subscription manually. | 此平台暂无推荐应用。你可以使用任何兼容的应用，并手动添加你的订阅。 |
| `setup.openSource` | Open source | 开源 |
| `setup.ipv6Works` | IPv6 ready | 支持 IPv6 |
| `setup.ipv4Only` | IPv4 only | 仅 IPv4 |
| `setup.proprietary` | Proprietary | 专有软件 |
| `setup.easeEasy` | Easy to use | 简单易用 |
| `setup.easeAdvanced` | Advanced | 进阶 |
| `setup.viewSource` | Source | 源码 |
| `setup.android` | Android | 安卓 |
| `setup.ios` | iPhone / iPad | iPhone / iPad |
| `setup.windows` | Windows | Windows |
| `setup.desktop` | macOS / Linux | macOS / Linux |
| `setup.step.import` | Open it, add a subscription / profile, and paste your link | 打开它，添加订阅/配置文件，并粘贴你的链接 |
| `setup.step.importConfig` | Open it, choose to add servers manually, and enter the configuration shown below | 打开它，选择手动添加服务器，然后输入下方显示的配置 |
| `setup.noDeviceLimit` | no device limit | 无设备限制 |
| `setup.hwidNote` | On a device-limited plan, turn on "device identification" (HWID) in the app's settings so your device is recognized. | 如果你的套餐限制设备数量，请在应用的设置中开启“设备识别”（HWID），以便识别你的设备。 |
| `setup.linkKind.play` | Google Play | Google Play |
| `setup.linkKind.appStore` | App Store | App Store |
| `setup.clientDesc.hiddify` | The easiest all-round choice: one-tap import, a clean interface, and builds for every platform. | 最省心的全能选择：一键导入、界面简洁，全平台都有版本。 |
| `setup.clientDesc.karing` | Feature-rich and honors your plan's device limit. Slightly busier than Hiddify, but works well everywhere. | 功能丰富，并能遵守你套餐的设备限制。界面比 Hiddify 略复杂，但在各平台都表现不错。 |
| `setup.clientDesc.anywhere` | A polished, easy client for Apple devices only: iPhone, iPad, Apple TV, and Mac. No Android, Windows, or Linux version. | 仅适用于苹果设备的精致易用客户端：iPhone、iPad、Apple TV 和 Mac。没有 Android、Windows 或 Linux 版本。 |
| `setup.clientDesc.singBox` | The reference app for the sing-box core. Powerful but minimal, so it's best if you are comfortable with technical settings. | sing-box 内核的官方参考应用。功能强大但界面极简，适合熟悉技术设置的用户。 |
| `setup.clientDesc.v2rayng` | A long-standing, lightweight Android client with one-tap import. More utilitarian than Hiddify, but dependable. | 老牌轻量的 Android 客户端，支持一键导入。比 Hiddify 更朴素，但稳定可靠。 |
| `setup.clientDesc.v2rayn` | A powerful desktop app for advanced users. Import is manual, and links using encryption "none" can need a manual tweak. Prefer Hiddify if that sounds fiddly. | 面向进阶用户的强大桌面应用。导入需要手动操作，使用“none”加密的链接可能还需手动调整。如果觉得麻烦，建议用 Hiddify。 |
| `setup.clientDesc.clash` | Clash Verge, a popular desktop app with strong routing rules. Some versions reject VLESS subscription links; if yours won't import, use Hiddify or v2rayN instead. | Clash Verge 是一款流行的桌面应用，路由规则强大。部分版本不支持 VLESS 订阅链接；如果无法导入，请改用 Hiddify 或 v2rayN。 |
| `setup.clientDesc.flclash` | A clean, cross-platform Clash-family app. Import by pasting your subscription link (no one-tap import). | 简洁的跨平台 Clash 系应用。通过粘贴订阅链接导入（无一键导入）。 |
| `setup.clientDesc.clashMetaForAndroid` | The Android app from the team behind the Clash (mihomo) core. Imports with one tap. | 由 Clash（mihomo）内核团队开发的 Android 应用。支持一键导入。 |
| `setup.clientDesc.mihomoParty` | A friendly desktop app for the Clash (mihomo) core. Paste your subscription link to import. | 界面友好的 Clash（mihomo）内核桌面应用。粘贴订阅链接即可导入。 |
| `setup.clientDesc.throne` | An advanced desktop client that honors your plan's device limit, with solid Linux support. Expect manual setup. | 进阶桌面客户端，能遵守你套餐的设备限制，Linux 支持良好。需要手动设置。 |
| `setup.clientDesc.shadowrocket` | A paid, closed-source iOS app that is popular and reliable. Worth using if you already own it; the open-source apps above do the same job for free. | 一款付费、闭源的 iOS 应用，流行且可靠。如果你已购买，值得使用；上面的开源应用可以免费完成同样的工作。 |
| `setup.clientDesc.outline` | The simplest experience there is: paste your access key and connect. Only works with Outline (Shadowsocks) access keys. | 体验最简单：粘贴访问密钥即可连接。仅适用于 Outline（Shadowsocks）访问密钥。 |
| `setup.notRecommended.title` | Not recommended | 不推荐 |
| `setup.notRecommended.intro` | These apps don't pick up our new servers on their own. After we change servers they stop connecting until you refresh them. | 这些应用不会自动获取我们的新服务器。我们更换服务器后，它们会无法连接，直到你手动刷新。 |
| `setup.notRecommended.refreshOffTitle` | Need an update from you | 需要你来更新 |
| `setup.notRecommended.refreshOffBody` | When one of these stops connecting, update your key in the app, then disconnect and connect again. | 如果其中某个应用无法连接，请在应用中更新你的密钥，然后断开并重新连接。 |
| `setup.notRecommended.manualOnlyTitle` | Need a manual refresh | 需要手动刷新 |
| `setup.notRecommended.manualOnlyBody` | When it stops connecting, open the app and refresh your subscription. | 如果无法连接，请打开应用并刷新你的订阅。 |
| `setup.notRecommended.unverifiedTitle` | Not checked yet | 尚未检查 |
| `setup.notRecommended.unverifiedBody` | We haven't confirmed it picks up new servers on its own. When it stops connecting, refresh your subscription in the app. | 我们尚未确认它能否自动获取新服务器。如果无法连接，请在应用中刷新你的订阅。 |
| `setup.notRecommended.noneRecommended` | None of the apps for this device update your key by themselves. You can still use one: read its note below. | 适用于此设备的应用都不会自动更新你的密钥。你仍然可以使用：请阅读应用下方的说明。 |
| `setup.fixSteps.hiddify` | Stopped connecting? Open Hiddify and tap the round arrow next to FreeSocks. | 连不上了？打开 Hiddify，点按 FreeSocks 旁边的圆形箭头。 |
| `setup.fixSteps.singBox` | Stopped connecting? In sing-box, tap the square button to stop. Under Profiles, tap the round arrow, then tap the play button. | 连不上了？在 sing-box 中，点按方形按钮停止。在“配置”中点按圆形箭头，然后点按播放按钮。 |
| `setup.fixSteps.clashMetaForAndroid` | Stopped connecting? Tap Running to stop. Open Profile and tap the round arrows at the top. Go back and tap Tap to start. | 连不上了？点按“运行中”以停止。打开“配置”，点按顶部的循环箭头。返回，然后点按“点此启动”。 |
| `setup.fixSteps.flclash` | Stopped connecting? Tap the power button to stop. Tap the round arrow next to Profile, then tap the power button again. | 连不上了？点按电源按钮停止。点按“配置”旁边的圆形箭头，然后再次点按电源按钮。 |
| `setup.fixSteps.karing` | Stopped connecting? Open My Profiles and tap the cloud next to the date. Go back, tap the shield to disconnect, then tap it again. | 连不上了？打开“我的配置”，点按日期旁边的云朵图标。返回，点按盾牌断开连接，然后再点按一次。 |
| `setup.fixSteps.outline` | Stopped connecting? Tap Disconnect, then Connect. | 连不上了？点按“断开连接”，然后点按“连接”。 |
| `setup.fixSteps.v2rayng` | Stopped connecting? Open v2rayNG and tap the round arrow next to FreeSocks. Then tap the square button to stop, and tap it again to start. | 连不上了？打开 v2rayNG，点按 FreeSocks 旁边的圆形箭头。然后点按方形按钮停止，再点按一次启动。 |
| `setup.fixSteps.v2rayn` | Stopped connecting? In v2rayN, open Subscription Group and choose Update subscriptions without proxy. | 连不上了？在 v2rayN 中，打开“订阅分组”，选择“更新全部订阅 (不通过代理)”。 |
| `setup.autoUpdate.v2rayn` | To let v2rayN update by itself, open Subscription Group, then Subscription group settings. Click your key, choose Edit, and type 60 next to Automatic update interval (minutes). | 要让 v2rayN 自动更新，请打开“订阅分组”，再打开“订阅分组设置”。点击你的密钥，选择“编辑”，然后在“自动更新间隔 (分钟)”旁边输入 60。 |
| `setup.pick.intro` | Install one of these apps, then add your key to it. If it stops connecting, disconnect, update your key in the app, then connect again. | 安装下面的一个应用，然后把你的密钥添加进去。如果无法连接，请先断开，在应用中更新你的密钥，然后重新连接。 |
| `setup.pick.ourPick` | Our pick for {platform} | 我们为 {platform} 推荐的应用 |
| `setup.pick.installApp` | Install {app} | 安装 {app} |
| `setup.pick.installFrom` | Get it on {store} | 前往 {store} 获取 |
| `setup.pick.addKey` | Add your key | 添加你的密钥 |
| `setup.pick.addTo` | Add to {app} | 添加到 {app} |
| `setup.pick.pasteHint` | Open the app, add a subscription and paste your key. | 打开应用，添加订阅，然后粘贴你的密钥。 |
| `setup.pick.pasteHintV2rayn` | Click inside the v2rayN window and press Ctrl+V. Then open Subscription Group and choose Update subscriptions without proxy. Click your server and press Enter. | 点击 v2rayN 窗口内部，按 Ctrl+V。然后打开“订阅分组”，选择“更新全部订阅 (不通过代理)”。点击你的服务器，按 Enter 键。 |
| `setup.pick.copyKey` | Copy key | 复制密钥 |
| `setup.pick.keyCopied` | Copied | 已复制 |
| `setup.pick.showQr` | Show QR code | 显示二维码 |
| `setup.pick.hideQr` | Hide QR code | 隐藏二维码 |
| `setup.pick.qrHint` | Scan with the phone you want to set up. It opens {app} and adds your key. | 用你要设置的手机扫描。它会打开 {app} 并添加你的密钥。 |
| `setup.pick.connect` | Open {app} and tap Connect | 打开 {app}，点按“连接” |
| `setup.pick.about` | About {app} | 关于 {app} |
| `setup.pick.otherApps` | Other apps that work | 其他可用的应用 |
| `setup.pick.noDeviceId` | This app doesn't identify your device, so each launch can use up one of your device slots. | 此应用不会标识你的设备，因此每次启动都可能占用一个设备名额。 |
| `setup.pick.installBlocked` | Doesn't open for you? | 打不开？ |
| `setup.pick.installGithub` | Download from GitHub | 从 GitHub 下载 |
| `setup.pick.installApk` | Download the app | 下载应用 |
| `setup.pick.installWebsite` | Go to the download page | 前往下载页面 |
| `setup.pick.introRawConfig` | Install one of these apps, then add the configuration from this page to it. | 安装下面的一个应用，然后把此页面上的配置添加进去。 |
| `setup.store.tryOther` | Not in your App Store? Try one of the other apps below. | 你的 App Store 里没有？试试下面的其他应用。 |
| `setup.store.noneTitle` | Get the app from another country's App Store | 从其他国家/地区的 App Store 获取应用 |
| `setup.store.noneBody` | The App Store in {country} doesn't have these apps, but App Stores in other countries do. You can install one with a second Apple Account. An Android phone or a computer doesn't need one: pick it above. | {country}的 App Store 没有这些应用，但其他国家/地区的 App Store 有。你可以用第二个 Apple 账户来安装。Android 手机或电脑不需要这样做：请在上方选择它。 |
| `setup.store.howTitle` | Show me how | 告诉我怎么做 |
| `setup.store.howCreate` | Create a second Apple Account and choose another country for it: | 创建第二个 Apple 账户，并为它选择其他国家/地区： |
| `setup.store.howKeepMain` | Leave the country of your main account as it is, because it can be hard to change back. | 不要更改主账户的国家/地区，因为改了之后可能很难改回来。 |
| `setup.store.howSignIn` | On your iPhone or iPad, open Settings, tap your name, then Media & Purchases, and sign out there. Then sign in to the App Store with the second account. Your iCloud stays on your main account. | 在 iPhone 或 iPad 上打开“设置”，点按你的姓名，再点按“媒体与购买项目”，然后在那里退出登录。接着用第二个账户登录 App Store。你的 iCloud 仍使用主账户。 |
| `setup.store.howInstall` | Install the app with the steps below. To update it later, sign in to the App Store with the second account again. | 按照下面的步骤安装应用。以后要更新它时，请再次用第二个账户登录 App Store。 |
| `setup.store.howWarning` | Only use an account you made yourself. Someone who shares or sells an account can take it back, and can lock your phone if you use it for iCloud. | 只使用你自己创建的账户。共享或出售账户的人可以把账户收回；如果你用它登录 iCloud，对方还可以锁定你的手机。 |
| `setup.store.haveOne` | Already have {apps}? Find it below and start at step 2. | 已经有 {apps}？在下方找到它，从第 2 步开始。 |
| `setup.store.missingTitle` | Not in the App Store in {country} | {country}的 App Store 中没有 |
| `setup.store.missingBody` | Already have one? Open it here and start at step 2. To install one, you need an Apple Account from another country. | 已经安装了其中一个？在这里打开它，从第 2 步开始。要安装新的，你需要一个其他国家/地区的 Apple 账户。 |

## `mirror` — The "trouble connecting? try a mirror" fallback flow.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `mirror.disclosure` | Trouble connecting? | 连接有问题？ |
| `mirror.explainer` | If your normal subscription link won't connect where you are, add a mirror link below. It serves the same key from a different host that may not be blocked. | 如果你所在位置无法用普通订阅链接连接，可在下方添加镜像链接。它会从另一个可能未被封锁的主机提供相同的密钥。 |
| `mirror.unavailable` | Mirrors aren't available on this deployment right now - there are no mirror links to add. | 目前此站点不提供镜像，没有可添加的镜像链接。 |
| `mirror.addedLabel` | Your mirror links | 你的镜像链接 |
| `mirror.addYoursHint` | Add the link for your app as an extra subscription, then try connecting. | 把适用于你的应用的链接添加为额外的订阅，然后尝试连接。 |
| `mirror.formatMost` | For most apps | 适用于大多数应用 |
| `mirror.formatFor` | For {apps} | 适用于 {apps} |
| `mirror.regionLabel` | Your region | 你所在的地区 |
| `mirror.regionGlobal` | Global (any region) | 全球（任意地区） |
| `mirror.regionNotStored` | Used only to pick a nearby mirror - it isn't stored. | 仅用于选择就近的镜像，不会被存储。 |
| `mirror.getButton` | Get a mirror link | 获取镜像链接 |
| `mirror.tryAnother` | Try another mirror | 尝试其他镜像 |
| `mirror.working` | Working… | 处理中… |
| `mirror.capped` | You've added the maximum number of mirrors. | 你添加的镜像数量已达上限。 |
| `mirror.exhausted` | No more mirrors are available for your region right now. | 当前没有更多适用于你所在地区的镜像。 |
| `mirror.noSubscription` | Create your key first, then you can add a mirror. | 请先创建你的密钥，然后才能添加镜像。 |
| `mirror.failed` | Couldn't add a mirror just now. Please try again in a minute. | 刚才无法添加镜像。请一分钟后重试。 |
| `mirror.removeAll` | Remove all mirrors | 移除所有镜像 |
| `mirror.errorToast` | Couldn't add a mirror | 无法添加镜像 |
| `mirror.removedToast` | Mirrors removed | 镜像已移除 |
| `mirror.quickLabel` | First, try moving servers | 先试试换一台服务器 |
| `mirror.quickHint` | A blocked or overloaded server is the most common cause. Switching keeps your link the same; picking a new location creates a new key. | 最常见的原因是服务器被封锁或过载。切换服务器时，你的链接保持不变；选择新位置则会创建一个新密钥。 |
| `mirror.pickLocation` | Pick a different location | 选择其他位置 |
| `mirror.countryHelp` | A mirror link is a fixed copy of your settings, so it can't tell where you are. Tell us, and we'll set it up for that country. | 镜像链接是你的设置的固定副本，因此无法判断你在哪里。告诉我们，我们会为那个国家/地区进行设置。 |
| `mirror.setFor` | Your mirror links are set up for {country}. | 你的镜像链接已针对以下国家/地区设置：{country}。 |
| `mirror.setForNone` | Your mirror links aren't set up for any country. | 你的镜像链接没有针对任何国家/地区设置。 |
| `mirror.notSetPrompt` | Your mirror links aren't set up for a country. Pick yours so they work better there. | 你的镜像链接还没有针对某个国家/地区设置。请选择你所在的国家/地区，让它们在那里更好用。 |
| `mirror.willUpdate` | Your mirror links will update in a few minutes. Your app picks it up at its next refresh. | 你的镜像链接会在几分钟内更新。你的应用会在下次刷新时获取更新。 |
| `mirror.saveCountry` | Save | 保存 |
| `mirror.modeLabel` | Try another way to connect | 换一种连接方式 |
| `mirror.modeHint` | It reaches our servers in a different way, so it can work where yours is blocked. Your link stays the same. | 它用另一种方式连接我们的服务器，因此在你当前方式被封锁的地方也可能可用。你的链接保持不变。 |
| `mirror.modeHintRaw` | It reaches our servers in a different way, so it can work where yours is blocked. After you switch, you add a link to your app. | 它用另一种方式连接我们的服务器，因此在你当前方式被封锁的地方也可能可用。切换后，你需要在应用中添加一个链接。 |
| `mirror.modeAction` | Switch to {mode} | 切换到 {mode} |

## `mirrorSuggest` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `mirrorSuggest.title` | The main link may be blocked in {country} | 主链接在{country}可能被封锁 |
| `mirrorSuggest.body` | Your app fetches your key from our main website, and networks in {country} often block it. A mirror link serves the same key from a different host that is harder to block. | 你的应用从我们的主网站获取密钥，而{country}的网络经常封锁它。镜像链接从另一个更难封锁的主机提供相同的密钥。 |
| `mirrorSuggest.recommend` | We recommend adding a mirror link to your app instead of the main link. | 建议你在应用中添加镜像链接，而不是主链接。 |
| `mirrorSuggest.create` | Create a mirror link | 创建镜像链接 |
| `mirrorSuggest.chooseLabel` | Which link should your app use? | 你的应用应该使用哪个链接？ |
| `mirrorSuggest.optionMirror` | Mirror link | 镜像链接 |
| `mirrorSuggest.optionMirrorHint` | Served from another host, harder to block. | 由另一个主机提供，更难封锁。 |
| `mirrorSuggest.optionMain` | Main link | 主链接 |
| `mirrorSuggest.optionMainHint` | Served from our main website. | 由我们的主网站提供。 |
| `mirrorSuggest.recommended` | Recommended | 推荐 |
| `mirrorSuggest.chooseHint` | Copy, download, the QR code and the app buttons below use the link you pick. Clash and sing-box apps read the mirror in their own format: use the link under each one below. | 下方的复制、下载、二维码和应用按钮都会使用你选择的链接。Clash 和 sing-box 类应用以各自的格式读取镜像：请使用下方各应用对应的链接。 |

## `rawconfig` — The raw-configuration viewer (privacy mode delivers config text, not a URL).

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `rawconfig.disclosure` | Show raw configuration | 显示原始配置 |
| `rawconfig.title` | Your configuration | 你的配置 |
| `rawconfig.explainer` | Your full VPN configuration, fetched over an encrypted channel so it never crosses a CDN in plain text. Copy it into your app by hand instead of using a subscription link. | 你的完整 VPN 配置，通过加密通道获取，因此绝不会以明文经过 CDN。请手动复制到你的应用中，而不是使用订阅链接。 |
| `rawconfig.addHint` | Paste these server entries into your VPN app manually. | 将这些服务器条目手动粘贴到你的 VPN 应用中。 |
| `rawconfig.confirmTitle` | Show the raw configuration? | 显示原始配置？ |
| `rawconfig.confirmBody` | These connection details are a snapshot and can change at any time, so a copied configuration may stop working without warning. In Freedom Mode, your subscription link is the best way to connect - it updates automatically when servers change. | 这些连接信息只是当前的快照，随时可能改变，因此复制的配置可能会在没有提示的情况下失效。在自由模式下，订阅链接是最好的连接方式：服务器变化时，它会自动更新。 |
| `rawconfig.confirmCta` | Show configuration | 显示配置 |

## `advanced` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `advanced.disclosure` | Advanced settings | 高级设置 |
| `advanced.someOn` | Changed | 已更改 |
| `advanced.explainer` | Options for the configuration your apps download through your subscription link and mirror links. They apply to Clash and Mihomo apps such as Clash Verge, FlClash, Clash Meta for Android, Clash Party and Stash. | 这些选项用于你的应用通过订阅链接和镜像链接下载的配置。它们适用于 Clash 和 Mihomo 类应用，例如 Clash Verge、FlClash、Clash Meta for Android、Clash Party 和 Stash。 |
| `advanced.confirmTitle` | Change advanced settings? | 更改高级设置？ |
| `advanced.confirmBody` | These settings change the configuration your apps download. Leave them as they are unless you know you need them: the wrong setting can stop websites from loading while you are connected. | 这些设置会改变你的应用下载的配置。除非你清楚自己需要它们，否则请保持原样：错误的设置可能导致连接后网站无法加载。 |
| `advanced.confirmCta` | Show advanced settings | 显示高级设置 |
| `advanced.ownResolver.label` | I run my own DNS resolver | 我运行自己的 DNS 解析器 |
| `advanced.ownResolver.help` | For a DNS resolver on this device, such as dnscrypt-proxy. Your app then answers name lookups with real addresses instead of placeholder ones, so your resolver never keeps an address that stops working. | 适用于此设备上的 DNS 解析器，例如 dnscrypt-proxy。启用后，你的应用会用真实地址而不是占位地址来回应域名查询，这样你的解析器就不会留存会失效的地址。 |
| `advanced.ownResolver.appHint` | Your app's own TUN setting still sends DNS (port 53) through the VPN. Apps such as FlClash and Clash Verge set this DNS hijack in their own settings, not in this configuration. | 你的应用自带的 TUN 设置仍会通过 VPN 发送 DNS（53 端口）。FlClash 和 Clash Verge 等应用在自己的设置中控制这种 DNS 劫持，而不是在此配置中。 |
| `advanced.applyHint` | Changes reach your app the next time it updates your subscription. To apply them sooner, wait a minute after saving, then update the subscription in your app. | 更改会在你的应用下次更新订阅时生效。想更快生效，请在保存后等待一分钟，然后在应用中更新订阅。 |
| `advanced.saved` | Advanced settings saved | 高级设置已保存 |

## `region` — The "Where are you connecting from?" question (account page, sign-up, mirror request). On the account page a "Why we ask" dropdown lists `whyNames`..`whyPlace` as bullet points under `whyUse`, so they are lowercase fragments.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `region.title` | Where are you connecting from? | 你从哪里连接？ |
| `region.help` | Leave this on Automatic unless connecting is unreliable. | 除非连接不稳定，否则请保持“自动”。 |
| `region.why` | Why we ask | 我们为什么询问 |
| `region.whyUse` | We use it only to choose what works where you are: | 我们只用它来选择在你所在地可用的选项： |
| `region.whyNames` | the website names your key uses | 你的密钥使用的网站名称 |
| `region.whyAddresses` | the addresses it connects to first | 它优先连接的地址 |
| `region.whyMode` | the connection mode we suggest | 我们建议的连接模式 |
| `region.whyPlace` | where a new key is placed, if you pick a country | 新密钥放在哪里（如果你选择了国家/地区） |
| `region.whyApps` | the apps we suggest for an iPhone (each country has its own App Store) | 我们为 iPhone 推荐的应用（每个国家/地区都有自己的 App Store） |
| `region.whyKept` | It is kept with your key, deleted with it, and never shared. | 它与你的密钥一起保存，随密钥一起删除，绝不会分享给他人。 |
| `region.whyDetect` | On Automatic, we keep the country we guess from your connection and forget it {days} days after we last see you there. | 选择“自动”时，我们会保存根据你的连接推测出的国家/地区，并在最后一次看到你在那里的 {days} 天后将其删除。 |
| `region.automatic` | Automatic | 自动 |
| `region.elsewhere` | Somewhere else, or I'd rather not say | 其他地方，或不想说明 |
| `region.guessed` | We think you're connecting from {country}. | 我们推测你连接时所在的国家/地区是：{country}。 |
| `region.chosen` | You told us you're connecting from {country}. | 你告诉我们，你连接时所在的国家/地区是：{country}。 |
| `region.chosenElsewhere` | You opted out: we do not use your location. | 你已选择不提供：我们不会使用你的位置。 |
| `region.change` | Change | 更改 |
| `region.saved` | Saved. Refresh your app to pick up the change. | 已保存。请刷新你的应用以获取更改。 |
| `region.failed` | That did not save. Try again. | 未能保存。请重试。 |
| `region.tooOften` | You can change your country a few times a day. Try again tomorrow. | 国家/地区每天只能更改几次。请明天再试。 |
| `region.exitFaster` | From {country}, {location} is usually faster than where your key is now. | 从{country}连接时，{location} 通常比你的密钥现在所在的位置更快。 |
| `region.exitMove` | Move my key there | 把我的密钥移到那里 |
| `region.exitConfirm` | Your key moves there once. Your link stays the same, so there is nothing to import again, and you stay on Automatic. | 你的密钥会移到那里，仅此一次。你的链接保持不变，因此无需重新导入，而且你仍会使用“自动”。 |
| `region.exitMoveNow` | Move it | 移动 |
| `region.exitMoved` | Your key moved. Refresh your app to pick up the change. | 你的密钥已移动。请刷新你的应用以获取更改。 |
| `region.exitFailed` | Your key did not move. Try again later. | 你的密钥未能移动。请稍后重试。 |
| `region.signupHelp` | We use this to give you server names and addresses that work in your country. It's saved with your key, never shared, and you can change it any time on your account page. | 我们用它来为你提供在你所在国家/地区可用的服务器名称和地址。它与你的密钥一起保存，绝不会分享给他人，你可以随时在账户页面更改。 |
| `region.choose` | Choose one | 请选择 |
| `region.prefilled` | We filled this in from your connection. Change it if it's wrong. | 这是我们根据你的连接填写的。如果不对，请更改。 |
| `region.required` | Choose where you're connecting from, or pick Somewhere else. | 请选择你从哪里连接，或选择“其他地方”。 |
| `region.alsoMirrors` | This also shapes your mirror links. | 这也会影响你的镜像链接。 |
| `region.automaticMirrorWarn` | Automatic doesn't apply to mirror links. They won't be set up for any country. | “自动”不适用于镜像链接。它们不会针对任何国家/地区设置。 |

## `delivery` — The connection-mode picker: "Beat censorship" (for censored countries) vs "Maximum privacy" (for open internet), plus the switch-confirmation dialog.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `delivery.privacyWarnTitle` | {mode} probably won't connect from {country} | {mode}在{country}很可能无法连接 |
| `delivery.privacyWarnBody` | It isn't made to get past blocking. {freedom} is. | 它不是为突破封锁而设计的，{freedom}才是。 |
| `delivery.privacyWarnUse` | Use {freedom} | 使用{freedom} |
| `delivery.privacyWarnStay` | Stay on {freedom} | 继续使用{freedom} |
| `delivery.privacyWarnAnyway` | Use {mode} anyway | 仍然使用{mode} |
| `delivery.leaveRawBody` | This moves your key to {label}. The configuration in your app will stop working, so add your subscription link to your app after you switch. | 这会把你的密钥移到“{label}”。你的应用中的配置会失效，因此切换后请把你的订阅链接添加到应用中。 |
| `delivery.leaveRawSuccess` | The configuration in your app no longer works. Add your subscription link to your app instead. | 你的应用中的配置已失效。请改为把订阅链接添加到应用中。 |
| `delivery.privateSwitchBody` | By default, your old links cannot fetch the new configuration. Copy it from your account to each device after switching. | 默认情况下，旧链接无法获取新配置。切换后，请从账户中复制新配置到每台设备。 |
| `delivery.keepUnsealedUrls` | Keep my existing links and mirrors. Anyone with a link, including a service that saw it, can then fetch my new configuration without signing in. | 保留我现有的链接和镜像。这样，任何持有链接的人（包括见过该链接的服务）都可以在不登录的情况下获取我的新配置。 |
| `delivery.privateSwitchSuccess` | Copy the new configuration from your account to each device. Your previous subscription links cannot fetch it. | 请从账户中复制新配置到每台设备。旧订阅链接无法获取新配置。 |
| `delivery.title` | Connection mode | 连接模式 |
| `delivery.subtitle` | Not sure? Keep the one that's already picked. Saved on this device only, and you can change it anytime. | 不确定？保留已选中的即可。此选择仅保存在此设备上，你可以随时更改。 |
| `delivery.subtitleServer` | If you have trouble connecting, a different choice can help. Your link stays the same. | 如果连接有问题，换一个选项可能会有帮助。你的链接保持不变。 |
| `delivery.subtitleSignup` | Not sure? Keep the one that's already picked. You can change it anytime. | 不确定？保留已选中的即可。你可以随时更改。 |
| `delivery.freedomTitle` | Freedom Mode | 自由模式 |
| `delivery.freedomAudience` | Gets past blocking. Pick this if websites, apps or VPNs are blocked where you are. | 可突破封锁。如果你所在地的网站、应用或 VPN 被封锁，请选择它。 |
| `delivery.freedomBody` | Made to keep connecting on networks that try to stop it. | 专为在试图阻止连接的网络上保持连接而设计。 |
| `delivery.freedomWsTitle` | WebSocket | WebSocket |
| `delivery.freedomWsBody` | A good first choice. It works in every app we list. | 适合作为首选。我们列出的每个应用都能使用。 |
| `delivery.freedomRealityTitle` | REALITY | REALITY |
| `delivery.freedomRealityBody` | Harder to block. Try it when WebSocket doesn't connect. You copy the configuration into your app by hand. | 更难封锁。WebSocket 无法连接时可以试试。你需要手动把配置复制到应用中。 |
| `delivery.freedomRealityLinkBody` | Harder to block. Try it when WebSocket doesn't connect. | 更难封锁。WebSocket 无法连接时可以试试。 |
| `delivery.freedomAutoTitle` | Automatic | 自动 |
| `delivery.freedomAutoBody` | Your app tries each way to connect and uses one that works. | 你的应用会尝试每种连接方式，并使用其中可用的一种。 |
| `delivery.bundleIncludes` | Includes {modes}. | 包含 {modes}。 |
| `delivery.bundleHint` | If one stops working, pick another in your app. | 如果其中一种无法使用，请在应用中选择另一种。 |
| `delivery.freedomXhttpTitle` | XHTTP | XHTTP |
| `delivery.freedomXhttpBody` | One more to try when the others get cut off. It needs an up-to-date Hiddify, v2rayNG, v2rayN, Throne or Clash app. It doesn't work in sing-box or Karing. | 其他方式被中断时，可以再试试这个。它需要最新版的 Hiddify、v2rayNG、v2rayN、Throne 或 Clash 类应用，不支持 sing-box 或 Karing。 |
| `delivery.privacyTitle` | Privacy Mode | 隐私模式 |
| `delivery.privacyAudience` | More privacy where the internet is open. Not made to get past blocking. | 在互联网开放的地方提供更多隐私。不是为突破封锁而设计的。 |
| `delivery.privacyBody` | You share one address with everyone else in this mode, so your traffic blends in with theirs. Your configuration stays off other companies' servers. | 你与此模式下的所有人共用一个地址，因此你的流量会混在他们的流量之中。你的配置不会存放在其他公司的服务器上。 |
| `delivery.privacyRealityTitle` | REALITY | REALITY |
| `delivery.privacyRealityBody` | Connects straight to our server, with no delivery network (CDN) in between. | 直接连接到我们的服务器，中间不经过内容分发网络（CDN）。 |
| `delivery.privacyHysteriaTitle` | Hysteria | Hysteria |
| `delivery.privacyHysteriaBody` | Can be quicker on Wi-Fi and mobile data. Some networks block it: if it doesn't connect, pick REALITY. | 在 Wi-Fi 和移动数据下可能更快。有些网络会封锁它：如果无法连接，请选择 REALITY。 |
| `delivery.transportLabel` | How your app connects | 你的应用如何连接 |
| `delivery.recommendedForYou` | Recommended for you | 为你推荐 |
| `delivery.alsoRecommended` | Also recommended | 同样推荐 |
| `delivery.unavailable` | Not available yet | 暂不可用 |
| `delivery.currentUnavailable` | Currently unavailable | 目前不可用 |
| `delivery.confirmTitle` | Switch to "{label}"? | 切换到“{label}”？ |
| `delivery.confirmBody` | This moves your existing key to the {label} servers, keeping the same subscription URL. Your apps keep working and pick up the new servers on their next refresh. | 这会把你现有的密钥移到“{label}”的服务器，订阅链接保持不变。你的应用可以继续使用，并会在下次刷新时获取新服务器。 |
| `delivery.confirmPoint1` | Your key moves to the {label} servers - same subscription URL, nothing to re-import | 你的密钥会移到“{label}”的服务器，订阅链接不变，无需重新导入 |
| `delivery.confirmPoint2` | Takes effect within a minute - reconnect in your app if it doesn't refresh on its own | 一分钟内生效。如果应用没有自动刷新，请在应用中重新连接 |
| `delivery.confirmPoint3` | Using the raw config? Copy the new one after switching | 在使用原始配置？切换后请复制新的配置 |
| `delivery.confirmPointDevices [countPlural=one]` | Your 1 connected device will reconnect to the new servers | 你已连接的 {count} 台设备会重新连接到新服务器 |
| `delivery.confirmPointDevices [countPlural=other]` | Your {count} connected devices will reconnect to the new servers | 你已连接的 {count} 台设备会重新连接到新服务器 |
| `delivery.confirm` | Switch mode | 切换模式 |
| `delivery.working` | Switching… | 切换中… |
| `delivery.switchSuccessTitle` | Switched to "{label}" | 已切换到“{label}” |
| `delivery.switchSuccessBody` | Same subscription URL - your apps will pick up the new servers on their next refresh. | 订阅链接不变，你的应用会在下次刷新时获取新服务器。 |
| `delivery.switchFailedTitle` | Could not switch mode | 无法切换模式 |
| `delivery.detailsToggle` | More details | 更多详情 |
| `delivery.transportHint` | If the one picked doesn't connect, try the next. | 如果选中的方式无法连接，请尝试下一个。 |

## `home` — The public landing page: hero, feature sections, impact section, FAQ intros.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `home.sections.faq` | FAQ | 常见问题 |
| `home.sections.about` | About | 关于 |
| `home.impact.cta` | Make a donation | 立即捐款 |
| `home.impact.allowanceTitle` | What every free account gets this month | 每个免费账户本月获得的额度 |
| `home.impact.allowanceDonations` | Added by donations | 由捐款增加 |
| `home.impact.bonusGb` | +{gb} GB | +{gb} GB |
| `home.hero.variants.freedom` | A VPN for freedom | 为自由打造的 VPN |
| `home.hero.variants.dissidents` | A VPN for dissidents | 为异见人士打造的 VPN |
| `home.hero.variants.privacy` | A VPN for privacy | 为隐私打造的 VPN |
| `home.hero.variants.world` | A VPN for the world | 为世界打造的 VPN |
| `home.hero.subtitle` | FreeSocks is built to defeat Internet censorship. Sign up without an email or password, get your key, and connect. Memberships come with {limits}. | FreeSocks 专为突破互联网审查而打造。注册无需电子邮件或密码，获取密钥即可连接。会员可享{limits}。 |
| `home.hero.impactNote` | Donations made through FreeSocks directly power free users: every donation buys real bandwidth for people in censored countries, right away. | 通过 FreeSocks 的捐款直接支持免费用户：每一笔捐款都会立即为受审查国家的人们购买真实的带宽。 |
| `home.hero.impactLink` | See the impact | 查看成效 |
| `home.hero.appLine` | You connect with a free app, such as {apps}. We show you which one to install and how to set it up. | 你可以用免费应用连接，例如 {apps}。我们会告诉你该安装哪一个，以及如何设置。 |
| `home.cta.getMembership` | Get a membership | 加入会员 |
| `home.freeCard.title` | Free tier | 免费套餐 |
| `home.privacy.title` | What we store | 我们存储什么 |
| `home.privacy.subtitle` | FreeSocks is built to know as little about you as possible. | FreeSocks 的设计理念是尽可能少地了解你的信息。 |
| `home.privacy.point1` | We store only a hashed version of your account number - never the number itself. | 我们只存储你账户号码的哈希版本，绝不存储号码本身。 |
| `home.privacy.point2` | No email, phone number, or name. We never ask for them. | 无需提供电子邮件地址、电话号码或姓名。我们从不索取这些信息。 |
| `home.privacy.point3` | No logs of the sites you visit or the traffic you send - and we don't store your IP address, on our servers or the VPN nodes. | 不记录你访问的网站或你发送的流量。无论在我们的服务器上还是 VPN 节点上，我们都不存储你的 IP 地址。 |
| `home.privacy.point4` | We store no payment details - you pay on the provider's own page, and the provider never sees your account or VPN subscription. | 我们不存储任何支付信息。你在支付服务商自己的页面上付款，服务商永远看不到你的账户或 VPN 订阅。 |
| `home.how.title` | How it works | 工作原理 |
| `home.how.cta` | Try it now | 立即尝试 |
| `home.how.s1.title` | Create a free account | 创建免费账户 |
| `home.how.s1.body` | Pass a quick human check. You get a 32-digit account number to save: it's how you sign back in. | 通过一个快速的真人验证。你会获得一个 32 位账户号码，请保存好：再次登录时要用到它。 |
| `home.how.s2.title` | Get your key | 获取你的密钥 |
| `home.how.s2.body` | Your key is what lets an app connect to FreeSocks. One button creates it. | 应用通过密钥连接到 FreeSocks。点一下按钮即可创建。 |
| `home.how.s3.title` | Add it to a free app | 添加到免费应用 |
| `home.how.s3.body` | Install the app we suggest for your phone or computer, add your key, and tap Connect. We show you each step. | 安装我们为你的手机或电脑推荐的应用，添加你的密钥，然后点按“连接”。每一步我们都会告诉你怎么做。 |
| `home.membership.title` | Membership | 会员 |
| `home.membership.lead` | Free covers the basics. | 免费套餐可满足基本需求。 |
| `home.membership.descriptionFallback` | A FreeSocks membership lifts every limit. | FreeSocks 会员可解除所有限制。 |
| `home.membership.payNote` | Pay privately with Bitcoin, Monero, or Zcash - or use a card or PayPal. | 使用比特币、门罗币或 Zcash 私密支付，也可使用银行卡或 PayPal。 |
| `home.limits.unlimitedBoth` | unlimited bandwidth and devices | 无限带宽和设备 |
| `home.limits.unlimitedBandwidth` | unlimited bandwidth | 无限带宽 |
| `home.limits.unlimitedDevices` | unlimited devices | 无限设备 |
| `home.limits.bandwidthAndDevices` | {bandwidth} and {devices} | {bandwidth}和{devices} |
| `home.limits.upToDevices [countPlural=one]` | up to 1 device | 最多 {count} 台设备 |
| `home.limits.upToDevices [countPlural=other]` | up to {count} devices | 最多 {count} 台设备 |
| `home.donate.title` | Donations buy bandwidth for free users | 捐款为免费用户购买带宽 |
| `home.support.heroLine` | Free accounts are paid for by donations and memberships. | 免费账户的费用来自捐款和会员。 |
| `home.support.heroLink` | Help keep it free | 帮助它保持免费 |
| `home.support.title` | Free accounts run on your support | 免费账户靠你的支持运行 |
| `home.support.addMore` | Your donation adds more for everyone. | 你的捐款会为每个人增加更多额度。 |
| `home.support.donateTitle` | Donate | 捐款 |
| `home.support.donateBody` | Every donation goes into a shared pool that raises this month's allowance for every free account. Give once, anonymously if you like. | 每一笔捐款都会进入共享池，提升每个免费账户本月的额度。只需捐一次，也可以匿名。 |
| `home.support.donateCta` | Donate now | 立即捐款 |
| `home.support.donateLink` | See where it goes | 查看捐款去向 |
| `home.support.memberTitle` | Become a member | 成为会员 |
| `home.support.memberBodyUnlimited` | No monthly cap, faster servers and more locations to choose from. Your payment also helps keep free accounts running. | 没有每月上限，服务器更快，可选位置更多。你的付款也会帮助维持免费账户的运行。 |
| `home.support.memberBody` | Faster servers and more locations to choose from. Your payment also helps keep free accounts running. | 服务器更快，可选位置更多。你的付款也会帮助维持免费账户的运行。 |
| `home.support.perMonth` | a month | 每月 |
| `home.locations.title` | Where our servers are | 我们的服务器在哪里 |
| `home.locations.subtitle` | You pick a location when you create your key. Members can switch between all of them at any time. | 创建密钥时，你可以选择一个位置。会员可以随时在所有位置之间切换。 |
| `home.locations.everyone` | Free and members | 免费用户和会员 |
| `home.locations.members` | Members only | 仅限会员 |
| `home.locations.statusLink` | Live network status | 实时网络状态 |

## `hpke` — The HPKE "encrypted to this server" badge + verification panel.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `hpke.badgeActiveTitle` | Encrypted to this server with HPKE. Click to verify. | 已使用 HPKE 加密传输到此服务器。点击验证。 |
| `hpke.badgeWarnTitle` | Couldn't verify the encryption key. Click to verify out-of-band before entering your account number. | 无法验证加密密钥。请先点击并通过独立渠道验证，再输入你的账户号码。 |
| `hpke.badgeActiveTitleAdmin` | Sensitive member and admin actions are HPKE-encrypted on this deployment. Click for details. | 在此部署中，敏感的成员和管理员操作均采用 HPKE 加密。点击查看详情。 |
| `hpke.badgeWarnTitleAdmin` | Couldn't verify this deployment's encryption key. Click for details and out-of-band verification. | 无法验证此部署的加密密钥。点击查看详情并通过独立渠道验证。 |
| `hpke.badgeOff` | TLS | TLS |
| `hpke.badgeOffTitle` | Standard TLS only. Extra HPKE body encryption isn't enabled on this deployment. | 仅使用标准 TLS。此部署未启用额外的 HPKE 正文加密。 |
| `hpke.bannerWarn` | Couldn't verify the encryption key | 无法验证加密密钥 |
| `hpke.bannerWarnDetail` | Don't enter your account number yet - verify this connection out-of-band first. | 先不要输入你的账户号码。请先通过独立渠道验证此连接。 |
| `hpke.verify` | Verify | 验证 |
| `hpke.verifyTitle` | Verify this connection | 验证此连接 |
| `hpke.verifyIntro` | FreeSocks seals your account number and VPN key to this server with HPKE, so a compromised CDN can't read them. These fingerprints identify the keys your browser is using - compare them against the values published out-of-band to be sure they haven't been swapped. | FreeSocks 使用 HPKE 加密你的账户号码和 VPN 密钥，只有此服务器能解密，因此即使 CDN 遭到入侵也无法读取它们。这些指纹标识你的浏览器正在使用的密钥：请将它们与通过独立渠道发布的值进行比较，以确保密钥未被替换。 |
| `hpke.protectHeading` | What this protects | 它保护的是什么 |
| `hpke.protectScope` | Your account number and key are encrypted to this server with HPKE, so the network and any CDN in front of it can't read them. | 你的账户号码和密钥使用 HPKE 加密传输到此服务器，因此网络以及服务器前面的任何 CDN 都无法读取它们。 |
| `hpke.protectServerReads` | FreeSocks itself can read them to set up your account, so this protects you from the network in between, not from the server. | FreeSocks 本身可以读取它们，以便设置你的账户。因此，这防范的是中间的网络，而不是服务器本身。 |
| `hpke.protectTunnel` | It's separate from your VPN connection, which is encrypted on its own. | 它与你的 VPN 连接是分开的，VPN 连接本身另有加密。 |
| `hpke.protectAdmin` | On the admin dashboard, sensitive actions - creating API tokens, invites, and membership codes, and uploading backend, billing, or storage credentials - are HPKE-encrypted to this server too. Routine reads and settings use TLS, your passkey, and proof-of-possession. | 在管理后台，敏感操作（创建 API 令牌、邀请码和会员码，以及上传后端、计费或存储凭证）也会使用 HPKE 加密传输到此服务器。常规读取和设置操作则使用 TLS、你的通行密钥和密钥持有证明。 |
| `hpke.fingerprintsHeading` | Key fingerprints | 密钥指纹 |
| `hpke.fpHpke` | Server key (HPKE / X-Wing) | 服务器密钥（HPKE / X-Wing） |
| `hpke.fpKid` | Key id | 密钥 ID |
| `hpke.fpManifest` | Manifest key (Ed25519) | 清单密钥（Ed25519） |
| `hpke.fpManifestPq` | Manifest key (ML-DSA-65, post-quantum) | 清单密钥（ML-DSA-65，后量子） |
| `hpke.fpSuite` | Cipher suite | 密码套件 |
| `hpke.copy` | Copy | 复制 |
| `hpke.copied` | Copied | 已复制 |
| `hpke.attestationHeading` | Live server attestation | 实时服务器证明 |
| `hpke.attestationOk` | Verified - the server is attesting a valid key signed by the manifest key your app trusts. | 已验证：服务器出示了有效密钥，该密钥由你的应用所信任的清单密钥签名。 |
| `hpke.attestationEpoch` | Current key {kid}, expires {expiry}. | 当前密钥 {kid}，到期时间 {expiry}。 |
| `hpke.attestationFail` | Could not verify the server's current key - a network problem, or a CDN tampering with the key endpoint. Verify out-of-band before continuing. | 无法验证服务器的当前密钥：可能是网络问题，也可能是 CDN 篡改了密钥端点。请先通过独立渠道验证，再继续操作。 |
| `hpke.attestationUnreachable` | The live key check is temporarily unavailable. Your connection still uses the verified key built into the app. | 实时密钥检查暂时不可用。你的连接仍使用应用内置的已验证密钥。 |
| `hpke.attestationStale` | The server isn't publishing a current rotating key right now, so your connection is using the verified key built into the app. Nothing here suggests tampering. | 服务器目前没有发布最新的轮换密钥，因此你的连接正在使用应用内置的已验证密钥。没有迹象表明存在篡改。 |
| `hpke.attestationUnconfigured` | Live key checking isn't set up on this build. | 此版本未启用实时密钥检查。 |
| `hpke.compareHeading` | How to verify | 如何验证 |
| `hpke.compareBody` | Compare the fingerprints above against the values published through a channel this server doesn't control. They must match. | 请将上述指纹与在此服务器无法控制的渠道上发布的值进行比较。两者必须一致。 |
| `hpke.channelRelease` | Signed release notes | 已签名的发布说明 |
| `hpke.channelSource` | Source code (rebuild to compare) | 源代码（重新构建以进行比较） |
| `hpke.channelOnion` | Tor mirror | Tor 镜像 |
| `hpke.dnsHeading` | Verify via DNS | 通过 DNS 验证 |
| `hpke.dnsBody` | Look the pin up yourself in a terminal, through your own DNS resolver - a path that doesn't run through this site or its CDN. The answer should contain the same fingerprints shown above. (If it returns nothing, the operator may not have published the record yet; use the signed release instead.) | 请在终端中通过你自己的 DNS 解析器查询该指纹，这条路径不经过此站点或其 CDN。查询结果应包含与上面显示的相同的指纹。（如果没有返回任何结果，可能是运营者尚未发布该记录；请改用已签名的发布版本。） |
| `hpke.dnsCommand` | Run this in a terminal | 在终端中运行此命令 |
| `hpke.dnsExpected` | It should return | 它应该返回 |
| `hpke.dnsCaveat` | Independent only if your DNS isn't run by the same company as the CDN; a DNSSEC-validating resolver is best. For full assurance, confirm the same values in the signed release too. | 只有当你的 DNS 与 CDN 不是由同一家公司运营时，这项验证才是独立的；最好使用支持 DNSSEC 验证的解析器。为确保万无一失，请同时在已签名的发布版本中确认相同的值。 |
| `hpke.verifierExtension` | A verifier browser extension that re-checks this build on every visit is planned, but not available yet. | 我们计划推出一款浏览器扩展程序，每次访问时都会重新检查此版本，但目前尚未推出。 |
| `hpke.verifierExtensionInstall` | Install the verifier extension - it re-checks this build against the published one on every visit (the strongest protection against a tampered page). | 安装验证器扩展程序：每次访问时，它都会将此版本与已发布的版本重新核对（这是防止页面被篡改的最强保护）。 |
| `hpke.caveat` | This in-page check is a convenience. A tampered page could lie about its own status, so the real proof comes from comparing these values somewhere outside this server, such as the DNS lookup above or a published release. | 页面内检查只是为了方便。被篡改的页面可能会谎报自身状态，因此真正的验证方法是将这些数据与服务器外部的值进行比较，例如上述 DNS 查询或已发布的版本。 |
| `hpke.close` | Close | 关闭 |

## `deviceRevoke` — The disconnect-a-device confirmation dialog.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `deviceRevoke.title` | Revoke this device? | 移除此设备？ |
| `deviceRevoke.body` | The device ending …{suffix} will be disconnected and its slot freed. It can reconnect later by re-importing your subscription URL. | 结尾为 …{suffix} 的设备将断开连接，并释放其名额。以后重新导入你的订阅链接，即可重新连接。 |
| `deviceRevoke.confirm` | Revoke device | 移除设备 |
| `deviceRevoke.working` | Revoking… | 移除中… |

## `status` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `status.title` | Network status | 网络状态 |
| `status.updated` | Updated {time} | 更新于 {time} |
| `status.overallOk` | All locations are operating normally | 所有位置运行正常 |
| `status.overallPartial` | Some locations are having issues | 部分位置出现问题 |
| `status.overallMajor` | A major outage is in progress | 正在发生重大故障 |
| `status.configFetchDegraded` | Some apps can't update their settings right now. | 部分应用目前无法更新设置。 |
| `status.configFetchOutage` | Apps can't update their settings right now. Your app keeps the settings it already has. | 应用目前无法更新设置。你的应用会保留已有的设置。 |
| `status.unreachable` | We can't reach the service right now. | 目前无法连接到服务。 |
| `status.staleData` | This page may be out of date. | 此页面可能不是最新的。 |
| `status.locationsTitle` | Locations | 位置 |
| `status.online` | Online | 在线 |
| `status.offline` | Offline | 离线 |
| `status.srOnline` | online | 在线 |
| `status.srOffline` | offline | 离线 |
| `status.loadQuiet` | Not busy | 不繁忙 |
| `status.loadBusy` | Busy | 繁忙 |
| `status.loadCrowded` | Crowded | 拥挤 |
| `status.locConfigFetchDegraded` | Some updates fail | 部分更新失败 |
| `status.locConfigFetchOutage` | Updates fail | 更新失败 |
| `status.matrixTitle` | Availability in censored regions | 受审查地区的可用性 |
| `status.matrixBody` | How well each connection mode works from specific countries, based on reports we receive. "Partial" means some networks or times of day block it. | 根据我们收到的报告，各连接模式在特定国家的可用情况。“部分可用”表示某些网络或某些时段会封锁它。 |
| `status.matrixAvailable` | Available | 可用 |
| `status.matrixPartial` | Partial | 部分可用 |
| `status.matrixBlocked` | Blocked | 被封锁 |
| `status.matrixEmpty` | No country data published yet. | 尚未发布国家数据。 |
| `status.incidentsTitle` | Incidents | 故障事件 |
| `status.incidentsNone` | No incidents in the last 30 days. | 过去 30 天无故障。 |
| `status.incidentsOngoing` | Ongoing | 进行中 |
| `status.incidentsResolved` | Resolved {time} | 已于 {time} 解决 |
| `status.incidentsStarted` | Started {time} | 开始于 {time} |
| `status.incidentsGlobal` | All locations | 所有位置 |
| `status.incidentsPast` | Past incidents | 历史故障 |
| `status.report` | Report a problem | 报告问题 |

## `switchServer` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `switchServer.action` | Switch server | 切换服务器 |
| `switchServer.title` | Move to another server in the same location? | 移到同一位置的另一台服务器？ |
| `switchServer.body` | For when your current server is the problem - blocked, slow, or unreliable. We move your key to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | 适用于当前服务器有问题的情况：被封锁、速度慢或不稳定。我们会把你的密钥移到同一位置的另一台服务器；你的订阅链接保持不变，因此无需重新导入。 |
| `switchServer.bodyWithServer` | For when your current server is the problem - blocked, slow, or unreliable. We move your key off {server} to a different server in the same location; your subscription URL stays the same, so there is nothing to re-import. | 适用于当前服务器有问题的情况：被封锁、速度慢或不稳定。我们会把你的密钥从 {server} 移到同一位置的另一台服务器；你的订阅链接保持不变，因此无需重新导入。 |
| `switchServer.reasonLegend` | What's wrong with your current server? | 你当前的服务器有什么问题？ |
| `switchServer.reasonSlow` | It's slow | 速度慢 |
| `switchServer.reasonBlocked` | It's blocked where I am | 在我这里被封锁 |
| `switchServer.reasonDisconnects` | It keeps disconnecting | 经常断开连接 |
| `switchServer.reasonOther` | Something else | 其他问题 |
| `switchServer.point1` | Your apps pick up the new server on their next refresh | 你的应用会在下次刷新时获取新服务器 |
| `switchServer.point2` | Your account and the data you have left are unchanged | 你的账户和剩余流量不变 |
| `switchServer.point3` | If your key has to be recreated on another server, your devices reconnect and register again | 如果需要在另一台服务器上重新创建你的密钥，你的设备会重新连接并重新登记 |
| `switchServer.confirm` | Move my key | 移动我的密钥 |
| `switchServer.working` | Moving… | 移动中… |
| `switchServer.done` | Your key has moved to a different server. | 你的密钥已移到另一台服务器。 |
| `switchServer.failed` | Could not move your key | 无法移动你的密钥 |
| `switchServer.vsNewKey` | If the subscription URL itself stopped working everywhere, or you think someone else has it, use "Create a new key" instead - that replaces the URL. | 如果订阅链接本身在哪里都无法使用，或者你认为别人拿到了它，请改用“创建新密钥”，它会更换链接。 |
| `switchServer.actionIn` | Switch server in {location} | 切换服务器（{location}） |
| `switchServer.titleIn` | Move to another server in {location}? | 移到 {location} 的另一台服务器？ |
| `switchServer.vsLocation` | Want to connect from a different city instead? Use "Switch location". | 想改从其他城市连接？请使用“切换位置”。 |

## `returnQuestion` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `returnQuestion.title` | Welcome back. One quick question | 欢迎回来。想问你一个小问题 |
| `returnQuestion.question` | You have not used this key for a while. What was the main reason? | 你有一段时间没有使用这个密钥了。主要原因是什么？ |
| `returnQuestion.answer.couldNotConnect` | I could not get it to connect | 我无法连接成功 |
| `returnQuestion.answer.stoppedWorking` | It stopped working or kept dropping | 它不能用了，或者经常断开 |
| `returnQuestion.answer.tooSlow` | It was too slow | 速度太慢 |
| `returnQuestion.answer.noNeed` | I did not need a VPN for a while | 我有一段时间不需要 VPN |
| `returnQuestion.answer.preferOther` | It worked, but I prefer another VPN | 能用，但我更喜欢另一个 VPN |
| `returnQuestion.answer.notSureSafe` | I was not sure it was safe | 我不确定它是否安全 |
| `returnQuestion.answer.other` | Something else | 其他原因 |
| `returnQuestion.send` | Send answer | 发送回答 |
| `returnQuestion.skip` | Skip | 跳过 |
| `returnQuestion.privacy` | You do not have to answer. We only add your answer to a weekly count. It is not saved with your account. | 你可以不回答。我们只会把你的回答计入每周总数，不会与你的账户一起保存。 |
| `returnQuestion.failed` | Your answer was not sent. Please try again. | 你的回答未能发送。请重试。 |
| `returnQuestion.thanksTitle` | Thank you | 谢谢 |
| `returnQuestion.thanksBody` | Your answer was counted. | 你的回答已计入。 |
| `returnQuestion.helpBody` | If it still does not work, here are some steps to try. | 如果仍然无法使用，可以试试下面这些步骤。 |
| `returnQuestion.helpAction` | Get help connecting | 获取连接帮助 |

## `report` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `report.action` | Report issue | 报告问题 |
| `report.title` | Report a connection problem | 报告连接问题 |
| `report.body` | Tell us what's going wrong. Nothing about your key or account changes. | 告诉我们出了什么问题。你的密钥和账户不会有任何变化。 |
| `report.reasonLegend` | What's the problem? | 是什么问题？ |
| `report.connectionLegend` | Which connection were you using? | 你当时使用的是哪种连接？ |
| `report.connectionUnsure` | Not sure | 不确定 |
| `report.connectionTwoEntriesHint` | Your app has two entries for each address. If the one marked Encrypted does not connect, try the other one before you report. | 你的应用中，每个地址都有两个条目。如果标有“Encrypted”（加密）的条目无法连接，请先试试另一个，再报告问题。 |
| `report.reasonCantConnect` | I can't connect at all | 完全无法连接 |
| `report.reasonSlow` | It connects, but it's very slow | 能连接，但速度很慢 |
| `report.reasonDisconnects` | It keeps disconnecting | 经常断开连接 |
| `report.reasonBlockedSite` | A site or app won't load through the VPN | 通过 VPN 无法加载某个网站或应用 |
| `report.reasonAppProblem` | The VPN app itself is giving me trouble | VPN 应用本身有问题 |
| `report.reasonOther` | Something else | 其他问题 |
| `report.tellUsMore` | Need to tell us more? Email us: | 想告诉我们更多？请发送邮件至： |
| `report.nothingChanges` | Reporting changes nothing on your account. If you need a fix right now, try "Switch server" or "Create a new key". | 报告问题不会改变你的账户。如果你现在就需要解决问题，请试试“切换服务器”或“创建新密钥”。 |
| `report.confirm` | Send report | 发送报告 |
| `report.working` | Sending… | 发送中… |
| `report.done` | Report sent | 报告已发送 |
| `report.doneBody` | Thank you. Reports like this show us where things are breaking. If you need a fix right now, try "Switch server". | 谢谢。这样的报告能让我们了解哪里出了问题。如果你现在就需要解决问题，请试试“切换服务器”。 |
| `report.failed` | Could not send the report | 无法发送报告 |

## `telemetry` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `telemetry.sendLabel` | Include connection details | 附上连接信息 |
| `telemetry.sendExplainer` | This helps us see patterns, like one network or region blocking us. Only the values shown below are sent. They are not tied to your account, and your IP address is never included. | 这有助于我们发现规律，例如某个网络或地区在封锁我们。只会发送下方显示的内容。它们不会与你的账户关联，也绝不会包含你的 IP 地址。 |
| `telemetry.countryLabel` | Country | 国家/地区 |
| `telemetry.cityLabel` | City | 城市 |
| `telemetry.asnLabel` | Network (ASN) | 网络（ASN） |
| `telemetry.notSet` | Not set | 未设置 |
| `telemetry.editHint` | Check these before sending. If you are connected to FreeSocks right now, they may show our server's network instead of yours. Fix anything that looks wrong, or clear it. | 发送前请检查这些内容。如果你现在已连接到 FreeSocks，它们显示的可能是我们服务器的网络，而不是你的网络。如有不对的地方，请更正或清除。 |

## `direct` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `direct.coinLabel` | Coin and network | 币种和网络 |
| `direct.coinHint` | Pick the network your wallet or exchange will send on. You pay on this page; you are not sent anywhere else. | 选择你的钱包或交易所发送时使用的网络。你在此页面上付款，不会跳转到其他地方。 |
| `direct.title` | Send your payment | 发送你的付款 |
| `direct.waiting` | Waiting for your payment. This page updates by itself. | 正在等待你的付款。此页面会自动更新。 |
| `direct.timeLeft` | Time left | 剩余时间 |
| `direct.methodLabel` | Payment method | 支付方式 |
| `direct.sendExactly` | Send exactly {amount} {unit} on {network}. | 请通过 {network} 发送，金额必须正好是 {amount} {unit}。 |
| `direct.networkWarning` | Send only on {network}. Money sent on any other network is lost. | 只能通过 {network} 发送。通过任何其他网络发送的钱都会丢失。 |
| `direct.lightningOnly` | Pay this invoice from a Lightning wallet. | 请用闪电网络钱包支付此发票。 |
| `direct.amountLabel` | Amount ({unit}) | 金额（{unit}） |
| `direct.addressLabel` | {network} address | {network} 地址 |
| `direct.invoiceLabel` | Lightning invoice | 闪电网络发票 |
| `direct.memoLabel` | Memo / tag | 备注 / 标签（Memo / Tag） |
| `direct.memoWarning` | Include this memo (also called tag or destination tag). Without it the payment cannot be matched to you. | 请务必填写此备注（Memo，也称为标签、Tag 或 Destination Tag）。没有它，就无法将付款与你对应起来。 |
| `direct.copyLabel` | Copy {what} | 复制{what} |
| `direct.qrAddressOnly` | QR has the address only. Enter the amount yourself. | 二维码仅包含地址。请自行输入金额。 |
| `direct.qrWithAmount` | QR includes the amount. | 二维码已包含金额。 |
| `direct.seenBody` | We have seen your payment. It activates automatically once it confirms. | 我们已看到你的付款。付款确认后会自动激活。 |
| `direct.showDetails` | Show payment details | 显示付款信息 |
| `direct.expiredTitle` | This payment address has expired | 此付款地址已过期 |
| `direct.expiredBody` | Don't send anything to it. Start again to get a fresh address and amount. | 不要向它发送任何款项。请重新开始，获取新的地址和金额。 |
| `direct.startAgain` | Start again | 重新开始 |
| `direct.hostedFallback` | Prefer the payment provider's own page? | 更想使用支付服务商自己的页面？ |
| `direct.hostedFallbackLink` | Open it instead | 改为打开该页面 |
| `direct.lightning` | Lightning | 闪电网络 |
| `direct.bitcoinOnchain` | Bitcoin (on-chain) | 比特币（链上） |
| `direct.allCoins` | All coins | 所有币种 |
| `direct.needsMemo` | needs memo | 需填写备注 |
| `direct.coinsLoading` | Loading coins… | 正在加载币种… |
| `direct.searchLabel` | Search coins | 搜索币种 |
| `direct.searchPlaceholder` | Search {count} coins by name or network | 按名称或网络搜索 {count} 种币 |
| `direct.noMatch` | No coin matches. Try the coin's name, like USDT, or its network, like Tron. | 没有匹配的币种。请试试币种名称（如 USDT）或它的网络（如 Tron）。 |
| `direct.pickedCoin` | Selected: {coin} on {network} | 已选择：{coin}，网络：{network} |

## `bot` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `bot.closed` | The FreeSocks gift shop is closed right now. You can still get FreeSocks on our website: {site} | FreeSocks 礼品码商店目前已关闭。你仍可以在我们的网站上获取 FreeSocks：{site} |
| `bot.welcome` | Buy FreeSocks membership gift codes here.<br><br>Each code adds membership to any FreeSocks account. Redeem it in the app under Account, then Redeem a code. This bot never asks for your account number.<br><br>The official FreeSocks bot is the one linked from {site} | 在这里购买 FreeSocks 会员礼品码。<br><br>每个礼品码都可以为任意 FreeSocks 账户增加会员时长。兑换方法：在应用中打开“我的账户”，然后使用“兑换会员码”。此机器人绝不会询问你的账户号码。<br><br>FreeSocks 的官方机器人，是从 {site} 链接过来的那一个 |
| `bot.buttonBuy` | Buy gift codes | 购买礼品码 |
| `bot.buttonPrivacy` | What this bot stores | 此机器人存储什么 |
| `bot.buttonLanguage` | Language | 语言 |
| `bot.buttonBack` | Back | 返回 |
| `bot.chooseLanguage` | Choose a language. | 请选择语言。 |
| `bot.chooseDuration` | How long should each code last? | 每个礼品码的时长是多久？ |
| `bot.chooseQuantity` | How many codes? | 要多少个礼品码？ |
| `bot.durationOne` | 1 month | 1 个月 |
| `bot.durationMany` | {months} months | {months} 个月 |
| `bot.starsAmount` | {stars} Stars | {stars} 个 Stars |
| `bot.orderSummary` | {quantity} x {duration} gift codes | 礼品码：{quantity} 个，每个时长 {duration} |
| `bot.failed` | This payment did not go through. Start a new one with /buy. | 这笔付款未成功。请用 /buy 重新下单。 |
| `bot.orderNotFound` | That order was not found. Start a new one with /buy. | 找不到该订单。请用 /buy 重新下单。 |
| `bot.codesTitle` | Your FreeSocks gift codes: | 你的 FreeSocks 礼品码： |
| `bot.codesHelp` | Each code gives {duration} of FreeSocks membership. Redeem it in the app: Account, then Redeem a code. A code works once, and anyone who has it can use it, so share them carefully.<br><br>Save them now, then tap the button below to delete this message from the chat. | 每个礼品码可获得 {duration} 的 FreeSocks 会员。兑换方法：在应用中打开“我的账户”，然后使用“兑换会员码”。每个礼品码只能使用一次，任何持有它的人都可以使用，因此分享时请小心。<br><br>请现在就保存，然后点按下方按钮，从聊天中删除此消息。 |
| `bot.buttonSaved` | Saved, delete this message | 已保存，删除此消息 |
| `bot.buttonRedeem` | Redeem on the website | 在网站上兑换 |
| `bot.codesGone` | These codes were already shown. If you lost them, contact support and quote order {ref}. | 这些礼品码已经显示过了。如果你弄丢了它们，请联系支持并提供订单编号 {ref}。 |
| `bot.deleted` | Deleted. Thank you for supporting FreeSocks. | 已删除。感谢你支持 FreeSocks。 |
| `bot.orderRef` | Order {ref} | 订单 {ref} |
| `bot.starsTitle` | FreeSocks gift codes | FreeSocks 礼品码 |
| `bot.starsDescription` | {quantity} x {duration} of FreeSocks membership, as gift codes. | FreeSocks 会员礼品码：{quantity} 个，每个时长 {duration}。 |
| `bot.starsLabel` | Gift codes | 礼品码 |
| `bot.starsRefused` | This order can no longer be paid. Start a new one with /buy. | 此订单已无法付款。请用 /buy 重新下单。 |
| `bot.privacy` | What this bot stores: for each message Telegram tells it your chat, your Telegram name and your app language. It keeps none of that. It stores only the order (length, number of codes, price and status) under a random reference. The codes are not linked to you or to any FreeSocks account.<br><br>Telegram keeps this chat on its own servers, so delete the codes message once you have saved the codes. Payments are made in Telegram Stars, through Telegram. | 此机器人存储什么：每收到一条消息，Telegram 都会告诉机器人你的聊天、你的 Telegram 名称和你的应用语言。这些它都不会保留。它只以一个随机编号存储订单（时长、礼品码数量、价格和状态）。礼品码不会与你或任何 FreeSocks 账户关联。<br><br>Telegram 会把此聊天保存在它自己的服务器上，因此保存好礼品码后，请删除含有礼品码的消息。付款通过 Telegram 以 Telegram Stars 进行。 |
| `bot.help` | /buy: buy gift codes<br>/terms: terms of sale<br>/paysupport: help with a payment<br>/language: change the language<br>/privacy: what this bot stores<br><br>Redeem codes in the app or on the website: Account, then Redeem a code. | /buy：购买礼品码<br>/terms：销售条款<br>/paysupport：付款帮助<br>/language：更改语言<br>/privacy：此机器人存储什么<br><br>在应用中或网站上兑换礼品码：打开“我的账户”，然后使用“兑换会员码”。 |
| `bot.rateLimited` | Too many requests. Wait a minute and try again. | 请求过多。请等待一分钟后重试。 |
| `bot.error` | Something went wrong. Try again in a moment. | 出错了。请稍后重试。 |
| `bot.unknown` | Use the buttons, or send /buy to start. | 请使用按钮，或发送 /buy 开始。 |
| `bot.unavailable` | This is not for sale right now. Start again with /buy. | 此商品目前不出售。请用 /buy 重新开始。 |
| `bot.commandBuy` | Buy gift codes | 购买礼品码 |
| `bot.commandLanguage` | Change the language | 更改语言 |
| `bot.commandPrivacy` | What this bot stores | 此机器人存储什么 |
| `bot.commandHelp` | Help | 帮助 |
| `bot.buttonAccept` | I accept, pay {amount} | 我接受，支付 {amount} |
| `bot.buttonTerms` | Terms | 条款 |
| `bot.termsAsk` | Before you pay, read the terms of sale below. The button accepts them and opens a Telegram Stars invoice. | 付款前，请阅读下方的销售条款。点按按钮即表示接受条款，并会打开 Telegram Stars 账单。 |
| `bot.terms` | Terms of sale<br><br>1. You are buying gift codes. Each code adds the stated length of FreeSocks membership to the account it is redeemed on.<br>2. Anyone who has a code can redeem it, once. Keep codes private until you use or give them.<br>3. Codes are shown in this chat as soon as the payment is confirmed. If we cannot deliver them, a Stars payment is refunded in full.<br>4. Codes that were delivered cannot be refunded or exchanged. For a payment problem, use /paysupport.<br>5. FreeSocks is provided as it is. Your network may limit how well it works. | 销售条款<br><br>1. 你购买的是礼品码。每个礼品码会为兑换它的账户增加所标明时长的 FreeSocks 会员。<br>2. 任何持有礼品码的人都可以兑换它，仅限一次。在使用或赠送之前，请勿公开礼品码。<br>3. 付款确认后，礼品码会立即显示在此聊天中。如果我们无法交付，Stars 付款将全额退还。<br>4. 已交付的礼品码不能退款或更换。如有付款问题，请使用 /paysupport。<br>5. FreeSocks 按现状提供。你的网络可能会限制它的使用效果。 |
| `bot.termsMore` | Full terms: {url} | 完整条款：{url} |
| `bot.paySupport` | Payment problem? Write to {email} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | 付款有问题？请写信至 {email}，并提供你的订单编号（此机器人显示给你的 8 个字符）。Telegram 客服和 @BotSupport 无法处理在此机器人中的购买。 |
| `bot.paySupportSite` | Payment problem? Contact us through {site} and quote your order reference (the 8 characters this bot showed you). Telegram support and @BotSupport cannot help with purchases made in this bot. | 付款有问题？请通过 {site} 联系我们，并提供你的订单编号（此机器人显示给你的 8 个字符）。Telegram 客服和 @BotSupport 无法处理在此机器人中的购买。 |
| `bot.starsNotFulfilled` | We could not fulfil this order, so your Stars were refunded in full. | 我们无法完成此订单，因此已全额退还你的 Stars。 |
| `bot.starsRefundFailed` | We could not fulfil this order and will return your Stars. Use /paysupport and quote order {ref}. | 我们无法完成此订单，会退还你的 Stars。请使用 /paysupport，并提供订单编号 {ref}。 |
| `bot.commandTerms` | Terms of sale | 销售条款 |
| `bot.commandPaySupport` | Help with a payment | 付款帮助 |
| `bot.orderPrice` | Price: {amount} | 价格：{amount} |
| `bot.priceChanged` | The price changed. Here is the current price; nothing was charged. | 价格已变动。这是当前价格；没有扣款。 |
| `bot.deleteFailed` | Telegram could not delete the message just now. Tap the button again in a moment. | Telegram 刚才无法删除该消息。请稍后再次点按按钮。 |
| `bot.deleteYourself` | Telegram no longer lets the bot delete that message. Please delete it yourself. | Telegram 已不允许机器人删除该消息。请自行删除。 |

## `telegramShop` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `telegramShop.title` | Buy gift codes on Telegram | 在 Telegram 上购买礼品码 |
| `telegramShop.body` | Our Telegram bot sells FreeSocks membership gift codes, paid in Telegram Stars. Each code adds membership to any FreeSocks account, so you can keep it or give it away. | 我们的 Telegram 机器人出售 FreeSocks 会员礼品码，用 Telegram Stars 付款。每个礼品码都可以为任意 FreeSocks 账户增加会员时长，你可以自己用，也可以送人。 |
| `telegramShop.officialLabel` | Our only official bot | 我们唯一的官方机器人 |
| `telegramShop.officialNote` | It is linked only from this site, and it never asks for your account number. Ignore any other bot that uses our name. | 只有本网站提供它的链接，而且它绝不会询问你的账户号码。请忽略任何使用我们名称的其他机器人。 |
| `telegramShop.copyHandle` | Copy the bot's username | 复制机器人的用户名 |
| `telegramShop.openApp` | Open in Telegram | 在 Telegram 中打开 |
| `telegramShop.openWeb` | Open t.me link | 打开 t.me 链接 |
| `telegramShop.stepsTitle` | How it works | 如何购买 |
| `telegramShop.step1` | Open the bot and choose a length and how many codes you want. | 打开机器人，选择时长和你想要的礼品码数量。 |
| `telegramShop.step2` | Accept the terms and pay with Telegram Stars. Your codes appear in the chat. | 接受条款，并用 Telegram Stars 付款。你的礼品码会显示在聊天中。 |
| `telegramShop.step3` | Redeem a code in FreeSocks: Account, then Redeem a code. | 在 FreeSocks 中兑换：打开“我的账户”，然后使用“兑换会员码”。 |
| `telegramShop.privacy` | Telegram sees that you paid. The bot keeps no chat, and the codes are not linked to you or to your Telegram account. | Telegram 能看到你付了款。机器人不保留聊天，礼品码也不会与你或你的 Telegram 账户关联。 |
| `telegramShop.compact` | You can also buy gift codes for Telegram Stars in our official bot. | 你也可以在我们的官方机器人中用 Telegram Stars 购买礼品码。 |

## `switchLocation` — Miscellaneous strings.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `switchLocation.action` | Switch location | 切换位置 |
| `switchLocation.title` | Switch location | 切换位置 |
| `switchLocation.body` | Pick where your key connects from. Your subscription URL stays the same, so there is nothing to re-import: your apps pick up the new location on their next refresh. | 选择你的密钥从哪里连接。你的订阅链接保持不变，因此无需重新导入：你的应用会在下次刷新时获取新位置。 |
| `switchLocation.legend` | Move my key to | 把我的密钥移到 |
| `switchLocation.current` | You are here | 当前位置 |
| `switchLocation.point1` | Your account and the data you have left are unchanged | 你的账户和剩余流量不变 |
| `switchLocation.point2` | Your devices reconnect and register again | 你的设备会重新连接并重新登记 |
| `switchLocation.confirm` | Move my key | 移动我的密钥 |
| `switchLocation.working` | Moving… | 移动中… |
| `switchLocation.done` | Your key has moved to {location}. | 你的密钥已移到 {location}。 |
| `switchLocation.failed` | Could not move your key | 无法移动你的密钥 |
| `switchLocation.noOther` | There is no other location to move to right now. | 目前没有其他位置可以移动。 |
| `switchLocation.memberTitle` | Choosing your location is part of membership | 选择位置是会员功能 |
| `switchLocation.memberBody` | Members can move their key to any of our locations, whenever they like. | 会员可以随时把密钥移到我们的任何位置。 |
| `switchLocation.memberBodyFrom` | Your free key stays in {location}. Members can move their key to any of our locations, whenever they like. | 你的免费密钥会留在 {location}。会员可以随时把密钥移到我们的任何位置。 |
| `switchLocation.memberLocations` | Members can also use: {list} | 会员还可以使用：{list} |
| `switchLocation.memberCta` | See membership | 查看会员 |
| `switchLocation.serverAlt` | Is your server blocked or slow? Switching to another server in the same location is free. | 你的服务器被封锁或速度慢？切换到同一位置的另一台服务器是免费的。 |
| `switchLocation.serverAltCta` | Switch server instead | 改为切换服务器 |
