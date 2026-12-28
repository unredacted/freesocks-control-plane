# FreeSocks translation review — Chinese (中文)

Generated from `messages/en.json` (source of truth) vs `messages/zh.json`.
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

- Edit the **"Chinese (中文)" column** (or add a correction below a row). Rows marked
  ⚠️ MISSING have no translation yet.


## `faq` — The landing-page FAQ (questions + answers). *(2 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `faq.title` | Frequently asked questions | 常见问题解答 |
| `faq.tabGeneral` | General | 常规 |
| `faq.tabThreat` | What we protect you from | 我们为你防范什么 |
| `faq.contactPrefix` | For anything else, email | 如有其他问题，请发送邮件至 |
| `faq.contactSuffix` | and include your Support ID. | ，并附上你的支持 ID。 |
| `faq.q1.question` | What is FreeSocks? | FreeSocks是什么？ |
| `faq.q1.answer` | A free VPN service that helps people in heavily-censored regions reach the open internet. It's operated by Unredacted, a US 501(c)(3) nonprofit. | 这是一个免费代理服务，帮助身处网络审查严格地区的人们访问开放的互联网。它由美国非营利组织 Unredacted（501(c)(3)）运营。 |
| `faq.q2.question` | Is it really free? | 真的免费吗？ |
| `faq.q2.answer` | Yes. A free account gives you a working VPN. A paid FreeSocks membership lifts the limits and helps fund free access for others. | 是的。免费账户可以让你使用代理服务器。付费的 FreeSocks 会员服务可以解除限制，并帮助资助其他人免费使用。 |
| `faq.q3.question` | Do I need to give an email or password? | 我需要提供邮箱地址或密码吗？ |
| `faq.q3.answer` | No. You pass a one-time human check and we generate a 32-digit account number - that's your only credential. We never ask for an email, phone number, or name. | 不。您只需通过一次性人工审核，我们就会生成一个32位数的账号--这就是您唯一的凭证。我们绝不会索要您的邮箱地址、电话号码或姓名。 |
| `faq.q4.question` | What if I lose my account number? | 如果我的账号丢失了怎么办？ |
| `faq.q4.answer` | It's the only way back into your account and we can't recover it (we store only a hashed version), so save it in a password manager when you create it. If you lose it, just create a new free account. | 这是您恢复账户的唯一方法，而且我们无法恢复您的原始密码（我们只存储哈希版本），因此请在创建密码时将其保存到密码管理器中。如果您丢失了密码，只需创建一个新的免费账户即可。 |
| `faq.q5.question` | How do I connect? | 我该如何连接？ |
| `faq.q5.answer` | Create a subscription, copy its link (or scan the QR code), and add it to a compatible app. Your account page lists the recommended app for each platform (Android, iPhone, Windows, macOS / Linux). | 创建订阅后，复制其链接（或扫描二维码），并将其添加到兼容的应用程序，例如 v2rayNG、Hiddify 或 Streisand。您的帐户页面会列出每个平台的推荐应用程序。 |
| `faq.q6.question` | What do you log about me? | 你记录了我的哪些信息？ |
| `faq.q6.answer` | As little as possible: only a hashed version of your account number - never your email, name, or IP address - and no logs of the sites you visit or the traffic you send. | 尽可能少地收集信息：只收集您账号的哈希版本--绝不会收集您的电子邮件或姓名--也不会记录您访问的网站或您发送的流量。 |
| `faq.q7.question` | The link is blocked where I am. What can I do? | 我这里无法访问该链接，该怎么办？ |
| `faq.q7.answer` | On your account page, open "Trouble connecting?" to get a mirror link served from a different host that may not be blocked. You can also set your delivery preference to favor staying connected. | 在您的账户页面，打开“连接有问题？”以获取来自其他可能未被屏蔽的主机的镜像链接。您还可以设置您的接收偏好，优先保持连接。 |
| `faq.q8.question` | Can I buy a membership for someone else? | 我可以为别人购买会员资格吗？ |
| `faq.q8.answer` | Yes - on your account page use "Buy codes to share" to purchase membership codes you can give to friends or family. Each one works on any account and doesn't affect yours. | 是的--在您的账户页面，使用“购买分享码”功能购买会员码，您可以将这些会员码赠送给朋友或家人。每个会员码都适用于任何账户，不会影响您的账户。 |
| `faq.q9.question` | Can I pay anonymously? | 我可以匿名支付吗？ |
| `faq.q9.answer` | Yes. You can pay with cryptocurrency - Bitcoin, or Monero and Zcash for the most privacy - with no account, email, or card. Your membership activates automatically once the payment confirms. | 是的。您可以使用加密货币支付--比特币，或使用门罗币 (Monero) 或 Zcash 以最大程度保护您的隐私--无需注册账户、邮箱或银行卡。付款确认后，您的会员资格将自动激活。 |
| `faq.q10.question` | Do you own your servers, or rent them? | 你们的服务器是自有的还是租用的？ |
| `faq.q10.answer` | We own our hardware and run it ourselves. Plenty of VPN companies rent theirs from datacenters or cloud hosts, which puts the machine your traffic passes through in someone else's hands - they can be pressured to hand it over, or just quietly copy what is on it. That is a line we are not willing to cross, so we buy and run our own equipment instead. It costs more and we grow slower because of it, but it is the only way the privacy promises on this page actually mean anything. | 我们的硬件为自有并自行运营。许多 VPN 公司从数据中心或云服务商租用服务器，这意味着你流量经过的机器掌握在他人手中--他们可能被迫交出机器，或悄悄复制上面的内容。这是我们不愿跨越的底线，所以我们自己购买并运营设备。这成本更高、发展更慢，但只有这样，本页上的隐私承诺才有真正的意义。 |
| `faq.q11.question` | My app says "encryption: none". Is my connection encrypted? | ⚠️ **MISSING** |
| `faq.q11.answer` | Yes. Your app always encrypts the connection with TLS 1.3. The "encryption" field is for an optional extra layer inside that connection, and "none" only means that extra layer is off. On REALITY and Hysteria connections the TLS runs from your app to our server, so the extra layer is not needed. On connections that pass through a CDN, the TLS ends at the CDN: apps that support the extra layer get an entry with it on (a long value starting with "mlkem768x25519plus"), so the CDN cannot read what is inside, while an entry that shows "none" there is readable by the CDN. Many current apps also use a post-quantum key exchange, which protects recorded traffic from future quantum computers. | ⚠️ **MISSING** |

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
| `threat.q5.answer` | Sometimes censors can detect that circumvention traffic is in use even when they cannot read it. Our transports are designed to look like ordinary encrypted web traffic, and Internet Freedom Mode routes through infrastructure that is expensive to block. Still, whether use is detectable, and what the consequences are, varies by country. Weigh your local risk. | 有时审查者即使读不到内容，也能检测出翻墙流量的存在。我们的传输协议在设计上模仿普通的加密网页流量，互联网自由模式还会经过封锁代价高昂的基础设施。不过，使用是否可被检测、以及后果如何，因国家而异。请权衡你当地的风险。 |
| `threat.q6.question` | Why should I believe any of this? | 我为什么应该相信这些说法？ |
| `threat.q6.answer` | The control plane is open source, so anyone can read exactly what it stores and check that there is no place a name, email, or IP address could even go. Claims that depend on server configuration (like disabled logging) are documented and enforced by the same code. You still have to trust the operator for the parts you cannot see, as with every VPN; our approach is to minimize what there is to trust. | 控制面是开源的，任何人都可以查看它到底存储了什么，并确认其中根本没有能存放姓名、邮箱或 IP 地址的地方。依赖服务器配置的声明（比如禁用日志）都有文档记录，并由同一份代码强制执行。对于你看不到的部分，你仍然需要信任运营者--所有 VPN 都是如此；我们的做法是把需要信任的东西减到最少。 |
| `threat.q7.question` | Do payments link my identity to my browsing? | 付款会把我的身份和浏览记录关联起来吗？ |
| `threat.q7.answer` | Membership is optional, and payment is handled by outside processors: we never store the payer's name, email, or address, and an order is tied to your account only through an opaque reference. Cryptocurrency options (including Monero) exist for people who do not want a card trail at all. | 会员是可选项，支付由外部支付处理商经手：我们从不存储付款人的姓名、邮箱或地址，订单与你的账户之间只通过一个无含义的引用关联。加密货币选项（包括门罗币）适合不想留下任何银行卡痕迹的人。 |

## `common` — Shared buttons/labels (copy, download, close, working…) used across every page.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `common.copy` | Copy | 复制 |
| `common.copied` | Copied to clipboard | 已复制到剪贴板 |
| `common.copyFailed` | Copy failed - select the text and copy it manually | 复制失败--请选中文本手动复制 |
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

## `captcha` — The proof-of-work human check widget states.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `captcha.initial` | I'm human | 我是真人 |
| `captcha.verifying` | Verifying… | 验证中… |
| `captcha.solved` | Verified | 已验证 |
| `captcha.error` | Check failed - retry | 验证失败--请重试 |
| `captcha.failedTitle` | Couldn't complete the human check. | 无法完成真人验证。 |
| `captcha.failedBody` | The check runs on your device and didn't finish. This is usually a network problem, not something you did wrong. | 该验证在你的设备上运行，但未能完成。这通常是网络问题，而不是你的错。 |
| `captcha.failedTip1` | Wait a moment, then try again | 稍等片刻，然后重试 |
| `captcha.failedTip2` | Try a different network - or a VPN if sites are blocked where you are | 换一个网络试试 - 如果你所在地区的网站被屏蔽，可使用 VPN/代理 |
| `captcha.failedTip3` | Still stuck? Try a private/incognito window or turn off browser extensions | 仍然无法通过？试试隐私/无痕窗口，或关闭浏览器扩展 |

## `reveal` — The save-your-account-number modal (the 32-digit sign-in number is shown ONCE; users must download it and paste it back to verify). The single most safety-critical copy in the product.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `reveal.title` | Save your account number now | 立即保存你的账户号码 |
| `reveal.subtitle` | This 32-digit number is the ONLY way to sign in again. There is no email or password to recover it. If you lose it, your account is gone for good. | 这个 32 位数字是再次登录的唯一方式。没有电子邮件或密码可用于找回。一旦丢失，你的账户将永久无法恢复。 |
| `reveal.cannotRecover` | We cannot recover it for you - not even support can. | 我们无法为你找回--客服也不行。 |
| `reveal.saveHint` | Save it in a password manager, or write it down somewhere safe and private. | 把它保存到密码管理器，或写在安全私密的地方。 |
| `reveal.downloadRequired` | Download your account number to continue. Keep the file somewhere safe. | 请先下载你的账户号码才能继续。请将文件保存在安全的地方。 |
| `reveal.continue` | Continue | 继续 |
| `reveal.verifyTitle` | Confirm you saved it | 确认你已保存 |
| `reveal.verifySubtitle` | Your account number is now hidden. Enter or paste it from the copy you just saved to confirm you can sign in later. | 你的账户号码现已隐藏。请从你刚保存的副本中输入或粘贴它，以确认你之后能够登录。 |
| `reveal.verifyPlaceholder` | Paste your 32-digit account number | 粘贴你的 32 位账户号码 |
| `reveal.verifyMismatch` | That doesn't match your account number. Check the copy you saved, or go back to see it again. | 与你的账户号码不符。请检查你保存的副本，或返回再次查看。 |
| `reveal.back` | Back | 返回 |
| `reveal.done` | I've saved it | 我已保存 |
| `reveal.savedConfirmed` | Account number saved and verified | 账户号码已保存并验证 |
| `reveal.downloadFilename` | freesocks-account-number.txt | freesocks-account-number.txt |
| `reveal.leaveWarning` | Your account number is still on screen. If you leave now without saving it, you will not be able to sign in again. | 你的账户号码仍显示在屏幕上。如果现在未保存就离开，你将无法再次登录。 |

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
| `login.subtitle` | Enter the 32-digit account number you saved. It's the only way to sign in - there's no email or password to recover. | 输入你保存的 32 位账户号码。这是唯一的登录方式--没有可找回的电子邮件或密码。 |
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
| `login.sessionExpired` | Please sign in again - your session may have ended. | 请重新登录 - 你的会话可能已结束。 |
| `login.popBroken` | Your browser can't secure this session because Web Workers are blocked or unavailable. Enable them (check your browser's privacy settings) or try a different browser, then sign in again. | 您的浏览器无法保护此会话，因为 Web Workers 被阻止或不可用。请启用它们（检查浏览器的隐私设置）或使用其他浏览器，然后重新登录。 |
| `login.digitProgress` | {count} of {total} digits entered | {count}位数，共{total}位数字 |
| `login.or` | or | 或 |

## `passkey` — Optional passkey (Face ID / fingerprint) sign-in management.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `passkey.title` | Passkeys | 通行密钥 |
| `passkey.desc` | Sign in with Face ID, Touch ID, a security key, or your password manager - no account number to type. | 使用 Face ID、Touch ID、安全密钥或密码管理器登录--无需输入账户号码。 |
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

## `account` — The signed-in /account dashboard: connection, membership, codes, security tabs. *(14 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `account.title` | Your account | 你的账户 |
| `account.tierLabel` | Your plan | 你的套餐 |
| `account.statusActive` | Active | 有效 |
| `account.statusGrace` | Expiring soon | 即将到期 |
| `account.statusDisabled` | Disabled | 已过期 |
| `account.regenerate` | Create a new key | 创建新密钥 |
| `account.switchBackend` | Switch server type | 切换服务器类型 |
| `account.rotate` | Change account number | 更改账户号码 |
| `account.signOut` | Sign out | 退出登录 |
| `account.redeemTitle` | Have a membership code? | 有会员码？ |
| `account.redeemPlaceholder` | FSM-XXXX-XXXX-XXXX | FSM-XXXX-XXXX-XXXX |
| `account.redeemSubmit` | Redeem code | 兑换码 |
| `account.redeemSuccess` | Redeemed - you're now on {tier} for {days} more days. | 已兑换--你现在是 {tier}，还有 {days} 天。 |
| `account.redeemFailed` | That code is not valid, or has already been used. | 该码无效或已被使用。 |
| `account.redeemAriaLabel` | Membership code | 会员码 |
| `account.switchTo` | Switch to {label} | 切换到 {label} |
| `account.devicesTitle` | Connected devices | 已连接设备 |
| `account.lastSeen` | Last seen {date} | 最近活跃 {date} |
| `account.noSubTitle` | No key yet | 还没有订阅 |
| `account.noSubBody` | Create your key to get a link you can use in any compatible VPN app. | 创建你的第一个订阅，获得可在任何兼容 VPN 客户端中使用的链接。 |
| `account.createSub` | Get my key | 创建订阅 |
| `account.creating` | Creating your key… | 创建中… |
| `account.rotateTitle` | Change your account number? | 更换账户号码？ |
| `account.rotateBody` | A new 32-digit number is generated and shown once. Your current number stops working immediately. Anyone who has it loses access. Do this if your number may have leaked. All passkeys on the account will be removed, and other sessions will be signed out. | 将生成一个新的 32 位号码，并且只显示一次。当前号码立即失效，持有它的任何人都会失去访问权限。如果你的号码可能已泄露，请执行此操作。 此操作会移除账号上的所有通行密钥，并退出其他会话。 |
| `account.rotateConfirm` | Yes, change it | 是，更换 |
| `account.rotating` | Rotating… | 更换中… |
| `account.rotateFailedTitle` | Could not change the account number | 无法更换账户号码 |
| `account.refreshMembership` | Already paid? Check for my membership | 已付款？查询我的会员状态 |
| `account.memberActiveTitle` | Membership active | 会员有效 |
| `account.memberActiveExpiry` | Active until {date} | 有效期至 {date} |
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
| `account.tab.connection` | Connection | 连接 |
| `account.tab.membership` | Membership | 会员 |
| `account.tab.gifts` | Gifts & referrals | 礼品与推荐 |
| `account.tab.security` | Security | 安全 |
| `account.refreshing` | Refreshing… | 刷新中… |
| `account.regenSuccessTitle` | New subscription URL generated | 已生成新的订阅链接 |
| `account.regenSuccessBody` | Re-import it on each of your devices. The old URL has stopped working; connections already set up keep working for 24 more hours. | 请在每台设备上重新导入。旧链接已失效；已设置好的连接还能用 24 小时。 |
| `account.regenFailedTitle` | Could not create a new key | 无法创建新密钥 |
| `account.switchSuccessTitle` | Switched to {tier} | 已切换到 {tier} |
| `account.switchSuccessBody` | Check your account for the connection details for your new server type. | ⚠️ **MISSING** |
| `account.switchFailedTitle` | Could not switch server type | 无法切换服务器类型 |
| `account.refreshWelcome` | Welcome to {tier} | 欢迎加入 {tier} |
| `account.refreshNoneTitle` | No active membership found yet | 尚未找到有效会员 |
| `account.refreshNoneBody` | If you just paid, give it a moment and try again. | 如果你刚刚付款，请稍等片刻再试。 |
| `account.refreshFailedTitle` | Could not refresh membership | 无法刷新会员状态 |
| `account.graceTitle` | Your account is in a grace period | 你的账户处于宽限期 |
| `account.graceBody` | Your membership has lapsed, so this account will be limited soon. Renew - donate or redeem a membership code below - to keep your plan. | 你的会员已到期，此账户即将受限。请续订--捐款或在下方兑换会员码--以保留你的套餐。 |
| `account.graceRenewBody` | Your membership has lapsed, so this account will be limited soon. Renew to keep your plan. | ⚠️ **MISSING** |
| `account.disabledTitle` | Your account is currently disabled | 你的账户当前已停用 |
| `account.disabledBody` | New keys and changes are paused on this account. Redeem a membership code below to reactivate it, or contact support and share your Support ID. | 此账户的新密钥与更改已暂停。请在下方兑换会员码以重新激活，或联系支持并提供你的支持 ID。 |
| `account.rotateHint` | Replace your 32-digit account number if it may have leaked - or, if you never saved it, rotate now to get a fresh one you can save. The old one stops working immediately. | 如果您的32位账号可能已泄露，请立即更换。旧账号将立即失效。 |
| `account.section.membership.title` | Membership | 会员资格 |
| `account.section.membership.desc` | Your plan - upgrade, extend, or redeem a membership code. | 您的计划——升级、续期或兑换会员码。 |
| `account.section.gifts.title` | Gifts & referrals | 礼品与推荐 |
| `account.section.gifts.desc` | Buy codes to share, and invite people you trust. | 购买可分享的礼品码，并邀请你信任的人。 |
| `account.section.codes.title` | Codes & gifts | 代码和礼物 |
| `account.section.codes.desc` | Redeem a membership code, or buy codes to share with others. | 兑换会员码，或购买会员码与他人分享。 |
| `account.section.security.title` | Account & security | 账户与安全 |
| `account.section.security.desc` | Your support ID and account-number controls. | 您的支持 ID 和账号控制。 |
| `account.deviceRevoke` | Revoke | 撤销 |
| `account.deviceRevokedTitle` | Device revoked | 设备被撤销 |
| `account.deviceRevokedBody` | The slot is free. That device loses access until it re-imports your subscription. | 该插槽空闲。该设备将失去访问权限，直到重新导入您的订阅。 |
| `account.deviceRevokeFailedTitle` | Couldn't revoke the device | 无法撤销该设备 |
| `account.deleteAccount.title` | Delete account | 删除账户 |
| `account.deleteAccount.hint` | Delete this account and everything tied to it: your keys, mirror links and history. This cannot be undone. | 删除此账户及与它相关的一切：密钥、镜像链接和记录。此操作无法撤销。 |
| `account.deleteAccount.button` | Delete account | 删除账户 |
| `account.deleteAccount.dialogTitle` | Delete your account? | 要删除你的账户吗？ |
| `account.deleteAccount.dialogBody` | Your keys stop working and are removed from our servers, with their mirror links. Your account number stops working. We cannot bring any of it back. | 你的密钥将停止工作，并连同镜像链接一起从我们的服务器上删除。你的账户号码将失效。我们无法恢复其中任何内容。 |
| `account.deleteAccount.paidWarning` | Your paid membership runs until {date}. Deleting the account ends it now. | 你的付费会员有效期至 {date}。删除账户会立即结束会员资格。 |
| `account.deleteAccount.signInAgain` | We may ask you to sign in again first, to make sure it is you. | 我们可能会先请你重新登录，以确认是你本人。 |
| `account.deleteAccount.typeLabel` | Type {word} to confirm | 输入 {word} 以确认 |
| `account.deleteAccount.word` | delete | 删除 |
| `account.deleteAccount.confirm` | Delete my account | 删除我的账户 |
| `account.deleteAccount.deleting` | Deleting… | 正在删除… |
| `account.deleteAccount.failedTitle` | Could not delete the account | 无法删除账户 |
| `account.deleteAccount.doneTitle` | Your account is deleted | 你的账户已删除 |
| `account.deleteAccount.doneBody` | Your keys will stop working shortly. This device is signed out. | 你的密钥很快将停止工作。此设备已退出登录。 |

## `hero` — The subscription panel: the key/URL block, traffic + expiry stats, QR, status callouts. *(10 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `hero.titleDefault` | Your key | 你的订阅 |
| `hero.urlLabelSubscription` | Your link | 订阅链接 |
| `hero.urlLabelMirror` | Your mirror link | ⚠️ **MISSING** |
| `hero.urlLabelAccessKey` | Access key | 访问密钥 |
| `hero.tierLine` | Plan {tier} | 套餐 {tier} |
| `hero.viaLine` | via {backend} | 通过 {backend} |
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
| `hero.configBelowNote` | Your full configuration is below - add the servers by hand. For privacy, the auto-updating subscription link isn't shown by default (your app would fetch it through a CDN). | 你的完整配置在下方--请手动添加服务器。出于隐私考虑，默认不显示自动更新的订阅链接（你的应用会经过 CDN 获取它）。 |
| `hero.showUrlAnyway` | Show the subscription link anyway | 仍要显示订阅链接 |
| `hero.urlDangerBody` | This link works in any app, but the app then downloads your configuration through a third-party CDN in plain text - the CDN operator can see your server details and that you use FreeSocks. That is exactly what this focus avoids. Use it only if your app cannot import the configuration below. | 此链接在任何应用中都可用，但应用随后会通过第三方 CDN 以明文下载你的配置--CDN 运营者能看到你的服务器详情，以及你在使用 FreeSocks。这正是此模式要避免的。只有当你的应用无法导入下方配置时才使用它。 |
| `hero.usedSoFar` | {amount} used so far | 已使用 {amount} |
| `hero.leftThisPeriod` | {amount} left this period. | 本周期剩余 {amount}。 |
| `hero.nearlyOut` | Nearly out, only {amount} left this period. | 即将用尽--本周期仅剩 {amount}。 |
| `hero.expires` | Expires | 到期 |
| `hero.noExpiry` | No expiry | 永不过期 |
| `hero.validityLabel` | Validity | ⚠️ **MISSING** |
| `hero.staysActive` | Active while you use it | ⚠️ **MISSING** |
| `hero.idleNote` | Paused after {days} days of no use - sign in to reactivate. | ⚠️ **MISSING** |
| `hero.expiresToday` | Expires today | 今天到期 |
| `hero.daysRemaining [countPlural=one]` | 1 day remaining | 剩余 1 天 |
| `hero.daysRemaining [countPlural=other]` | {count} days remaining | 剩余 {count} 天 |
| `hero.expiredDaysAgo [countPlural=one]` | Expired 1 day ago | 已过期 1 天 |
| `hero.expiredDaysAgo [countPlural=other]` | Expired {count} days ago | 已过期 {count} 天 |
| `hero.nodeOnline` | Node online | 节点在线 |
| `hero.nodeOffline` | Node offline | 节点离线 |
| `hero.nodeUnknown` | Node status unknown | 节点状态未知 |
| `hero.nodeStatusLink` | Network status | 网络状态 |
| `hero.relayRefreshSuggested` | New connection details are available. Update this subscription in your app to keep connecting. | ⚠️ **MISSING** |
| `hero.manualRefreshApp` | {app} does not update by itself. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | ⚠️ **MISSING** |
| `hero.manualRefreshAppOff` | {app} does not update by itself unless you turn that on in its settings. Update this subscription in {app} by hand now, or switch to a recommended app that updates on its own. | ⚠️ **MISSING** |
| `hero.manualRefreshAppsLink` | See recommended apps | ⚠️ **MISSING** |
| `hero.relayEntry` | Your app lists it as “{name}”. | ⚠️ **MISSING** |
| `hero.relayEntries` | Your app lists “{primary}” and “{backup}”. If one stops working, pick the other. | ⚠️ **MISSING** |
| `hero.nodeOnlineHint` | The server behind your config is up and responding. If you still can't connect, your network or ISP is likely filtering it - try another connection mode or location. | 你配置背后的服务器运行正常。如果仍无法连接，很可能是你的网络或运营商在拦截--试试其他连接模式或位置。 |
| `hero.nodeOfflineBody` | The server behind your config is currently offline. This is on our side, not your network. Try again in a few minutes, or create a new config (optionally in a different location). | 你配置背后的服务器当前离线。这是我们这边的问题，不是你的网络。请几分钟后重试，或创建一个新配置（可选择其他位置）。 |
| `hero.keyLimited` | You've used all your data for this period. It resets automatically, or you can upgrade for more. | 您本周期的数据流量已用完。流量将自动重置，或者您可以升级以获得更多流量。 |
| `hero.keyExpired` | This key has expired. Renew your membership or create a new key to reconnect. | 此密钥已过期。请续订会员资格或创建新密钥以重新连接。 |
| `hero.keyDisabled` | This key is currently disabled. If your membership lapsed, renew it; otherwise contact support with your support ID. | 此密钥目前已禁用。如果您的会员资格已过期，请续订；否则，请使用您的支持 ID 联系支持团队。 |
| `hero.resetsInDays [countPlural=one]` | Resets in 1 day | 1天内重置 |
| `hero.resetsInDays [countPlural=other]` | Resets in {count} days | 重置时间为{count}天 |

## `location` — Miscellaneous strings. *(11 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `location.pickerLabel` | Server location | 服务器位置 |
| `location.auto` | Automatic (least busy) | 自动（最不繁忙） |
| `location.offline` | offline | 离线 |
| `location.pickerHint` | Where your config's server is. Automatic picks the least busy location; pick one yourself if it works better on your network. | 你的配置所在的服务器位置。“自动”会选择最不繁忙的位置；如果某个位置在你的网络上效果更好，也可以自行选择。 |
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

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `usage.show` | Show usage trend | 显示使用趋势 |
| `usage.title` | Usage (last 30 days) | 使用情况（过去 30 天） |
| `usage.total` | {amount} used in the last 30 days | 过去 30 天内使用的{amount} |
| `usage.unavailable` | Usage isn't available right now. | 目前暂不支持使用。 |
| `usage.none` | No usage recorded yet. | 尚未记录使用情况。 |
| `usage.panelTitle` | Usage & validity | ⚠️ **MISSING** |

## `regen` — The regenerate-subscription confirmation dialog. *(4 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `regen.title` | Create a new key? | ⚠️ **MISSING** |
| `regen.body` | For when your subscription URL itself is the problem - it stopped working everywhere, or you think someone else has it. Your current URL (ending …{suffix}) is replaced with a brand-new one, and the old one stops working right away. Connections already set up keep working for 24 hours, then the old key is deleted. | ⚠️ **MISSING** |
| `regen.point1` | Your current key remains usable for the next 24 hours | 当前密钥在接下来的 24 小时内仍可使用 |
| `regen.point2` | You'll need to re-import the new URL in each of your devices | 你需要在每台设备上重新导入新链接 |
| `regen.pointDevices [countPlural=one]` | You currently have 1 connected device - it will need the new URL | 你当前有 1 台已连接设备--都需要导入新链接 |
| `regen.pointDevices [countPlural=other]` | You currently have {count} connected devices - they will all need the new URL | 你当前有 {count} 台已连接设备--都需要导入新链接 |
| `regen.confirm` | Create new key | ⚠️ **MISSING** |
| `regen.working` | Creating… | 生成中… |
| `regen.vsSwitch` | Just need a different server? Use "Switch server" instead - your URL stays the same and there is nothing to re-import. | ⚠️ **MISSING** |

## `switch` — The switch-backend confirmation dialog. *(4 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `switch.title` | Switch to {to}? | 切换到 {to}？ |
| `switch.body` | Your current {from} subscription is replaced with a new {to} one. | ⚠️ **MISSING** |
| `switch.point1` | A new key is issued on the {to} backend | ⚠️ **MISSING** |
| `switch.point2` | When switching into Privacy Mode, copy the new configuration from your account. Other backend switches keep your subscription link. | ⚠️ **MISSING** |
| `switch.point3` | The old key keeps working for 24 hours while your apps refresh | ⚠️ **MISSING** |
| `switch.confirm` | Switch to {to} | 切换到 {to} |
| `switch.working` | Switching… | 切换中… |

## `get` — The /get-account sign-up flow: create account (step 1) and create subscription (step 2). *(19 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `get.badge` | Free account | 免费账户 |
| `get.title` | Get a FreeSocks account | 获取 FreeSocks 账户 |
| `get.progressAria` | Sign-up progress | 注册进度 |
| `get.progress.step1` | Create account | 创建账户 |
| `get.progress.step2` | Save your number | 保存你的号码 |
| `get.progress.step3` | Get connected | 完成连接 |
| `get.step1Title` | Create your account | 创建你的账户 |
| `get.chooseBackend` | Choose a connection type | 选择服务器类型 |
| `get.backendAria` | Connection type | 服务器类型 |
| `get.backendMultiProtocol` | VLESS (Xray) | VLESS (Xray) |
| `get.backendShadowsocks` | Shadowsocks via Outline | 通过 Outline 的 Shadowsocks |
| `get.createAccount` | Create my account | 创建我的账户 |
| `get.freeAccountNote` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. Limited to {devices}. No email or password. | ⚠️ **MISSING** |
| `get.freeAccountNoteNoDevices` | Free accounts stay active as long as you use them; after {days} days of no use they pause until you sign back in. No email or password. | ⚠️ **MISSING** |
| `get.step3Title` | Get your key | 获取你的密钥 |
| `get.step3Intro` | Your key is what connects your app to the VPN. Create it, then add it to your app. | 密钥是让你的应用连接到 VPN 的凭证。创建它，然后添加到你的应用中。 |
| `get.manageHintPrefix` | Manage your key anytime from | 随时管理此订阅，前往 |
| `get.manageLinkLabel` | your account | 你的账户 |
| `get.subErrorSafePrefix` | Your account is safe. You can create your key later from | 你的账户是安全的。稍后可以创建订阅，前往 |
| `get.subErrorSafeSuffix` | once a server is available. | 等服务器可用时。 |
| `get.createSubToastTitle` | Your key is ready | 订阅已创建 |
| `get.createSubToastBody` | Copy the link into your VPN app, or scan the QR code. | 将链接复制到你的 VPN 客户端，或扫描二维码。 |
| `get.createAccountFailedTitle` | Could not create account | 无法创建账户 |
| `get.createSubFailedTitle` | Could not create your key | 无法创建订阅 |
| `get.haveAccountPrefix` | Already have an account? | 已有账户？ |
| `get.lostNumberHint` | Lost your account number before saving it? You can switch to a new one - | 保存前丢失了账户号码？可以换一个新号码-- |
| `get.lostNumberLinkLabel` | change it from your account page | 在账户页面更换 |
| `get.redeemTitle` | Got a gift code? | 你有礼品码吗？ |
| `get.redeemBody` | Redeem it now to upgrade your new account instantly. | 立即兑换，即可立即升级您的新账户。 |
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

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `tiers.title` | Tiers | 套餐 |
| `tiers.subtitle` | What each tier includes. | 各套餐包含的内容。 |
| `tiers.yourTier` | Your plan | 你的套餐 |
| `tiers.gbPerMonth` | {gb} GB / month | 每月 {gb} GB |
| `tiers.upgradeCta` | Upgrade | 升级 |
| `tiers.recommended` | Recommended | ⚠️ **MISSING** |
| `tiers.feature.fasterSpeeds` | Faster speeds | ⚠️ **MISSING** |
| `tiers.feature.alternateLocations` | Alternate locations | ⚠️ **MISSING** |
| `tiers.feature.mirrors` | Mirror links if the main one is blocked | ⚠️ **MISSING** |
| `tiers.feature.supportsFree` | Helps keep free accounts running | ⚠️ **MISSING** |

## `impact` — The donation-impact panel: bandwidth donated, free users helped, charts. *(6 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `impact.title` | Donations support Unredacted | 捐款支持 Unredacted |
| `impact.body` | Unredacted is a US 501(c)(3) nonprofit. FreeSocks is one of the projects it runs. Donations fund the work. See what that work is on the Unredacted site. | Unredacted 是美国 501(c)(3) 非营利组织，FreeSocks 是其运营的项目之一。捐款支持这项工作。详情请见 Unredacted 网站。 |
| `impact.collectiveTitle` | Donation impact | 捐款成效 |
| `impact.collectiveBody` | Donations made through FreeSocks raise every free user's bandwidth for at least {days} days from the day they're given. This is what the community's donations are doing right now. | 通过 FreeSocks 捐出的每一笔捐款，都会在其捐出的当月提升每位免费用户的每月带宽。以下是社区捐款当下正在产生的效果。 |
| `impact.bonusThisMonth` | GB on every free account now | 本月增加的 GB |
| `impact.bonusThisMonthDetail` | on top of every free account's monthly allowance | 在每个免费账户每月额度之上额外增加 |
| `impact.usersHelped` | free accounts reached | 惠及的免费账户 |
| `impact.usersHelpedDetail` | active free users whose allowance the bonus raises | 额度被此奖励提升的活跃免费用户 |
| `impact.dailyTitle` | Bandwidth added this month | ⚠️ **MISSING** |
| `impact.dailyChartAria` | Bandwidth added to every free user by donations, day by day this month | ⚠️ **MISSING** |
| `impact.yourContribution` | Your contribution | 你的贡献 |
| `impact.yourGiven` | You've given {amount} | 你已捐出 {amount} |
| `impact.yourGb` | That's about {gb} GB of extra bandwidth for free users | 约为免费用户增加了 {gb} GB 带宽 |
| `impact.yourCount [countPlural=one]` | across 1 donation | 共 1 笔捐款 |
| `impact.yourCount [countPlural=other]` | across {count} donations | 共 {count} 笔捐款 |
| `impact.empty` | No donations yet this month - the first one starts the counter. | 本月还没有捐款--第一笔将启动计数。 |
| `impact.externalNote` | This counter tracks donations made through FreeSocks - they're the ones that raise free users' bandwidth. | ⚠️ **MISSING** |
| `impact.aboutUnredacted` | About Unredacted | 关于 Unredacted |
| `impact.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount to help keep it running - a donation also raises the bandwidth every free user gets. | ⚠️ **MISSING** |
| `impact.giftsTitle` | Recent donations | ⚠️ **MISSING** |
| `impact.giftActiveUntil` | Boosting free users until {date} | ⚠️ **MISSING** |

## `donate` — The donation card + amount picker (donations add bandwidth for all free users). *(14 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `donate.addTitle` | Add a donation | 添加一笔捐款 |
| `donate.addSubtitle` | Chip in to help keep FreeSocks free for everyone. | 出一份力，让 FreeSocks 一直对所有人免费。 |
| `donate.standaloneTitle` | Donate to FreeSocks | 捐款支持 FreeSocks |
| `donate.standaloneSubtitle` | FreeSocks is free for everyone, funded by donations. Give any amount - your gift raises every free user's bandwidth for the next {days} days. | ⚠️ **MISSING** |
| `donate.amountLabel` | Amount | 金额 |
| `donate.none` | No thanks | 不用了 |
| `donate.custom` | Custom | 自定义 |
| `donate.customPlaceholder` | Other amount | 其他金额 |
| `donate.impact` | Adds about {gb} GB to every free user | 本月为每位免费用户增加约 {gb} GB |
| `donate.bonusActive` | Donations have added {gb} GB to every free user’s allowance right now. | 本月捐款已为每位免费用户的每月额度增加 {gb} GB。 |
| `donate.minNote` | Minimum {amount} | 最低 {amount} |
| `donate.give` | Donate {amount} | 捐赠 {amount} |
| `donate.giving` | Starting… | 正在开始… |
| `donate.startFailed` | Couldn't start the donation | 无法发起捐款 |
| `donate.badge` | Donor | 捐赠者 |
| `donate.badgeTooltip` | Thank you for supporting FreeSocks | 感谢你支持 FreeSocks |
| `donate.thanksTitle` | You're a FreeSocks donor | 你已是 FreeSocks 捐赠者 |
| `donate.thanksBody` | Thank you - your support helps keep FreeSocks free for everyone. | 谢谢--你的支持让 FreeSocks 一直对所有人免费。 |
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

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `referral.fieldLabel` | Referral code (optional) | 推荐码（可选） |
| `referral.fieldHint` | Have a code from a friend? You each get bonus membership days when you upgrade. | 有朋友给的推荐码？你升级时，你们各自都会获得额外的会员天数。 |
| `referral.fieldPlaceholder` | FSR-XXXX-XXXX | FSR-XXXX-XXXX |
| `referral.applied` | Referral applied — bonus days are yours when you upgrade. | 推荐码已应用--升级时你将获得额外天数。 |
| `referral.cardTitle` | Referrals | 推荐好友 |
| `referral.cardBody` | Share your link. When someone signs up with it and becomes a member, you each get bonus days — theirs right away, yours after {vestingDays} days. | 分享你的链接。当有人通过它注册并成为会员时，你们各自都会获得额外天数--对方立即到账，你的在 {vestingDays} 天后到账。 |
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

## `footer` — The site footer (nonprofit line, terms/privacy links). *(1 missing)*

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
| `footer.telegramShop` | Gift codes on Telegram | ⚠️ **MISSING** |

## `renew` — Expiring/expired membership callouts and renewal prompts. *(4 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `renew.expiringTitle` | Your membership is expiring soon | 你的会员即将到期 |
| `renew.expiredTitle` | Your membership has expired | 你的会员已过期 |
| `renew.body` | FreeSocks is community-funded - donations keep it running. To renew your membership, donate or contact us for a membership code. | FreeSocks 由社区捐助运营。要续订会员，请捐款或联系我们获取会员码。 |
| `renew.renewBody` | Renew now to keep your membership. | ⚠️ **MISSING** |
| `renew.renewBodyDonation` | Renew now to keep your membership. When you renew, you can also add an optional donation to help free users. | ⚠️ **MISSING** |
| `renew.expiredRenewBody` | Renew to get your membership back. | ⚠️ **MISSING** |
| `renew.expiredRenewBodyDonation` | Renew to get your membership back. When you renew, you can also add an optional donation to help free users. | ⚠️ **MISSING** |
| `renew.donate` | Donate | 捐款 |
| `renew.contact` | Contact us | 联系我们 |
| `renew.lapsedBody` | You're on the free tier now. Renew below to restore your membership. | 您当前使用的是免费套餐。在下方续订以恢复您的会员资格。 |
| `renew.renewCta` | Renew membership | 续订会员 |

## `upgrade` — The paid-membership purchase panel (payment method, duration, totals). *(5 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `upgrade.title` | Upgrade to a FreeSocks membership | 升级到 FreeSocks 会员 |
| `upgrade.extendTitle` | Extend your membership | 续订你的会员 |
| `upgrade.extendStacks` | Time you add stacks on top of your current end date. | ⚠️ **MISSING** |
| `upgrade.subtitle` | Unlimited bandwidth and devices. Choose a length and how to pay. | 无限流量与设备。选择时长和支付方式。 |
| `upgrade.subtitleNoDevices` | Unlimited bandwidth. Choose a length and how to pay. | 无限带宽。选择时长和支付方式。 |
| `upgrade.compareBandwidth` | Bandwidth per month | 每月带宽 |
| `upgrade.compareDevices` | Devices | 设备 |
| `upgrade.durationLabel` | Membership length | 会员时长 |
| `upgrade.cryptoMinNote` | Crypto payments start at {months} months - shorter terms fall below the network minimum. Pick another method for shorter terms. | 加密支付最少 {months} 个月，更短周期低于网络最低限额。如需更短周期请改用其他方式。 |
| `upgrade.months [countPlural=one]` | 1 month | 1 个月 |
| `upgrade.months [countPlural=other]` | {count} months | {count} 个月 |
| `upgrade.perMonth` | {price}/mo | {price}/月 |
| `upgrade.fromPerMonth` | From {price}/month | {price}/月起 |
| `upgrade.benefitsShort` | Unlimited bandwidth and devices | 无限带宽与设备 |
| `upgrade.benefitsShortNoDevices` | Unlimited bandwidth | 无限带宽 |
| `upgrade.save` | save {pct}% | 省 {pct}% |
| `upgrade.methodLabel` | Payment method | 支付方式 |
| `upgrade.payNowpayments` | Cryptocurrency | 加密货币 |
| `upgrade.payNowpaymentsHint` | Bitcoin, Monero, Zcash & more | 比特币、门罗币等 |
| `upgrade.payNowpaymentsBadge` | Private | 私人的 |
| `upgrade.cryptoPrivacyNote` | No account, email, or card needed - pay privately. Monero and Zcash offer the most privacy. | 无需账户、邮箱或银行卡--私密支付。门罗币和Zcash提供最高的隐私保护。 |
| `upgrade.exchangeFeeNote` | Paying from an exchange? Many take their withdrawal fee out of the amount they send. Add the fee so the full amount shown arrives. | ⚠️ **MISSING** |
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
| `upgrade.noStoreNote` | We never see your card or wallet, and store no payment details. | 我们绝不存储你的邮箱或支付信息。 |
| `upgrade.confirmingTitle` | Confirming your payment… | 正在确认你的付款… |
| `upgrade.confirmingBody` | Crypto can take a few minutes to confirm. You can leave this page - your membership activates automatically. | 加密货币确认可能需要几分钟。你可以离开此页面--会员将自动激活。 |
| `upgrade.paidTitle` | Membership active | 会员已激活 |
| `upgrade.paidBody` | Thank you! Your membership is now active. | 谢谢！你的会员现已激活。 |
| `upgrade.failedTitle` | Payment not completed | 付款未完成 |
| `upgrade.failedBody` | Your payment did not go through, or the checkout expired. You can try again. | 你的付款未成功，或结账已过期。你可以重试。 |
| `upgrade.underpaidTitle` | Your payment arrived short | ⚠️ **MISSING** |
| `upgrade.underpaidBody` | We received less than the price, often because an exchange took its withdrawal fee out of the amount it sent. Your money is not lost: contact support and share your Support ID, and we will sort it out. | ⚠️ **MISSING** |
| `upgrade.cardReachHint` | If the payment page doesn't load, connect with your free FreeSocks key first, then try again. | ⚠️ **MISSING** |

## `gift` — Gift membership codes: buying, revealing (show-once), and redeeming.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `gift.title` | Buy codes to share | 购买分享码 |
| `gift.subtitle` | Purchase membership codes to give to friends or family. Each works on any account and never touches yours. | 购买会员码赠送给亲朋好友。每个会员码都适用于任何账户，绝不会影响您的账户。 |
| `gift.quantityLabel` | How many | 多少 |
| `gift.buy` | Buy codes | 购买代码 |
| `gift.starting` | Starting checkout… | 开始结账…… |
| `gift.startFailed` | Could not start checkout | 无法开始结账 |
| `gift.boughtTitle` | Codes you've bought | 你购买的兑换码 |
| `gift.boughtEmpty` | You haven't bought any codes yet. | 您尚未购买任何兑换码。 |
| `gift.statusAvailable` | Available | 可用的 |
| `gift.statusRedeemed` | Redeemed | 已赎回 |
| `gift.statusRevoked` | Revoked | 撤销 |
| `gift.redeemedOn` | Redeemed {date} | 已兑换{date} |
| `gift.copyAll` | Copy all | 全部复制 |
| `gift.reveal.title` | Save these codes now | 立即保存这些代码 |
| `gift.reveal.body` | Copy and share each code. For security we show them only once - afterwards you will see only a prefix. | 复制并分享每个代码。出于安全考虑，我们只会显示一次完整代码--之后您将只会看到前缀。 |
| `gift.reveal.ack` | I have saved these codes | 我已经保存了这些代码。 |
| `gift.reveal.saved` | I've saved them | 我把它们保存下来了。 |
| `gift.reveal.leaveWarning` | Your codes are still on screen. If you leave now without saving them, you will not be able to see them again. | 您的代码仍然显示在屏幕上。如果您现在不保存就离开，您将无法再次看到它们。 |

## `error` — API error messages shown to members. *(9 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `error.offline` | You appear to be offline. Check your connection and try again. | 你似乎已离线。请检查网络连接后重试。 |
| `error.rateLimited` | Too many attempts. Please wait a minute and try again. | 尝试次数过多。请等待一分钟后重试。 |
| `error.backendUnavailable` | No VPN server is available right now. Your account is safe - try creating your key again in a few minutes. | 当前没有可用的代理服务器。你的账户是安全的--请几分钟后再创建密钥。 |
| `error.configUnavailable` | Your configuration cannot be shown right now. Your app keeps the one it has; try again in a few minutes. | ⚠️ **MISSING** |
| `error.generic` | Something went wrong. Please try again. | 出错了，请重试。 |
| `error.captchaFailed` | The human check failed. Please complete it and try again. | 真人验证失败。请完成验证后重试。 |
| `error.captchaUnconfigured` | The service is temporarily unavailable. Please try again in a few minutes. | 服务暂时不可用，请几分钟后重试。 |
| `error.renderTitle` | Something went wrong | 出问题了 |
| `error.renderBody` | The page failed to render. This is a bug in the app, and refreshing usually fixes it. If it keeps happening, please report it. | 页面渲染失败。这是应用的一个bug，通常刷新页面即可解决。如果问题持续出现，请提交报告。 |
| `error.reloadPage` | Reload page | 重新加载页面 |
| `error.tryAgain` | Try again | 再试一次 |
| `error.sessionExpired` | Your session has ended. Please sign in again. | 您的会话已结束。请重新登录。 |
| `error.invalidAccountId` | That account number wasn't recognized. Check it and try again. | 系统无法识别该账号。请检查并重试。 |
| `error.codeInvalid` | That code can't be redeemed. Check it for typos and try again. | 该代码无法兑换。请检查是否有拼写错误，然后重试。 |
| `error.changeInProgress` | Another change is already in progress - try again in a moment. | 另一项更改已在进行中--请稍后再试。 |
| `error.backendDisabled` | That option is currently unavailable. | 目前无法选择此选项。 |
| `error.noPeerTier` | Switching isn't available for your plan yet. | 您的套餐目前尚不支持切换。 |
| `error.deviceNotFound` | That device is no longer on your account. | 该设备已不在您的帐户中。 |
| `error.deviceUnsupported` | Your current server type doesn't support removing individual devices. | 您当前的服务器类型不支持移除单个设备。 |
| `error.billing` | The payment service couldn't process this. Please try again later. | 支付服务无法处理此笔交易。请稍后再试。 |
| `error.serverError` | The server had a problem handling this. Please try again in a few minutes. | 服务器处理此请求时出现问题，请稍后再试。 |
| `error.modeUnavailable` | Your current connection mode is no longer available. Switch to another mode first, then try again. | 你当前的连接模式已不可用。请先切换到其他模式，然后重试。 |
| `error.noOtherServer` | There is no other server in this location right now. Please try again later. | ⚠️ **MISSING** |
| `error.switchServerUnsupported` | Switching servers is not available for this key. | ⚠️ **MISSING** |
| `error.coinMinimum` | This amount is below that coin's minimum. Pick another coin or a longer term. | ⚠️ **MISSING** |
| `error.coinUnavailable` | That coin isn't available right now. Pick another one. | ⚠️ **MISSING** |
| `error.locationMembersOnly` | That location is for members. Upgrade your membership to use it. | ⚠️ **MISSING** |
| `error.locationSwitchMembership` | Changing your location is part of membership. | ⚠️ **MISSING** |
| `error.locationUnavailable` | That location cannot take your key right now. Please try again later. | ⚠️ **MISSING** |
| `error.locationSame` | Your key is already in that location. | ⚠️ **MISSING** |
| `error.accountDeletePaid` | This account has a paid membership. Reload the page and try again. | 此账户有付费会员资格。请刷新页面后重试。 |

## `setup` — The "set up your app" section: recommended VPN clients per platform, install steps. *(36 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `setup.title` | Set up your VPN app | 设置你的代理应用 |
| `setup.mirrorNotReady` | Imports your main link for now: your mirror link for this app is still being set up. Check back in a few minutes. | ⚠️ **MISSING** |
| `setup.xhttpOnly` | Only apps that work with XHTTP are shown. To use a different app, pick another connection mode. | ⚠️ **MISSING** |
| `setup.hysteriaOnly` | Only apps we have checked with Hysteria are shown. To use a different app, pick another connection mode. | ⚠️ **MISSING** |
| `setup.hysteriaNoApps` | No app we have checked with Hysteria runs on this platform yet. To connect this device, pick another connection mode. | ⚠️ **MISSING** |
| `setup.noApps` | No recommended apps for this platform yet - use any compatible client and add your subscription manually. | 此平台暂无推荐应用--可使用任何兼容客户端，手动添加你的订阅。 |
| `setup.openSource` | Open source | 开源 |
| `setup.ipv6Works` | IPv6 ready | ⚠️ **MISSING** |
| `setup.ipv4Only` | IPv4 only | ⚠️ **MISSING** |
| `setup.proprietary` | Proprietary | 专有软件 |
| `setup.easeEasy` | Easy to use | 简单易用 |
| `setup.easeAdvanced` | Advanced | 进阶 |
| `setup.viewSource` | Source | 源码 |
| `setup.android` | Android | 安卓 |
| `setup.ios` | iPhone / iPad | iPhone / iPad |
| `setup.windows` | Windows | Windows |
| `setup.desktop` | macOS / Linux | macOS / Linux |
| `setup.step.import` | Open it, add a subscription / profile, and paste your link | 打开它，添加订阅/配置文件，并粘贴你的链接 |
| `setup.step.importConfig` | Open it, choose to add servers manually, and enter the configuration shown below | 打开它，选择手动添加服务器，然后输入如下所示的配置。 |
| `setup.noDeviceLimit` | no device limit | 无设备限制 |
| `setup.hwidNote` | On a device-limited plan, turn on "device identification" (HWID) in the app's settings so your device is recognized. | 如果套餐包含有限数量的设备，请在应用程序的设置中启用“设备识别”（HWID），以便识别您的设备。 |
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
| `setup.clientDesc.clashMetaForAndroid` | The Android app from the team behind the Clash (mihomo) core. Imports with one tap. | ⚠️ **MISSING** |
| `setup.clientDesc.mihomoParty` | A friendly desktop app for the Clash (mihomo) core. Paste your subscription link to import. | 界面友好的 Clash（mihomo）内核桌面应用。粘贴订阅链接即可导入。 |
| `setup.clientDesc.throne` | An advanced desktop client that honors your plan's device limit, with solid Linux support. Expect manual setup. | 进阶桌面客户端，能遵守你套餐的设备限制，Linux 支持良好。需要手动设置。 |
| `setup.clientDesc.shadowrocket` | A paid, closed-source iOS app that is popular and reliable. Worth using if you already own it; the open-source apps above do the same job for free. | 一款付费、闭源的 iOS 应用，流行且可靠。如果你已购买，值得使用；上面的开源应用可以免费完成同样的工作。 |
| `setup.clientDesc.outline` | The simplest experience there is: paste your access key and connect. Only works with Outline (Shadowsocks) access keys. | 体验最简单：粘贴访问密钥即可连接。仅适用于 Outline（Shadowsocks）访问密钥。 |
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

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `mirror.disclosure` | Trouble connecting? | 连接有问题？ |
| `mirror.explainer` | If your normal subscription link won't connect where you are, add a mirror link below. It serves the same key from a different host that may not be blocked. | 如果你所在位置无法用普通订阅链接连接，可在下方添加镜像链接。它会从另一个可能未被封锁的主机提供相同的密钥。 |
| `mirror.unavailable` | Mirrors aren't available on this deployment right now - there are no mirror links to add. | 此部署当前不提供镜像——没有可添加的镜像链接。 |
| `mirror.addedLabel` | Your mirror links | 你的镜像链接 |
| `mirror.addYoursHint` | Add the link for your app as an extra subscription, then try connecting. | ⚠️ **MISSING** |
| `mirror.formatMost` | For most apps | ⚠️ **MISSING** |
| `mirror.formatFor` | For {apps} | ⚠️ **MISSING** |
| `mirror.regionLabel` | Your region | 你所在的地区 |
| `mirror.regionGlobal` | Global (any region) | 全球（任意地区） |
| `mirror.regionNotStored` | Used only to pick a nearby mirror - it isn't stored. | 仅用于选择就近的镜像 - 不会被存储。 |
| `mirror.getButton` | Get a mirror link | 获取镜像链接 |
| `mirror.tryAnother` | Try another mirror | 尝试其他镜像 |
| `mirror.working` | Working… | 处理中… |
| `mirror.capped` | You've added the maximum number of mirrors. | 你添加的镜像数量已达上限。 |
| `mirror.exhausted` | No more mirrors are available for your region right now. | 当前没有更多适用于你所在地区的镜像。 |
| `mirror.noSubscription` | Create your key first, then you can add a mirror. | 请先创建你的密钥，然后才能添加镜像。 |
| `mirror.failed` | Couldn't add a mirror just now. Please try again in a minute. | ⚠️ **MISSING** |
| `mirror.removeAll` | Remove all mirrors | 移除所有镜像 |
| `mirror.errorToast` | Couldn't add a mirror | 无法添加镜像 |
| `mirror.removedToast` | Mirrors removed | 镜像已移除 |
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

| Key | English | Chinese (中文) |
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

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `rawconfig.disclosure` | Show raw configuration | 显示原始配置 |
| `rawconfig.title` | Your configuration | 你的配置 |
| `rawconfig.explainer` | Your full VPN configuration, fetched over an encrypted channel so it never crosses a CDN in plain text. Copy it into your app by hand instead of using a subscription link. | 你的完整代理配置，通过加密通道获取，因此不会以明文经过 CDN。可手动复制到你的应用中，而无需使用订阅链接。 |
| `rawconfig.addHint` | Paste these server entries into your VPN app manually. | 将这些服务器条目手动粘贴到你的代理应用中。 |
| `rawconfig.confirmTitle` | Show the raw configuration? | ⚠️ **MISSING** |
| `rawconfig.confirmBody` | These connection details are a snapshot and can change at any time, so a copied configuration may stop working without warning. In Freedom Mode, your subscription link is the best way to connect - it updates automatically when servers change. | ⚠️ **MISSING** |
| `rawconfig.confirmCta` | Show configuration | ⚠️ **MISSING** |

## `advanced` — Miscellaneous strings. *(11 missing)*

| Key | English | Chinese (中文) |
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

| Key | English | Chinese (中文) |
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

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `delivery.privateSwitchBody` | By default, your old links cannot fetch the new configuration. Copy it from your account to each device after switching. | 默认情况下，旧链接无法获取新配置。切换后，请从账户中复制新配置到每台设备。 |
| `delivery.keepUnsealedUrls` | Keep my existing links and mirrors. Anyone with a link, including a service that saw it, can then fetch my new configuration without signing in. | 保留现有链接和镜像。任何持有链接的人或见过该链接的服务都可以在不登录的情况下获取我的新配置。 |
| `delivery.privateSwitchSuccess` | Copy the new configuration from your account to each device. Your previous subscription links cannot fetch it. | 请从账户中复制新配置到每台设备。旧订阅链接无法获取新配置。 |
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
| `delivery.unavailable` | Not available yet | 暂无 |
| `delivery.currentUnavailable` | Currently unavailable | ⚠️ **MISSING** |
| `delivery.confirmTitle` | Switch to "{label}"? | 切换到“ {label} "？ |
| `delivery.confirmBody` | This moves your existing key to the {label} servers, keeping the same subscription URL. Your apps keep working and pick up the new servers on their next refresh. | ⚠️ **MISSING** |
| `delivery.confirmPoint1` | Your key moves to the {label} servers - same subscription URL, nothing to re-import | ⚠️ **MISSING** |
| `delivery.confirmPoint2` | Takes effect within a minute - reconnect in your app if it doesn't refresh on its own | 您当前的密钥将继续有效 24 小时，然后将被删除。 |
| `delivery.confirmPoint3` | Using the raw config? Copy the new one after switching | 您需要在您使用的每个 VPN 客户端中重新导入新的 URL。 |
| `delivery.confirmPointDevices [countPlural=one]` | Your 1 connected device will reconnect to the new servers | 您当前已连接 1 台设备；请重新导入到该设备。 |
| `delivery.confirmPointDevices [countPlural=other]` | Your {count} connected devices will reconnect to the new servers | 您当前已连接{count}个设备；请重新导入所有设备。 |
| `delivery.confirm` | Switch mode | ⚠️ **MISSING** |
| `delivery.working` | Switching… | 交换… |
| `delivery.switchSuccessTitle` | Switched to "{label}" | 切换到“ {label} |
| `delivery.switchSuccessBody` | Same subscription URL - your apps will pick up the new servers on their next refresh. | 在每台设备上重新导入新的订阅网址。 |
| `delivery.switchFailedTitle` | Could not switch mode | ⚠️ **MISSING** |
| `delivery.detailsToggle` | More details | ⚠️ **MISSING** |

## `home` — The public landing page: hero, feature sections, impact section, FAQ intros. *(23 missing)*

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `home.sections.faq` | FAQ | 常见问题 |
| `home.sections.about` | About | 关于 |
| `home.impact.cta` | Make a donation | 立即捐款 |
| `home.impact.allowanceTitle` | What every free account gets this month | ⚠️ **MISSING** |
| `home.impact.allowanceDonations` | Added by donations | ⚠️ **MISSING** |
| `home.impact.bonusGb` | +{gb} GB | ⚠️ **MISSING** |
| `home.hero.variants.freedom` | A VPN for freedom | ⚠️ **MISSING** |
| `home.hero.variants.dissidents` | A VPN for dissidents | 为异见人士打造的 VPN |
| `home.hero.variants.privacy` | A VPN for privacy | 为隐私打造的 VPN |
| `home.hero.variants.world` | A VPN for the world | 为世界打造的 VPN |
| `home.hero.subtitle` | FreeSocks is built to defeat Internet censorship. No email or password is required to sign up, just an account ID. Your subscription URL works in most VPN clients, and memberships come with {limits}. | ⚠️ **MISSING** |
| `home.hero.impactNote` | Donations made through FreeSocks directly power free users: every donation buys real bandwidth for people in censored countries, right away. | 通过 FreeSocks 的捐款直接支持免费用户：每一笔捐款都会在当月为受审查国家的人们购买真实带宽。 |
| `home.hero.impactLink` | See the impact | 查看成效 |
| `home.cta.getMembership` | Get a membership | 加入会员 |
| `home.freeCard.title` | Free tier | 免费套餐 |
| `home.privacy.title` | What we store | 我们储存 |
| `home.privacy.subtitle` | FreeSocks is built to know as little about you as possible. | FreeSocks 的设计理念是尽可能少地了解你的信息。 |
| `home.privacy.point1` | We store only a hashed version of your account number - never the number itself. | 我们只存储您账号的哈希版本，绝不会存储账号本身。 |
| `home.privacy.point2` | No email, phone number, or name. We never ask for them. | 无需提供电子邮件地址、电话号码或姓名。我们从不索取这些信息。 |
| `home.privacy.point3` | No logs of the sites you visit or the traffic you send - and we don't store your IP address, on our servers or the VPN nodes. | 不会记录您访问的网站或您发送的流量。 |
| `home.privacy.point4` | We store no payment details - you pay on the provider's own page, and the provider never sees your account or VPN subscription. | 我们不会存储任何付款详情--您在服务提供商的页面上付款，服务提供商永远不会看到您的帐户或代理订阅信息。 |
| `home.how.title` | How it works | 工作原理 |
| `home.how.cta` | Try it now | 立即尝试 |
| `home.how.s1.title` | Create a free account | 创建免费帐户 |
| `home.how.s1.body` | Solve a quick human-check. You get a 32-digit account number to save: it is how you sign back in. | 完成一个简单的验证。您将获得一个32位数的账号，请保存：这是您下次登录的凭证。 |
| `home.how.s2.title` | Create your subscription | 创建您的订阅 |
| `home.how.s2.body` | Once you are signed in, create a subscription URL, with a QR code for handoff to a phone. | 登录后，创建一个订阅网址，并生成一个二维码，以便将其传输到手机上。 |
| `home.how.s3.title` | Paste it into a VPN client | 将其粘贴到 VPN 客户端中 |
| `home.how.s3.body` | Add the URL as a subscription in any compatible client. | 在任何兼容的客户端中将该URL添加为订阅。 |
| `home.membership.title` | Membership | 会员资格 |
| `home.membership.lead` | Free covers the basics. | 免费版涵盖基本内容。 |
| `home.membership.descriptionFallback` | A FreeSocks membership lifts every limit. | FreeSocks 会员资格可解除所有限制。 |
| `home.membership.payNote` | Pay privately with Bitcoin, Monero, or Zcash - or use a card or PayPal. | 可使用加密货币（比特币、门罗币等）、银行卡或PayPal支付。 |
| `home.limits.unlimitedBoth` | unlimited bandwidth and devices | 无限带宽和设备 |
| `home.limits.unlimitedBandwidth` | unlimited bandwidth | 无限带宽 |
| `home.limits.unlimitedDevices` | unlimited devices | 无限设备 |
| `home.limits.bandwidthAndDevices` | {bandwidth} and {devices} | {bandwidth}和{devices} |
| `home.limits.upToDevices [countPlural=one]` | up to 1 device | 最多 1 台设备 |
| `home.limits.upToDevices [countPlural=other]` | up to {count} devices | 最多{count}设备 |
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

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `hpke.badgeActiveTitle` | Encrypted to this server with HPKE. Click to verify. | 已使用HPKE加密传输到此服务器。点击验证。 |
| `hpke.badgeWarnTitle` | Couldn't verify the encryption key. Click to verify out-of-band before entering your account number. | 无法验证加密密钥。请点击进行带外验证，然后再输入您的账号。 |
| `hpke.badgeActiveTitleAdmin` | Sensitive member and admin actions are HPKE-encrypted on this deployment. Click for details. | 在此部署中，敏感的成员和管理员操作均采用 HPKE 加密。点击查看详情。 |
| `hpke.badgeWarnTitleAdmin` | Couldn't verify this deployment's encryption key. Click for details and out-of-band verification. | 无法验证此部署的加密密钥。点击此处查看详情并进行带外验证。 |
| `hpke.badgeOff` | TLS | TLS |
| `hpke.badgeOffTitle` | Standard TLS only. Extra HPKE body encryption isn't enabled on this deployment. | 仅支持标准 TLS。此部署未启用额外的 HPKE 正文加密。 |
| `hpke.bannerWarn` | Couldn't verify the encryption key | 无法验证加密密钥 |
| `hpke.bannerWarnDetail` | Don't enter your account number yet - verify this connection out-of-band first. | 暂时不要输入您的账号 - 请先通过带外方式验证此连接。 |
| `hpke.verify` | Verify | 核实 |
| `hpke.verifyTitle` | Verify this connection | 验证此连接 |
| `hpke.verifyIntro` | FreeSocks seals your account number and VPN key to this server with HPKE, so a compromised CDN can't read them. These fingerprints identify the keys your browser is using - compare them against the values published out-of-band to be sure they haven't been swapped. | FreeSocks 使用 HPKE 将您的账号和代理密钥与此服务器进行加密，因此即使 CDN 遭到入侵也无法读取它们。这些指纹可以识别您的浏览器正在使用的密钥--请将它们与带外发布的密钥值进行比较，以确保密钥未被替换。 |
| `hpke.protectHeading` | What this protects | 它保护的是什么 |
| `hpke.protectScope` | Your account number and key are encrypted to this server with HPKE, so the network and any CDN in front of it can't read them. | 您的账号和密钥已使用 HPKE 加密到此服务器，因此网络及其前面的任何 CDN 都无法读取它们。 |
| `hpke.protectServerReads` | FreeSocks itself can read them to set up your account, so this protects you from the network in between, not from the server. | FreeSocks 本身可以读取这些信息来设置您的帐户，因此这保护您免受中间网络的侵害，而不是免受服务器的侵害。 |
| `hpke.protectTunnel` | It's separate from your VPN connection, which is encrypted on its own. | 它与您的 VPN 连接是分开的，VPN 连接本身是加密的。 |
| `hpke.protectAdmin` | On the admin dashboard, sensitive actions - creating API tokens, invites, and membership codes, and uploading backend, billing, or storage credentials - are HPKE-encrypted to this server too. Routine reads and settings use TLS, your passkey, and proof-of-possession. | 在管理后台，创建 API 令牌、邀请码和会员代码，以及上传后端、计费或存储凭证等敏感操作也会使用 HPKE 加密传输到此服务器。常规读取和设置操作则使用 TLS、您的密码和所有权证明。 |
| `hpke.fingerprintsHeading` | Key fingerprints | 关键指纹 |
| `hpke.fpHpke` | Server key (HPKE / X-Wing) | 服务器密钥（HPKE / X-Wing） |
| `hpke.fpKid` | Key id | 密钥 ID |
| `hpke.fpManifest` | Manifest key (Ed25519) | 清单密钥（Ed25519） |
| `hpke.fpManifestPq` | Manifest key (ML-DSA-65, post-quantum) | 清单密钥（ML-DSA-65，后量子时代） |
| `hpke.fpSuite` | Cipher suite | 密码套件 |
| `hpke.copy` | Copy | 复制 |
| `hpke.copied` | Copied | 已复制 |
| `hpke.attestationHeading` | Live server attestation | 在线服务器证明 |
| `hpke.attestationOk` | Verified - the server is attesting a valid key signed by the manifest key your app trusts. | 已验证 - 服务器正在验证由您的应用信任的清单密钥签名的有效密钥。 |
| `hpke.attestationEpoch` | Current key {kid}, expires {expiry}. | 当前键{kid} ，过期{expiry} 。 |
| `hpke.attestationFail` | Could not verify the server's current key - a network problem, or a CDN tampering with the key endpoint. Verify out-of-band before continuing. | 无法验证服务器的当前密钥--可能是网络问题，或者 CDN 篡改了密钥端点。请在继续操作前进行带外验证。 |
| `hpke.attestationUnreachable` | The live key check is temporarily unavailable. Your connection still uses the verified key built into the app. | 实时密钥验证功能暂时不可用。您的连接仍使用应用内置的已验证密钥。 |
| `hpke.attestationStale` | The server isn't publishing a current rotating key right now, so your connection is using the verified key built into the app. Nothing here suggests tampering. | ⚠️ **MISSING** |
| `hpke.attestationUnconfigured` | Live key checking isn't set up on this build. | 此版本未启用实时密钥检查。 |
| `hpke.compareHeading` | How to verify | 如何验证 |
| `hpke.compareBody` | Compare the fingerprints above against the values published through a channel this server doesn't control. They must match. | 将上述指纹与通过此服务器无法控制的渠道发布的值进行比较。它们必须匹配。 |
| `hpke.channelRelease` | Signed release notes | 已签署的发布说明 |
| `hpke.channelSource` | Source code (rebuild to compare) | 源代码（重新构建以进行比较） |
| `hpke.channelOnion` | Tor mirror | Tor镜像 |
| `hpke.dnsHeading` | Verify via DNS | 通过 DNS 验证 |
| `hpke.dnsBody` | Look the pin up yourself in a terminal, through your own DNS resolver - a path that doesn't run through this site or its CDN. The answer should contain the same fingerprints shown above. (If it returns nothing, the operator may not have published the record yet; use the signed release instead.) | 请在终端中使用您自己的 DNS 解析器查找该 PIN 码--该解析器使用的路径不应经过此站点或其 CDN。查询结果应包含与上面显示的相同的指纹。（如果没有任何返回结果，则可能是运营商尚未发布该记录；请改用已签名的发布版本。） |
| `hpke.dnsCommand` | Run this in a terminal | 在终端中运行此命令。 |
| `hpke.dnsExpected` | It should return | 它应该返回 |
| `hpke.dnsCaveat` | Independent only if your DNS isn't run by the same company as the CDN; a DNSSEC-validating resolver is best. For full assurance, confirm the same values in the signed release too. | 仅当您的 DNS 服务器与 CDN 服务器并非由同一家公司运营时，才应使用独立 DNS 服务器；最好使用支持 DNSSEC 验证的解析器。为确保万无一失，请同时确认已签署的发布文件中的相同值。 |
| `hpke.verifierExtension` | A verifier browser extension that re-checks this build on every visit is planned, but not available yet. | 我们计划推出一款浏览器扩展程序，每次访问时都会重新检查此版本，但目前尚未推出。 |
| `hpke.verifierExtensionInstall` | Install the verifier extension - it re-checks this build against the published one on every visit (the strongest protection against a tampered page). | 安装验证器扩展程序 - 每次访问时，它都会将此版本与已发布的版本进行重新检查（这是防止页面被篡改的最强保护措施）。 |
| `hpke.caveat` | This in-page check is a convenience. A tampered page could lie about its own status, so the real proof comes from comparing these values somewhere outside this server, such as the DNS lookup above or a published release. | 页面内检查只是为了方便。被篡改的页面可能会谎报自身状态，因此真正的验证方法是将这些数据与服务器外部的值进行比较，例如上述 DNS 查询或已发布的版本。 |
| `hpke.close` | Close | 关闭 |

## `deviceRevoke` — The disconnect-a-device confirmation dialog.

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `deviceRevoke.title` | Revoke this device? | 撤销此设备？ |
| `deviceRevoke.body` | The device ending …{suffix} will be disconnected and its slot freed. It can reconnect later by re-importing your subscription URL. | 设备名称以… {suffix}结尾，该设备将被断开连接并释放其插槽。稍后可通过重新导入订阅 URL 来重新连接。 |
| `deviceRevoke.confirm` | Revoke device | 撤销装置 |
| `deviceRevoke.working` | Revoking… | 撤销…… |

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
| `status.loadQuiet` | Not busy | 空闲 |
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

## `switchServer` — Miscellaneous strings. *(20 missing)*

| Key | English | Chinese (中文) |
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

| Key | English | Chinese (中文) |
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

| Key | English | Chinese (中文) |
| --- | --- | --- |
| `telemetry.sendLabel` | Include connection details | ⚠️ **MISSING** |
| `telemetry.sendExplainer` | This helps us see patterns, like one network or region blocking us. Only the values shown below are sent. They are not tied to your account, and your IP address is never included. | ⚠️ **MISSING** |
| `telemetry.countryLabel` | Country | ⚠️ **MISSING** |
| `telemetry.cityLabel` | City | ⚠️ **MISSING** |
| `telemetry.asnLabel` | Network (ASN) | ⚠️ **MISSING** |
| `telemetry.notSet` | Not set | ⚠️ **MISSING** |
| `telemetry.editHint` | Check these before sending. If you are connected to FreeSocks right now, they may show our server's network instead of yours. Fix anything that looks wrong, or clear it. | ⚠️ **MISSING** |

## `direct` — Miscellaneous strings. *(33 missing)*

| Key | English | Chinese (中文) |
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

| Key | English | Chinese (中文) |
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

| Key | English | Chinese (中文) |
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

| Key | English | Chinese (中文) |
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
