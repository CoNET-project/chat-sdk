# Beamio voice V4 冻结契约（五包共同基线）

状态：**接口形状与行为冻结，尚未代表五包实现、跨端互验或发布通过**。本文件为 PWA、iOS SDK、Android SDK、iOS 壳、Android 壳的同一份契约。规范来源为 `PROTOCOL-incoming-call-unlock-overlay-proposal-addendum-29-draft-v214-2026-11-21.md`（以下以 `§` 指其累计条款）、`conet-chat-voice-protocol.mdc`（下称「语音规则」）、`beamio-conet-chat-protocol.mdc`（下称「聊天规则」），以及项目方 `DECISION-owner-v4-hangup-immediate-end-2026-12-02.md`（下称「挂断裁定」）。后条替代前条；本文件明确列出已知替代关系。所有线格式的类型校验在签名校验之前执行，任何验证失败均不产生振铃、接通、状态变更或可区分的上行回执。〔§40、§52、§61、§108.7、§137、§142、§148、§157〕

## 1. 线格式与闭集

`offer` 顶层必需键且仅可有：`{type:"voice_call_offer_v1",proto:4,callId,sessionId,from,to,codec,createdAt,expiresAt,timestamp,cv,cV,sig}`。`accept` 顶层必需键且仅可有：`{type:"voice_call_accept_v1",proto:4,callId,sessionId,from,to,createdAt,expiresAt,ev,eV,cv_pay,cV_pay,ev_pay,eV_pay,sig}`。`timestamp === createdAt` 仅适用于 offer。`accept` 无 `codec`、`timestamp`。`callId`、顶层 `sessionId`、每个 `channel.sid` 均是各自独立的 32 位小写 hex；`callId` 是来电标识，顶层 `sessionId` 绑定本通，四个 `channel.sid` 是四个中继定位符，不能以同一个顶层 `sessionId` 填四次。`from`、`to`、`temp`、`auth.from` 为 `0x` 加 40 位小写 hex。`createdAt`、`expiresAt`、`timestamp`、`auth.validUntil` 是 JSON 安全整数毫秒，不接受字符串、浮点、负数或布尔值。〔§83.1、§85.1–85.3、§105.2、§108.2–108.6、§140–144、§157.1、§173〕

每条通道的键闭集为 `{sid,key,wk,temp,tempPgpFpr,tempPgpArmor?,auth}`；`auth` 的键闭集恰为 `{from,validUntil,sig}`。`tempPgpArmor` 出现时，`tempPgpFpr` 为从该 OpenPGP v4 公钥计算出的 40 位小写 hex 指纹；无用户侧临时 PGP 时 `tempPgpFpr:""` 且省略 armor。`key`、`wk` 的生成方各取 32 个随机原始字节，编码为 RFC 4648 标准 base64，带 `=` 补齐；核验方拒绝 hex、URL 安全变体、无补齐、非 canonical 编码，但不额外假定解码长度。`sig` 为 `0x` 开头的 EIP-191 hex 签名。私钥、`tk`、`callerPgp`、`callerRoute`、`callerTag`、`callerSignature` 和任意未知键一律拒绝。〔§94、§96.1、§107.4、§108.2、§128–130、§140–144〕

四个 `*_pay` 对象的闭集恰为 `{role,temp,notAfter,maxBytes,maxSeconds,sig}`，`role` 必须分别为 `cv/cV/ev/eV`，`temp` 必须匹配对应通道，付款签名者均为被叫账户 EOA。`notAfter` 是 Unix **秒**，其余时间字段是毫秒；`maxBytes`、`maxSeconds` 为非负 JSON 安全整数。不得带 `payer`。`pay` 只随 accept 交付，四份齐备才可建立通道。〔§85.2、§88、§93.2、§108.5–108.7、§140.3、§141〕

连接前控制类型仅 `voice_call_ringing_v1`、`voice_call_reject_v1`、`voice_call_timeout_v1`、`voice_end_v1`，顶层共用必需键 `{type,proto:4,callId,sessionId,from,to,createdAt,expiresAt,timestamp}`；reject 另需 `reason:"declined"|"busy"`，timeout 另需 `reason:"timeout"`。无 `proto`、`proto:3`、未知字段或类型错误均静默拒绝。`voice_end_v1` 的这个聊天信令形态**仅连接前**有效，不能结束已连接通话。连接后同名动作由第 5 节通道控制帧承载。〔§143.5–143.8、§144.1、§148.3、§157.1；§145 的可选 proto 已作废〕

单条聊天语音控制信令序列化后 UTF-8 字节数不得超过 16,384。邮箱守卫只允许六个登记的线上 `type`，按 `(type,proto)` 的最终闭集判断；`voice_message_v1` 是聊天语音留言，按其 manifest 规则精确放行，不作为通话帧。`voice_offer_store`、`voice_offer_fetch`、`voice_uplink`、`voice_frame_v1/v2`、`voice_listen`、`voice_channel_ready_v3`、`voice_media_caps_v1`、`voice_video_enable_v1`、`voice_video_disable_v1` 均不得进入签名聊天邮箱。SDK 的通用 `mailboxCommand`/`ownMailboxCommand` 对 `voice*` 命令零放行，非法请求返回 `not_supported`，不投递且不降级。〔§106、§122、§124、§131、§137、§144、§157.3–157.5、§162、§169、§171〕

## 2. 逐字节 canonical 与签名

全部 canonical 为 **UTF-8、LF `\n` 连接、无 CR、无 BOM、无末尾 LF**，数值为十进制整数，不得用本地化数字或科学计数。签名是对 canonical UTF-8 字节执行 Ethereum EIP-191 `personal_sign`（`\x19Ethereum Signed Message:\n<byteLength>` 前缀由签名算法添加）；恢复地址小写后与指定账户逐字符比对。摘要为 SHA-256 小写 hex，**只在 canonical 出现，不作为线字段**。〔§33.1、§79.3、§94.2、§96.1、§108.1–108.7、§140〕

1. **通道账户授权 `voice_pgp_auth_v1`**：逐行 `CoNET voice_pgp_auth_v1`、`callId:<id>`、`sessionId:<id>`、`channel:<role>`、`temp:<addr>`、`tempPgpFpr:<fingerprint or empty>`、`from:<owner EOA>`、`validUntil:<ms>`。签名者为该通道使用方账户：`cv/cV` 主叫，`ev/eV` 被叫。`auth` 内不重复指纹。`now ≤ validUntil ≤ offer.expiresAt`。旧 `voice_call_auth_v1` 已由 §96.1 取代。〔§85.1、§94.2、§96.1、§108.2、§128–129〕
2. **通道摘要**：每条一行 `role:<role> sid:<sid> key:<key> wk:<wk> temp:<temp> tempPgpFpr:<fpr> armorSha256:<hex-or-empty>`；armor 摘要取其**原样 UTF-8**（含 armor 原有换行）的 SHA-256。offer 行顺序 `[cv,cV]`，accept `[ev,eV]`，两行 LF 连接再 SHA-256。〔§108.3〕
3. **offer**：逐行为 `CoNET voice_call_offer_v4`、`callId:`、`sessionId:`、`from:`、`to:`、`createdAt:`、`expiresAt:`、`timestamp:`、`codec:`、`chansDigest:`，冒号后即字段值，顺序固定。签名者主叫 `from`，签名写 `offer.sig`。被叫核验 `to` 为本账户、`timestamp===createdAt`、重算摘要、两个 auth、两个 armor 指纹及有效期。〔§108.4、§108.7〕
4. **pay**：逐行为 `conet.voice.sse.pay.v3`、`temp=<addr>`、`notAfter=<Unix秒>`、`maxBytes=<decimal>`、`maxSeconds=<decimal>`；签名者被叫账户。此语法依据中继 `voiceForward` 实现和 §95 的毫秒修订样本；§84.5 的付款方旧描述已由 §85.2、§88 改写。四行 pay 摘要文本按 `[cv,cV,ev,eV]`，每行 `role:<role> temp:<temp> notAfter:<seconds> maxBytes:<n> maxSeconds:<n> sig:<hex>`。〔§85.2、§88、§93.2、§95.1、§108.6〕
5. **accept**：逐行为 `CoNET voice_call_accept_v4`、`callId:`、`sessionId:`、`from:`、`to:`、`offerSigSha256:`、`chansDigest:`、`payDigest:`、`createdAt:`、`expiresAt:`。`offerSigSha256` 对原 offer.sig 的**小写 `0x...` 文本 UTF-8**取 SHA-256；accept 的 `expiresAt` 与 offer 相等。签名者被叫账户。主叫必须持有并重验同通 offer，再核对 accept 账户、摘要、两个 auth、四份 pay 的签名与对应通道。〔§108.5–108.7〕
6. **连接后状态控制帧**：逐行为 `CoNET voice_frame_v2`、`type:<type>`、`callId:<id>`、`sessionId:<id>`、`from:<peer EOA>`、`at:<ms>`、`seq:<integer>`。`seq` 在该通道同一方向从 1 起严格递增；`sig` 由账户 EOA 对此文本签，须恢复为当前会话绑定对端。**仅成功验签并核对 call/session/方向、新鲜度后才推进已接受 seq**。`voice_frame_v1` 已由 §79.3 取代。〔§75、§78–79〕

## 3. 路由、隐私与媒体

首个 offer 由主叫经聊天 `send`，外层仅加密给被叫长期聊天 PGP，按被叫长期 key ID 路由；推送仅唤醒，不携内容或主叫身份。callback/accept、ringing、reject、连接前 timeout/end 仍经聊天路由，外层按收件人长期 key ID 加密作投递寻址，**受保护内层**加密给该通已验签的对端临时 PGP。没有已认证对端临时公钥就不发送，不能退回长期 PGP 内层。每条聊天信令外层 envelope 仍需账户 EOA EIP-191 签名，接收方在解密与验证前不展示主叫身份。〔§61–63、§75、§94、§96.2、§103.1–103.3、§105.1、§107.1–107.2；聊天规则「投递隐私核对表」〕

**本契约的跨包实现决议**：内层 OpenPGP 消息带接收方 key ID，接收方仅在解开长期投递外层后，在该通已认证且由自己持有的两条临时公钥中按 recipient key ID 精确选出一条 `sid` 调用 `DecryptInner`；零个或多个匹配均失败关闭。发送方选择目标账户对应的已认证临时公钥时，优先语音通道（主叫 `cv`、被叫 `ev`），其缺失/失效时不得自动改长期密钥；如需改选视频通道，须在受保护内层与同通绑定下另发，不在节点可见外层增加 key ID。本段补足 §98.2、§107.2 未说明 `cv/cV` 具体选择的空白。〔§94.1、§98.2–98.3、§107.2、§119、§132；本契约实现决议〕

callback **先经聊天路由**到主叫，主叫核验后才以四份 pay 建立中继通道。四通道 `cv/cV/ev/eV` 独立于聊天邮箱；每个 `channel.sid` 各自向中继 `voice_listen`，中继按该 sid 的会话表转发。ready、视频开关、连接后控制和音视频只在临时通道上走 CVC2，经随机 entry 的 HTTP `/post {data}` 与 SSE，不进入聊天历史、离线邮箱或推送。外层 CVC2 chunk 仅暴露通道定位与密文，不能带 `from`、钱包签名、`callId`、媒体类型、序号或时间戳；逐帧随机 entry，排除双方 mailbox。禁止 WebSocket，包括失败、重试、重连路径。〔§103.2–103.5、§105.2、§106、§107、§109–111、§115、§131；语音规则 §0、§2–3；聊天规则「严禁」；项目节点安全守则〕

CVC2 为二进制 literal `"CVC2" ‖ L ‖ HMAC16 ‖ AES block`；AES block=`nonce(12) ‖ ciphertext ‖ tag(16)`，AAD=`"CVC2" ‖ L`，写入 HMAC=`HMAC-SHA256(wk, AES block)[:16]`。内层明文头为 24 字节 `ver=2 | kind | role | flags | seq u32 BE | captureMs u64 BE | frameId u32 BE | fragIdx u16 BE | fragCnt u16 BE`；§126 的加密 blob **前 4 字节序号**要求与该 24 字节头现状有表述冲突，五包不得自行新增一个不互通的第二序号。共同验收以 CVC2 既有头中 `seq u32 BE` 为实际字段，§126 的「最前 4 字节」作为待项目方/中继核对的字节布局问题列入第 8 节。媒体每方向每通道首序号 0、每包 +1；重复丢弃，乱序但未见过者可接收，不请求缺号重传；达到 `2^32−1` 后不再发送新媒体并结束，不回绕。发送 blob ≤9000 字节、≤100 块/秒、≤600 KB/s。〔语音规则 §2.3；§115.4、§117.5、§126、§129.2〕

## 4. 临时密钥四入口（同一状态机）

浏览器模式页面本机 CSPRNG 持有；壳模式由 iOS/Android SDK 本机 CSPRNG 生成，壳调用原生 API 并将 `Prepare`/`Forget` 桥接页面，`TempSig`/`DecryptInner` 是宿主调用的原生 API。任何私钥不经桥、不落盘、不备份、不从助记词或长期钥派生。每通四个通道 sid；主叫各 prepare `cv,cV`，被叫在接听 fulfill 时各 prepare `ev,eV`，本端只 forget 自己持有的 sid。`role` 入参为 `caller|callee`，只用于校验；输出不随 role 改形状。〔§81–83、§85.1、§94.3、§112、§116、§119、§123、§132〕

| 入口 | 入参 | 成功 | 失败与幂等 | 出处 |
|---|---|---|---|---|
| `voiceEphemeralPrepare` | `{role,sid,needPgp:boolean}`，sid 为本方一个 `channel.sid` | `{ok:true,channel:{sid,key,wk,temp,tempPgpFpr,tempPgpArmor?}}` | `not_ready/keygen_failed/bad_request/timeout`；同 sid 已持钥返回 `bad_request`，旧钥不替换；部分生成失败必须清理 | §119.1–119.3、§132 |
| `voiceEphemeralForget` | `{sid}` | `{ok:true}` | 不存在亦成功；重复、迟到清理幂等；不得删除别的账户/通话的 sid | §119.2、§119.4、§132 |
| `voiceEphemeralTempSig` | `{sid,text}`；UTF-8 非空，最多 4096 字节 | `{ok:true,sig}`，EIP-191 临时钱包签名 | `bad_request/unknown_sid/timeout`；SDK 不解释文本，宿主负责构造 listen canonical | §119.2–119.3、§132、§175.2 |
| `voiceEphemeralDecryptInner` | `{sid,armor}` | `{ok:true,plaintext}` | `bad_request/unknown_sid/decrypt_failed/timeout`；错 sid、坏 armor 不计入通话状态 | §119.2–119.3、§132 |

四入口调用超时 **10 s**，页面最多重试一次；重试不能把同 sid `Prepare` 当换钥请求。调用携带请求代际，超时或终态后的迟到成功只做本地 `Forget`，不能复活通话、上送 offer、接听或改状态；重复 `Forget` 保证迟到清理。`Forget` 之后 `TempSig`/`DecryptInner` 为 `unknown_sid`，重启后也不恢复。`needPgp=true` 而 PGP 失败返回 `keygen_failed`，不回退长期聊天 PGP。失败码不可用业务默认值替代；`not_supported` 为邮箱守卫本地拒绝码，不属于这四个入口的普通失败码。〔§81–82、§112.4、§119.3–119.4、§124、§132；本契约迟到清理实现决议〕

## 5. 挂断与生命周期

状态顺序为 `idle → verified_offer → ringing → authorized_answer → verified_accept → channel_ready → active → ended`；拒接、主叫取消、超时、账户切换、进程退出、验证失败都只能走 `ended` 或静默丢弃，不能假接通。被叫先核外层 envelope、offer 签名/身份、`expiresAt`、未来偏差、去重，再响应或振铃。`now ≤ expiresAt` 才有效，`createdAt > now+300s` 拒绝；振铃至多 `min(createdAt+60s, expiresAt)`。被叫按 `JSON.stringify([callId,sessionId])` 持久去重，至少保留 1200s；每恢复主叫最多 50 条、全局 1000 条有效记录，不淘汰未过期记录。〔§30、§32、§40–43、§61、§77、§108.7〕

已设口令且 `uiUnlocked=false` 时，系统接听只触发 PWA 来电解锁，不签名、不发上行、不接通；`passcodeUnlock(callId)` 成功后在接听 fulfill 时先 `incomingCallBind`、再 `authorize`，获准后才 prepare 被叫通道和签 accept。无口令账户按既有判据直接 authorize。缺 offer 最多等待 10s，仍缺则本地结束，不能显示已接通。来电显示的主身份须由已验签账户精确查 BeamioTag。〔§104、§105.5、§112.5、§116、§133–134；语音规则 §7〕

**项目方 2026-12-02 挂断裁定优先**：活跃通话收到经认证的连接后 `voice_end_v1` CVC2 控制帧，核对该通已签名建立材料绑定的账户 EOA、当前 `callId`/`sessionId`、通道方向、递增 `seq`、`at` 新鲜度和 EIP-191 `sig` 后，**立即**结束本端媒体、CallKit/Telecom 与页面状态，并忘记本端所有临时私钥；不等待媒体断流、SSE 重连或 25 秒。无效帧静默丢弃且不得抬高已接受 seq；重复有效挂断只清理一次，不回声上行。连接前聊天 `voice_end_v1` 只影响未接通的当前来电。发送意图由 PWA 产生，壳负责签名/传输，不可另起一份竞争上行。〔§70–71、§75、§79.2–79.5、§103.2⑨、§105.3⑨、§107.2⑨；挂断裁定**取代**后三处「本版不驱动对端结束」及 §80.2 同义表述〕

**本契约的跨包实现决议**：本端对已建立的自有通道逐条发送同一挂断意图的独立签名控制帧（每通道各自 `seq`）；任一通道上合法到达即触发终态，其他通道迟到帧幂等忽略。不要求把同一个帧原样广播四路；签名、序号和方向始终绑定实际通道。本段补足 §103/§107 只说「经四条临时通道」而未定多路发送次数的空白。〔§79.3–79.5、§103.2⑨、§107.2⑨；本契约实现决议〕

挂断控制丢失时，链接策略在 8 秒无对端帧后用同一通 sid、随机新 entry、1/2/4/8 秒退避重连；**连续约 25 秒既无对端帧、本端上行亦无一次获中继接受**时，以 `connection_lost` 结束并清理。静音时每秒送短静音包。25 秒是失联兜底条件，**不是**状态控制帧 `at` 签名新鲜度窗口；单独一方向安静不能满足双条件。连接后控制不进入聊天邮箱。〔语音规则 §7；§103.3、§107.2；挂断裁定〕

## 6. 能力、版本和旧壳门禁

Release hello 原有 17 名能力保持原顺序；**仅**完整 V4 收发和四入口测试同批通过后增加第 18 名 `voiceCallV4`。`voiceEphemeral` 不声明；QA 专用能力不进入 Release 向量。壳中的每次拨号和接听都须重新取得当前 hello，有效应答中同时有 `voiceCallV4` 和 `nativeApp:{platform:"ios"|"android",version,build}` 才放行。`version` 满足 `^\d+(\.\d+){1,3}$`，`build` 满足 `^\d+$`，platform 与宿主相符。SDK 在宿主进程运行时读取 iOS `Bundle.main` 的实际版本/构建号或 Android `PackageManager` 的 `versionName`/`longVersionCode`；壳不得改写 hello。PWA ZIP、SDK 版本、缓存值不能代替；hello 超时 10s、拒绝、畸形、缺能力或无有效原生版本一律按旧壳阻止拨打/接听并提示升级。纯浏览器独立，不受壳门禁限制。拒接/关闭来电及普通聊天可用。〔§157.2、§159、§164–165、§174、§176、§178；§166/§172 的三类判定及阈值已作废〕

## 7. 向量、同步和验收

权威目录为本仓库 `spec/voice-v4/`；`node spec/voice-v4/generate.mjs --check` 验证固定测试 PGP 夹具可解密、四份指纹不同、EIP-191 恢复地址与生成内容完全一致，并逐字节比对全部 JSON 与 `SHA256SUMS`。无参数运行可重新生成相同字节。夹具中的私钥是公开、一次性、**仅测试用**密钥，不得用于真实账户、生产签名或网络投递。向量覆盖 wire、crypto、ephemeral、hello、lifecycle 的正反例，负例给出相对正例的单点变异与期望。跨语言实现必须执行变异，不能仅对照期望文字。〔Astra 方案 §2；§94.4、§96.4、§108.9、§119.3、§148.4、§176.4〕

五包只读副本路径（均相对于 `/Users/peter/Downloads/BeamioContract/src/`，目录可由各包写入席创建）：PWA `.worktrees/beamio-UI/rel-0.53.75-queue-read/spec/voice-v4/`；iOS SDK `.worktrees/chat-sdk-ios/fi-0115-single/Tests/ConetChatSDKTests/Resources/voice-v4/`；Android SDK `.worktrees/chat-sdk-android/fi-0234-single/chat/src/test/resources/voice-v4/`；iOS 壳 `.worktrees/Beamio-iOS/ios-host-ui-owned-20261201/CashTrees_iOSTests/Fixtures/voice-v4/`；Android 壳 `.worktrees/Android/host-remove-interception-20261201/app/src/test/resources/voice-v4/`。这些副本尚未分发；各包写入席若换工作树须登记实际路径。每份保留 `SHA256SUMS` 与生成脚本；从副本根执行 `shasum -a 256 -c SHA256SUMS`，再与权威目录 `SHA256SUMS` 自身哈希比对。只由接口席改权威向量，其他席不得单独修改副本。〔Astra 方案 §2；本契约分发约定〕

验收必须分别证明：真实临时 PGP 签解密、四通道唯一性、签名/类型/有效零值与故障分流；重复 prepare、forget 后调用、超时迟到清理；旧壳与纯浏览器；CVC2 媒体乱序/去重、认证挂断当即结束、控制丢失 25 秒兜底；SSE 重建与冷启动无钥恢复；PWA↔PWA 及 iOS/Android/PWA 六个跨平台方向的双向音视频、静音、路由、拒接、挂断和系统界面。各端报告实际源码/制品 SHA、SDK 锁、安装版本、冷启动结果。上线仍遵守 PWA 先于双壳 QA 的门槛，不因契约冻结视为发布授权。〔Astra 方案 §4；语音规则 §2、§7；Beamio 发布顺序规则〕

## 8. 尚待收口参数与替代关系

1. **`at` 新鲜度窗口**：§79.3、§79.6 明确待 `T_sys` 实测，现无经批准的过去/未来容差数值。本契约冻结「必须验证、窗口外静默拒绝」及 canonical；边界数值须在五包跨端互验前由项目方或其指定协议负责人依据时钟/推送实测写定，届时新增边界向量与新 SHA。**不可拿 25 秒失联时长或 300 秒 offer 未来偏差代替。**
2. **CVC2 媒体序号的字节位置**：语音规则 §2.3 的 24 字节明文头在偏移 4–7 含 seq，而规格 §126 又写加密 blob 最前 4 字节。当前向量冻结序号行为，未产出可能与现行制品冲突的假二进制布局。PWA 与两壳须对同一实际 CVC2 制品逐字节核对，若需新增前置 4 字节，必须另出一致的二进制向量并重冻。
3. **生产状态与发布窗口**：§148 的硬切换、§157 的旧线静默拒绝是 V4 目标行为；本契约、本地测试及提交不证明当前生产已切换，也不授予发布或 SI 部署。〔§89.3、§148、§157；项目规则〕

替代摘要：§96.1 取代 §84.3 的 `voice_call_auth_v1`；§103/§105/§107 修订 §98 的 callback 与 ready 路由；§108 定外层 canonical；§128–130 定 auth 闭集及 key/wk base64（取代 §125 的 hex）；§144 修正 §131 的三种虚构 type；§148/§157 取代 §127、§145 的 v3 并存及可选 proto；§164 作废 `voiceEphemeral`/19 名 hello 清单；§174 作废 §166、§172 的三分类和内嵌版本阈值；§176/§178 增加实际安装版本且取代 §177 初始化传值；**挂断裁定取代 §103.2⑨、§105.3⑨、§107.2⑨ 的「不驱动对端结束」**。其他条款只有在与这些新条冲突的范围内让位。〔各所列条款与挂断裁定〕
