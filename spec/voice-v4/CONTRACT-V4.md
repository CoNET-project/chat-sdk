# Beamio voice V4 冻结契约（五包共同基线）

修订：r6：B6 中继告知（协议页《Beamio Chat Voice V4 B6 中继告知》，已批准）；r5 其余条文不变。

状态：**r5 原生桥接补录（宿主签完整 offer、内层解密回交、双桥分派和冷启动接听恢复）；本机 SI 原函数隔离互通已验，尚未代表五包实现、现网同件互验或发布通过**。本文件为 PWA、iOS SDK、Android SDK、iOS 壳、Android 壳的同一份契约。规范来源为 `PROTOCOL-incoming-call-unlock-overlay-proposal-addendum-29-draft-v214-2026-11-21.md`（以下以 `§` 指其累计条款）、`conet-chat-voice-protocol.mdc`（下称「语音规则」）、`beamio-conet-chat-protocol.mdc`（下称「聊天规则」），以及项目方 `DECISION-owner-v4-hangup-immediate-end-2026-12-02.md`（下称「挂断裁定」）。后条替代前条；本文件明确列出已知替代关系。所有线格式的类型校验在签名校验之前执行，任何验证失败均不产生振铃、接通、状态变更或可区分的上行回执。〔§40、§52、§61、§108.7、§137、§142、§148、§157〕

## 1. 线格式与闭集

`offer` 顶层必需键且仅可有：`{type:"voice_call_offer_v1",proto:4,callId,sessionId,from,to,codec,createdAt,expiresAt,timestamp,cv,cV,sig}`。`accept` 顶层必需键且仅可有：`{type:"voice_call_accept_v1",proto:4,callId,sessionId,from,to,createdAt,expiresAt,ev,eV,cv_pay,cV_pay,ev_pay,eV_pay,sig}`。`timestamp === createdAt` 仅适用于 offer。`accept` 无 `codec`、`timestamp`。`callId`、顶层 `sessionId`、每个 `channel.sid` 均是各自独立的 32 位小写 hex；`callId` 是来电标识，顶层 `sessionId` 绑定本通，四个 `channel.sid` 是四个中继定位符，不能以同一个顶层 `sessionId` 填四次。`from`、`to`、`temp`、`auth.from` 为 `0x` 加 40 位小写 hex。`createdAt`、`expiresAt`、`timestamp`、`auth.validUntil` 是 JSON 安全整数毫秒，不接受字符串、浮点、负数或布尔值。〔§83.1、§85.1–85.3、§105.2、§108.2–108.6、§140–144、§157.1、§173〕

offer 的 `cv/cV` 闭集不变，为 `{sid,key,wk,temp,tempPgpFpr,tempPgpArmor?,auth}`；accept 的 `ev/eV` 另须有 `relay`，闭集为 `{sid,key,wk,temp,tempPgpFpr,tempPgpArmor?,auth,relay}`（r6，B6）；`auth` 的键闭集恰为 `{from,validUntil,sig}`。`tempPgpArmor` 出现时，`tempPgpFpr` 为从该 OpenPGP v4 公钥计算出的 40 位小写 hex 指纹；无用户侧临时 PGP 时 `tempPgpFpr:""` 且省略 armor。`key`、`wk` 的生成方各取 32 个随机原始字节，编码为 RFC 4648 标准 base64，带 `=` 补齐；核验方拒绝 hex、URL 安全变体、无补齐、非 canonical 编码，但不额外假定解码长度。`sig` 为 `0x` 开头的 EIP-191 hex 签名。私钥、`tk`、`callerPgp`、`callerRoute`、`callerTag`、`callerSignature` 和任意未知键一律拒绝。〔§94、§96.1、§107.4、§108.2、§128–130、§140–144〕

四个 `*_pay` 对象的闭集恰为 `{role,temp,notAfter,maxBytes,maxSeconds,sig}`，`role` 必须分别为 `cv/cV/ev/eV`，`temp` 必须匹配对应通道，付款签名者均为被叫账户 EOA。`notAfter` 是 Unix **秒**，其余时间字段是毫秒；`maxBytes`、`maxSeconds` 为非负 JSON 安全整数。不得带 `payer`。`pay` 只随 accept 交付，四份齐备才可建立通道。〔§85.2、§88、§93.2、§108.5–108.7、§140.3、§141〕

**B6 中继告知字段（r6）**：`accept` 的 `ev`、`eV` 通道对象（受保护内层）必填 `relay`，表示被叫该通道的接收中继；`voice_channel_ready_v3` 正文必填 `voiceRelay`、`videoRelay`，表示发送方本人音频、视频接收通道的中继。节点标识为节点表 `domain`，大写，须匹配 `^[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?$`；不传 IP、不传公钥。上述字段只许出现在本段所列位置；`offer` 的 `cv/cV` 带 `relay` 即闭集不合格；聊天外层、mailbox 命令、`voice_listen`、推送、`/post` 明文一律不带。签名覆盖与闭集见 §2；收方解析与失败处理见 协议页《Beamio Chat Voice V4 B6 中继告知》§3。

连接前控制类型仅 `voice_call_ringing_v1`、`voice_call_reject_v1`、`voice_call_timeout_v1`、`voice_end_v1`，顶层共用必需键 `{type,proto:4,callId,sessionId,from,to,createdAt,expiresAt,timestamp}`；reject 另需 `reason:"declined"|"busy"`，timeout 另需 `reason:"timeout"`。无 `proto`、`proto:3`、未知字段或类型错误均静默拒绝。`voice_end_v1` 的这个聊天信令形态**仅连接前**有效，不能结束已连接通话。连接后同名动作由第 5 节通道控制帧承载。〔§143.5–143.8、§144.1、§148.3、§157.1；§145 的可选 proto 已作废〕

单条聊天语音控制信令序列化后 UTF-8 字节数不得超过 16,384。邮箱守卫只允许六个登记的线上 `type`，按 `(type,proto)` 的最终闭集判断；`voice_message_v1` 是聊天语音留言，按其 manifest 规则精确放行，不作为通话帧。`voice_offer_store`、`voice_offer_fetch`、`voice_uplink`、`voice_frame_v1/v2`、`voice_listen`、`voice_channel_ready_v3`、`voice_media_caps_v1`、`voice_video_enable_v1`、`voice_video_disable_v1` 均不得进入签名聊天邮箱。SDK 的通用 `mailboxCommand`/`ownMailboxCommand` 对 `voice*` 命令零放行，非法请求返回 `not_supported`，不投递且不降级。〔§106、§122、§124、§131、§137、§144、§157.3–157.5、§162、§169、§171〕

## 2. 逐字节 canonical 与签名

全部 canonical 为 **UTF-8、LF `\n` 连接、无 CR、无 BOM、无末尾 LF**，数值为十进制整数，不得用本地化数字或科学计数。签名是对 canonical UTF-8 字节执行 Ethereum EIP-191 `personal_sign`（`\x19Ethereum Signed Message:\n<byteLength>` 前缀由签名算法添加）；恢复地址小写后与指定账户逐字符比对。摘要为 SHA-256 小写 hex，**只在 canonical 出现，不作为线字段**。〔§33.1、§79.3、§94.2、§96.1、§108.1–108.7、§140〕

1. **通道账户授权 `voice_pgp_auth_v1`**：逐行 `CoNET voice_pgp_auth_v1`、`callId:<id>`、`sessionId:<id>`、`channel:<role>`、`temp:<addr>`、`tempPgpFpr:<fingerprint or empty>`、`from:<owner EOA>`、`validUntil:<ms>`。签名者为该通道使用方账户：`cv/cV` 主叫，`ev/eV` 被叫。`auth` 内不重复指纹。`now ≤ validUntil ≤ offer.expiresAt`。旧 `voice_call_auth_v1` 已由 §96.1 取代。〔§85.1、§94.2、§96.1、§108.2、§128–129〕
2. **通道摘要**：每条一行 `role:<role> sid:<sid> key:<key> wk:<wk> temp:<temp> tempPgpFpr:<fpr> armorSha256:<hex-or-empty>`；armor 摘要取其**原样 UTF-8**（含 armor 原有换行）的 SHA-256。offer 行顺序 `[cv,cV]`，accept `[ev,eV]`，两行 LF 连接再 SHA-256。B6（r6）：accept 的 `ev/eV` 行末加 ` relay:<标识>`（一个空格）；`cv/cV` 行不变。〔§108.3〕
3. **offer**：逐行为 `CoNET voice_call_offer_v4`、`callId:`、`sessionId:`、`from:`、`to:`、`createdAt:`、`expiresAt:`、`timestamp:`、`codec:`、`chansDigest:`，冒号后即字段值，顺序固定。签名者主叫 `from`，签名写 `offer.sig`。被叫核验 `to` 为本账户、`timestamp===createdAt`、重算摘要、两个 auth、两个 armor 指纹及有效期。〔§108.4、§108.7〕
4. **pay**：逐行为 `conet.voice.sse.pay.v3`、`temp=<addr>`、`notAfter=<Unix秒>`、`maxBytes=<decimal>`、`maxSeconds=<decimal>`；签名者被叫账户。此语法依据中继 `voiceForward` 实现和 §95 的毫秒修订样本；§84.5 的付款方旧描述已由 §85.2、§88 改写。四行 pay 摘要文本按 `[cv,cV,ev,eV]`，每行 `role:<role> temp:<temp> notAfter:<seconds> maxBytes:<n> maxSeconds:<n> sig:<hex>`。〔§85.2、§88、§93.2、§95.1、§108.6〕
5. **accept**：逐行为 `CoNET voice_call_accept_v4`、`callId:`、`sessionId:`、`from:`、`to:`、`offerSigSha256:`、`chansDigest:`、`payDigest:`、`createdAt:`、`expiresAt:`。`offerSigSha256` 对原 offer.sig 的**小写 `0x...` 文本 UTF-8**取 SHA-256；accept 的 `expiresAt` 与 offer 相等。签名者被叫账户。主叫必须持有并重验同通 offer，再核对 accept 账户、摘要、两个 auth、四份 pay 的签名与对应通道。〔§108.5–108.7〕
6. **连接后状态控制帧**：逐行为 `CoNET voice_frame_v2`、`type:<type>`、`callId:<id>`、`sessionId:<id>`、`from:<peer EOA>`、`at:<ms>`、`seq:<integer>`。B6（r6）：`voice_channel_ready_v3` 另在 `seq:` 行后加 `voiceRelay:<标识>`、`videoRelay:<标识>` 两行，`voice_end_v1` 不变。`seq` 在该通道同一方向从 1 起严格递增；`sig` 由账户 EOA 对此文本签，须恢复为当前会话绑定对端。**仅成功验签并核对 call/session/方向、新鲜度后才推进已接受 seq**。`voice_frame_v1` 已由 §79.3 取代。〔§75、§78–79〕

## 3. 路由、隐私与媒体

首个 offer 由主叫经聊天 `send`，外层仅加密给被叫长期聊天 PGP，按被叫长期 key ID 路由；推送仅唤醒，不携内容或主叫身份。callback/accept、ringing、reject、连接前 timeout/end 仍经聊天路由，外层按收件人长期 key ID 加密作投递寻址，**受保护内层**加密给该通已验签的对端临时 PGP。没有已认证对端临时公钥就不发送，不能退回长期 PGP 内层。每条聊天信令的 envelope 仍需账户 EOA EIP-191 签名；该 envelope 连同签名整体加密给收件人 user PGP，节点可见的外层不带签名。接收方在解密与验证前不展示主叫身份。〔§61–63、§75、§94、§96.2、§103.1–103.3、§105.1、§107.1–107.2；聊天规则「投递隐私核对表」〕

**本契约的跨包实现决议**：内层 OpenPGP 消息带接收方 key ID，接收方仅在解开长期投递外层后，在该通已认证且由自己持有的两条临时公钥中按 recipient key ID 精确选出一条 `sid` 调用 `DecryptInner`；零个或多个匹配均失败关闭。发送方选择目标账户对应的已认证临时公钥时，优先语音通道（主叫 `cv`、被叫 `ev`），其缺失/失效时不得自动改长期密钥；如需改选视频通道，须在受保护内层与同通绑定下另发，不在节点可见外层增加 key ID。本段补足 §98.2、§107.2 未说明 `cv/cV` 具体选择的空白。〔§94.1、§98.2–98.3、§107.2、§119、§132；本契约实现决议〕

被叫先用 pay 建 `ev/eV` 两通道再发 callback；callback **先经聊天路由**到主叫，主叫核验后建 `cv/cV`。四通道 `cv/cV/ev/eV` 独立于聊天邮箱；每个 `channel.sid` 各自向中继 `voice_listen`，中继按该 sid 的会话表转发。ready、视频开关、连接后控制和音视频只在临时通道上走 CVC2，经随机 entry 的 HTTP `/post {data}` 与 SSE，不进入聊天历史、离线邮箱或推送。外层 CVC2 chunk 仅暴露通道定位与密文，不能带 `from`、钱包签名、`callId`、媒体类型、序号或时间戳；逐帧随机 entry，排除双方 mailbox。禁止 WebSocket，包括失败、重试、重连路径。〔§103.2–103.5、§105.2、§106、§107、§109–111、§115、§131；语音规则 §0、§2–3；聊天规则「严禁」；项目节点安全守则〕

CVC2 二进制 literal 为 `CVC2[4] | L[16] | MAC[16] | B`，`L=hexDecode(channel.sid)`，`MAC=HMAC-SHA256(wk,L‖B)[:16]`，`B=nonce[12] | ciphertext | tag[16]`。AES-256-GCM 的 AAD 为 `CVC2‖L`；同一 `channel.key` 下 nonce 不得重复。接收方先核 literal 长度、L、MAC，再解密和校验明文；所有失败静默丢弃。SI 只核 L/MAC 并原样转发 B。**替代 r1「HMAC 仅覆盖 B」**，依据原 SI `chunkMac` 与 Astra §1。

明文为 `header[24] | payloadLen:u32 BE | payload | zeroPad`。固定头偏移：`0 ver=2; 1 kind; 2 role; 3 flags; 4 seq:u32 BE; 8 captureMs:u64 BE; 16 frameId:u32 BE; 20 fragIdx:u16 BE; 22 fragCnt:u16 BE`。kind 为 0 音频、1 视频、2 控制；role 为 0 主叫发送、1 被叫发送；首版 `flags=0,fragIdx=0,fragCnt=1`，未知值拒绝。payloadLen 只计有效 payload，解码后须满足 `28+payloadLen≤plaintext.length`，后续字节全为零，按长度取数据，不剥尾零。填充后 **B** 必须是 256 的倍数；最短 B 为 256，`B≤8960`，故 `payloadLen≤8904`，完整 literal `≤8996`。每通道 ≤100 块/秒、≤600000 B 字节/秒，不含 PGP/HTTP 开销。**替代 r1 无 payloadLen、9000 blob 上限及 §126「blob 最前 4 字节序号」**；只有头偏移 4 的一个媒体序号，不增加明文第二序号，依据 Astra §1、SI `handleVoiceChunk`。

媒体/ready/控制均按**接收通道**的发送方向维护独立 `seq`，从 0 逐块 +1；首次 0。接收方按该通道方向最高已接受头序号 `H` 维护 **64 个序号位置**的固定窗：未见过且 `H−63 ≤ seq ≤ H` 的旧号可接受；`seq > H` 可接受并推进 `H`、淘汰低于新 `H−63` 的记录；重复号及 `seq < H−63` 均丢弃，不重传。首个已认证帧建立 `H`；任何认证、头或控制正文校验失败均不推进窗口。不得用 32 位环形差值比较；`0xffffffff` 一律拒绝，旧 `0` 在接近上限时仍是窗外旧号。发送下一号将达到 `0xffffffff` 时结束本通，不发送该号、不回绕。控制正文 EIP-191 签名 `seq` 另按通道方向从 1 严格递增，不与头序号混用。64 位置窗口在每通道上限 100 块/秒时可容纳最高号之后最多 63 块、约 0.63 秒的满速乱序；PWA 临时 1024 位置窗口会保留约 10.23 秒的旧号接收面，扩大重放容忍且与 I 包 64 位实现不互通。**r3 固定宽度与含边界规则；替代 r1「达到 2^32−1 后」及未区分两套序号的歧义**，依据 Astra §1、语音规则 §2.3、§79.3。

主叫监听 `cv/cV`、发往 `ev/eV`；被叫监听 `ev/eV`、发往 `cv/cV`。音频只在 `cv/ev`、视频只在 `cV/eV`；ready 和必要控制可发往对端接收通道。挂断至少发往对端音频接收通道，可冗余发往对端视频接收通道，每通道各用自身头序号和控制签名序号；不能向自有监听通道发送以冒充通知对端。**替代 r1「自有通道逐条发送」**，依据 Astra §1、SI 按 L 定向转发。

`kind=2` 的首条 ready 正文为 UTF-8 JSON 闭集 `{type:"voice_channel_ready_v3",callId,sessionId,from,at,seq,voiceRelay,videoRelay,sig}`（r6，B6）；连接后挂断闭集为 `{type:"voice_end_v1",callId,sessionId,from,at,seq,sig}`，不含中继字段。两个闭集分列，见 协议页《Beamio Chat Voice V4 B6 中继告知》§2。其中 `seq` 是 §2.6 独立控制签名序号、首条为 1，按 `CoNET voice_frame_v2` canonical 签名；`at` 按 §8 新鲜度窗口。接收方先核 CVC2 L/MAC/GCM、头 role/kind/序号，再核正文闭集、签名账户、call/session、方向及控制序号，任何失败不推进两套序号。正文签名绑定 call/session/from/at/seq，实际通道 L 与方向另由 MAC 和已验证会话材料绑定。ready 正文签名另绑定 voiceRelay、videoRelay。**补足 r1 ready 仅写名称、无可执行正文形态的空白**，依据 §79.3、Astra §1 与 SI 不透明转发边界。

中继监听适配沿用 SI 现行 `voice_listen v:3`：`{v:3,sessionId:channel.sid,wk:channel.wk,temp:channel.temp,timestamp:Unix秒,tempSig,pay}`。对选定中继的 route key ID，临时钱包经 SDK `TempSig` 签 `conet.voice.sse.listen.v3|sid|wk|RELAY_KEY_ID_UPPER|timestamp`；复用 accept 已验证 `*_pay` 的签名与数值，仅在**中继命令**的 `pay` 内补 `payer=accept.from`（被叫 EOA）。accept 的 pay 闭集仍无 payer。收到 SI `voice_ready` 的 `listen:3,v:2,sessionId` 并核对本通 sid 后才认本地监听已建立；SSE `{t:"c",d:base64(B)}` 的 d 只解为 B，再使用已绑定 sid/L 解密。**替代 r1 默认 V4 listen 与未说明 payer 的适配空白**，依据原 SI `verifyVoiceListenV3`、`handleVoiceChunk` 和 Astra §1。

**首条 ready 与迁移**：双方各自先选一个非双方 mailbox 的合格中继，完成本端两条 v:3 listen；接收中继经 accept 与 ready 告知（r6，B6）。accept 走既有受保护聊天 callback 后，双方已持有四条已验证 sid/wk/pay；首条 CVC2 ready 的目的地为对方 accept 或 ready 告知的中继，建通时序、投递、退避、迁移与失败结束状态按 协议页《Beamio Chat Voice V4 B6 中继告知》§3–§7 执行（r6，B6）。r5 逐台盲试条款已由该页 §13 替代，不再适用。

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

冷启动与运行中统一顺序：`验证 offer → 系统接听意图 → 宿主建立等待项并 incomingCallBind → PWA 解锁 → 成功 ACK → PWA 恢复本通接听意图 → authorize → Prepare/签 accept → 四通道 ready → active`。bind 只在接听意图后执行，是本地登记，振铃时不得 bind，亦不表示接通。宿主等待项按账户 EOA、callId/sessionId、请求代际绑定；缺已验 offer 最多等待 10s，仍缺本地结束。已设口令且 `uiUnlocked=false` 时，签名、上行、媒体均关闭；SDK 返回未知、读取失败或 `needs_unlock` 均不放行。无口令也须 bind 后 authorize。SDK 负责钥与账户验证，PWA 负责 UI 解锁及唯一发送意图。运行事件的 r3 基础字段为 `incomingCallUnlockRequest{callId,eoa,remainingMs,phase}`，冷启动参数同字段；r4 原生交接必须按 §7.2 增 `sessionId/generation`。对外 `phase` 闭集**保留现有 PWA 的 `"load"|"input"`**：`load` 表示本次请求的解锁输入尚未由宿主记录展示，`input` 表示同一请求的输入已记录展示；宿主内部 `awaiting_unlock` 仅表示等待总状态，**不得**作为事件或冷启动参数发给 PWA，也不得无证据映射为 `input`。`load` 时仅在同账户、同 callId/sessionId、同请求代际且输入控件实际可操作后，PWA 发送一次 `incomingCallUnlockShown{callId}`；r4 原生交接按 §7.2 附 `sessionId/eoa/generation`；`input` 不重复发送。Shown 只确认展示，不代表解锁成功或 authorize。`remainingMs` 为毫秒安全整数；大于 0 才继续等待，等于 0 即到期且不发送 Shown、不延长等待；缺失、负数、非整数或未知 phase 拒绝。成功解锁 ACK 仍须匹配等待项，待 PWA 恢复同通接听意图后才 authorize。**r3 收口 phase 闭集与 Shown；替代 r1「解锁后才 bind」**，依据 Astra §4、两 SDK `passcodeUnlock(callId)` 的先登记检查及累计规格 §104。

桥响应统一为 `{type:"ack",reqId,ok:true,result:{…}}`，失败为 `{type:"ack",reqId,ok:false,error:<code>}`。解锁成功 result 为 `{unlocked:true,eoa}`，Prepare 为 `{channel}`，Forget 为 `{}`；由 reqId 等待台账回查 call/account/generation，无需在 ACK 增 callId；r4 原生解锁、恢复意图和 accept 的 ACK 须按 §7.2 回显 `generation`。取消、换账户、终态或超时后的成功 ACK 只清理本通钥，不能恢复通话。**替代 r1 四入口返回值与桥 ACK 混写的歧义**，依据 Astra §4、累计规格 §104。

accept 之前的本地取消：主叫尚无被叫认证临时公钥时，只结束本端页面/系统呼叫与本端 sid，不发送不受保护的连接前 end；已核验对端临时公钥且仍未 active 时，可经受保护聊天路由发送一次 `voice_end_v1`。建通期限从主叫发 offer 或被叫获授权接听意图起计算，最迟 `min(offer.expiresAt,起点+60000ms)`；超时本地终态并清本端钥，迟到 accept/ready 不复活。此 60 秒是 r2 工程建通上限，发布前需实测，不套 active 的 25 秒双条件失联。**补足 r1 accept 前取消和建通超时空白**，依据 Astra §6、§4 与未认证临时公钥禁止降级规则。

**项目方 2026-12-02 挂断裁定优先**：活跃通话收到经认证的连接后 `voice_end_v1` CVC2 控制帧，核对该通已签名建立材料绑定的账户 EOA、当前 `callId`/`sessionId`、通道方向、递增 `seq`、`at` 新鲜度和 EIP-191 `sig` 后，**立即**结束本端媒体、CallKit/Telecom 与页面状态，并忘记本端所有临时私钥；不等待媒体断流、SSE 重连或 25 秒。无效帧静默丢弃且不得抬高已接受 seq；重复有效挂断只清理一次，不回声上行。连接前聊天 `voice_end_v1` 只影响未接通的当前来电。发送意图由 PWA 产生，壳负责签名/传输，不可另起一份竞争上行。〔§70–71、§75、§79.2–79.5、§103.2⑨、§105.3⑨、§107.2⑨；挂断裁定**取代**后三处「本版不驱动对端结束」及 §80.2 同义表述〕

**r2 跨包决议**：本端向对端接收通道发送同一挂断意图的独立签名控制帧，音频通道必发，视频通道可冗余；任一合法到达即触发终态，其余迟到帧幂等忽略。各通道独立维护头序号和控制签名序号；签名绑定会话与发送账户，CVC2 MAC 另绑定实际通道 L，接收方向须与角色匹配。**替代 r1「自有通道」**；依据 Astra §1、§5 与 SI L 定向转发。

挂断控制丢失时，链接策略在 8 秒无对端帧后用同一通 sid、随机新 entry、1/2/4/8 秒退避重连；**连续约 25 秒既无对端帧、本端上行亦无一次获中继接受**时，以 `connection_lost` 结束并清理。静音时每秒送短静音包。25 秒是失联兜底条件，**不是**状态控制帧 `at` 签名新鲜度窗口；单独一方向安静不能满足双条件。连接后控制不进入聊天邮箱。〔语音规则 §7；§103.3、§107.2；挂断裁定〕

## 6. 能力、版本和旧壳门禁

统一能力注册顺序见 `vectors/hello/capability.json`；各平台只声明真实实现的有序子序列，保留既有相对顺序，不虚报、不重复。iOS 当前 Release 为 19 项既有能力后追加 `voiceCallV4`；Android 当前 Release 为 17 项既有能力后追加，名单以两 SDK 当前源码及同件向量为准。QA 项只在本平台 Release 列表之后追加，不进 Release 样本。`voiceEphemeral` 不声明；V4 线格式、四入口与运行主链需同件证明，单有 hello 声明不足放行。PWA 按能力名称包含关系及真实 `nativeApp` 判定，不按数组长度或下标判定。**替代 r1「统一 17 项／第 18 项」**，依据 Astra §3 与两 SDK `BeamioConetChatProtocol`。壳中的每次拨号和接听都须重新取得当前 hello，有效应答中同时有 `voiceCallV4` 和 `nativeApp:{platform:"ios"|"android",version,build}` 才放行。`version` 满足 `^\d+(\.\d+){1,3}$`，`build` 满足 `^\d+$`，platform 与宿主相符。SDK 在宿主进程运行时读取 iOS `Bundle.main` 的实际版本/构建号或 Android `PackageManager` 的 `versionName`/`longVersionCode`；壳不得改写 hello。PWA ZIP、SDK 版本、缓存值不能代替；hello 超时 10s、拒绝、畸形、缺能力或无有效原生版本一律按旧壳阻止拨打/接听并提示升级。纯浏览器独立，不受壳门禁限制。拒接/关闭来电及普通聊天可用。〔§157.2、§159、§164–165、§174、§176、§178；§166/§172 的三类判定及阈值已作废〕

## 7. 向量、同步和验收

### 7.1 原生桥接 r5：完整 offer 与 accept/pay 的唯一交接

**r5 主叫签发命令**：PWA 向当前宿主发送 `voiceV4CreateOffer{reqId,to,eoa}`，`reqId` 是本 WebView 代际内唯一的正安全整数，`to/eoa` 为小写账户地址，`eoa` 必须等于宿主当前账户。宿主须先确认本实例真实 `voiceV4NativeReady`，由本机 CSPRNG 生成 `callId/sessionId`、两个互异的本端 `cv/cV` sid 和独立 32 字符小写 hex `generation`，使用锁定原生 SDK 的临时钥、账户签名和验证能力产出 §1–§2 的**整份**签名 offer，保留原始完整对象及两条本端临时钥于主叫台账 `(eoa,callId,sessionId,generation,WebView 实例)`。可由宿主编排多个 SDK 入口，不要求一个同名 SDK 方法；若任一必需签名或验证能力尚未具备，返回明确失败并清理本次 sid，不以页面私钥或不完整 offer 代替。成功 ACK 恰为 `{type:"ack",reqId,generation,ok:true,result:{offer}}`。PWA 核本次 `reqId`、代际格式、完整 offer 的签名者、`from=eoa`、`to`、时间、两条 auth 和通道后绑定原 offer 与该 `generation`，才允许聊天发送及后续 `startSystemCall`；超时、缺失、错配或重复 ACK 不发送。取消、超时、终态、账户切换、WebView 重载使台账及旧代际失效，宿主仅 Forget 本次 sid，迟到生成成功也只清理。

**r5 受保护 callback 解密命令**：只有聊天外层 envelope 已独立验签且签名者等于原 offer 对端时，PWA 才向**原主叫台账所属宿主**发送 `voiceV4DecryptInner{reqId,callId,sessionId,eoa,generation,armor}`。宿主核当前账户、WebView 实例、存活台账和原 offer；依 §3 从 armor 内 OpenPGP recipient key ID 在本通 `cv/cV` 中精确选一个 sid（零个或多个匹配均拒绝），调用 SDK `voiceEphemeralDecryptInner`，成功回 `{type:"ack",reqId,generation,ok:true,result:{plaintext}}`。PWA 核 `reqId/generation` 和当前原 offer，解析明文、独立验完整 accept 与四份 pay 后才调用下述 `voiceV4AcceptReceived` 交宿主复验。明文只在可信内存，不写日志、URL、存储或界面。未知 sid、坏 armor、解密失败、缺失或旧代际 ACK 均明确失败；不以空明文或空对象冒充成功。

**宿主桥分派**：Android 已注入 `BeamioShell` 时，PWA 仅经 `BeamioShell.postMessage(JSON.stringify({action,reqId,args}))` 发送上述命令、`voiceEphemeralPrepare/Forget`、`voiceV4ResumeAnswer`、`voiceV4AcceptReceived` 和 `incomingCallUnlockShown`；ACK 走该桥的 `onmessage`。iOS 仅经完整 `CashTreesIOS.<action>({...args,reqId})` 发送，ACK 走 `cashtreesios` 事件；不得为了 V4 新建局部 `BeamioShell` 全局对象，致使其他既有命令误分派。两个宿主须提供相同语义、完整方法和 ACK；缺方法返回 `not_supported` 并保持 V4 关闭。原生主叫的 `cv/cV` 已由 `voiceV4CreateOffer` 创建，PWA 不再为同一 sid 重复 Prepare；独立 `Prepare/Forget` 仍用于其他本端临时钥流程，迟到成功只 Forget 对应 sid。〔PWA r6 交接 `VOICE-V4-NATIVE-HANDOFF-R6.md`；本契约 r5 跨包决议〕

桥消息只在可信进程内存中传递，不写 URL、日志、持久化或显示数据；原始签名对象与 armor 换行逐字节保留。桥顶层字段是绑定提示，不能替代 §1–§2 的完整验签。主叫 PWA `startSystemCall` 必传 `{prepareId,dialId,displayName,offerCreatedAt,dialerProto:4,callId,sessionId,peerAddress:offer.to,offer}`；被叫 PWA `reportIncomingSystemCall` 必传 `{proto:4,callId,sessionId,peerAddress:offer.from,to:offer.to,offer}`，其中 `offer` 是原始完整签名 `voice_call_offer_v1`，含 `cv/cV` 各自 sid、auth、sig。宿主在系统呼叫前独立核本机账户、对端、两个 ID、签名和有效期；被叫还须确认 PWA 入站已解密验签。缺字段、错配或无 V4 运行能力即失败关闭，不改报 `proto:3`。PWA 原生入口在真实运行就绪前不得发送聊天 offer、开麦或写已接；浏览器链独立。iOS 注入层必须原样转交嵌套 `offer`，Android 读取层必须继续核完整对象。〔PWA r4 原生交接候选 `66f535b5ee10452946da099f5f0bf0ef50eac156`；HI/HA r3 回执〕

被叫宿主是原生接听的**唯一 accept 生成与签名者**：成功解锁 ACK 与同通恢复意图均完成、SDK `authorize` 成功后，宿主用本机 SDK 为 `ev/eV` 各 `Prepare`，以被叫 EOA 签两份 auth、四份 `cv_pay/cV_pay/ev_pay/eV_pay` 及完整 accept；四份 pay 的 `role/temp/notAfter/maxBytes/maxSeconds/sig` 逐项绑定原 offer、accept 通道和被叫账户，不把 `payer` 写入 accept；`ev/eV` 带 `relay`，两监听就绪后才发 `voiceV4AcceptReady`（r6，B6）。宿主先用 SDK 验证自己的原 offer、accept、四份 pay，再向 PWA **仅发一次** `voiceV4AcceptReady{callId,sessionId,eoa,generation,offerSigSha256,accept}`；`offerSigSha256` 按 §2.5 计算。PWA 对照保留的原 offer 并独立验证完整 accept/pay，才由 PWA 作为唯一聊天上行者把原 accept 经受保护 callback 发出；桥事件或发送尝试本身不算对端收到、不算接通。重试复用同一已签 accept 和同一业务发送意图，不重新签出竞争 callback。

主叫 PWA 收到受保护 callback 后先按 §3 解密、核 envelope 和完整 accept，再向宿主调用专用 `voiceV4AcceptReceived{callId,sessionId,eoa,generation,offer,accept}`。宿主必须从本通内存台账取出并重验**原** offer，拒绝与桥携 offer 不同的 `sig`、字段或账户；再由 SDK 独立核 accept、两份新 auth、四份 pay 的签名/通道绑定及到期。只有验证成功才回 `{type:"ack",reqId,generation,ok:true,result:{phase:"verified_accept"}}`；失败用 `ok:false,error:<code>`，不得以空对象或默认值表示成功。被叫宿主在本地签验通过后也进入 `verified_accept`。被叫监听已在发 accept 前建立；此后顺序按 协议页《Beamio Chat Voice V4 B6 中继告知》§5，才可报告 `voiceV4CallPhase{callId,sessionId,eoa,generation,phase:"channel_ready"|"active"}`；PWA 仅在同通 `active` 且宿主真实四通道运行就绪时写已接。`voiceV4AcceptReady` 是宿主→PWA 事件，`voiceV4AcceptReceived` 是 PWA→宿主命令；两者不可借用 `startSystemCall`、伪造 `acceptShape`，也不可从 hello 的 `voiceCallV4` 推断运行就绪。

### 7.2 冷启动解锁请求代际

**r5 冷启动投递源与恢复门槛**：iOS 的 CallKit 接听动作、Android 的 Telecom/通知接听动作须进入宿主本地待接听台账；宿主先保留并独立验证聊天入站的**原** offer，绑定本机账户与原系统接听意图，执行 `incomingCallBind`，再为当前 WebView 实例生成等待代际。宿主在 WebView 的受信主页面已安装桥事件监听且账户可核对后，把同一存活等待项的 `incomingCallUnlockRequest{callId,sessionId,eoa,generation,remainingMs,phase:"load"|"input"}` 投递到 iOS `cashtreesios` 或 Android `cashtreesandroid`；Android 可用 `chatModuleEvent` 内层事件。冷启动 `incomingCallUnlock` 参数若使用，也必须由这份宿主台账产生并携相同字段，不能来自 URL、推送载荷或页面自造数据。若事件早于 PWA 已验 offer，PWA 只可在原期限内暂存，完成同通验签和账户绑定后才显示输入或 Shown；宿主须在当前 WebView 就绪后重投存活请求，不能靠一次性事件假定已送达。重投不延长期限。进程退出后临时钥不能恢复；缺原 offer、原接听意图、可核账户或可操作页面时，拒绝恢复并本地结束，不凭推送或历史记录补造。运行与冷启动使用同一状态机。

`incomingCallUnlockRequest` 可为直接桥事件或 `chatModuleEvent` 内层事件；PWA 在已验 offer 绑定后，`load` 且输入实际可操作才发一次同代际 `incomingCallUnlockShown`，`input` 不再发。成功解锁 ACK 只解除 UI 门槛，不能从 Shown 推断解锁；PWA 再发送一次 `voiceV4ResumeAnswer{reqId,callId,sessionId,eoa,generation}`。宿主须重新核原 offer、原接听意图、当前账户/WebView 代际、期限及 SDK 解锁状态，完成 SDK authorize 后才回 `{type:"ack",reqId,generation,ok:true,result:{phase:"answer_authorized"}}`；失败或不可确认时回错误，不能发 `voiceV4AcceptReady`。PWA 只在此 ACK 与当前台账完全匹配后接收同代际 `voiceV4AcceptReady`；宿主亦须在上述成功 ACK 已送出，且完整 accept/pay 签验后才发该事件。取消、超时、重载、换账户或终态即时使旧意图、旧 ACK 和本端 sid 失效；迟到 Prepare 只 Forget。〔PWA r6 交接；本契约 r5 冷启动来源决议〕

宿主等待台账键为 `(eoa,callId,sessionId,generation)`；`generation` 是宿主以 CSPRNG 为每次接听等待项生成的 32 字符小写 hex，WebView 冷启动/重载、账户切换、取消或重新接听时必须换代，旧代际立即失效。同一等待项在同一 WebView 内重复投递保持原代际，不延长 `min(createdAt+60s,expiresAt)` 振铃/§5 建通期限。运行事件 `incomingCallUnlockRequest` 和冷启动 `incomingCallUnlock` 均携 `{callId,sessionId,eoa,generation,remainingMs,phase:"load"|"input"}`；`remainingMs` 只取宿主实际剩余期限的正安全整数，零或非法值即过期。`load` 输入实际可操作后，PWA 只对本代际发送一次 `incomingCallUnlockShown{callId,sessionId,eoa,generation}`；`input` 不重发。Shown 仍不授权。

PWA 发起解锁桥命令时附 `{callId,sessionId,eoa,generation}` 和本 WebView 代际内唯一的正安全整数 `reqId`，在本地台账将 `reqId` 精确绑定这四元组及命令种类；宿主仅在同一存活等待项、同一 WebView 代际、未到期时执行。**r4 的解锁、恢复意图和 accept 命令 ACK 必须回显顶层 `generation`**：`{type:"ack",reqId,generation,ok,result|error}`，仍不另加 callId；PWA 同时核 `reqId` 台账、`generation` 和成功解锁 result 的 `eoa`，宿主也核自身台账。这样即使重载后 `reqId` 数字复用，旧 ACK 也不能匹配新代际。重载时宿主重新发新 `generation`，PWA 清除旧 `reqId` 台账；旧 Shown、旧命令、迟到 ACK、重复 ACK、跨账户/通话/代际 ACK 均不得恢复意图、authorize、签名或上行。成功 ACK 仅解除解锁门槛，PWA 随后发一次 `voiceV4ResumeAnswer{callId,sessionId,eoa,generation}`；宿主核仍存活的原接听意图与已验 offer，完成 SDK authorize 后才回 `{type:"ack",reqId,generation,ok:true,result:{phase:"answer_authorized"}}`；取消、到期或终态清台账和本端 sid；迟到 `Prepare` 成功仅本地 Forget。

### 7.3 认证终态与不回声

PWA 是本端用户挂断意图唯一产生者，向宿主发一次 `voiceV4Hangup{callId,sessionId,eoa,generation}`；宿主核活动台账后，负责签名并向**对端接收音频 sid**发送一次 CVC2 `voice_end_v1`，视频可作冗余，之后清理本端。宿主是认证终态唯一事件发送者：收到 §3/§5 完整验证的对端 CVC2 `voice_end_v1` 后，立即向 PWA 发 `voiceV4Terminal{callId,sessionId,eoa,generation,cause:"authenticated_peer_end"}`；本端挂断则发 `cause:"local_hangup"`，双条件 25 秒失联仅发 `cause:"connection_lost"`。`authenticated_peer_end` 只能由宿主从已验对端帧产生，普通 `callEnded`、桥回执、未验帧或单向安静均不得冒充。PWA 与宿主均以 `(eoa,callId,sessionId,generation)` 原子标记终态，首个终态关闭页面、系统 UI、媒体并 Forget 本端两个 sid；重复/迟到事件只作幂等清理，旧代际忽略。收到 `authenticated_peer_end` 或 `connection_lost` 时 PWA 不再发 `voiceV4Hangup`，宿主也不回声发送 end。验证失败的帧不得发事件或推进控制/媒体接收窗。连接前受保护聊天 end 只在未 active 状态触发同通本地结束，不伪装 `authenticated_peer_end`。

`voiceV4NativeReady{eoa,ready:true}` 仅在宿主已接通本机临时钥桥、完整 offer 签发、受保护内层解密、accept/pay 验证与签名、同代际冷启动恢复、四通道 HTTP/SSE、认证挂断和终态事件时由宿主发出；PWA 每次建通从当前宿主实例重新取得并核账户，重载后的旧信号或缺失信号失败关闭。宿主为随后建立的每通台账另生成 §7.2 的 `generation`。此运行信号独立于 SDK hello 能力，当次 HI/HA r6 仍未发该就绪事件。r4 原有正反向量见 `vectors/lifecycle/native-bridge-r4.json`；r5 新签发、解密、双桥与冷启动向量见 `vectors/lifecycle/native-bridge-r5.json`，其中 `fixtures/native-accept-inner.json` 是仅测试用的完整 accept 密文；五包须逐项执行，不能只复制 JSON。

权威目录为本仓库 `spec/voice-v4/`；`node spec/voice-v4/generate.mjs --check` 验证固定测试 PGP 夹具可解密、四份指纹不同、EIP-191 恢复地址与生成内容完全一致，并逐字节比对全部 JSON 与 `SHA256SUMS`。无参数运行可重新生成相同字节。夹具中的私钥是公开、一次性、**仅测试用**密钥，不得用于真实账户、生产签名或网络投递。向量覆盖 wire、crypto、ephemeral、hello、lifecycle 的正反例，负例给出相对正例的单点变异与期望。跨语言实现必须执行变异，不能仅对照期望文字。〔Astra 方案 §2；§94.4、§96.4、§108.9、§119.3、§148.4、§176.4〕

五包副本位置（仓库相对路径；权威为 chat-sdk 仓库 `spec/voice-v4/`）：PWA（beamio-UI 仓库）无契约副本，0.53.83 主线仅 `src/services/__fixtures__/voice-v4/` 下两个 `*-shared.json`；iOS SDK（chat-sdk-ios 仓库）`Tests/ConetChatSDKTests/Resources/voice-v4/`；Android SDK（chat-sdk-android 仓库）`chat/src/test/resources/voice-v4/`；iOS 宿主（Beamio-iOS 仓库）`CashTrees_iOSTests/Fixtures/voice-v4/`；Android 壳（Android 仓库）`app/src/test/resources/voice-v4/`。本席不改五包仓库。上列四包（iOS SDK、Android SDK、iOS 宿主、Android 壳）须整套替换为本提交 `spec/voice-v4/` 的全部权威文件（CONTRACT-V4.md、SHA256SUMS、generate.mjs、media-vectors.mjs、si-interop.cjs、fixtures/、vectors/ 全部，含 `vectors/wire/relay-announce.json`），包内自有的额外文件保留、不删；替换后执行 `node generate.mjs --check`、`shasum -a 256 -c SHA256SUMS`，并核权威清单 SHA256，交付同件源码/制品哈希与本提交验收。不可只替换单一 JSON。当前 PWA r6 与两宿主 r6 仍是本地候选，不能宣称五包已同步或原生主链已开。当前 PWA r6 与两宿主 r6 仍是本地候选，不能宣称五包已同步或原生主链已开。

验收必须分别证明：真实临时 PGP 签解密、四通道唯一性、签名/类型/有效零值与故障分流；重复 prepare、forget 后调用、超时迟到清理；旧壳与纯浏览器；CVC2 媒体乱序/去重、认证挂断当即结束、控制丢失 25 秒兜底；SSE 重建与冷启动无钥恢复；PWA↔PWA 及 iOS/Android/PWA 六个跨平台方向的双向音视频、静音、路由、拒接、挂断和系统界面。各端报告实际源码/制品 SHA、SDK 锁、安装版本、冷启动结果。上线仍遵守 PWA 先于双壳 QA 的门槛，不因契约冻结视为发布授权。〔Astra 方案 §4；语音规则 §2、§7；Beamio 发布顺序规则〕

## 8. r2 参数、替代关系和待验边界

连接后签名控制的 `at` 毫秒窗口为 **`now−60000 ≤ at ≤ now+5000`，两侧含边界**；比较前验证 JSON 安全整数。过旧、未来越界、重连旧帧、重复帧及无效高 seq 均静默丢弃且不推进控制 seq。25 秒只用于 active 双条件失联。**替代 r1 `T_sys` 未定及五包 30/5、120/30 暂值**；依据 Astra §2、§79.3。此为统一工程参数，尚无 `T_sys` 实测；发布前须测同件时钟偏差、锁屏恢复和 SSE 延迟，不满足时只能由接口席统一重冻。

r2 采用端侧适配现行 SI、原样转发 B；SI 不解析媒体头。`verifyVoiceListenV3`、`handleVoiceChunk` 的本机源码隔离验证见附录 A，不代表现网节点提交或制品基线。媒体头固定偏移 4 的 seq，§126「blob 最前 4 字节」不得产生第二序号。中继告知、时序和迁移见 §3；除本契约列明字段外不得另增。挂断以项目方 2026-12-02 裁定取代 §103/105/107 不驱动对端结束的旧语句，并按 §3/§5 发往对端接收通道。生产状态、发布授权及跨端结果以当次证据为准。

## 附录 A：本机 SI 原实现隔离互通

本次直接加载 `CoNET-SI` 当前本机源码构建出的 `dist/util/voiceForward.js` 所对应的原 `verifyVoiceListenV3`、`handleVoiceListen`、`handleVoiceChunk`，未改 SI 源码、未连接现网、未部署。隔离脚本和原始脱敏结果见 `si-interop.cjs` 及 `vectors/relay/si-interop-result.json`。测试使用公开一次性账户/通道、内存 Socket，并仅以隔离替身承接日志、HTTP 回包和 liveness helper；业务验证、会话登记、MAC、限流与 SSE 写入均执行 SI 原函数。检查四通道 listen 的 TempSig/pay、POST 完整 literal、SSE `d=base64(B)` 逐字节等于原 B，另拒绝旧 MAC 与错 sid。只说明该本机源码与 r2 字节布局可互通；现网提交、网络 HTTP 封装和跨端主链仍待验。
