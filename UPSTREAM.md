# 上游同步记录

本插件是 [cpa-plugin-mirasim](https://github.com/KIDA-MNESIA/cpa-plugin-mirasim)（CLIProxyAPI 的 Mirasim 插件，Go）行为在 OpenCode / magpie 上的 JS 移植。参考仓库默认在 `~/Documents/cpa-plugin-mirasim`。

上游是 CPA 的插件：它带协议翻译层、重置卡动作和额度管理页，这些在本插件里没有对应物（本插件只做 provider：签名/密封请求、catalog/roster、额度 hook）。所以每次同步都要逐条判断「上游改动是否适用于本插件」，而不是整体 cherry-pick。

## 上次同步到的上游 commit

**`5946c84`**（2026-10-12，Recognize client refusals in model probes）

同步时只取适用范围；未取的部分见下表状态列。

## 如何同步下一次

```sh
# 1. 看上次同步点之后有哪些新 commit
cd ~/Documents/cpa-plugin-mirasim
git log --oneline 5946c84..HEAD

# 2. 逐个看改了什么
git show <sha>

# 3. 判断是否适用：
#    - 签名/密封、请求头、重试、模型 catalog/roster、额度、家族与 thinking 表单 → 取
#    - 协议翻译层（Messages<->OpenAI/Gemini）、CPA 路由、重置卡、额度管理页、Go 插件版本 → 跳过
#
# 4. 取完后更新本文件的「上次同步到的上游 commit」和下面的对照表
```

## 对照表

| 上游 commit | 日期 | 摘要 | 本插件 | 状态 |
| --- | --- | --- | --- | --- |
| `fb13da3` | 2026-09-28 | 以 0.0.372 签名并刷新 fallback catalog | `9bb8a20` | 基线（初始移植） |
| `16438c0` | 2026-10-01 | 修复被翻译的 Codex 流失败 | — | 跳过：本插件无翻译层，宿主 SDK 读原生 wire |
| `367331f` | 2026-10-01 | 发布新 Claude 模型的 roster 思考能力 | `e23c4d4` | 已取 |
| `c430c4d` | 2026-10-04 | 客户端签名版本改为 0.0.403 | `efa0bb1` | 已取 |
| `d364969` | 2026-10-04 | 标准额度重置里兑换 Mirasim 重置卡 | — | 跳过：本插件无重置动作 |
| `e55aa94` | 2026-10-04 | Kimi 请求发往中继自己的 model id | `efa0bb1` | 已取（后按真实中继行为改了，见下） |
| `3acbce1` | 2026-10-04 | 本地插件版本对齐 release | — | 跳过：Go 插件自身的 pluginVersion |
| `781a6f5` | 2026-10-07 | 保留 Messages 流失败并检测截断 | — | 跳过：宿主 SDK 负责流，插件只转发 |
| `bc98853` | 2026-10-07 | roster 未声明 adaptive 时保留非 Claude 的 effort | `efa0bb1` | 已取 |
| `09ae4e0` | 2026-10-07 | 通过 Mirasim Messages 中继暴露 Gemini | `efa0bb1` | 已取 |
| `be070a1` | 2026-10-07 | 从实时/缓存/fallback catalog 过滤下架模型 | `efa0bb1` | 已取 |
| `920c034` | 2026-10-07 | 中继模型标注图片输入并验证协议转换 | `efa0bb1` | 已取 |
| `8e68390` | 2026-10-07 | 额度页一键测试所有模型 | — | 跳过：本插件无管理页 |
| `d43ef3f` | 2026-10-11 | 修复 Messages 响应翻译 + 中继排队重试 | 本次 | 部分取：取「排队 503 等待重发」与「401 换新 ticket 重试」；翻译部分跳过 |
| `5946c84` | 2026-10-12 | 额度探针识别客户端被拒 | — | 跳过：额度页探针专用 |

## 有意保留的差异

这些不是遗漏，是按真实中继行为做的取舍，上游若改动需重新核对：

- **Kimi 的 id**：上游 `e55aa94` 用中继的 `kimi-code/k3`；但真实中继以 `kimi-k3` 提供服务，`kimi-code/k3` 会被拒（"not supported at this time"）。本插件 `a1c00de` 起反过来：以 `kimi-k3` 为准，`kimi-code/k3` 作为别名发布，转发时改写回 `kimi-k3`。
- **DeepSeek 的别名**：另发布 `deepseek-v4.1-flash`（与 aliyun、WorkBuddy AI 同名，便于 magpie 路由分组），转发时改写回中继的 `deepseek-flash`。

## 本次同步的细节（`d43ef3f`）

- **排队重试**（`index.mjs` 的 `queueModelCall` / `queueRefused` / `queueRetryDelay` / `queueHold` / `waitQueueRetry` / `peekQueueBody` / `replayResponse`）：仅对 `POST /v1/messages`、`/v1/responses` 生效；只有明确的排队信号（`X-Router-Queue-Class` 头，或 body 里 `platform_queue_full`）才重发；间隔取 `Retry-After`（秒，夹在 1–60 秒，缺省 5 秒）；单次请求最多等约 4 分钟；调用方 abort 立即停止等待；每次重发都用新签名（新 nonce/时间戳/call id）。
- **401 换 ticket 重试**（`refuseTicket` + `ask` 循环）：中继 401 时清掉缓存的 ticket、重新 mint 后重发一次；30 秒内再次 401 则直接返回，避免 mint 风暴。
- **未取**：上游让 CPA 的非流式翻译去聚合 SSE（`messagesNonStreamPayload`、`Accept: text/event-stream`）。本插件不翻译，宿主 SDK 直接读中继的原生响应。

## 客户端 0.0.639 复核（2026-10-26）

`/Applications/Mirasim.app`（`@mirasim/desktop` 0.0.639，Electron 44.7.0）逐项对照的结果。结论：签名/密封协议没有换代，登录流程没有实质变化；请求头多出 turn/`traceparent`，客户端版本号该跟着走。对照代码在 `Contents/Resources/server-main.cjs`（中继侧，17 MB 打包），crypto core 是内嵌的 WASM（`cc_sign`/`cc_seal`）。

- **签名与密封仍是 `mrs-sig-v2` / `mrs-seal-v1`**：WASM 里只有这两个版本字符串，规范串仍是 `method\0path\0ts\0nonce\0deviceId\0clientVersion\0credential` + 元数据 + body，元数据在推理路由上封成 `x-mirasim-enc`（`x-mirasim-client` 与 envelope 本身留在明文）。**已取**：`x-mirasim-client` 从 0.0.403 改为 0.0.639。
- **登录**：`GET /auth/oauth/providers`、`GET {auth}/auth/oauth/{provider}/login?redirect_uri=&state=`、回环端口收 `access_token`/`token` + `refresh_token`、`POST /auth/code` + `POST /auth/verify`、`POST /auth/refresh {refresh_token}`、`GET /auth/me` —— 与插件实现一致（客户端把随机串放在回调**路径** `/callback/<random>` 上，插件用固定路径 + `state` 参数，语义等价）。设备身份仍是本地 `~/.mirasim/device.json` 的 UUID + 独立 Ed25519 密钥，没有设备注册接口。
- **请求头**：除插件已有的 `x-mirasim-session` / `-agent` / `-call` / `-account` / `-locale` / `-collect` 外，客户端每个被代理的调用还带 **`x-mirasim-turn`**（一轮对话的 id），并由它派生 **`traceparent`**（`00-<32hex>-<后16hex>-01`，非 UUID 则不派生）。**已取**：每次推理生成一个 turn（这里一次调用即一轮）与对应 traceparent。
- **`x-mirasim-repo` / `x-mirasim-git-head`**：只在 token 的 `tenant` 是 `internal`/`external`（官方/合作方账号）时发送，普通账号不发。**不取**。
- **描述性路由（models/roster/limits）**：客户端自己取 roster 与 limits 时用的是**不密封**的签名头（`/v1/model-roster` 直连、limits 探针带 `x-mirasim-probe: usage`），与插件现状一致。**不改**。
- **消耗上报**：客户端**不上报**中继计费的调用。它把调用记进本地账本（`session-usage-YYYY-MM.ndjson`，含 `callId`/`providerCallId`/`viaRelay`/`leg`），再用 `GET {relay}/usage/calls?ids=&from=&to=`（签名，`authorization: Bearer <ticket|access>`）回查中继自己的计费记录来补 token；只有当调用是 `leg === "direct"`（本机自带 key、不经中继）时才把按天聚合的 `{device, mode, from?, days:[{day,input,output,cacheRead,cacheWrite,calls,models,agents}]}` `POST {site}/api/leaderboard/usage`（还需先 `/join`，可 `/sync` 关掉）。中继计费的调用由中继自己记账，**重复上报反而会对不上账**。本插件没有 direct 调用，所以这里**不取**；需要核对时按客户端同样的读法用 `/usage/calls` 查即可。

## 客户端 0.0.737 复核（2026-11-02）

`/Applications/Mirasim.app` 已是 `@mirasim/desktop` **0.0.737**（0.0.639 → 0.0.665 → 0.0.737）。`~/.mirasim/app` 里还留着 0.0.597 与 0.0.665 的 `server-main.cjs`，所以这次是拿真包做本地差分，而不是只读一遍新包。结论：**签名/密封一个字节都没变，中继路由一个都没变；只有登录多了一步两步验证，客户端版本号该跟着走。**

- **签名与密封**：`mrs-sig-v2` / `mrs-seal-v1` 两个版本串、规范串 `method\0path\0ts\0nonce\0deviceId\0clientVersion\0credential`+元数据+body、封包 AAD `mrs-seal-v1\nMETHOD\npath`、`SEAL_PUBKEY`（`HlyNMMeG…Jn4=`）在 0.0.665 与 0.0.737 里逐字相同；crypto core 仍是内嵌 WASM 的 `cc_sign`/`cc_seal`。**已取**：`clientVersion` 与 `x-mirasim-client` 由 0.0.639 改为 **0.0.737**。
- **设备 ticket**：`POST /v1/device/session {publicKey, deviceId}`（以 access token 作 credential 签名，带 `x-mirasim-client`，不密封）、404/501 视为不可 mint、401 拒绝语义都没变。
- **登录**：`/auth/oauth/providers`、`/auth/oauth/{provider}/login`、`/auth/code`、`/auth/verify`、`/auth/refresh`、`/auth/me` 不变；**新增两步验证**（0.0.737 才有的 `/auth/mfa/*`）。开启两步验证的账号拿 `/auth/verify` 会得到 **403 + `code: "mfa_required"`**，challenge 在 body 或 `detail` 里：
  `{ticket, url, code, expires_in(10–900 秒，缺省 300), interval(1–10 秒，缺省 2), enroll}`。客户端打开 `url`，按 `interval` 轮询 `POST {auth}/auth/mfa/poll {ticket}`（无鉴权头，429 按 `Retry-After` 退避），`status` 为 `pending|confirmed|denied|expired|done`，`confirmed` 的那次带 `access_token`（`refresh_token` 可选）。**已取**：`emailVerify` 认得这个 403，插件打开确认页并轮询到 `confirmed` 再落盘；`denied/expired/done/超时` 都在错误里带上确认页地址。浏览器登录（GitHub/Google）不用改：两步验证在网页上完成，回环回调照旧带 token。
- **`/auth/mfa/status|enroll|passkeys`、`/auth/account-deletion/*`**：账户设置页的功能，本插件不做管理页。**不取**。
- **新请求头**：`x-mirasim-turn-proof` / `-turn-reference` / `-machine-proof`（机器身份走 `/v2/gateway/*`：模型网关、vault、MCP）、`x-mirasim-git-*`、`x-mirasim-secret-refusal` / `-consumer` / `-target-host` / `-unattended`（网关与 vault）、`x-mirasim-visitor` / `-preview*`（publish）、`x-mirasim-key`（接口令牌）。推理与描述性路由都不带这些。**不取**。
- **描述性路由未变**：`/v1/models`、`/v1/model-roster`、`/v1/limits` 的请求形状与 `x-mirasim-probe: usage` 一致；limits 的 `windows[].{name,budget,used,reset_at,model_scoped}`、`paid`、`degraded`，roster 的 `withdrawn`/`served`/`effort`/`autoCompactRatio`/`maxOutput`、catalog 的 `max_input_tokens` 字段在 0.0.665→0.0.737 之间没有任何增删。
- **0.0.665 起就有、但仍与本插件无关**：`/v1/users/me/balance`（Moonshot 的 BYOK 余额探针）、`/v1/subscriptions*`、`/v2/gateway/secret(s)`、`/v2/space-network`、`/v2/me/consents`。注意额度**不止** `/v1/limits`：账号真正的余额与明细走 `/v1/credits/activity`，见下一节。
- **一个仍未验证的点**：中继是否对 `clientVersion` 设下限只能连真中继才看得出来，包里看不到。0.0.737 之后若真被拒，症状会是签名路由 401/403，换版本号即可定位。

## 额度：`/v1/limits` 之外还有 `/v1/credits/activity`（2026-11-03）

客户端「账号」页那张**个人额度**卡（83.97 额度、额度明细、额度变动、2027-04-23 到期）不是 `/v1/limits` 画的：limits 只把它换算成一个 30d 窗口，而且从 2026-10-23 起窗口的 `reset_at` 变成 `2126-09-29T10:16:07Z`（窗口月末 +100 年，官方客户端照单全收，自己算出 `resetAfterSeconds ≈ 3152677e3`）。真正的余额来自：

```
GET /v1/credits/activity?limit=50
Authorization: Bearer <access token>        ← 不签名、不密封,8s 超时
{
  period:  { resetAt },
  items:   [{ id, at, kind, credits, state, title, source{type:handle,item,url} }],
  balance: { remaining, lots[{ id, credits, remaining, grantedAt, expiresAt, kind }] }
}
```

金额是「额度」的**百分之一**（8397 → 83.97，与 limits 的 `budget: 8591` / `used: 193.6` 同一单位），时间是**毫秒**；`source.type` 是 `publish|space|platform` 之一。客户端把 lots 按 `expiresAt` 升序（先用最早到期的），items 按 `at` 降序。

真机数据（`ui-cli --port 4970 call getCreditActivity`）：`remaining 8397`、`lots[{credits 8591, remaining 8397, expiresAt 1808495999000 → 2027-04-23, kind "carry"}]`、两条 `adjust`（`-8399`「计价方式调整：余额同比例换算，能用的量不变」/ `+17182`「原有余额」），与客户端截图逐项对上。

**已取**：`usage()` 同时读 limits 与账本——百分比与窗口名仍来自 limits，`amount`/`limit`（额度）来自账本并只挂在账号自己的窗口上（等价于官方那张卡的「83.97 / 85.91」）；limits 一条窗口都没有时用账本单独画卡；账本读失败不影响额度卡。另外：一年以上的 reset 视为「不重置」丢弃（真中继目前就是这种值），区域拒绝在额度读取里也带上代理提示。

## 真中继实测：502 的三层原因（2026-11-02）

用 magpie 里保存的账号（`~/.config/magpie/plugin-auth.json` 的 `mirasim`）直接驱动插件打真中继，把「502」拆成了三层，全部修掉了：

- **网络区域**：直连 `relay.mirasim.ai` 会被回 **429 `shared_quota_unavailable`**（"云端中转未在当前网络区域提供服务"）；经 `http://127.0.0.1:7890`（这台机器上 Mirasim 桌面客户端 `setting.json` 的 `networkProxy`）就是正常中继。magpie 自己的 `settings.json` 里 `proxy` 是 `direct`，所以插件的请求走了直连——这是那次 502 的起点。插件本身没写死代理：magpie 的 host 会把 provider/账号的代理塞给插件用的 `fetch`，把 magpie 的代理换成能到中继的那个即可。
- **模型列表被清空**：`provider.models` 取 catalog 失败时原来退回 `provider.models`（空），magpie 记下 `models: 0` / `listError: HTTP 429`，路由阶段就直接判「Mirasim has no endpoint configured」并回 502（1 ms，插件一次都没被调用）。**已修**：失败时改用账号记录里留着的上一份 catalog + roster（`fallbackCatalog`），断网/被拒不再等于没有模型。
- **客户端身份**：`/v1/messages` 只服务两种 user-agent——`Mirasim/<ver>` 与 `claude-cli/<ver>`，其余（`node`、`Bun/x`、`opencode/x`、`mirasim-host/x`）一律 **403 `permission_denied`：this client is not supported; use the mirasim client or Claude Code**。插件原来把宿主的 UA 原样转发，所以 Claude 系模型在 magpie/opencode 里必被拒。**已修**：UA 不是这两种之一时，插件以自己的身份（`Mirasim/<clientVersion>`）署名；Claude Code 自己来的调用保留原 UA。顺带一提，`/v1/responses` 不查 UA。
- **另外两个真 bug**（同一次实测发现）：`ask()` 对 GET 也会带空 body，undici 直接抛 "Request with GET/HEAD method cannot have body"（模型列表走 GET 就 502）；以及签名里写死 `POST`，GET 请求签的名与实际方法不符（真中继会拒）。**已修**：GET/HEAD 不带 body，签名与密封的 AAD 用真实方法。
- **不是 bug 的一条**：中继对 Messages 的 body 有自己的校验——`max_tokens` 很小、没有 `system`/`tools`/`metadata` 的"瘦"请求即使 UA 正确也回 400 `bad_request: 请求格式不正确`。真实客户端发的是完整形状，插件的 `normalizeBody` 只做 thinking 形态改写，不改这些字段。

修完后的实测（经 7890，账号 admin@fimzen…）：`GET /v1/models` 200（21 个模型）、`POST /v1/responses`（gpt-6-astra）200 SSE、`POST /v1/messages`（claude-haiku-5-5，完整 body）200 SSE——即 0.0.737 的 `clientVersion` 被中继接受。

## 客户端 0.0.797 复核（2026-11-12）

`/Applications/Mirasim.app` 已是 `@mirasim/desktop` **0.0.797**。对照用的是本机留下的 0.0.786 `server-main.cjs`（`~/.mirasim/app/0.0.786`）和正在跑的 0.0.797 包，外加账号 `setting.json` 里缓存的 roster（`2026-11-11.v1`）。结论：**签名/密封没有换代；客户端版本号、自己的 User-Agent，以及模型名单的来源要跟着走。**

- **签名与密封**：内嵌 WASM（`cc_sign` / `cc_seal`）在 0.0.786 与 0.0.797 之间 SHA-256 相同（`fd6b7870…7d95`），里面仍是 `mrs-sig-v2` / `mrs-seal-v1`。规范串、封包 AAD、`SEAL_PUBKEY`（`HlyNMMeG…Jn4=`）、明文里只留 `x-mirasim-client` 与 `x-mirasim-enc`，都没变。**已取**：`clientVersion` 与 `x-mirasim-client` 由 0.0.737 改为 **0.0.797**。
- **User-Agent**：桌面端自己的 fetch（以及 GUI 里同一段）现在是 `mirasim-host/<version> (Darwin|Windows|Linux; arch)`，包里已经没有 `Mirasim/` 这个前缀。Claude Code 的调用仍由本地代理原样转发它自己的 UA。**已取**：宿主 UA 不是 `mirasim-host/` 或 `claude-cli/` 时，改写成桌面端这一条；设备 ticket、catalog、roster、limits 也带上同一条。
- **模型名单**：桌面端在 roster 带 `served` 时，展示的就是这份名单（去掉带 `/` 的 id、占位符、以及 plain id 旁边的日期孪生），不再用 catalog 的家族前缀。账号缓存里的 served 含 `grok-4.6` / `grok-4.7`、`mimo-v2.6-flash` / `mimo-v2.6-pro`，以及 `deepseek-v4-flash`（桌面端在 `deepseek-flash` 也在名单里时把它丢掉）。**已取**：roster 有 `served` 就用它，没有才退回原来的 catalog 收窄；Grok 走自己的 agent 和 `low/medium/high/xhigh`，MiMo 走 pi、不发 reasoning 档。插件自己的别名（`kimi-code/k3`、`deepseek-v4.1-flash`）还是在真实 id 旁边多发一条。
- **登录、设备 ticket、额度、limits、排队 503、401 换 ticket**：路径和字段与 0.0.786 逐段对过，没有要改的形状。0.0.797 新出现的 `x-mirasim-comments-token`、`/auth/aws/account`、`/v1/rentals/self/release` 不属于推理和登录。**不取**。
- **内置 fallback catalog** 多了 `claude-fable-5-2` 和 `gemini-4-carbon`。本插件不内置这份名单，live catalog / served 里有就会出现。**不另写死**。

## 客户端 0.0.875 复核（Mirasim → Mira，2026-12-08）

桌面端已经改名：`@mirasim/desktop` **0.0.875**，`package.json` 的作者是 `MIRASIM, INC.`；更新器自己把 `/Applications/Mirasim.app` 改名成 `/Applications/Mira.app`（`~/Library/Application Support/@mirasim/desktop/bundle-rename.json`：`from`/`to`/`version 0.0.875`/`mode rename`，2026-12-07），并记了一次「签名换了、请重新登录」（`signature-notice.json`：`legacy: true`、`items: ["signIn"]`）。**改名只在壳上**：bundle id 仍是 `ai.mirasim.app`，URL scheme 仍是 `mirasim`，userData 仍是 `~/Library/Application Support/@mirasim`。对照用的是本机留下的 0.0.798 `server-main.cjs`（`~/.mirasim/app/0.0.798`）和正在跑的 0.0.875 包。结论：**签名、密封、中继、登录路径都没有换代；只有版本号要跟着走。**

- **中继与登录域名没变**：`relay.mirasim.ai` 仍是默认 baseURL，`auth.mirasim.ai` 仍是登录，另有 `cdn-assets.mirasim.ai`、`api.pub.mirasim.ai`。包里新出现的 `mira.pro` 只是官网与文档（`www.mira.pro`、`/download`、`/docs/`、`/org/`），**没有** `relay.mira.pro` / `auth.mira.pro`。**不取**：`DEFAULT_RELAY` / `DEFAULT_ADMIN` 不动。
- **签名与密封没有换代**：仍是 `mrs-sig-v2` / `mrs-seal-v1`，`SEAL_PUBKEY` 仍是 `HlyNMMeG…Jn4=`，明文里仍只留 `x-mirasim-client` 与 `x-mirasim-enc`；签名输入仍是 `[method, path, ts, nonce, deviceId, clientVersion, credential]` 以 `\0` 连接、再拼 metadata 键值与 body，与 0.0.798 逐字一致。**已取**：`clientVersion`（规范串里）、`x-mirasim-client` 与 UA `mirasim-host/<ver> (Darwin; arch)` 由 0.0.797 改为 **0.0.875**。
- **设备 ticket**：`POST /v1/device/session` 的 body（`{publicKey, deviceId}`）、签名里的 `credential`（账号 token）、401 换 ticket，与 0.0.798 一致。**不改**。
- **封包里的键**：`x-mirasim-session/agent/call/turn/account/locale/collect` 都在，语义没变；0.0.875 新增的是工作区相关的可选键 `x-mirasim-repo` / `x-mirasim-git-head`，以及别的功能的 `x-mirasim-pay` / `-dial` / `-private-*` / `-git-reconnect`。**不取**（插件不从 git 工作区发推理）。
- **路径**：`/v1/models`、`/v1/model-roster`、`/v1/limits`、`/v1/credits/activity`、`/auth/{refresh,me,oauth/providers,code,verify,mfa/poll}` 全在，形状没变。新增的 `/auth/client-signin`（登录后向 admin 报一次设备，失败不影响登录）、`/auth/enroll*`、`/auth/connectors/*`、`/v1/pay/*`、`/v1/data/*`、`/v1/decisions` 不属于推理与登录；0.0.798 的 `/v1/subscriptions*`、`/v1/machines`、`/v1/users/me/balance` 反而没了（插件本来就没用）。**不取**。
- **中继多了一类硬拒绝**：403 `client_outdated`（原文「this client is not supported; please upgrade to the latest mirasim client」）——版本太低会被直接拒。插件把推理响应原样转发，这类拒绝现在按中继原文出现；要提前避开，就把 `MIRASIM_CLIENT_VERSION` 指到当时桌面端的版本。
- **媒体能力**：roster 的模态列表多了 `audio`（0.0.798 只有 `text`/`image`）。magpie 侧用不到音频输入，**不取**（插件仍只标 image）。

## 测试

`node test.mjs`（签名/密封字节级交叉验证 + 归一化/别名/队列单元用例）
`node e2e.mjs`（假 Mirasim 驱动的端到端，含排队重试、401 重试与两步验证的确认/拒绝两条路径）

（本机没有 bun 时直接用 node 也可以，两者都只用标准 Web API 与 node: 内置模块。）