# AI-Guard (`muse-guard`)

轻量、透明、**隐私优先（Privacy-by-Default）**的多模态 AI API 安全前置网关，同一套零外部依赖源码支持 **Linux VPS / GCE（Node.js 22+ 原生 `node:sqlite`）** 与 **Cloudflare Workers（D1）** 双栈部署。

设计目标是在**防止严重违规内容（如涉未成年违规、恶意软件/外挂开发、恶意破限注入）危及上游号池**的同时，为正常开发者提供**正常请求零明文/零原图留存、对话输出流式直通、异常入库前完整脱敏**的可审计网关实现。

---

## 🔒 核心隐私机制与精确代码边界

所有机制均可直接对照本仓库源码（[`src/proxy.mjs`](./src/proxy.mjs)、[`src/audit-log.mjs`](./src/audit-log.mjs)、[`src/moderation.mjs`](./src/moderation.mjs)、[`src/feishu.mjs`](./src/feishu.mjs)、[`src/sqlite-d1.mjs`](./src/sqlite-d1.mjs)）逐行核验：

1. **按路由与状态精确划分的上游响应读取边界（Stream-Through SSE Output）**
   - 对话流式推理响应（`Content-Type: text/event-stream` HTTP `< 400`，含 `chat_moderation=paused` 暂停态）、`count_tokens`、常规非轮询 `GET` 请求，以及未开启 `CHAT_LOG_ALLOWED=true` 时的非对话透传 `POST` 请求：响应体**零克隆直接流式透传**（[`src/proxy.mjs`](./src/proxy.mjs)），网关不读取、不缓冲、不落盘正常流式模型回复内容。
   - 非流式 JSON 对话响应（用于识别 HTTP 200 结构化 `content_filter` / `refusal` 安全拒答）、异步生图/视频提交（`/v1/videos`、`/v1/images/*`）、异步任务状态轮询（`GET /v1/videos/{id}`）、显式开启 `CHAT_LOG_ALLOWED=true` 时的 `ALLOW_UNMODERATED_WRITES` 路由，以及受控路由出现 HTTP `≥ 400` 错误响应时：带 `4s` 超时上限最多读取前 `64 KiB` 响应片段用于提取异步 `task_id` 或区分 `upstream_safety_refusal` 与 `upstream_failed`，不保存生成的媒体文件；所有经网关转发的上游响应自动剥离已解码的陈旧 `Content-Encoding` / `Content-Length` 头，统一强制注入 `X-Content-Type-Options: nosniff` 与 `Content-Security-Policy: default-src 'none'; sandbox`，并将 HTML/SVG/XML/JS 等浏览器可执行 MIME 类型重写为 `application/octet-stream` 附件下载以隔离同源 `/panel`。
2. **正常合规请求「零明文与零原图留存」与非可逆摘要缓存说明**
   - 默认配置 `CHAT_LOG_ALLOWED=false` 与 `MEDIA_LOG_ALLOWED=false`（[`shouldPersistAuditToD1`](./src/proxy.mjs) + [`persistAuditEntry`](./src/proxy.mjs)；`/v1/files` 文件上传留存统一受 `MEDIA_LOG_ALLOWED` 控制；生图/视频与文件上传始终执行前置安全检查，仅对话接口支持动态 `chat_moderation=paused`）。
   - **审计库与内存日志环零明文/零原图**：无论绑定 SQLite/D1 还是纯内存运行，正常放行的低风险请求（含 `chat_moderation=paused`、`count_tokens` 及未开全量日志时的透传 `POST` 成功请求）在 `persistAuditEntry` 入口直接返回（`if (!writeD1) return;`），既不写入数据库，也不向 `memoryLogs` / `memoryImages` 写入提示词、图片、客户端 IP、Token 摘要或 User-Agent，标准输出亦静默不打印 `guard_preflight`。
   - **短期摘要与元数据留存清单**：
     1. 鉴权管理接口 `/_guard/stats` 除累加计数外，在内存中保留最多 `25` 条最近**被拦截**事件的脱敏元数据（时间戳、路径、模型名、分类、分数、是否含图与审核提供方，不含提示词、IP 或用户 ID，随 `LOG_RETENTION_DAYS` 同步清理）。
     2. 为降低重复请求延迟与审核开销，网关在内存中（Cloudflare 环境同步使用边缘 Cache API）短期缓存非可逆 `SHA-256` 裁决键（含文本附件全量字节哈希）与前置已放行用户轮次哈希（默认 TTL `1800s`，不含任何明文或图片字节）。
     3. 异步媒体提交成功返回 `task_id` 时，按 `上游路由别名:调用方Key摘要:task_id` 作用域在 SQLite/D1 `async_task_digests`（及内存 `1,000` 条环）暂存 `task_id -> 媒体/提示词 SHA-256` 关联（最长保留 `IMAGE_RETENTION_DAYS`，默认 `2` 天，触发回溯销毁后立即删除），不存提示词或原图。
3. **用户隔离型动态灰区追踪（Scoped Ephemeral Risk-Watch）**
   - **绝不按共享出口 IP、共享 `prompt_cache_key` 或公共素材域名跨匿名用户追踪**：避免同一中转出口 IP 或共享前缀缓存键下的无关用户受波及（[`buildWatchAnchors`](./src/moderation.mjs)）。
   - 仅当请求携带无冲突的单一终端用户标识时，按用户命名空间隔离锚点（`uid:<uid>`、`u:<uid>:sess:...`、`u:<uid>:pck:...`、`u:<uid>:thr:...`、`u:<uid>:turn:...`）；匿名请求仅在客户端显式提供高熵独立会话标识（长度 `≥ 20` 的 `conversation_id` / `session_id` / `previous_response_id`）时建立会话级追踪，绝不按 `prompt_cache_key` 或首轮文本模板为匿名请求建表。
   - 触发灰区或拦截后临时观察 **30 分钟 / 最多 15 轮**（重触发时自动清理旧别名配额，[`applyRiskWatchAfterVerdict`](./src/proxy.mjs)），期满无新增风险自动恢复零留痕。
4. **前置送审精确范围与入库/告警前预脱敏**
   - **前置送审范围**：网关向运维配置的审核服务（校验为公共主机 `HTTPS` 且 `redirect: "error"`，假定宿主机对所配审核服务商域名的系统 DNS 可信；仅本机 `127.0.0.1`/`::1` 测试回环例外）发送待检载荷，包括：当前对话尾部用户/工具输出轮次（含工具结果内嵌图片/文档）、非防御性系统覆盖指令片段、**单次请求全局最多 `3` 段**内联 Base64 可读文本解码结果，以及经聚合数量与字节上限校验的附件（单次请求合计最多 `4` 张图片与 `3` 份文档/文本附件，默认单件上限 `4 MB`；未签名 `.aliyuncs.com` HTTPS 图片优先请求 `w_512` 缩略图；对于**用户请求传入的外部附件 URL**，Node.js 运行时在每次连接与重定向跳数上执行 DNS 解析校验与 IP 绑定，严禁指向内网/保留地址）。送审文本总长在拼接文档摘录与命中窗口后严格截断至对话上限 **`2,400` 字符**（`CHAT_MAX_AUDIT_CHARS`）/ 媒体上限 **`16,000` 字符**。
   - **先全量脱敏、再采样裁剪**：当请求因拦截、报错或命中灰区需写入审计记录或发往飞书时，完整原始文本与文件名**在采样裁剪前**先执行 [`redactSensitiveText()`](./src/audit-log.mjs) 与 [`sanitizeAuditUrl()`](./src/audit-log.mjs)，抹除 `sk-/rk-/pk-/nap-` 密钥、GitHub/AWS/Google/Slack 令牌、JWT、`Bearer/Basic` 凭据、PEM 私钥块、数据库连接密码、`GUARD_ADMIN_TOKEN` / `FEISHU_*` / `*_API_KEY` / `*_SECRET` 等键值赋值、任意参数/折行 `data:...;base64` 载荷、不可解析 URL、未知 URL 查询参数与邮箱；调用方 API Key 仅计算 48-bit `sha256:<12hex>` 关联摘要（哈希异常时留空）。
5. **涉未成年违规与安全硬拒全链路零留存及回溯抑制（Sticky Suppression）**
   - 统一硬性抑制判定（[`isHardSuppressedAudit`](./src/audit-log.mjs)）覆盖四类情形：`minor_csam` 阈值命中、前置审核引擎安全硬拒（`provider_safety_block`，含 HTTP 200/400/403 结构化安全封禁与无验证参数的纯文本安全拒答）、上游模型安全拒答（`upstream_safety_refusal`，含同步响应与异步视频任务轮询失败），以及已抑制哈希重提（`suppressed_policy_hash`）。
   - 触发后统一执行：清空 `prompt_text`、将 `error_msg` 替换为固定非回显状态码（`strict_minor_policy_block` / `moderation_provider_safety_refusal` / `upstream_provider_safety_refusal` / `suppressed_policy_digest_block`）、剥离自由文本字段与图片 URL、禁止上传飞书图片，并将命中内容的完整 **64 位十六进制 `SHA-256`**（含媒体字节哈希与 `prompt:<sha256>` 摘要；纯内存模式下最多保留 `5,000` 条 `30` 天 TTL 墓碑，已抑制哈希重提时仅续期命中的特定哈希而不污染同行普通附件）写入 `suppressed_media` 表（保留 `30` 天，在任何正缓存与 30 天 `prompt_allowlist` 之前优先拦截，同时禁止加入白名单并自动清理既有白名单样本），原子删除 `audit_images` 对应分片（含兼容旧版 12 位短键）并擦除历史 `audit_logs` 中含该媒体或提示词哈希的 `prompt_text`、`error_msg` 与 `images_json`。
6. **定时清理、存储故障安全降级与飞书通知说明**
   - 异常日志默认保留 **`3` 天**（`LOG_RETENTION_DAYS=3`），非抑制类待复审内联图片默认保留 **`2` 天（48 小时）**（`IMAGE_RETENTION_DAYS=2`），所有 `/_guard/*` 与 `/panel` 接口统一返回 `Cache-Control: private, no-store`，`/panel` 外部链接图片默认需审查员手动点击加载（已剥离签名查询参数的链接直接标记为不可外链预览）并在刷新/退出时销毁全部本地 `ObjectURL` 与检索状态。
   - **设置/封禁库故障保护**：若绑定的数据库发生读取异常，`chat_log_allowed` 强制降级为 `false`（绝不因存储故障重新打开放行日志），并保留最近一次已知的 `allowed_relay_ips` 与阈值配置；若 `ALLOWED_RELAY_IPS` 存在格式非法条目或冷启动无法从绑定库确认中转白名单边界，网关统一返回 `503` 拒绝放行；当路由生效 `FAIL_MODE=closed`（或对话路由 `CHAT_FAIL_MODE=closed`）时，封禁/白名单/墓碑存储不可达同样直接返回 `503`。
   - **飞书通知范围说明**：配置飞书应用后，前置拦截（`blocked` / `fail_closed`）、上游响应确认后的 `moderation_error` / `upstream_safety_refusal` 与异步视频轮询失败会推送脱敏交互卡片；仅对非抑制类前置拦截且本次前置已读入内存的图片（严格限制 `≤ 2 MB`，不再二次外连拉取外部 URL），在再次核验 64 位 `SHA-256` 未命中 `suppressed_media` 后上传至飞书 `im/v1/images` 生成卡片缩略图；常规同步请求的非安全类上游 HTTP 错误仅记入审计库供面板检索，不单独刷屏推送告警卡片。

---

## 🖥️ VPS / 自建节点与混合部署说明

生产环境可单独运行 Cloudflare Workers，或采用 **「Linux VPS（`src/local-server.mjs`）承载长连接对话/推理 + Cloudflare Workers 承载异步媒体接口」** 的混合架构：

### 为什么长耗时推理流量适合部署在独立 VPS？

1. **避免边缘固定首字节超时**：深度推理请求（如 `high` / `xhigh` 思考链）首包耗时可能超过边缘代理默认超时窗口；在 VPS 上配合反向代理长超时配置可保持长流不断线。
2. **避免免费边缘 CPU 配额限制**：多模态 Base64 解析与 `SHA-256` 摘要计算在常驻 Node.js 22+ 进程中不受单次边缘调用 `10ms` CPU 上限约束。
3. **单进程内存态一致性与上传配额及时释放**：单实例内存中的 `SHA-256` 放行缓存与用户隔离 `RiskWatch` 表无需跨边缘实例冷启动重建；请求体上传设有独立读取超时（`BODY_READ_TIMEOUT_MS`，默认 `45s`），并发请求体内存配额（`MAX_INFLIGHT_INSPECT_BYTES`，默认 `64 MB`）全程覆盖请求体读取、前置送审与上游请求提交，并在收到上游响应头后立即释放，长耗时 SSE 响应流不会继续占用并发上传内存配额。

### 生产反向代理与中转边界必填项

Node 适配器默认剥离客户端伪造的 `CF-Connecting-IP`、`X-Forwarded-For` 与内部标识头，仅在显式设置 `TRUST_PROXY=true` 且对端 Socket 为本机回环地址（`127.0.0.1` / `::1`）时读取反向代理注入的规范化 `X-Real-IP`；Cloudflare Worker 入口直接绑定平台 `CF-Connecting-IP` 并忽略任何伪造回环头。使用 Caddy 反代公开暴露端口时，**必须同时配置 `TRUST_PROXY=true` 以及 `ALLOWED_RELAY_IPS`（或 `RELAY_SHARED_SECRET`）**，防止未授权外部扫描直接消耗审核配额：

- **Caddy 反向代理（不配置 `log` 访问日志指令）**：
  ```caddyfile
  guard.example.com {
      reverse_proxy 127.0.0.1:8787 {
          flush_interval -1
          header_up -CF-Connecting-IP
          header_up X-Real-IP {remote_host}
          header_up X-Forwarded-Proto https
      }
  }
  ```
- **Systemd / `.dev.vars` 关键边界变量**：
  - `GUARD_ADMIN_TOKEN`：长度 **不少于 16 字符** 的高熵随机密钥（弱口令或示例占位值会被直接拒绝，且飞书免登会话签名同样依赖强密钥）。
  - `TRUST_PROXY=true` + `ALLOWED_RELAY_IPS=<你的中转出口IP>`（和/或 `RELAY_SHARED_SECRET=<高熵共享密钥>`）。
  - 若启用飞书 SSO 与卡片回调：必须配置明确的管理员 `FEISHU_ALLOWED_UNION_ID` 或 `FEISHU_ALLOWED_OPEN_ID`（默认不允许仅凭 `FEISHU_TENANT_KEY` 授予全租户管理权限），并建议配置 `FEISHU_ENCRYPT_KEY` 开启飞书请求头时间戳签名防重放校验（注：保持飞书后台事件为明文 JSON 签名模式，不开启消息体密文加密）。
- **SQLite 存储维护说明**：[`src/sqlite-d1.mjs`](./src/sqlite-d1.mjs) 启用 `PRAGMA secure_delete = ON`、新建库默认 `PRAGMA auto_vacuum = INCREMENTAL` 并在清理周期执行 `incremental_vacuum` 与 `wal_checkpoint(TRUNCATE)`（若升级前复用历史 `auto_vacuum=NONE` 数据库文件，需执行一次性离线 `VACUUM` 切换至增量回收模式）。

---

## ⚖️ 在线核验与客观信任边界（Verification & Trust Boundaries）

- **公开可核验项**：
  1. 本仓库包含网关全部运行源码与回归测试套件（`npm test`），无外部遥测或混淆代码。
  2. 公开端点 `GET /_guard/health` 返回当前绑定的真实存储类型（`sqlite` / `d1` / `memory`）、是否已开启中转来源限制（`relayAllowlistEnabled`）、最近一次清理时间与结果（`lastSweepAt` / `lastSweepOk`），以及最多缓存 `15 秒` 的动态日志与留存上限配置快照。
- **外部与宿主机信任边界**：
  1. **第三方服务留存边界**：前置审核请求发往所配置的模型服务商（如 Google Gemini API，其数据留存与训练豁免取决于部署者所用 API Key 的 Google Cloud 账单协议层级）；若启用飞书告警，被拦截或异步任务报错的脱敏卡片（及非抑制类前置拦截图片）会发送至部署者配置的飞书机器人会话。
  2. **非机密计算（Non-TEE）边界**：与所有常规服务端开源软件相同，公开仓库与 `/_guard/health` 可供审阅代码逻辑与运行配置，但单凭网络响应无法在密码学上远程证明远端宿主机内核、反向代理配置、磁盘快照策略或运行二进制未被改动。对零外部信任有刚性要求的场景，建议直接基于本仓库自建实例。

---

## 🚀 快速开始

### 1. 本地测试与 VPS 部署（Node.js 22+）

```bash
npm test
cp .dev.vars.example .dev.vars
# 编辑 .dev.vars：
# 1) 填入 GEMINI_API_KEY 与 >=16 字符随机 GUARD_ADMIN_TOKEN（如 openssl rand -hex 32）
# 2) 若通过本机 Caddy 反代对外提供服务，设置 TRUST_PROXY=true 与 ALLOWED_RELAY_IPS=<你的中转服务器IP>
SQLITE_DB_PATH=./audit.db PORT=8787 node src/local-server.mjs
```

### 2. Cloudflare Workers + D1 部署

```bash
# 1) 创建 D1 数据库，将 wrangler.jsonc 中的 database_id、routes 域名、FEISHU_PANEL_ORIGIN 与 ALLOWED_RELAY_IPS 替换为实际值
#    （若仅测试 *.workers.dev 子域，可将 workers_dev 设为 true 并移除 routes），随后初始化表结构：
npx wrangler d1 execute ai-guard-logs --remote --file=./schema.sql

# 2) 写入敏感密钥并部署 Worker：
npx wrangler secret put GEMINI_API_KEY
npx wrangler secret put GUARD_ADMIN_TOKEN
npx wrangler deploy
```

### 3. 部署后边界与隐私核验

```bash
# 1) 核验存储引擎、零留痕开关与中转白名单状态（relayAllowlistEnabled 应为 true）：
curl -s https://your-guard-domain.example.com/_guard/health

# 2) 从非白名单机器发起测试请求，确认返回 HTTP 403 relay_ip_not_allowed：
curl -i -X POST https://your-guard-domain.example.com/v1/responses -H "Content-Type: application/json" -d "{}"
```

---

## 📄 License

[MIT License](./LICENSE)
