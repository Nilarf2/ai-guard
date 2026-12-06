# AI-Guard (`muse-guard`)

轻量、透明、**隐私优先（Privacy-by-Default）**的多模态 AI API 安全前置网关，同时原生支持 **Cloudflare Workers（D1）** 与 **Node.js 22+（`node:sqlite` WAL）** 流式转发部署。

设计初衷是在**最大限度保护上游号池免遭极端违规内容（如未成年人侵害 CSAM、商业外挂/恶意软件开发、恶意越狱）封禁**的同时，为正常开发者提供**零留痕、零回复记录、敏感凭据自动脱敏**的可审计隐私保障。

---

## 🔒 核心隐私保护承诺（代码级公开可验证）

任何人均可直接审阅本仓库源码（重点见 [`src/proxy.mjs`](./src/proxy.mjs) 与 [`src/audit-log.mjs`](./src/audit-log.mjs)）或请求网关公开探针 `/_guard/health` 中的 `privacy` 字段实时核验运行态策略：

1. **模型输出 100% 零留存（Zero Output Logging）**
   - AI 生成的所有代码、文本流（SSE）与多模态响应全程流式透传（[`src/proxy.mjs`](./src/proxy.mjs)），**网关从不读取、解析或持久化任何正常模型回复内容**。
2. **正常合规请求「审完即焚、零正文零图片落盘」（Zero-Plaintext for Safe Traffic）**
   - 默认强制开启 `CHAT_LOG_ALLOWED=false` 与 `MEDIA_LOG_ALLOWED=false`（见 [`shouldPersistAuditToD1`](./src/proxy.mjs) 与 [`persistAuditEntry`](./src/proxy.mjs)）。
   - **约 99.5% 正常通过安全检查的低风险请求：数据库零写入，且内存环形统计槽中亦立即抹除 `prompt_text` 与图片元数据（`scrubContent: true`）**，仅保留纯数值耗时与状态计数。
   - 仅当请求**被前置拦截**、**触发上游错误（HTTP ≥ 400）**或**命中中高危安全复审阈值（灰区）**时，才会记录受限片段用于防误拦申诉核查与防封号风控。
3. **单会话动态风险追踪（Scoped Ephemeral Risk-Watch，零株连正常用户）**
   - 当某一独立会话（通过 `user` / `prompt_cache_key` / 会话首轮与历史指纹精准锚定，**绝不按共享出口 IP 一刀切**）风险分进入灰区或被拦截时，网关仅对该单一会话临时开启 **30 分钟 / 最多 15 轮**的后续请求上下文记录（[`applyRiskWatchAfterVerdict`](./src/proxy.mjs)），便于准确甄别误报与真实恶意行为；观察窗口内未再触发风险则**自动过期恢复零留痕**，同一出口 IP 下的其他正常用户 0% 受影响。
4. **敏感密钥与个人隐私自动脱敏（Automatic Secret & PII Redaction）**
   - 即便某次请求因包含安全测试代码等原因进入高危待复审队列，在写入审计表或发送告警前均强制经过 [`redactSensitiveText()`](./src/audit-log.mjs) 脱敏过滤：
   - 自动抹除 `sk-*` / `rk-*` / `pk-*` API Key、GitHub Token（`ghp_*` / `github_pat_*`）、AWS Key（`AKIA*`）、Google API Key（`AIza*`）、JWT、Bearer/Basic 凭据、PEM 私钥块、数据库连接密码串、`.env` 密钥赋值及电子邮箱地址。
5. **涉未成年违规（CSAM）原图零落盘（CSAM Zero-Image-Storage）**
   - 凡命中 `minor_csam` 拦截（[`isMinorCsamVerdict`](./src/audit-log.mjs)），**内存审完立即销毁原始图片字节，绝不写入 `audit_images` 表、绝不保留远程图片 URL、绝不上传至任何通知通道**，仅记录不可逆 `SHA-256` 哈希与分值。
6. **极短生命周期自动物理销毁（3 天日志 / 48 小时图片自动清理）**
   - 拦截与待复审日志默认仅保留 **`3` 天**（`LOG_RETENTION_DAYS=3`），非 CSAM 待复审内联图片默认仅保留 **`2` 天（48 小时）**（`IMAGE_RETENTION_DAYS=2`），仅覆盖常规误拦申诉核实窗口，到期自动执行 `DELETE` 物理清除。
7. **商业付费级审核通道（零训练数据留存）**
   - 前置审核调用 Google Cloud / Gemini 付费账单层级（Paid Tier），依据 Google 商业付费服务数据处理条款，审核输入**不用于训练基础模型，亦不进入人工标注池**；同时内置基于 `SHA-256` 摘要的短期放行缓存，避免多轮对话重复送审。

---

## ✨ 功能特性

- **双栈零依赖运行**：同一套源码既可部署至 Cloudflare Workers + D1，也可在任意 Linux VPS / GCE 上通过 Node.js 22+ 原生 `node:sqlite`（WAL 模式）零外部依赖运行。
- **多协议多模态覆盖**：支持 OpenAI `/v1/chat/completions`、`/v1/responses`、Anthropic `/v1/messages`、视频/生图 `/v1/videos`、`/v1/images/*` 及 `/v1/files` 上传检查。
- **宽松防误伤策略**：仅对未成年人保护（`STRICT_MINOR_THRESHOLD=0.50`）与真实恶意攻击严格拦截，常规创作、正常安全研究讨论与代码开发保持高阈值宽松放行（`BLOCK_THRESHOLD=0.92`，版权阈值 `0.98`）。
- **中转来源白名单与管理鉴权**：支持 `ALLOWED_RELAY_IPS` / `TRUST_PROXY` 锁定合法中转源 IP，管理端采用常量时间 `GUARD_ADMIN_TOKEN` 比对与严格 Origin 校验。

---

## 🚀 快速开始

### 1. 本地测试与运行（Node.js 22+）

```bash
npm test
cp .dev.vars.example .dev.vars
# 编辑 .dev.vars 填入 GEMINI_API_KEY 与 GUARD_ADMIN_TOKEN
SQLITE_DB_PATH=./audit.db PORT=8787 node src/local-server.mjs
```

### 2. Cloudflare Workers 部署

1. 创建 D1 数据库并将 `database_id` 填入本地配置（参考 [`wrangler.jsonc`](./wrangler.jsonc)）。
2. 通过 `wrangler secret put` 配置敏感密钥（切勿写入配置文件）：
   ```bash
   npx wrangler secret put GEMINI_API_KEY
   npx wrangler secret put GUARD_ADMIN_TOKEN
   ```
3. 部署 Worker：
   ```bash
   npx wrangler deploy
   ```

### 3. 在线核验隐私策略状态

部署完成后，任何人均可直接访问公开健康检查端点验证当前实例的隐私开关状态（不会暴露任何路由或密钥）：

```bash
curl -s https://your-guard-domain.example.com/_guard/health
```

返回示例：
```json
{
  "ok": true,
  "service": "ai-guard",
  "privacy": {
    "chatLogAllowed": false,
    "mediaLogAllowed": false,
    "riskWatchEscalation": true,
    "riskWatchTtlSec": 1800,
    "riskWatchMaxFollowups": 15,
    "secretRedaction": true,
    "csamZeroImageStorage": true,
    "logRetentionDays": 3,
    "imageRetentionDays": 2
  }
}
```

---

## 📄 License

[MIT License](./LICENSE)
