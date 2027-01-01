# Threat Model

> 版本 v0.1（2026-10-10）。本文是**工程口径**的威胁模型，与 [`SECURITY.md`](../SECURITY.md) 配套：`SECURITY.md` 讲漏洞上报与已知限制，本文讲**资产、对手与攻击面**。
> 本文件**不是**第三方审计结论，也不声称覆盖全部风险。

## 1. 资产（需要保护什么）

| 资产 | 位置 | 泄露后果 |
|---|---|---|
| 身份私钥 / 会话棘轮状态 | 应用数据目录（加密落盘），设备密钥由 DPAPI 保护 | 可解密历史与后续消息 |
| 混合预钥（hybrid pre-key） | 本地缓存 + 服务端发布的公钥 bundle | 私钥泄露 → 可代本端完成握手 |
| 访问令牌（`fk_token`） | 前端 `localStorage` | 可冒充本端调用 API（不含解密历史消息的能力）；G7 例外见 [`security/G7-fk-token-exception.md`](security/G7-fk-token-exception.md) |
| 消息明文 | 仅存在于两端内存与本地存储 | 直接暴露通信内容 |

## 2. 对手模型

| 对手 | 能力 | 主要防线 |
|---|---|---|
| 网络窃听者 | 被动读取全部流量 | E2EE（X25519+ML-KEM-768）；填充/混淆仅抬高分析成本 |
| 网络主动攻击者 | 篡改、重放、注入 | 密钥协商的认证性、棘轮重放保护、会话指纹 |
| **服务端（半可信）** | 可读写数据库中继的消息与公开 bundle | 消息内容端到端加密；**但**服务端可影响 bundle 的新鲜度与分发（见 §4） |
| 同机其它进程 / 用户 | 读取本地文件与内存 | 会话落盘加密 + DPAPI；前端 token 存于 localStorage（弱于原生凭据存储，见 G7 例外） |
| WebView 内的 XSS | 在渲染层执行脚本 | CSP + `freezePrototype` + `withGlobalTauri` 的 IPC 面；`script-src 'self'`，`unsafe-inline` 仅在 `style-src`；`blob:` 只出现在 `img-src`/`media-src`/`worker-src`；XSS 放大面评估见 [`TAURI-GLOBAL-XSS-BLAST-RADIUS.md`](TAURI-GLOBAL-XSS-BLAST-RADIUS.md)（#145） |

### G7 例外：`fk_token` 保留在 `localStorage`（#148）

按 #148 第二条路径书面接受风险，不迁移原生凭据存储；完整证据与复审条件见
[`security/G7-fk-token-exception.md`](security/G7-fk-token-exception.md)。

- 作用域：`fk_token` 仅用于 API/WebSocket 鉴权，不解密历史消息；历史消息解密依赖 Rust 侧密钥与 Double Ratchet 状态（`src-tauri/src/commands/mod.rs:30-46`，设备密钥由 DPAPI 包装，见 `SECURITY-BOUNDARY.md` §2-§4）。
- 补偿控制：生产与开发 CSP 均保持 `script-src 'self'`（`src-tauri/tauri.conf.json:31-32`，`scripts/check-csp-config.cjs` 在 CI 中校验）；`withGlobalTauri: true` 的攻击面已按 #145 评估并设命令面 gate（`docs/TAURI-GLOBAL-XSS-BLAST-RADIUS.md`、`scripts/check-global-tauri-surface.cjs`）；`freezePrototype: true`（`src-tauri/tauri.conf.json:34`）；登出清理 `src/logout-cleanup.js` 删除 `fk_token`/`fk_refresh_token` 及账号态缓存。
- Owner：`@Lennonhaha`；Review date：2027-04-02。
- 残余风险：同源脚本或可读同用户 WebView 存储的进程可窃取 token 并发起已认证 API/WebSocket 调用；渲染层被攻破时还可触达 IPC 命令面（#145）。本例外不声称 XSS-safe、已修复或已审计。

## 3. 攻击面与现状

| 面 | 现状 |
|---|---|
| WebView2 渲染层 | 最薄弱环节，漏洞不在本项目控制内 |
| IPC / Command Scope | 已收窄文件系统访问范围（`$APPDATA/**`，2026-12-06 复核已落地） |
| CSP | `script-src 'self'`（无内联脚本）；`unsafe-inline` 只在 `style-src`，`blob:` 只用于 `img-src`/`media-src`/`worker-src`；生产 `connect-src` 无 loopback WebSocket（#144） |
| 原型冻结 | `freezePrototype: true`（`src-tauri/tauri.conf.json:34`），阻断原型污染改写内建对象 |
| 开发工具 | 需确认**发布构建**中 devtools 已关闭 |
| 服务端 bundle 分发 | 已修「陈旧 bundle」：新 hybrid 预钥生成后立即上传（PR #24） |
| 协议协商 | 已修「协议分叉」：复用守卫增加协议校验 + 握手指纹（`TEST-PROTOCOL.md` §七） |

## 4. 明确不在范围内 / 已知限制

- **未做第三方密码学审计**：CI / KAT / TVLA 是内部证据，不等于外部审计结论（见 `SECURITY.md`）；
- **`pqc_kyber` 0.7.1 的 KyberSlash**：仅存在于 WASM 实验层，不在生产密钥交换路径（见 `SECURITY.md` → Known Dependency Vulnerabilities）；
- **JS 侧大整数运算非常量时间**：纯 JS 路径的常量时间性未经验证，敏感运算应走 Rust 侧；
- **流量分析**：填充与混淆是「抬高成本」而非「消除」；
- **端点被完全控制**（键盘记录、调试器附加）不在防护范围内。

## 5. 变更纪律

改动**密码学路径、密钥存储、IPC 面或 CSP** 的 PR，请在描述中说明对本文的影响；必要时同步更新。
