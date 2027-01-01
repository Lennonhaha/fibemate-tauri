# 安全模型（Security Model）

> 版本 v0.1 · 2026-12-06 · 对应 Tauri 3.3.21
> 本文是安全文档的**单入口总纲**：给出对外口径、审计状态、防线现状与缺口清单。
> 细节不在此重复，边界看 [`SECURITY-BOUNDARY.md`](../SECURITY-BOUNDARY.md)，对手与攻击面看 [`THREAT_MODEL.md`](THREAT_MODEL.md)，漏洞上报与已知依赖问题看 [`SECURITY.md`](../SECURITY.md)。
> **本文不是审计报告。** 它记录我们自己知道什么、不知道什么。

## 0 对外一句话

主进程只保管密钥，密钥字节不进入 IPC 载荷；渲染层不可信但看得见。尚未经过第三方密码学审计与渗透测试，下文第 5 节逐条列出缺口。

## 1 审计状态（硬声明）

| 结论 | 依据 |
|---|---|
| **未做第三方密码学审计** | 仓库内无审计报告；`SECURITY.md` 与 `THREAT_MODEL.md` §4 均已声明 |
| **未做渗透测试 / 红队评估** | 同上，无交付物 |
| 未做侧信道实测（TVLA / 功耗 / 时序） | tauri 仓无 TVLA 产物；TVLA 台架在 `pqc-hw-bench`，覆盖对象是 FPGA 实现，不是本客户端 |
| 内部证据有三类 | KAT 回归、协议降级不变式测试、2 个 fuzz target（详见 §6） |

内部证据不升级为审计结论。**对外统一口径：本项目为 unaudited；未经过第三方安全审计或渗透测试，不声称 audited 或 certified。** 任何对外材料引用本仓的安全结论时，必须同时带「未审计 / unaudited」。

## 2 资产与信任边界

三个区，摘自 `SECURITY-BOUNDARY.md` §1：

| 区 | 持有什么 | 信任假设 |
|---|---|---|
| 渲染层 WebView2（`src/`） | UI、JS 状态、JS 层自建的密钥 | **不可信**，不得托管密钥 |
| Rust 核心（`src-tauri/src`） | 设备密钥、加密后的密钥文件、运算期间的明文私钥、棘轮状态、待用共享密钥 | 可信，上限是「用户机器上的一个普通进程」 |
| 磁盘（`$APPDATA/com.fibemate.app`） | `device.key`、`keys/*.enc`、`sessions.json`、`key_meta.json` | 静态保密，同 OS 用户可读 |

边界落在 **IPC 载荷**上，不是进程边界。两侧同用户运行，渲染层可调用全部已注册命令。这条边界买到的是「原始密钥字节不出现在 IPC 里」，不是「渲染层被攻破后仍然安全」。

## 3 防线现状

每条都给出可复算的锚点。「实证」列区分：`实测` = 本次在仓库上跑过命令；`既有` = 取自既有文档未复核；`未验证` = 无证据。

| 防线 | 实现 | 锚点 | 实证 |
|---|---|---|---|
| 密钥隔离 | Rust 保管，JS 只拿 `ss_id` / 公钥 / 指纹 | `SECURITY-BOUNDARY.md` §2 分组表 | 既有 |
| 密钥落盘加密 | `keys/{key_id}.enc` | `src-tauri/src/key_store.rs` | 既有 |
| 密钥擦除 | `zeroize`，27 处引用，7 个文件 | `grep -rn zeroize src-tauri/src \| wc -l` → 27 | 实测 |
| 文件系统权限 | 收窄到 `$APPDATA/**`（read/write/exists/mkdir） | `src-tauri/capabilities/default.json:11-26` | 实测 |
| 脚本执行 | `script-src 'self'`，已无 `unsafe-inline` | `src-tauri/tauri.conf.json` CSP | 实测 |
| 框架限制 | `frame-ancestors 'none'`、`object-src 'none'`、`base-uri 'self'` | 同上 | 实测 |
| 协议降级 | 信封只认 v3；混合能力 sticky；未知版本字节 fail closed | `scripts/test-downgrade-invariants.cjs`，CI 内跑 | 既有 |
| 报文解析 | 2 个 libfuzzer target | `fuzz/fuzz_targets/{envelope_parse,hybrid_init_parse}.rs` | 实测 |
| 原型冻结 | `freezePrototype: true`，阻断原型污染改写内建对象 | `src-tauri/tauri.conf.json:33` | 实测 |
| IPC 面 | 48 个 `#[tauri::command]`，前端引用 44 | `grep -rn "#\[tauri::command\]" src-tauri/src \| grep -v _tests \| wc -l` → 48 | 实测 |

## 4 不承担的风险（免责边界）

写清楚不做什么，比写做什么更能说明设计者知道边界在哪。

| 不防的 | 为什么 | 后果 |
|---|---|---|
| 终端木马、调试器附加、内存转储 | 端点已被完全控制时，加密软件在同一个信任域内无解 | 明文与私钥可被读出 |
| 操作系统级键盘记录 | 同上 | 口令与明文可被截获 |
| 管理员权限的本地进程读 `$APPDATA` | 静态加密的密钥保护的是文件意外泄露与他人账户，不是同机提权 | 结合设备密钥可解密 |
| 远端对端降级自身实现 | 只能约束本端拒绝降级，不能强制对端 | 对端旧版本仍可能以经典 X25519 完成握手 |
| 流量分析 | 填充与混淆抬高成本，不消除模式 | 通信时长与体量可被统计 |
| 服务端分发陈旧 bundle | 已修新鲜度（PR #24），但服务端仍是半可信 | 首次信任建立依赖服务端诚实 |
| 第三方库自身正确性 | `libcrux-*` 的密码学正确性归上游 | 本仓不继承其正确性主张 |

## 5 缺口登记

按优先级排。每条给出「现状 / 缺什么 / 怎么算关掉」。

| 编号 | P | 缺口 | 现状与证据 | 关闭条件 |
|---|---|---|---|---|
| G1 | — | 已关闭：发布产物的 devtools 已在构建流程中断言 | `src-tauri/tauri.conf.json:22` 为 `"devtools": false`；`scripts/check-devtools-off.cjs` 含正/负自测；`.github/workflows/ci.yml:138-139` 运行该检查；修复随 commit `80973c5` / `v3.3.21` 发布 | 已满足 |
| G2 | P0 | 无第三方审计与渗透测试 | §1 | 交付一份审计报告，或对外永久标注「未审计」并写入销售话术 |
| G3 | — | 已关闭（#144）：生产 CSP 不再允许 loopback WebSocket，仅保留 `http://ipc.localhost`；dev 用独立 `devCsp` 保留本地后端回环 | `tauri.conf.json` 的 `csp`/`devCsp`；`scripts/check-csp-config.cjs` 17 个变异自测；`.github/workflows/ci.yml` | 已满足 |
| G4 | — | 已关闭（#145，评估路径）：`withGlobalTauri` 仍为 true，逐条评估 + 命令面 gate；按需导入迁移另立 | `docs/TAURI-GLOBAL-XSS-BLAST-RADIUS.md`；`scripts/check-global-tauri-surface.cjs`；`.github/workflows/ci.yml` | 已满足（风险接受，不等于 XSS-safe） |
| G5 | P1 | fuzz 只覆盖 2 个解析入口 | `fuzz/fuzz_targets/` 仅 `envelope_parse`、`hybrid_init_parse` | 补 ratchet 状态机、`sm2_import` 输入、密钥加载失败路径 |
| G6 | P1 | 密钥擦除只有代码存在，无内存转储验证 | `zeroize` 27 处 | 一次转储实测：运算后扫描进程内存，确认无密钥残留 |
| G7 | — | 已关闭（#148，例外路径）：`fk_token` 仍存于渲染层 `localStorage`，不迁移原生凭据存储；仅用于 API/WebSocket 鉴权，不解密历史消息 | [`docs/security/G7-fk-token-exception.md`](security/G7-fk-token-exception.md)（owner `@Lennonhaha`，review date 2027-04-02）；补偿控制：`script-src 'self'`、`withGlobalTauri` 攻击面评估（#145）、`freezePrototype: true`、登出清理 `src/logout-cleanup.js` | 已满足（风险接受，不等于已修复或 XSS-safe） |
| G8 | P2 | 剪贴板读取权限对密钥粘贴面的影响未评估 | `capabilities/default.json:28` | 出评估结论，或收窄为仅写 |
| G9 | P1 | 关闭了框架对 `style-src` 的 CSP 改写，样式必须依赖 `unsafe-inline` | `tauri.conf.json:32` `dangerousDisableAssetCspModification: ["style-src"]` | 说明为何必须关闭；把内联样式降到可控集合，恢复框架改写 |
| G10 | P2 | 分发包只有 Windows（`bundle.targets = "nsis"`），无 Linux 产物 | `tauri.conf.json:39` | 若要出跨平台基线，先建立 Linux 打包链与签名 |

## 6 证据分级与验证入口

```bash
# IPC 面
grep -rn "#\[tauri::command\]" src-tauri/src | grep -v _tests | wc -l        # 48
grep -rhoE "invoke(\(\))?\('[a-z0-9_]+'" src | sort -u | wc -l               # 44

# 密钥擦除
grep -rn "zeroize\|Zeroizing" src-tauri/src --include=*.rs | wc -l           # 27

# 权限与 CSP
grep -n '"devtools"\|withGlobalTauri' src-tauri/tauri.conf.json
grep -n "fs:allow-read\|clipboard-manager:allow-read-text" src-tauri/capabilities/default.json

# 协议降级不变式
node scripts/test-downgrade-invariants.cjs

# 报文 fuzz（需 nightly）
cd fuzz && cargo +nightly fuzz run envelope_parse
```

## 7 文档漂移登记

本次实测发现的三处不一致，按「改代码的人同一 PR 更新文档」的既有纪律登记：

| 位置 | 文档写的 | 实测 | 处理 |
|---|---|---|---|
| `SECURITY-BOUNDARY.md` §2 | 45 个命令 / 前端引用 42 | 48 / 44 | 该文 §8 已写明数字变化即过期，需同步 |
| `THREAT_MODEL.md` §3 第 23、31 行 | CSP 仍含 `unsafe-inline`（因有内联脚本） | `script-src 'self'`，`unsafe-inline` 只在 `style-src` | 措辞需区分 script 与 style |
| `THREAT_MODEL.md` §3 | 「待办：进一步收敛到 `$APPDATA`」 | 已 scope 到 `$APPDATA/**` | 待办项应关闭 |

## 8 变更纪律

改动密码学路径、密钥存储、IPC 面、CSP 或本文件的防线表，需在同一 PR 内更新：

1. 本文件 §3 的实证列与 §5 的缺口状态；
2. `SECURITY-BOUNDARY.md` 的命令计数与密钥流程表；
3. `THREAT_MODEL.md` 的攻击面现状。

三者不一致时，以代码实测为准，文档视为缺陷。
