# AgentSoul × SurfCore 社区插件全家桶（v1.0.0）

> 面向 **SurfCore `v0.8.11-pre-release.1`（`pre-release` 分支）** 打造的一套**零第三方 npm 依赖、Node 22+ 原生 ESM、全量通过 SurfCore 真实宿主校验器验真**的插件与内核增强矩阵。
>
> 许可证：MIT（外接模块/独立包版权与许可独立于 SurfCore 本体非商用许可证，合规无冲突）。

## 产物矩阵（5 大插件 + 1 个开发者基建 CLI）

| # | 包名 | 工坊分类 | 核心契约 Schema | 解决的 SurfCore 痛点 |
|---|---|---|---|---|
| 1 | `agentsoul-echo-huanqi-kernel` | **内核包** | `surfcore.kernel/1`（装饰器包裹 `defaultFactory`） | 突破单 JSON ~3.5 万条记忆上限 → `node:sqlite` FTS5 + 异构图记忆链网；引入换气 `HuanqiDetector` + `DeclWindow` 治 reasoning 吞正文/复读空转；前置静态前缀 + `<runtime_tail>` 包尾省 Token |
| 2 | `agentsoul-dejavu` | **完整扩展包** | `surfcore.extension-entry/1` + `capabilities/2` | 跨会话既视感 3.0：Arm-and-Fire 首轮一次性连续性装填 + G7 量化冲突状态机认识卡提炼，零常驻上下文污染 |
| 3 | `agentsoul-charter-guard-ark` | **完整扩展包** | `surfcore.extension-entry/1` + `capabilities/2`（含一级 `butler-policy/1`） | 9 轮红蓝对抗零延迟红线安全网关 + JSON 嵌套解包脱敏 + 零凭据泄漏迁徙方舟（9 类密钥阻断）+ 三层 `CORE/WORK/CONTEXT` 显式预算裁剪与 SELF 体检 |
| 4 | `agentsoul-mo-ledger` | **完整扩展包** | `surfcore.extension-entry/1` + `capabilities/2`（含一级 `butler-policy/1`） | SQLite《墨》不可伪造账本：强门牌可溯源事实/搁置/得失 + 数据库触发器级 `promise` 双闸门（严防越权伪造承诺） |
| 5 | `agentsoul-fishpond-guard` | **完整扩展包 + 随包反射弧** | `surfcore.extension-entry/1` + `capabilities/2` + `surfcore.reflex-bundle/1` | 多 AI 鱼塘头衔防互刷双冷却锁 + 7 重群聊拟人防刷屏策略 + Outbox `unconfirmed` 终态防超时重发风暴 |
| 6 | `surfcore-pack-dev` | **社区开发者工具（其他 / 开源基建）** | 零依赖 Node 22 CLI | 一键生成符合 `kernel/store/zip.js` 零空洞/无符号链接/无保留名硬要求的标准 ZIP，离线校验 `PACK_RULES`、`pack.json`、`capabilities/2`、`assembly/1` |

## 目录结构

```text
surfcore-agentsoul-packs/
├── README.md
├── LICENSE
├── package.json
├── cli/
│   └── surfcore-pack-dev.mjs       # 零依赖打包器 + 合规校验器（严格对齐 SurfCore zip.js 与 PACK_RULES）
├── packages/
│   ├── echo-huanqi-kernel/         # 内核包源码（导出 createKernel(options, { defaultFactory })）
│   ├── dejavu/                     # 完整扩展包 1（6+ 文件零依赖目录）
│   ├── charter-guard-ark/          # 完整扩展包 2（6+ 文件零依赖目录）
│   ├── mo-ledger/                  # 完整扩展包 3（6+ 文件零依赖目录）
│   └── fishpond-guard/             # 完整扩展包 4 + reflex.json（6+ 文件零依赖目录）
├── dist/                           # 构建产物（*.zip + *.surfcore-kernel.json + SHA256SUMS.txt）
└── test/
    └── real-surfcore-host.test.mjs # 直接加载 SurfCore v0.8.11 真实源码校验器跑端到端冒烟验收
```

## 快速构建与验证

```bash
# 重新构建全部 5 个制品并生成 dist/SHA256SUMS.txt
node cli/surfcore-pack-dev.mjs build-all

# 离线校验全部包结构、能力清单与反射弧哈希
node cli/surfcore-pack-dev.mjs validate-all

# 配合本地 SurfCore pre-release 仓库运行真实宿主 E2E 与安全回归测试
SURFCORE_REPO=/path/to/surfcore node --test test/real-surfcore-host.test.mjs
```
