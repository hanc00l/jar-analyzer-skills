# jar-analyzer-skills

基于 jar-analyzer-engine 的 Claude Code Skill — 对 JAR/WAR 包自动化代码安全审计。**零 MCP、零 GUI 依赖**，内置引擎，CLI 一键完成全流程。

## 本项目

**`skills/jar-audit/`** 和 **`skills/jar-decompile/`** 是本项目的两个核心 Skill。

| 目录 | 说明 |
|------|------|
| **skills/jar-audit/** | **核心 Skill**：引擎驱动自动化审计（21 向量 + 调用图可达性） |
| **skills/jar-decompile/** | **辅助 Skill**：JAR 反编译 + 黑名单过滤 → 纯净业务源码 |
| jar-audit-agent/ | 参考：早期全自动 Agent 原型 |
| jar-analyzer-engine/ | 参考：引擎源码（ASM → SQLite） |
| jar-analyzer-claude/ | 参考：Claude Code 插件（/build-db + /do-analyze） |
| examples/ | 测试用 JAR 样本 |

## skills/jar-audit/ 结构

```
skills/jar-audit/
├── SKILL.md                # Skill 定义（状态机、禁止事项、铁律）
├── engine/                 # Python 审计引擎（16 个模块）
│   ├── session.py          #   Run 会话管理
│   ├── db.py               #   SQLite 封装
│   ├── vectors.py          #   向量 YAML 加载
│   ├── rulesource.py       #   规则快照与 sink 解析
│   ├── graph_cache.py      #   调用图构建与缓存
│   ├── reachability.py     #   可达性分析
│   ├── evidence.py         #   证据切片 + snippet 存储
│   ├── slicer.py           #   代码切片引擎
│   ├── verify.py           #   验证记录（VULN/SAFE/NEEDS_DEEPER）
│   ├── compiler.py         #   报告编译
│   ├── decompiler.py       #   engine.jar 反编译封装（文件缓存）
│   ├── jar_mcp.py          #   MCP 兼容层
│   └── ...                 #   contracts, ids, sql, errors
├── scripts/
│   ├── cli.py              #   CLI 入口 → jaudit.py
│   └── jaudit.py           #   主逻辑（~70KB）
├── vectors/                #   17 个漏洞向量 YAML
│   └── default_queue.yaml  #   默认队列（20 个向量）
├── schemas/                #   JSON Schema（6 个）
├── assets/                 #   报告模板、严重性分级
├── references/             #   数据库文档、战术库
└── bin/
    └── jar-analyzer-engine-1.2.0.jar  # 内置引擎（21MB）
```

## skills/jar-decompile/ 结构

```
skills/jar-decompile/
├── SKILL.md                  # Skill 定义
├── README.md                 # 使用说明
├── scripts/
│   └── decompile.py          # 核心脚本（~970 行）
├── assets/
│   ├── blacklist-jar-filename.txt  # JAR 文件名黑名单（166 条前缀）
│   └── blacklist-vector.txt        # 类路径黑名单（独立副本）
└── bin/
    ├── cfr-0.152.jar         # CFR 反编译器（JDK 6+，默认）
    └── fernflower.jar        # fernflower 反编译器（JDK 21+）
```

### jar-decompile 快速开始

```bash
cd skills/jar-decompile
# 默认 CFR 反编译
python scripts/decompile.py --jar /path/to/target.jar
# fernflower 备选（需 JDK 21+）
python scripts/decompile.py --jar target.jar --decompiler fernflower --java-home /usr/lib/jvm/java-21-openjdk-amd64
```

选项：`--output`（输出目录）、`--blacklist`（黑名单文件）、`--decompiler cfr|fernflower`、`--java-home`、`--keep-all`、`--sequential`

## 环境要求

| 依赖 | 版本 | 用途 |
|------|------|------|
| Java | 8+ | 运行内置 engine.jar |
| Python | 3+ | 运行审计 CLI（PyYAML + Jinja2） |

**无需 jar-analyzer GUI、无需 MCP 服务。**

| jar-decompile | Java 8+ | 运行 CFR（默认） |
| jar-decompile | JDK 21+ | fernflower 备选（可选） |

> **CFR 是 jar-decompile 的默认反编译器**：对比测试显示 CFR 产出比 fernflower 完整 10.5%，速度快 35%。fernflower 通过 `--decompiler fernflower` 显式启用。

## 快速开始

### 安装依赖

```bash
pip install -r skills/jar-audit/scripts/requirements.txt
```

### 一键审计

**claude code**

```
使用 jar-audit skill 对 `examples/vuln-springboot2-3.0.3.jar` 进行代码审计并生成完整的报告。
```

**手动测试**

```bash
cd skills/jar-audit
python scripts/cli.py auto-audit --jar /path/to/target.jar
```

自动完成：构建数据库 → 初始化 → 分析特征 → 构建调用图 → 对 20 个向量执行 freeze → reach → next。

### VERIFY LOOP

Phase 1 完成后，对每个向量的每个 batch 循环：

```bash
# 取证（自动反编译 + 切片 + 落盘证据）
python scripts/cli.py evidence --decompile --vector <v> \
  --candidate-id <CID> --batch-id <BID> --auto-fallback --run <ID>

# 提交判定
python scripts/cli.py submit --vector <v> \
  --candidate-id <CID> --batch-id <BID> \
  --status VULN|SAFE|NEEDS_DEEPER --reasoning "..." --run <ID>

# 取下一批
python scripts/cli.py next --vector <v> --limit 5 --run <ID>
```

### 生成报告

```bash
python scripts/cli.py report --run <ID>
# 严格模式（覆盖率未完成直接 fail）
python scripts/cli.py report --strict --run <ID>
```

## 审计流水线

```
auto-audit --jar <target>
    │
    ├─ build-db（调用内置 engine.jar → SQLite）
    ├─ init（创建 run 会话）
    ├─ profile（分析应用特征）
    ├─ graph（构建调用图）
    └─ 逐向量: freeze → reach → next
           │
           └─ VERIFY LOOP（重复直到候选处理完毕）
               evidence --decompile → submit → next

→ report
```

## 审计向量

21 个漏洞向量（`vectors/` 目录）：

| 模式 | 向量 |
|------|------|
| sink 可达性 | `rce` `sqli` `xss` `ssrf` `deser` `xxe` `ssti` `lfi` `jndi` `file` `reflect` `expr` `redirect` `traversal` `log` `view` `auth` `crypto` `info-leak` |
| absence 检测 | `noauth`（无认证端点） |
| config 扫描 | `config-audit`（不安全配置/硬编码凭据） |

默认队列（20 个）配置在 `vectors/default_queue.yaml`（不含 `traversal`）。

## 黑名单架构（双层过滤）

| 层级 | 文件 | 规则数 | 严格度 |
|------|------|--------|--------|
| **引擎级** | `assets/blacklist-engine.txt` | ~80 | 严格：build-db 阶段排除的类不入 SQLite；不含 JDK/Apache 全包/序列化库/ORM/Groovy 等 sink 宿主 |
| **向量级** | `assets/blacklist-vector.txt` | ~185 | 宽松：仅过滤候选调用者；sink 由向量 YAML 独立匹配 |

> ⚠️ **Groovy 仅向量级排除**：`groovy/` 不在引擎级（`GroovyShell.evaluate()` 是 RCE sink，必须在 DB 中保留）。

调优战术与 `replace_base_exclude` 用法详见 `references/TACTICS_LIBRARY.md` § 6。

## 测试命令

使用 jar-audit skill 对 `examples/vuln-springboot2-3.0.3.jar` 进行代码审计并生成完整的报告。

```bash
cd skills/jar-audit
python scripts/cli.py auto-audit --jar ../../examples/vuln-springboot2-3.0.3.jar
```

### jar-decompile 测试

```bash
cd skills/jar-decompile
python scripts/decompile.py --jar ../../examples/vuln-springboot2-3.0.3.jar --output ./test-output
```

## 核心铁律

1. **事实即四元组**：节点 = `(jar_id, class, method, desc)`，禁止只用名字 join
2. **证据必须**：提交判定必须附带 `snippet_ref`、`chain_trace` 或 `sql_proof`
3. **覆盖率强制**：`report --strict` 在覆盖率未完成时直接 fail
4. **禁止自写脚本**：只允许调用 `scripts/cli.py` 的子命令

## 参考与致谢

- [jar-analyzer-engine](https://github.com/jar-analyzer/jar-analyzer-engine) — Java 字节码分析引擎（ASM → SQLite），MIT 许可证，作者 [4ra1n](https://github.com/4ra1n)
- [jar-analyzer-claude](https://github.com/jar-analyzer/jar-analyzer-claude) — Claude Code 插件（/build-db + /do-analyze），作者 [4ra1n](https://github.com/4ra1n)
- [jar-audit-agent](https://github.com/jar-analyzer/jar-analyzer/tree/master/skills) — 全自动审计 Agent 原型，本项目在其基础上演进
