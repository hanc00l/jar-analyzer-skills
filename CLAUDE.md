# CLAUDE.md — jar-analyzer-skills

## 项目定位

基于 jar-analyzer-engine 实现的 **Claude Code Skill**，对 JAR/WAR 包进行自动化代码安全审计。**零 MCP、零 GUI 依赖**——内置 engine.jar，CLI 直接调用完成全流程。

## 仓库结构

```
jar-analyzer-skills/
├── skills/jar-audit/           # ★ 本项目：Claude Code 审计 Skill
│   ├── SKILL.md                #   Skill 定义（状态机、禁止事项、铁律）
│   ├── engine/                 #   Python 审计引擎（16 个模块）
│   ├── scripts/                #   CLI 入口（cli.py → jaudit.py）
│   ├── vectors/                #   17 个漏洞向量定义 + 默认队列
│   ├── schemas/                #   JSON Schema（session/batch/freeze/verify 等）
│   ├── assets/                 #   报告模板、严重性分级、覆盖率徽章
│   ├── references/             #   数据库文档、战术库
│   └── bin/                    #   内置 jar-analyzer-engine-1.2.0.jar
├── jar-audit-agent/            # 参考：早期全自动 Agent 原型（gitignore 排除）
├── jar-analyzer-engine/        # 参考：引擎源码（gitignore 排除）
├── jar-analyzer-claude/        # 参考：Claude Code 插件（gitignore 排除）
├── examples/                   # 测试用 JAR 样本
└── .venv/                      # Python 虚拟环境
```

## skills/jar-audit/ 目录详解

| 目录/文件 | 用途 |
|-----------|------|
| `SKILL.md` | Skill 元数据 + 完整操作规程（状态机、禁止事项、环境约束） |
| `engine/` | 审计引擎核心模块（16 个模块，详见下方） |
| `scripts/cli.py` | CLI 薄壳入口 → `scripts/jaudit.py` 主逻辑（~70KB） |
| `vectors/*.yaml` | 17 个漏洞向量定义（sinks、reduce 规则、reachability、batch 大小） |
| `vectors/default_queue.yaml` | 默认扫描队列（16 个向量，按优先级排序） |
| `schemas/` | JSON Schema（session, batch, freeze, candidate.jsonl, verify.jsonl, inventory） |
| `assets/` | 报告模板（Jinja2）、严重性分级（severity_rubric.yaml）、覆盖率徽章 |
| `references/DATABASE.md` | jar-analyzer-engine 输出的 SQLite 数据库表结构文档 |
| `references/DATABASE_SCHEMA.md` | 数据库 Schema 补充说明 |
| `references/TACTICS_LIBRARY.md` | 审计战术库（取证策略、操作门禁、常见卡点处理） |
| `bin/jar-analyzer-engine-1.2.0.jar` | 内置引擎（21MB），用于 build-db 和反编译 |

### engine/ 模块说明

| 模块 | 职责 |
|------|------|
| `session.py` | Run 会话管理（init、状态持久化） |
| `db.py` | SQLite 数据库连接与查询封装 |
| `vectors.py` | 向量 YAML 加载与解析 |
| `rulesource.py` | 规则快照（sink 解析、vulnerability.yaml / dfs-sink.json 加载） |
| `graph_cache.py` | 调用图构建与缓存 |
| `reachability.py` | 可达性分析（entry → candidate 最短链） |
| `evidence.py` | 证据切片 + snippet 存储 + hash 落盘 |
| `slicer.py` | 代码切片引擎（window → expand → method 三级） |
| `verify.py` | 验证记录读写（candidate 状态：VULN / SAFE / NEEDS_DEEPER） |
| `compiler.py` | 报告编译（artifacts → audit_report.md） |
| `decompiler.py` | 封装 engine.jar `-d` 反编译调用，带文件缓存 |
| `contracts.py` | 数据契约与类型定义 |
| `ids.py` | 节点 ID 生成（四元组 jar_id / class / method / desc） |
| `sql.py` | SQL 查询构建器 |
| `jar_mcp.py` | MCP 兼容层（保留用于可选取证） |
| `errors.py` | 自定义错误类型 |

## 运行要求

| 依赖 | 版本 | 用途 |
|------|------|------|
| Java | 8+ | 运行内置 engine.jar（build-db + 反编译） |
| Python | 3+ | 运行审计 CLI（PyYAML + Jinja2） |

**无需 jar-analyzer GUI、无需 MCP 服务。**

## 审计流水线

```
auto-audit --jar <target.jar>
```

一键完成 Phase 1（build-db → init → profile → graph → 对默认队列每个向量 freeze → reach → next），然后进入 VERIFY LOOP：

```
evidence --decompile → submit → next（重复直到候选处理完毕）→ report
```

### 逐步模式（备选）

```
init [--jar <target.jar>]  →  build-db  →  profile  →  graph
  → freeze --vector <v>  →  reach --vector <v>
  → next / evidence --decompile / submit（循环）
  → report
```

## 审计向量

17 个漏洞向量定义（`vectors/` 目录）：

`rce` `sqli` `xss` `ssrf` `deser` `xxe` `ssti` `lfi` `jndi` `file` `reflect` `expr` `redirect` `traversal` `log` `view` `auth`

默认执行队列（16 个）定义在 `vectors/default_queue.yaml`（不含 `traversal`）。

## 铁律

1. **Fact**：节点 = 四元组 `(jar_id, class, method, desc)`，禁止只用名字 join
2. **Evidence**：submit 必须带 `snippet_ref` 或 `chain_trace` 或 `sql_proof`
3. **Report**：报告只读 artifacts 编译；`--strict` 未完成 coverage 直接 fail
4. **禁止**：AI 重新写脚本/正则/curl；只能用已有的 `scripts/cli.py` 子命令
5. **禁止**：猜路径/扫描 /tmp；取证用 `evidence --decompile`（自动反编译+切片）

## 测试命令

使用 jar-audit skill 对 `examples/vuln-springboot2-3.0.3.jar` 进行代码审计并生成完整的报告：

```bash
cd skills/jar-audit
python scripts/cli.py auto-audit --jar ../../examples/vuln-springboot2-3.0.3.jar
```

## 重要

1. 项目的注释及文档使用**中文**
