# TACTICS_LIBRARY（审计动作库：只允许走“证据+覆盖率”）

## 0) 口径（避免糊弄）
- **Verified 口径**：只有 `VULN/SAFE` 计入 Verified；`NEEDS_DEEPER` 仍算 Remaining
- **Fail-Closed**：
  - submit：没有 `snippet_ref/chain_trace/sql_proof` → 拒绝写入
  - strict 报告：`Verified < Emitted` → 直接 fail（用于 CI/验收）

## 1) 标准闭环（每个向量）

- **Freeze**：圈地 + reduction + sink_resolution（禁止 LIKE；desc 为空先 desc resolution）
- **Reach（如果向量需要入口可达）**：entry→candidate 最短链与 entry_binding 回写 candidates
- **Next**：小批次（1~5），并优先拉 `NEEDS_DEEPER` 的 remaining
- **Evidence**：默认 window；若质量 WARN/BAD → `--auto-fallback` 让系统自动 expand→method
- **Submit**：
  - `SAFE`：证据可以是 snippet_ref 或 chain_trace 或 sql_proof
  - `VULN`（strict）：必须有 snippet_ref（且 slice_quality=GOOD）或绑定入口的 chain_trace
- **Report**：只读 artifacts 编译；会给 Remaining TopK 的下一批计划

## 2) Evidence 取证策略（Slicer 容错）

- **推荐**：`evidence --decompile --auto-fallback`
  - 自动反编译目标类（带缓存）
  - 先 window
  - WARN/BAD 自动 expand
  - 仍不佳自动 method
- **兼容**：`evidence --mcp-tool-result-file <path>`（仍有 MCP 时可用）
- **anchor**：默认用 sink method（例如 `exec/execute/openConnection`），用于把窗口落在“危险调用点”附近

## 3) 什么时候标 NEEDS_DEEPER

满足任一条件就用 NEEDS_DEEPER（不要硬判 VULN/SAFE）：
- 证据质量非 GOOD（WARN/BAD）且关键逻辑不在窗口内
- chain_trace 有 entry，但需要跨多段逻辑（过滤/拼接/编码）才能判断可控性
- 明显存在“安全分支/过滤器”，但未能确认是否可绕过

## 4) 0 候选处理（必须留痕）

当 Freeze/Reach 产出 0：
- Freeze 里必须有 `sql_proof` 或 `sink_resolution.misses`（证明“查过且确实未观察到”）
- 报告里仍会显示 coverage=0/0，并保留 rules 快照用于复现

## 5) 操作门禁（常见卡点，禁止走偏）

### 5.1 取证方式：`--decompile`（推荐）vs `--mcp-tool-result-file`（兼容）

**推荐方式**：`evidence --decompile`
- 自动从 candidate 获取 caller_class_name
- 调用 `jar-analyzer-engine -d` 反编译（结果缓存到 `runs/<id>/decompile/`）
- 无需 MCP 服务，无需手动保存文件
- 使用示例：
```bash
<python> scripts/cli.py evidence \
  --decompile \
  --vector <v> \
  --candidate-id <CID> \
  --batch-id <BID> \
  --auto-fallback \
  --run <ID>
```

**兼容方式**：`evidence --mcp-tool-result-file <path>`
- 当 MCP 调用返回过大（token 超限）时，Claude 会提示 “Output has been saved to …/tool-results/<file>.txt”
- 这个提示里的绝对路径就是 `--mcp-tool-result-file` 的值
- 禁止：自己把内容复制到 `/tmp` 再手写解析
- 禁止：扫描 `/tmp`、`/var/folders`、用 `find` 猜路径

### 5.2 anchor 怎么填（不知道变量名也能取证）
- 默认 anchor：用 sink 的方法名（例如 `exec/parseObject/openConnection/readObject/setViewName`）。
- 不确定时：不填 `--anchor` + 必开 `--auto-fallback`（window→expand→method）。
- 禁止：为了找 anchor 去 grep/写脚本扫大文件。

### 5.3 SAFE 的“间接数据流”reasoning 怎么写（reasoning 只有字符串）
按固定结构写（便于验收复盘）：
- `TAINT: source=<user_input|db|const|unknown> sink=<...> path=<direct|indirect>`
- `WHY_SAFE: <一句话说明为何不可控/不可达/被白名单约束>`
- `RISK_NOTE: <若依赖 DB 字段，写明“若攻击者可写 DB 字段则可能升级”>`
- `EVIDENCE: sha256:<...> entry:<METHOD PATH> auth_hints:<...>`

### 5.4 “手工发现但不在 candidates”怎么走（禁止手改 JSONL）
唯一允许路径：
- 扩展向量 sink（改 `vectors/*.yaml`）→ 重跑该向量 `freeze -> reach -> next` → 进入 candidates → 再 `evidence/submit`。
- 禁止：`cat >> verify_*.jsonl` / 捏 `candidate_id` / 绕过工具链。

### 5.5 NEEDS_DEEPER vs SAFE（硬边界）
- SAFE：证据足以给出明确不可利用原因（输入不可控/过滤可见/不可达有链路证明）。
- NEEDS_DEEPER：存在疑点但证据不足以判 SAFE/VULN（证据质量非 GOOD、跨多段逻辑未覆盖、攻击者是否可写入 DB 不清楚）。

### 5.6 sink 定义不全怎么办（如何扩展）
- 扩展入口只在 `vectors/*.yaml` 的 `discovery.sinks`：
  - 优先写 `{class, method, desc: null}`，让 Freeze 用 DB 做 desc resolution 展开重载。
- 扩展后必须重跑该向量（旧 run 的 candidates 不会自动更新）。

### 5.7 batch 取完了怎么判断“这个向量结束”
必须同时满足：
- `next --vector <v>` 返回空/无可取候选，并且
- `status --vectors <v>` 显示 `remaining = 0`（Verified=VULN/SAFE 覆盖全部 emitted）

### 5.8 工作目录门禁（防止 `can't open file .../scripts/cli.py`）
每次执行任何 `python3 scripts/cli.py ...` 前：
- `pwd` 必须以 `.../jar-audit` 结尾

### 5.9 报告里的 PoC（HTTP raw, SIMULATED）输出口径（少输出，但要直白）

- **定位**：SIMULATED 只是“如何利用/如何打点的提示”，不是证据；默认只给最小骨架，避免长 payload/大量字节。
- **通用规则**：
  - 能短则短（优先“无害探测/可识别回显”的短输入，符合实际http请求包）
  - 一旦会变长/二进制/需要多段链路，就用占位符：`<RCE_PAYLOAD>` / `<XXE_PAYLOAD>` / `<BINARY_OR_LARGE_PAYLOAD>` / `<SQLI_PAYLOAD>`
- **LFI/Traversal**：用“短路径穿越”指向本地敏感文件的占位表达：`<TRAVERSAL_TO_SENSITIVE_FILE>`
- **SSRF**：用“本机/内网探测地址”的占位表达：`<SSRF_PROBE_URL>`
- **上传**：固定小哑元即可：文件名 `a.txt`，内容 `1234xx`
- **RCE**：能用短“无害命令探测”表达就用，否则占位：`cmd=<RCE_PAYLOAD>`
- **XXE**：能用最小 XML/DOCTYPE 表达就用，否则占位：`xml=<XXE_PAYLOAD>`

## 6) 黑名单调优战术（双层过滤）

### 6.1 双层架构速查

| 层级 | 文件 | 阶段 | 严格度 | 失效后果 |
|------|------|------|--------|----------|
| **引擎级** | `assets/blacklist-engine.txt` | `build-db -b` | 严格：排除 sink 宿主会破坏向量 | 类不入库，所有相关 sink 全部失踪 |
| **向量级** | `assets/blacklist-vector.txt` | reduce 候选 | 宽松：仅过滤调用者，sink 独立匹配 | 候选多/少，不影响 sink 命中 |

**铁律**：
- 引擎级**绝不**写 `java/`、`javax/`、`jakarta/`、`org/apache/commons/collections/`、`com/alibaba/fastjson/`、`com/fasterxml/jackson/`、`org/yaml/snakeyaml/` 等含 sink 的包
- 向量级由 `engine/vectors.py` 自动加载，所有 17 个向量共享 base

### 6.2 何时用 `replace_base_exclude`（覆盖 base）

默认每个向量的 `exclude_class_prefixes` 是 **base ∪ extra**（additive）。
对以下场景需要 **完全替换** base（在向量 YAML 中设 `replace_base_exclude: true`）：

| 场景 | 推荐 base 替换集合 | 原因 |
|------|--------------------|------|
| **deser 审计 gadget 链** | 保留 `org/apache/commons/collections/`、`com/alibaba/fastjson/`、`com/fasterxml/jackson/`、`org/yaml/snakeyaml/`、`com/thoughtworks/xstream/`、`com/caucho/` | gadget chain 内部节点必须可见才能追踪 |
| **ssti 审计模板渲染链** | 保留 `org/freemarker/`、`org/apache/velocity/`、`org/thymeleaf/`、`com/github/jknack/` | 模板引擎内部 helper 可能是 sink 直接调用方 |
| **xxe 审计第三方解析器** | 保留 `org/dom4j/`、`org/apache/xerces/`、`org/apache/xalan/`、`com/ctc/wstx/`、`org/codehaus/woodstox/` | 第三方 XML 解析器有自己的 parser 实现 |
| **ssrf 追踪 HttpClient 链** | 保留 `org/apache/http/`、`com/squareup/`、`okhttp3/`、`okhttp/`、`io/netty/` | 应用可能直接使用这些客户端，调用链需穿透 |

### 6.3 `replace_base_exclude` 写法示例

```yaml
id: deser
name: Deserialization
discovery:
  # ... sinks ...
reduce:
  max_candidates: 200
  # 完全替换 base：保留 gadget 库可见，仅排除 JDK 与明显无关库
  replace_base_exclude: true
  exclude_class_prefixes:
    - "java/"
    - "javax/"
    - "jakarta/"
    - "sun/"
    - "com/sun/"
    - "org/springframework/"
    - "org/slf4j/"
    - "ch/qos/logback/"
    - "org/apache/logging/"
    - "org/junit/"
    - "org/mockito/"
    - "kotlin/"
    - "scala/"
    # 注意：不排除 fastjson/jackson/snakeyaml/xstream/caucho/commons-collections
  prefer_app_prefix: true
```

### 6.4 候选太多/太少时的诊断顺序

**症状 A：某向量候选 = 0，但应用确实有相关代码**
1. 检查 `runs/<id>/freeze_<vector>.json` 的 `sink_resolution.misses`（sink 定义未匹配到 DB）
2. 检查目标类是否被引擎级黑名单剔除（查 `jar-analyzer.db` 中 `SELECT COUNT(*) FROM jar_method WHERE class LIKE 'org.apache.commons.collections%'`）
3. 若是，用 `--no-engine-blacklist` 重跑 `auto-audit`

**症状 B：某向量候选爆炸（>500）**
1. 检查 `runs/<id>/freeze_<vector>.json` 的 candidates 是否大量来自第三方包
2. 在向量 YAML 的 `exclude_class_prefixes` 中追加（additive）相应包前缀
3. 重跑 `freeze --vector <v>` 验证

**症状 C：可达性 0，但候选很多**
- 与黑名单无关，查 `entry_*` 表是否有 Spring/Servlet 注解
- 用 `reach --vector <v> --entry-no-auth-hints` 放宽入口

### 6.5 黑名单维护流程

**新增通用排除项**（影响所有向量）：
1. 编辑 `assets/blacklist-vector.txt`，按类别加在新章节或现有章节
2. 运行 `python -c "from engine.vectors import load_base_blacklist; print(len(load_base_blacklist()))"` 确认解析无误
3. 无需重启，下一次 `load_vector` 自动加载

**新增"绝不可能是 sink"的库**（可加入引擎级）：
1. 评估该库是否含安全敏感方法（反序列化、反射、文件、网络、SQL、表达式求值）
2. 若纯日志/测试/字节码工具，加入 `assets/blacklist-engine.txt`
3. 用 `auto-audit --jar <sample.jar>` 跑冒烟，对比启用前后的 DB 体积和 candidates 数量

### 6.6 黑名单与 sink 的解耦关系

- **sink** 由 `vectors/<v>.yaml` 的 `discovery.sinks` 和 `references/dfs-sink.json` 定义
- **黑名单** 只影响调用者（caller）的过滤，不影响 sink 匹配
- 因此排除 `com/alibaba/fastjson/` 在向量级是**安全的**（`JSON.parseObject` 仍能被匹配为 sink），但**不安全**在引擎级（fastjson 类不入库 → sink 无法解析 desc/method）

