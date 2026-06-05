# jar-decompile

JAR/WAR 反编译 + 黑名单过滤，输出纯净业务代码供代码审计。

## 快速开始

```bash
cd skills/jar-decompile
python scripts/decompile.py --jar /path/to/target.jar
```

反编译完成后：
```
运行 /code-audit ./decompile-output 开始审计。
```

## 选项

| 选项 | 默认值 | 说明 |
|------|--------|------|
| `--jar` | （必填） | 目标 JAR/WAR 文件 |
| `--output` | `./decompile-output` | 输出目录 |
| `--blacklist` | `../jar-audit/assets/blacklist-vector.txt` | 黑名单文件 |
| `--decompiler` | `cfr` | 反编译器：cfr（默认）/fernflower |
| `--java-home` | 自动检测 | JAVA_HOME 路径 |
| `--keep-all` | false | 保留全部源码，跳过黑名单过滤 |
| `--sequential` | false | 串行反编译嵌套 JAR（调试时使用） |

## 反编译器

| 反编译器 | JAR | JDK 要求 | 说明 |
|----------|-----|----------|------|
| CFR | `bin/cfr-0.152.jar` | JDK 6+ | **默认**，产出最完整、速度最快 |
| fernflower | `bin/fernflower.jar` | JDK 21+ | JetBrains 出品，部分场景反编译质量更高 |
 |

## 黑名单

默认使用 jar-audit 的向量级黑名单（~360 条规则），过滤：
- Spring 生态（org/springframework/）
- Apache 全家桶（org/apache/）
- Google 库（com/google/）
- JSON/序列化库、ORM、云 SDK、消息队列等

自定义黑名单：
```bash
python scripts/decompile.py --jar target.jar --blacklist my-blacklist.txt
```

黑名单格式（包前缀匹配）：
```
org/springframework/
com/google/
```

## 输出

```
decompile-output/
├── com/example/...          # 业务代码
├── application.yml          # 配置文件
├── decompile-stats.json     # 统计
```

## 依赖

- Python 3+
- Java 8+（CFR 默认）
- JDK 21+（fernflower 可选，`--decompiler fernflower`）
