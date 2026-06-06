#!/bin/bash
# mirrorStrike 代码审计预扫描脚本 v2.1
#
# 合并 jar-analyzer (https://github.com/jar-analyzer/jar-analyzer) 的
# 入口识别、Sink 检测、敏感信息扫描规则到 mirrorStrike 工作流
#
# 数据来源:
#   jar-analyzer dfs-sink.json       → DFS 危险 Sink 方法定义
#   jar-analyzer vulnerability.yaml  → 漏洞搜索条件
#   jar-analyzer SpringClassVisitor  → Spring 入口识别
#   jar-analyzer JavaWebClassVisitor → Servlet/Filter/Listener 识别
#   jar-analyzer LeakAction+Rule     → 敏感信息正则规则
#   jar-analyzer SCAParser           → 已知漏洞组件检测
#
# 用法: pre-scan.sh /path/to/project [--output-dir /tmp/audit-output]
# 产出:
#   p0-critical.txt  - P0 Critical (RCE, JNDI, 反序列化, SSTI, 表达式注入)
#   p1-high.txt      - P1 High (SQL注入, SSRF, 文件操作, XXE, LDAP, 开放重定向, 路径遍历, 视图注入)
#   p2-medium.txt    - P2 Medium (认证授权, 弱加密, 敏感配置, 硬编码凭据, XSS, CORS, CSRF, 日志注入)
#   sources.txt      - 入口点识别 (Spring Controller, Servlet, Filter, Listener, WebSocket, Feign, gRPC, Dubbo)
#   sca.txt          - 已知漏洞组件 (pom.xml/build.gradle 版本检测, 关键类引用)
#   leak.txt         - 敏感信息泄漏 (API Key, JWT, 密码, JDBC, 私钥, 云服务商Key)

set -euo pipefail

PROJECT="${1:-.}"
shift 2>/dev/null || true

OUTPUT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output-dir) OUTPUT="$2"; shift 2 ;;
        *) shift ;;
    esac
done
OUTPUT="${OUTPUT:-$PROJECT/audit-output}"

mkdir -p "$OUTPUT"

echo "=== mirrorStrike 预扫描 v2.0 ==="
echo "项目: $PROJECT"
echo "输出: $OUTPUT"
echo ""


# ── P0: Critical ──────────────────────────────────────────────
# 反序列化、SSTI、表达式注入、JNDI、命令执行、动态类加载
echo "[P0] 扫描 Critical 级别..."

{
    echo "# P0 Critical Hits"
    echo ""

    # 反序列化入口
    echo "## 反序列化 - Java 原生"
    # jar-analyzer dfs-sink: ObjectInputStream.readObject / readUnshared
    grep -rn --include="*.java" -E '(ObjectInputStream|readObject|readResolve|readUnshared)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 反序列化 - Fastjson"
    # jar-analyzer vulnerability.yaml: JSON.parse/parseObject/parseArray + FastJsonHttpMessageConverter
    grep -rn --include="*.java" -E '(JSON\.parseObject|JSON\.parse\b|JSON\.parseArray|JSONObject\.parse|JSONObject\.parseObject|JSONArray\.parse|FastJsonHttpMessageConverter)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 反序列化 - YAML / XML"
    # jar-analyzer dfs-sink: Yaml.load/loadAs / XMLDecoder.readObject
    grep -rn --include="*.java" -E '(new Yaml\(|Yaml\(\)\.load|Yaml\.loadAs|SnakeYAML|\.loads\(\))' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(XMLDecoder|XmlDecoder)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 反序列化 - XStream"
    # jar-analyzer dfs-sink: XStream.fromXML
    grep -rn --include="*.java" -E '(XStream|fromXML)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 反序列化 - Hessian / Kryo / Jackson"
    # jar-analyzer dfs-sink: HessianInput.readObject / Hessian2Input.readObject /
    #   AbstractHessianInput.readObject / Kryo Input.readObject / ObjectMapper.readValue
    grep -rn --include="*.java" -E '(HessianInput|Hessian2Input|AbstractHessianInput|readClassAndObject|readObjectOrNull)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(new Kryo\(|kryo.*readObject|readClassAndObject)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(readValue|readValues|ObjectMapper\.read)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 反序列化 - Jackson Polymorphic"
    grep -rn --include="*.java" -E '(@JsonTypeInfo|@JsonSubTypes|enableDefaultTyping)' "$PROJECT" 2>/dev/null || true

    # SSTI / 模板注入
    echo ""
    echo "## SSTI / 模板注入 - Velocity"
    grep -rn --include="*.java" -E '(Velocity\.evaluate|VelocityContext|VelocityEngine)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## SSTI / 模板注入 - FreeMarker"
    # jar-analyzer vulnerability.yaml: Template.process
    grep -rn --include="*.java" -E '(FreeMarker|Configuration.*getTemplate|processTemplate|Template\.process)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## SSTI / 模板注入 - Thymeleaf"
    grep -rn --include="*.java" -E '(Thymeleaf|SpringResourceTemplateResolver|processTemplate)' "$PROJECT" 2>/dev/null || true

    # 表达式注入
    echo ""
    echo "## 表达式注入 - SpEL"
    # jar-analyzer vulnerability.yaml: Expression/ExpressionParser / SpelExpressionParser.parseExpression
    grep -rn --include="*.java" -E '(ExpressionParser|SpelExpression|parseExpression)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 表达式注入 - OGNL"
    # jar-analyzer vulnerability.yaml: Ognl.getValue
    grep -rn --include="*.java" -E '(Ognl\.parseExpression|Ognl\.getValue|OgnlContext)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 表达式注入 - MVEL / JEXL / Aviator / QLExpress"
    # jar-analyzer vulnerability.yaml: MVEL.eval / JexlExpression.evaluate /
    #   AviatorEvaluatorInstance.execute / QLExpress ExpressRunner.execute
    grep -rn --include="*.java" -E '(MVEL\.eval|MVEL\.executeExpression|MVEL\.compileExpression)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(JexlExpression|JexlEngine|JexlContext)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(AviatorEvaluator|AviatorEvaluatorInstance)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(ExpressRunner|QLExpress)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 表达式注入 - Rhino"
    # jar-analyzer vulnerability.yaml: Context.evaluateString
    grep -rn --include="*.java" -E '(org\.mozilla\.javascript|Rhino.*Context|evaluateString)' "$PROJECT" 2>/dev/null || true

    # JDBC URL 注入
    echo ""
    echo "## JDBC URL 注入"
    grep -rn --include="*.java" -E '(getJdbcUrl|getJdbc\b|jdbcUrl|jdbc_url|DriverManager\.getConnection)' "$PROJECT" 2>/dev/null || true

    # JNDI 注入
    echo ""
    echo "## JNDI 注入"
    # jar-analyzer dfs-sink: InitialContext.lookup / Context.lookup / DirContext.search / LdapContext.search
    grep -rn --include="*.java" -E '(InitialContext|ldap://|rmi://|dns://|iiop://)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(JndiTemplate|JndiLookup|\.lookup\()' "$PROJECT" 2>/dev/null || true

    # 命令执行
    echo ""
    echo "## 命令执行 - Runtime / ProcessBuilder"
    # jar-analyzer dfs-sink: Runtime.exec / ProcessBuilder.start
    grep -rn --include="*.java" -E '(Runtime\.exec|Runtime\.getRuntime\(\)\.exec)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E 'ProcessBuilder' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '\.start\(\)' "$PROJECT" 2>/dev/null | grep -iE '(process|builder)' || true

    echo ""
    echo "## 命令执行 - ScriptEngine"
    # jar-analyzer dfs-sink: ScriptEngine.eval
    grep -rn --include="*.java" -E '(ScriptEngine|Nashorn|ScriptEngineManager|\.eval\()' "$PROJECT" 2>/dev/null || true

    # 动态类加载
    echo ""
    echo "## 动态类加载"
    # jar-analyzer vulnerability.yaml: BCEL ClassLoader.loadClass / defineClass
    grep -rn --include="*.java" -E '(com\.sun\.org\.apache\.bcel|BCEL.*ClassLoader|defineClass\(|Unsafe.*defineClass|\$\$BCEL\$)' "$PROJECT" 2>/dev/null || true

} | sort -t: -k1,1 -k2,2n -u > "$OUTPUT/p0-critical.txt"

p0_count=$(grep -cE '^[^#].*:[0-9]+:' "$OUTPUT/p0-critical.txt" 2>/dev/null || true)
echo "  → $p0_count 行命中"


# ── P1: High ──────────────────────────────────────────────────
# SQL注入、SSRF、文件操作、XXE、LDAP、开放重定向
echo "[P1] 扫描 High 级别..."

{
    echo "# P1 High Hits"
    echo ""

    # SQL 注入
    echo "## SQL 注入 - Statement"
    # jar-analyzer dfs-sink: Statement.execute/executeQuery/executeUpdate
    grep -rn --include="*.java" -E '(Statement\.execute|Statement\.executeQuery|Statement\.executeUpdate|createStatement\(\))' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## SQL 注入 - 拼接模式"
    grep -rn --include="*.java" -E '(PreparedStatement.*\+|\+.*PreparedStatement|String\.format.*sql|StringBuilder.*sql)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(\$\{[^}]*\})' "$PROJECT" 2>/dev/null | grep -iE '(mybatis|sql|select|insert|update|delete|mapper)' || true

    echo ""
    echo "## SQL 注入 - JPQL/HQL/MyBatis"
    grep -rn --include="*.java" -E '(JPQL|HQL|createQuery|createNativeQuery)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## SQL 注入 - JDBC 连接"
    # jar-analyzer dfs-sink: Connection.prepareStatement / prepareCall
    grep -rn --include="*.java" -E '(prepareStatement\(|prepareCall\()' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## SQL 注入 - MyBatis Plus"
    grep -rn --include="*.java" -E '(QueryWrapper|LambdaQueryWrapper|Wrapper\.)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.xml" -E '(\$\{[^}]*\})' "$PROJECT" 2>/dev/null | grep -iE '(select|insert|update|delete|where)' || true

    # SSRF
    echo ""
    echo "## SSRF - HTTP Client"
    # jar-analyzer dfs-sink: URL.openConnection / HttpURLConnection.connect
    grep -rn --include="*.java" -E '(RestTemplate|WebClient|HttpClient|CloseableHttpClient|HttpURLConnection)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(openConnection|openStream|URL\(|URI\.create|URLConnection)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## SSRF - 其他 HTTP 库"
    grep -rn --include="*.java" -E '(OkHttpClient|new HttpGet|new HttpPost|AsyncHttpClient)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(HttpUrl\.parse|new Request\.Builder|WebClient\.create|WebClient\.builder)' "$PROJECT" 2>/dev/null || true

    # 文件操作
    echo ""
    echo "## 文件操作 - 读写"
    grep -rn --include="*.java" -E '(new FileInputStream|new FileOutputStream|new FileReader|new FileWriter)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(Files\.read|Files\.write|Files\.copy|Files\.move|Files\.newInputStream)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 文件操作 - 上传"
    grep -rn --include="*.java" -E '(MultipartFile\.transferTo|getOriginalFilename|FileItem|DiskFileItem)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 文件操作 - ZipSlip"
    # jar-analyzer vulnerability.yaml: ZipInputStream / ZipFile / Commons Compress / zip4j
    grep -rn --include="*.java" -E '(ZipInputStream|ZipFile.*getInputStream|TarArchiveInputStream|ZipArchiveInputStream)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(\.extractAll\(|\.extractFile\(|ZipFile\()' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 文件操作 - 删除"
    # jar-analyzer dfs-sink: File.delete
    grep -rn --include="*.java" -E '(File\.delete\(|Files\.delete\(|deleteIfExists)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 文件操作 - 遍历"
    grep -rn --include="*.java" -E '(Files\.walk|Files\.list|File\.listFiles|File\.list)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 文件操作 - 下载"
    grep -rn --include="*.java" -E '(download|attachment|Content-Disposition)' "$PROJECT" 2>/dev/null || true

    # XXE
    echo ""
    echo "## XXE - 标准库"
    # jar-analyzer vulnerability.yaml: DocumentBuilderFactory / SAXParser / XMLInputFactory 等
    grep -rn --include="*.java" -E '(DocumentBuilder|DocumentBuilderFactory|SAXParser|SAXParserFactory|XMLReader|SAXReader)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(XMLInputFactory|XMLStreamReader|Unmarshaller|JAXBContext|TransformerFactory|SchemaFactory)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## XXE - 第三方库"
    # jar-analyzer vulnerability.yaml: dom4j / JDOM / Digester / OFBiz
    grep -rn --include="*.java" -E '(org\.dom4j\.io\.SAXReader|org\.jdom\.input\.SAXBuilder|org\.jdom2\.input\.SAXBuilder)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(org\.apache\.commons\.digester|UtilXml\.readXmlDocument|XMLReaderFactory\.createXMLReader)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## XXE - XPath"
    grep -rn --include="*.java" -E '(XPathExpression|XPathFactory|XPath\.)' "$PROJECT" 2>/dev/null || true

    # LDAP 注入
    echo ""
    echo "## LDAP 注入"
    grep -rn --include="*.java" -E '(LdapTemplate|LdapQuery|DirContext|InitialDirContext|search\(\))' "$PROJECT" 2>/dev/null || true

    # 开放重定向
    echo ""
    echo "## 开放重定向"
    grep -rn --include="*.java" -E '(sendRedirect|redirect:|ModelAndView.*redirect|RedirectView)' "$PROJECT" 2>/dev/null || true

    # 反射调用
    echo ""
    echo "## 反射调用"
    grep -rn --include="*.java" -E '(Class\.forName|getDeclaredMethod|getDeclaredField|setAccessible\(true\))' "$PROJECT" 2>/dev/null || true

    # 路径遍历
    echo ""
    echo "## 路径遍历"
    grep -rn --include="*.java" -E '(\.\.\/|\.\.\\\\|%2e%2e%2f|%2e%2e/|\.\.%2f|%2e%2e%5c)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(Paths\.get.*\.\.|File.*\.\.|normalize.*\.\.)' "$PROJECT" 2>/dev/null || true

    # 视图注入
    echo ""
    echo "## 视图注入"
    grep -rn --include="*.java" -E '(ModelAndView|ViewResolver|InternalResourceViewResolver)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(forward:|redirect:|setViewName)' "$PROJECT" 2>/dev/null || true

} | sort -t: -k1,1 -k2,2n -u > "$OUTPUT/p1-high.txt"

p1_count=$(grep -cE '^[^#].*:[0-9]+:' "$OUTPUT/p1-high.txt" 2>/dev/null || true)
echo "  → $p1_count 行命中"


# ── P2: Medium ────────────────────────────────────────────────
# 认证授权、加密、配置
echo "[P2] 扫描 Medium 级别..."

{
    echo "# P2 Medium Hits"
    echo ""

    # 认证授权
    echo "## 认证授权 - 注解"
    grep -rn --include="*.java" -E '(@PreAuthorize|@Secured|@RolesAllowed|@PermitAll|hasRole|hasAuthority)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 认证授权 - Spring Security"
    grep -rn --include="*.java" -E '(WebSecurityConfigurerAdapter|SecurityFilterChain|@EnableWebSecurity|@EnableGlobalMethodSecurity)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 认证授权 - permitAll 风险"
    grep -rn --include="*.java" -E '(permitAll|anyRequest\(\)\.permitAll|antMatchers.*permitAll)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 认证授权 - JWT"
    grep -rn --include="*.java" -E '(JwtParser|Jwts\.parser|JwtBuilder|Jwts\.builder)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 认证授权 - Session"
    grep -rn --include="*.java" -E '(HttpSession|getSession|setAttribute|getAttribute)' "$PROJECT" 2>/dev/null || true

    # 弱加密
    echo ""
    echo "## 弱加密/Hash"
    grep -rn --include="*.java" -E '(MD5|MessageDigest\.getInstance\("MD5"\)|SHA-1\b)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(DES|DESede|ECB|Cipher\.getInstance.*ECB|NoPadding)' "$PROJECT" 2>/dev/null || true

    # 不安全的随机数
    echo ""
    echo "## 不安全随机数"
    grep -rn --include="*.java" -E '(Math\.random|new Random\(\))' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(SecureRandom.*seed)' "$PROJECT" 2>/dev/null || true

    # 硬编码 IV
    echo ""
    echo "## 硬编码 IV"
    grep -rn --include="*.java" -E '(IvParameterSpec|GCMParameterSpec|byte\[\].*iv)' "$PROJECT" 2>/dev/null || true

    # 敏感配置
    echo ""
    echo "## 敏感配置暴露"
    grep -rn --include="*.java" -E '(spring-boot-starter-actuator|Actuator|Swagger|springdoc|H2Console|h2-console)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(log4j|logback|Log4j2|log4j-core)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 敏感配置 - Actuator 端点"
    grep -rn --include="*.java" --include="*.yml" --include="*.yaml" --include="*.properties" \
        -E '(management\.endpoints|management\.endpoint|actuator)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 敏感配置 - Swagger/OpenAPI"
    grep -rn --include="*.java" --include="*.yml" --include="*.yaml" --include="*.properties" \
        -E '(springdoc|swagger-ui|api-docs)' "$PROJECT" 2>/dev/null || true

    # CORS
    echo ""
    echo "## CORS 配置"
    grep -rn --include="*.java" -E '(allowedOrigins|addCorsMappings|CorsConfiguration|Access-Control-Allow-Origin)' "$PROJECT" 2>/dev/null || true

    # CSRF
    echo ""
    echo "## CSRF 已禁用"
    grep -rn --include="*.java" -E '(csrf\(\)\.disable|csrf.*disable)' "$PROJECT" 2>/dev/null || true

    # 不安全反序列化配置
    echo ""
    echo "## 不安全反序列化配置"
    grep -rn --include="*.java" -E '(enableDefaultTyping|@JsonTypeInfo.*Id\.CLASS|PolymorphicTypeValidator)' "$PROJECT" 2>/dev/null || true

    # 硬编码凭据
    echo ""
    echo "## 硬编码凭据"
    grep -rn --include="*.java" -E '(password\s*=\s*"[^"]+"|passwd\s*=\s*"[^"]+"|secret\s*=\s*"[^"]+"|apiKey\s*=\s*"[^"]+"|token\s*=\s*"[^"]+")' "$PROJECT" 2>/dev/null || true

    # XSS
    echo ""
    echo "## XSS (后端渲染)"
    grep -rn --include="*.java" -E '(HttpServletResponse\.getWriter\(\)\.write|PrintWriter.*print|@ResponseBody.*String)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## XSS (前端渲染)"
    grep -rn --include="*.html" --include="*.jsp" --include="*.vue" --include="*.js" \
        -E '(\$\{[^}]*\}|v-html|innerHTML|document\.write)' "$PROJECT" 2>/dev/null || true

    # 日志注入
    echo ""
    echo "## 日志注入"
    grep -rn --include="*.java" -E '(log\.(info|debug|warn|error|trace)\(.*\+)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(Logger\.(info|debug|warn|error|trace)\(.*\+)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(logger\.(info|debug|warn|error|trace)\(.*request|param|input)' "$PROJECT" 2>/dev/null || true

} | sort -t: -k1,1 -k2,2n -u > "$OUTPUT/p2-medium.txt"

p2_count=$(grep -cE '^[^#].*:[0-9]+:' "$OUTPUT/p2-medium.txt" 2>/dev/null || true)
echo "  → $p2_count 行命中"


# ── Sources: 入口点识别 ──────────────────────────────────────
# jar-analyzer: SpringClassVisitor / JavaWebClassVisitor
# 用于审计时的 Source 起点（Phase 3 深度审计依赖此文件）
echo "[Sources] 扫描入口点..."

{
    echo "# Source Entry Points"
    echo ""

    echo "## Spring Controller"
    # jar-analyzer SpringConstant: @Controller / @RestController / @RequestMapping
    # jar-analyzer SpringMethodAdapter: @GetMapping / @PostMapping 等
    grep -rn --include="*.java" -E '(@Controller\b|@RestController)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(@RequestMapping\(|@GetMapping\(|@PostMapping\(|@PutMapping\(|@DeleteMapping\(|@PatchMapping\()' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(@RequestParam|@PathVariable|@RequestBody)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## Spring Interceptor"
    # jar-analyzer JavaWebClassVisitor: HandlerInterceptor / HandlerInterceptorAdapter
    grep -rn --include="*.java" -E '(implements HandlerInterceptor|extends HandlerInterceptorAdapter|implements AsyncHandlerInterceptor)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## Servlet / Filter / Listener"
    # jar-analyzer JavaWebClassVisitor:
    #   Servlet: implements javax.servlet.Servlet / extends HttpServlet
    #   Filter:  implements javax.servlet.Filter / jakarta.servlet.Filter
    #   Listener: ServletContextListener / ServletRequestListener / HttpSessionListener
    grep -rn --include="*.java" -E '(extends HttpServlet|implements Servlet\b|extends HttpServlet)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(implements Filter\b|extends HttpFilter)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(implements ServletContextListener|implements ServletRequestListener|implements HttpSessionListener|implements ServletContextAttributeListener)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## WebSocket"
    grep -rn --include="*.java" -E '(@ServerEndpoint|@OnMessage|@OnOpen|@OnClose)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(extends TextWebSocketHandler|extends BinaryWebSocketHandler|WebSocketHandler)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 定时任务 (潜在 Source)"
    grep -rn --include="*.java" -E '(@Scheduled|@Schedules|CronTrigger|fixedRate|fixedDelay|cron\s*=)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 消息监听 (潜在 Source)"
    grep -rn --include="*.java" -E '(@RabbitListener|@KafkaListener|@JmsListener|@StreamListener|@RocketMQMessageListener)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## Feign Client (潜在 Source)"
    grep -rn --include="*.java" -E '(@FeignClient|@RequestLine)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## gRPC (潜在 Source)"
    grep -rn --include="*.java" -E '(@GrpcService|@GrpcClient|StreamObserver)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## Dubbo (潜在 Source)"
    grep -rn --include="*.java" -E '(@DubboService|@DubboReference|@Service.*dubbo)' "$PROJECT" 2>/dev/null || true

} | sort -t: -k1,1 -k2,2n -u > "$OUTPUT/sources.txt"

sources_count=$(grep -cE '^[^#].*:[0-9]+:' "$OUTPUT/sources.txt" 2>/dev/null || true)
echo "  → ${sources_count:-0} 行命中"


# ── SCA: 已知漏洞组件 ────────────────────────────────────────
# jar-analyzer: SCAParser + GadgetAnalyzer + vulnerability.yaml
echo "[SCA] 扫描漏洞组件..."

{
    echo "# SCA - Software Composition Analysis"
    echo ""

    echo "## Maven 依赖 (pom.xml)"
    # jar-analyzer SCAParser:
    #   Log4j2:    org/apache/logging/log4j/core/lookup/JndiLookup hash 匹配
    #   Fastjson:  com/alibaba/fastjson/util/TypeUtils hash 匹配
    #   Shiro:     org/apache/shiro/mgt/AbstractRememberMeManager hash 匹配
    find "$PROJECT" -name "pom.xml" 2>/dev/null | while read -r pom; do
        # Log4j2
        if grep -qi "log4j-core" "$pom"; then
            ver=$(grep -A2 "log4j-core" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Log4j2] ${ver:-未知版本} (<=2.14.1 CVE-2021-44228 Log4Shell)"
        fi
        # Fastjson
        if grep -qi "fastjson" "$pom" && ! grep -qi "fastjson2" "$pom"; then
            ver=$(grep -A2 "fastjson" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Fastjson] ${ver:-未知版本} (<=1.2.80 多个反序列化漏洞)"
        fi
        # Shiro
        if grep -qi "shiro" "$pom"; then
            ver=$(grep -A2 "shiro" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Shiro] ${ver:-未知版本} (<=1.2.4 认证绕过 / Padding Oracle)"
        fi
        # XStream
        if grep -qi "xstream" "$pom"; then
            ver=$(grep -A2 "xstream" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[XStream] ${ver:-未知版本} (<=1.4.17 多个反序列化 RCE)"
        fi
        # Jackson
        if grep -qi "jackson-databind" "$pom"; then
            ver=$(grep -A2 "jackson-databind" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Jackson] ${ver:-未知版本} (检查反序列化 CVE)"
        fi
        # Commons Collections
        if grep -qi "commons-collections" "$pom" && ! grep -qi "commons-collections4" "$pom"; then
            ver=$(grep -A2 "commons-collections" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Commons-Collections] ${ver:-未知版本} (3.2.1 反序列化利用链)"
        fi
        # SnakeYAML
        if grep -qi "snakeyaml" "$pom"; then
            ver=$(grep -A2 "snakeyaml" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[SnakeYAML] ${ver:-未知版本} (<2.0 CVE-2022-1471)"
        fi
        # Commons FileUpload
        if grep -qi "commons-fileupload" "$pom"; then
            ver=$(grep -A2 "commons-fileupload" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Commons-FileUpload] ${ver:-未知版本} (<=1.3.2 CVE-2016-1000037)"
        fi
        # Spring Boot
        if grep -qi "spring-boot" "$pom"; then
            ver=$(grep -A2 "spring-boot" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Spring-Boot] ${ver:-未知版本} (检查版本 CVE)"
        fi
        # MyBatis
        if grep -qi "mybatis" "$pom"; then
            ver=$(grep -A2 "mybatis" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[MyBatis] ${ver:-未知版本} (检查版本 CVE)"
        fi
        # Druid
        if grep -qi "druid" "$pom"; then
            ver=$(grep -A2 "druid" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Druid] ${ver:-未知版本} (检查版本 CVE)"
        fi
        # Netty
        if grep -qi "netty" "$pom"; then
            ver=$(grep -A2 "netty" "$pom" | grep "<version>" | head -1 | sed 's/.*<version>\([^<]*\)<\/version>.*/\1/')
            echo "$pom:0:[Netty] ${ver:-未知版本} (检查版本 CVE)"
        fi
    done

    echo ""
    echo "## Gradle 依赖 (build.gradle)"
    find "$PROJECT" -name "build.gradle" 2>/dev/null | while read -r gradle; do
        grep -niE '(log4j|fastjson|shiro|xstream|jackson-databind|commons-collections|snakeyaml|commons-fileupload)' "$gradle" 2>/dev/null || true
    done

    echo ""
    echo "## 关键漏洞类引用"
    # jar-analyzer SCAParser: 关键类 hash 检测
    grep -rn --include="*.java" -E '(org\.apache\.logging\.log4j|JndiLookup)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(com\.alibaba\.fastjson\.|com\.alibaba\.fastjson2\.)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(org\.apache\.shiro|AbstractRememberMeManager)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" -E '(com\.thoughtworks\.xstream|com\.caucho\.hessian)' "$PROJECT" 2>/dev/null || true

} | sort -t: -k1,1 -k2,2n -u > "$OUTPUT/sca.txt"

sca_count=$(grep -cE '^[^#].*:[0-9]+:' "$OUTPUT/sca.txt" 2>/dev/null || true)
echo "  → $sca_count 行命中"


# ── Leak: 敏感信息泄漏 ──────────────────────────────────────
# jar-analyzer: ApiKeyRule / JWTRule / PasswordRule / JDBCRule / CryptoKeyRule / OpenAITokenRule
echo "[Leak] 扫描敏感信息..."

{
    echo "# Sensitive Info Leakage"
    echo ""

    echo "## API Key - AWS / Google / GitHub"
    # jar-analyzer ApiKeyRule: AKIA[0-9A-Z]{16} / AIza[0-9A-Za-z\-_]{35} / ghp_[a-zA-Z0-9]{36}
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.json" --include="*.conf" --include="*.xml" \
        -E '(AKIA[0-9A-Z]{16})' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.json" --include="*.conf" \
        -E '(AIza[0-9A-Za-z_-]{35})' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.json" --include="*.conf" \
        -E '(ghp_[a-zA-Z0-9]{36}|github_pat_)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## API Key - AI Service"
    # jar-analyzer OpenAITokenRule: sk-[a-zA-Z0-9]{48} / org-[a-zA-Z0-9]{24} / proj_[a-zA-Z0-9]{24}
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.json" --include="*.conf" \
        -E '(sk-[a-zA-Z0-9]{40,48})' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.json" --include="*.conf" \
        -E '(org-[a-zA-Z0-9]{24}|proj_[a-zA-Z0-9]{24})' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## JWT Token"
    # jar-analyzer JWTRule: eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9._-]*\.[A-Za-z0-9._-]*
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.json" --include="*.conf" \
        -E '(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 硬编码密码"
    # jar-analyzer PasswordRule: (?i)(password|passwd|pwd)\s*[=:]\s*["']?([^\s"']{6,})["']?
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.xml" --include="*.conf" \
        -E -i '(password|passwd|pwd)\s*[=:]\s*["\x27][^"\x27]{6,}' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## JDBC 连接串"
    # jar-analyzer JDBCRule: jdbc:[a-z:]+://[a-z0-9.\-_:;=/@?,&]+
    grep -rn --include="*.java" --include="*.properties" --include="*.xml" --include="*.yml" --include="*.yaml" --include="*.conf" \
        -E '(jdbc:[a-z]+://[a-z0-9.\-_:;=/@?,&]+)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 加密密钥 / 证书"
    # jar-analyzer CryptoKeyRule: RSA PRIVATE KEY / PRIVATE KEY / CERTIFICATE / AES key
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.xml" --include="*.conf" \
        -E '(-----BEGIN (RSA )?PRIVATE KEY-----|-----BEGIN ENCRYPTED PRIVATE KEY-----)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.xml" --include="*.conf" \
        -E '(-----BEGIN CERTIFICATE-----)' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.conf" \
        -E -i '(aes[_-]?key|secret[_-]?key|encryption[_-]?key)\s*[=:]' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 云服务商 AccessKey"
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" \
        -E '(LTAI[a-zA-Z0-9]{12,20})' "$PROJECT" 2>/dev/null || true
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" \
        -E '(AKID[a-zA-Z0-9]{13,20})' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 数据库连接串"
    grep -rn --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.xml" \
        -E '(jdbc:mysql|jdbc:oracle|jdbc:postgresql|jdbc:sqlserver)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## Redis 连接串"
    grep -rn --include="*.properties" --include="*.yml" --include="*.yaml" \
        -E '(redis://|rediss://)' "$PROJECT" 2>/dev/null || true

    echo ""
    echo "## 其他敏感信息"
    # 硬编码 IP (排除 127.0.0.1 / 0.0.0.0 / localhost)
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" \
        -E '["\x27][0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}["\x27]' "$PROJECT" 2>/dev/null \
        | grep -vE '(127\.0\.0\.1|0\.0\.0\.0|255\.255\.255\.255|example|test|mock)' || true
    # 邮箱
    grep -rn --include="*.java" --include="*.properties" --include="*.yml" --include="*.yaml" \
        -E '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' "$PROJECT" 2>/dev/null \
        | grep -vE '(@example\.|@test\.|@mock\.|@localhost|@sample\.)' || true

} | sort -t: -k1,1 -k2,2n -u > "$OUTPUT/leak.txt"

leak_count=$(grep -cE '^[^#].*:[0-9]+:' "$OUTPUT/leak.txt" 2>/dev/null || true)
echo "  → $leak_count 行命中"


# ── 汇总 ─────────────────────────────────────────────────────
echo ""
echo "=== 预扫描完成 ==="
echo "P0 Critical:  $OUTPUT/p0-critical.txt ($p0_count)"
echo "P1 High:      $OUTPUT/p1-high.txt ($p1_count)"
echo "P2 Medium:    $OUTPUT/p2-medium.txt ($p2_count)"
echo "Sources:      $OUTPUT/sources.txt ($sources_count)"
echo "SCA:          $OUTPUT/sca.txt ($sca_count)"
echo "Leak:         $OUTPUT/leak.txt ($leak_count)"
echo ""
echo "预扫描结果查询:"
echo "  grep '类名' $OUTPUT/p0-critical.txt     # 查看 Critical 命中"
echo "  grep 'sqli' $OUTPUT/p1-high.txt          # 查看 SQL 注入命中"
echo "  grep 'Controller' $OUTPUT/sources.txt    # 查看入口点"
echo "  grep 'Log4j2' $OUTPUT/sca.txt            # 查看组件命中"
