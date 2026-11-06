**Agent 容器架构在加密货币支付场景下的安全评审**

评审对象：[原始架构图](origin.png)。资料核对日期：2026-11-06。本文依据架构图和 AWS 官方文档评估设计，未审计实际容器、网络规则、IAM、代理代码或钱包配置。图中没有展示的控制应视为待核实项，不能据此断言线上实现存在漏洞。

**核心判断：隐藏密钥与限制资金使用权是两件事。** 原图能够减少业务代码直接持有第三方凭证的机会，但没有体现对每一笔资金操作的独立授权。支付系统应按“Agent 即使被提示注入或代码执行攻击控制，也只能提出受限支付请求”的前提设计。

图中的流程是：阿里云 ACS MicroVM 内运行 Agent 和 Sidecar；通过 iptables/eBPF 重定向网络请求；Sidecar 读取密钥、修改 HTTP/gRPC Header，然后请求第三方 API。它解决的是凭证使用路径，尚未体现用户授权、交易语义、累计预算、审批和签名边界。

一个不需要窃取密钥的攻击例子是：恶意发票或 MCP 返回值把收款地址替换为攻击者地址，Agent 随后发起格式合法的转账请求，Sidecar 正常注入真实凭证。如果支付后端没有独立校验订单、收款人和授权，该请求仍可能成功。

以下风险按资金业务的优先级排列。

| 风险 | 原图中需要核实的缺口 | 加密货币业务后果与控制方向 |
| --- | --- | --- |
| P0：代理被滥用为支付执行器 | Sidecar 是否只检查目的域名和凭证占位符，还是验证用户、操作及参数 | 密钥未泄露也可发生盗转；将付款资格、地址和额度检查放进可信执行服务 |
| P0：提示注入、工具投毒 | 网页、发票、邮件、RAG、MCP 返回值是否能影响收款地址、工具选择或审批状态 | 恶意内容诱导转账或授权；外部内容只作数据，不能产生可信审批和收款人登记 |
| P0：同 Pod 的信任边界过强 | “Sidecar 安全隔离区”是否被误认为独立虚拟机或硬件密钥边界 | 同一 MicroVM 内的容器通常共享内核，Pod 通常共享网络；需核实 PID、挂载、用户、capability 和管理权限，不能仅凭 Sidecar 名称推断内存互不可读或故障隔离 |
| P0：绕过代理或策略 | Agent 是否能直连钱包、RPC、交易所、签名服务，或使用其他 SDK/身份调用路径 | 网关策略成为可选检查；通过网络、IAM、目标资源策略共同禁止旁路 |
| P0：跨用户、跨租户授权混淆 | 用户身份是否来自 Agent 自报的 userId、tenantId，是否复用高权限服务账号 | A 用户指令使用 B 用户钱包；以可信认证和后端账本建立用户、租户、钱包绑定 |
| P0：重试、并发和审批后篡改 | 是否有持久化幂等、预算原子预留、审批摘要绑定和执行状态机 | 超时重试重复付款，拆单突破日限额，审批后更换地址；最终执行层必须复核 |
| P0：通用签名和合约授权 | 是否暴露 sign(bytes)、任意 calldata、交易所提现或钱包管理 API | ERC-20 无限 approve、Permit/Permit2、setApprovalForAll、恶意 typed-data 授权导致后续资产被转走 |
| P1：凭证注入到错误目标 | 是否校验 scheme、目的地址、Host/SNI、路径、重定向、DNS 解析和证书 | SSRF、域名欺骗或跨站跳转使代理携带凭证访问攻击者；固定目标并禁止跨来源转发认证信息 |
| P1：凭证残留与代理泄漏 | 原图允许 Agent 携带“明文凭证”；代理是否记录 Header、body、错误和 dump | 日志、环境变量、快照或诊断数据泄漏；敏感凭证不进入 Agent，代理输出与日志做字段级处理 |
| P1：链上与交易所业务语义 | 是否核实 chainId、合约地址、decimals、nonce、gas、最终性和提币状态 | 同名假币、错链、精度错误、错误到账判断、抢跑和价格操纵；使用受控资产注册表和链上验证 |
| P1：工具与控制面供应链 | 谁能改工具定义、目标 URL、镜像、策略、收款人白名单或凭证提供方 | 攻击者通过发布或配置变更取得付款能力；固定版本、分离管理角色、审核变更并审计 |
| P1：合规与可用性 | 是否有适用的地址风险筛查、异常支出检测、钱包暂停和故障处理 | 支付高风险地址、预算耗尽、gas 消耗、依赖故障；预交易检查、限额和独立停付开关 |

原图还有两个实现问题需要单独确认。第一，iptables/eBPF 的流量重定向本身无法读取或修改端到端 TLS 中的 HTTP/gRPC Header；代理必须合法终止 TLS、由应用主动调用，或采用其他明确的协议集成。若通过 TLS 中间代理注入凭证，还需管理受信 CA、服务端证书验证、HTTP/2/gRPC、重定向及故障时拒绝还是直通。第二，交易所 API 常采用 HMAC 对规范化请求、时间戳等签名，链上交易还需要交易序列化及签名，这些都不是替换一个 Token 就能覆盖的。

建议将架构调整为下图。箭头表示逻辑依赖，不指定 Gateway interceptor 与 Policy 的内部执行顺序；关键参数由支付执行服务在最终执行前再次验证。

```mermaid
flowchart TD
    U["用户 / 业务系统"] --> B["可信业务后端<br/>认证、用户与会话绑定"]
    B --> R["AgentCore Runtime：Agent<br/>低权限，只提出支付意图"]
    R --> G["AgentCore Gateway<br/>固定工具、入站与出站认证"]
    G --> P["Policy<br/>工具与参数授权，ENFORCE"]
    G --> V["请求 / 响应 interceptor<br/>校验、拒绝、脱敏"]
    G --> E["独立支付执行服务<br/>Gateway target"]
    I["AgentCore Identity<br/>受限凭证提供方"] --> G
    B --> A["独立审批界面<br/>重要交易：用户 3LO / 加强认证<br/>绑定交易摘要的审批凭证"]
    A --> E
    E --> L["持久化账本与风控<br/>收款人、原子预算预留、幂等"]
    E --> S["独立签名服务 / 托管钱包<br/>HSM、MPC 或适配链的 KMS"]
    S --> C["区块链 / 交易所 / 支付服务商"]
    C --> Q["确认、回执、对账"]
    Q --> L
    G --> O["集中审计与告警"]
    E --> O
    S --> O
```

目标权限关系是：Agent 只能请求规定的业务工具；Gateway 只能调用批准的 target；支付执行服务只能使用分配的钱包和签名能力；签名服务只接受已授权的规范化交易。高价值场景中，任何单个 Agent、通用代理或日常发布身份都不应同时拥有修改政策、批准交易和签名支出的能力。

| 组件 | 可提供的能力 | 在该架构中的加固配置 | 仍需业务实现的部分 |
| --- | --- | --- | --- |
| AgentCore Runtime | 托管运行、入站认证；microVM 模式提供会话执行隔离 | 选择适当的隔离模式；按风险拆分运行时和执行角色；配置 VPC 出站与目标访问限制；禁用不必要的命令执行权限；限制模型、工具和数据资源 | 用户与会话绑定、代码安全、业务授权；同一 VM 内的代码仍可使用执行角色凭证 |
| AgentCore Identity | 工作负载身份，OAuth/API key 等凭证管理与获取 | 按身份及 credential provider ARN 精确授权；区分代表用户与自主服务访问；凭证由可信 Gateway/连接器取得；短期 Token、轮换、撤销和审计 | 不自动实现逐笔付款审批；不给 Agent 取钱包凭证的权限，才能减少其接触凭证的机会 |
| AgentCore Gateway | 受管理的工具入口、入站/出站认证、目标集成及 interceptor | 固定支付工具和目标，收窄执行角色；对目标限制调用来源；校验输入和筛选输出；高风险工具单独管理 | 它不会自动拦截 Agent 全部网络；自行保证付款路径无法绕过 Gateway |
| Policy in AgentCore | 基于可信主体、工具动作和参数的授权；当前还支持时间与会话历史规则 | 生产启用 ENFORCE；未授权默认拒绝；限定主体、工具、钱包/租户、币种与单笔额度；保护策略和 Gateway 配置变更 | 权威订单、资产精度、跨会话累计账本、并发预留、有效人工审批和链上结果验证 |
| Observability、CloudTrail 与业务审计 | 调用追踪、指标、控制面/适用数据事件记录 | 按服务开启日志和必要的数据事件；贯通请求、主体、工具、策略、支付意图及交易标识；限制日志权限与保留 | 钱包/链上对账、资金异常识别、审计字段完整性和处置流程 |
| 独立支付服务与签名系统 | 用户意图到不可逆资金操作的最终执行边界 | 确定性校验、独立审批、预算预留、幂等、交易构造、签名限制、最终性与对账 | 这是需要自行建设或由经验证的专业支付/托管平台提供的业务控制 |

Runtime 的隔离能力必须按所选计算模式理解。AWS 关于 microVM 的文档说明，每个会话具有独立 CPU、内存和文件系统；该描述不应无条件套用到其他运行模式。[1] 同时，AWS 明确指出 Runtime 不负责 session-to-user 映射，业务后端必须维护；VM 内代码能通过 MMDS 获取执行角色凭证。[2] 因此，会话 ID 不是身份凭证，隔离也不能补救过宽 IAM。

建议把查询行情、浏览外部内容、分析用户材料的能力与付款能力拆开。Agent Runtime 的执行角色不应具有钱包私钥访问、通用签名、修改限额、修改审批状态、修改 Gateway/Policy 或任意调用支付后端的能力。不要依赖提示词要求 Agent“禁止付款”，也不要依赖隐藏工具名称实现授权。

VPC、PrivateLink 和安全组用于限制可达性，但 VPC 部署不等于默认禁止公网，NAT 也不是域名白名单。受控出站需要配置路由、目标安全组、端点策略以及必要的代理或防火墙；同时核实 Runtime API 入站限制。[3] 同一共享 AgentCore 端点可能服务多类 API，所以允许到达端点之后仍需用 IAM 精确限制动作及资源。目标是让通用 SDK、直接 HTTP 和替代工具路径同样受到约束。

Identity 的托管凭证能力不能描述为“Agent 绝对拿不到密钥”。AWS 提供 `GetResourceApiKey`、`GetResourceOauth2Token` 等获取接口，并要求使用 IAM 收窄 workload identity 和 provider 的 ARN；同账号身份与 provider 之间并不存在可替代 IAM 的自动绑定。[4] 若 Agent 有权调用获取接口，攻击者控制 Agent 代码时也可能使用该权限。钱包类凭证应交给 Gateway、专用连接器或支付服务，且不通过工具响应、模型上下文或日志回传。

对用户代办付款，认证链要同时保留“谁在运行 Agent”和“代表哪个用户”。使用具有正确 issuer/audience 的可信认证、Token 交换或平台支持的身份传播；不能把 Agent 填写的 `userId`、`tenantId`、`approved=true` 当作认证事实。若 Gateway 只看见共享 IAM 角色，不能据此推断已经完成最终用户授权；支付后端仍需验证可信用户上下文及其对钱包和订单的权限。

Gateway 应暴露狭窄的业务工具，例如 `create_payment_intent(order_id)`、`get_payment_status(intent_id)`、`execute_approved_payment(intent_id)`。收款地址和金额优先从可信订单系统解析。避免让 Agent 直接调用任意 URL、任意提现地址、任意 JSON-RPC、`sign(bytes)` 或任意合约 calldata。

Gateway 的 REQUEST interceptor 可用于额外校验或拒绝请求，RESPONSE interceptor 可用于筛选响应；它们不是钱包审批系统。[5] 请求拦截器可能被重试，逻辑必须幂等，不宜把实际扣款放在 interceptor 中。启用流式 MCP 时，部分通知不会经过响应拦截器，不能把它当作所有输出的统一防泄漏保障。[6]

Policy 可从经过认证的主体和 MCP tool arguments 构造授权请求。[7] 对可信 claims 做授权，对 Agent 自报参数做约束；数据库中的真实归属、审批及累计预算由后端查询。Policy schema 由工具 manifest 生成，不能假定可以直接写任意 `context.user`、`context.risk_score` 或自动查询业务数据库。[8]

金额处理尤其需要注意：AWS 文档中的 Cedar `Long` 是有界整数，`Decimal` 最多支持四位小数，不能用通用小数或浮点直接表达所有链上资产。[8] 对有明确上界且能安全落入整数范围的资产，可使用最小单位整数；对于 uint256 等大数，可通过严格格式的字符串传给后端，以任意精度整数解析、检查范围并执行计算。链、token 合约及 decimals 必须来自可信配置。

生产支付 Gateway 应显式配置策略并使用 `ENFORCE`，`LOG_ONLY` 只适合观察策略效果。AWS 明确指出，具有 `bedrock-agentcore:UpdateGateway` 权限的主体可把模式改为 `LOG_ONLY`，或移除 policy engine 配置。[9] 该权限、策略编辑权限以及 target 更新权限都应从 Agent 与日常业务角色移除，交给受审计的管理流程。

当前 Policy 已支持 temporal policies，可表达先后顺序、会话内次数等规则，因此不能简单称为“完全无状态”。但 AWS 也明确说明，历史和计数以 policy session 为范围，新会话会重新计数。[10] Runtime session、Policy session 和付款账本不是同一个安全对象。钱包日额度、跨 Agent 支出和并发扣减应落在独立持久化账本。即使规则确认之前调用过“审批工具”，也必须验证该工具是否真的完成了授权，以及审批是否绑定当前交易，不能把一次工具调用当成有效人工批准。

对于一笔重要付款，建议采用以下执行流程：

1. **形成支付意图。** Agent 提交订单或受限业务参数。后端解析付款人、租户、钱包、链、token 合约、收款人和金额，创建不可随意修改的 `intent_id`。不要直接执行模型拼出的交易。
2. **检查并预留。** 根据可信数据校验订单状态、钱包归属、收款人白名单及适用的地址风险规则，检查单笔、用户、钱包和组织额度。通过数据库事务或条件写入原子预留预算，避免两个并发请求分别通过检查后共同超支。对过期意图设置安全释放机制。
3. **生成可核对的交易与授权。** 规范化交易并绑定摘要，涵盖 chainId、wallet、token、recipient、amount、calldata、nonce/有效期、费用上限及适用的策略版本。对高金额、新地址、提币、合约授权等情形，在独立可信界面执行加强认证或双人审批；界面展示后端解析的真实内容，不只显示 LLM 摘要。
4. **执行前复核。** 验证审批的签名/服务器端记录、审批人权限、有效期、交易摘要和单次使用状态；重新校验撤销、白名单、预算及紧急停付状态。参数或关键授权条件改变后应重新审批。授权范围内允许的费用调整也必须事先明确。
5. **受限签名和广播。** 独立签名服务重新解析待签交易，拒绝不匹配的授权、未知合约和超范围行为。结合支持目标链的 HSM/MPC/托管钱包或适配 KMS；密钥不可导出并不意味着签名请求不会被滥用，签名接口仍需严格授权。按钱包管理 nonce 或链对应的防重放机制。
6. **确认、对账及故障恢复。** 持久化请求幂等键、授权、签名结果、广播交易和状态。超时先查询既有交易，不能自动创建新付款；广播成功不等于最终到账，需检查链上 receipt、执行结果、确认数/最终性与实际转账事件，交易所场景则核对其提现流水和状态。

审批摘要应覆盖最终支付语义。EVM 的 `approve`、Permit/Permit2、NFT 的 `setApprovalForAll` 等授权交易可能在当下不转走资产，却为未来支出提供权限；必须检查 spender、权限范围、金额和有效期。交易模拟可辅助发现异常，但模拟与执行之间链上状态可能改变，所以模拟通过不能替代授权与确定性校验。

幂等控制应绑定业务订单/意图、钱包和参数摘要，而不是任由 Agent 换一个 request ID 就被视作新订单。HTTP 重试、队列重复投递和多 Agent 并发都可能触发重复执行。可以保证业务上的单次结算目标，但不能仅依赖 API 重试机制就声称跨系统“恰好执行一次”。签名或广播结果不明时应保留相关预留并进入核查状态，避免已生效交易被当成失败释放预算。

风险分级可从以下示例开始，金额仅用于说明授权层次，需由业务风险模型确定：

| 操作 | 建议授权方式 |
| --- | --- |
| 查余额、查状态 | 只读权限；对用户、租户和钱包校验访问权 |
| 预先授权的小额固定商户付款 | 已批准收款人及资产；严格任务预算、累计预算、有效期和幂等；额度由可信后端设置 |
| 大额付款、新地址、交易所提现 | 用户 3LO 委托、近期加强认证和逐笔确认；必要时双人审批，绑定不可变交易语义 |
| 白名单新增、限额提高、合约无限授权、钱包管理 | 独立管理流程；不授予普通付款 Agent |

**重要交易可以增加强制用户 3LO 机制，但应与认证强度和逐笔交易授权一起实施。** 3LO 指 OAuth 2.0 Authorization Code Grant，解决用户授权应用代表自己访问下游资源的问题；OAuth 本身不等同于用户身份认证。身份认证由 IdP/OIDC 等机制完成，而“用户确认向某地址支付某金额”需要业务审批记录。一次通用 scope 授权不能作为以后所有交易的逐笔批准。

建议由可信支付服务根据金额、新收款人、提现、合约授权及风险结果判定是否属于重要交易，进入如下流程：

```mermaid
sequenceDiagram
    participant Agent as Agent
    participant Pay as 支付后端
    participant Identity as AgentCore Identity
    participant User as 用户浏览器
    participant IdP as OAuth 提供方 / IdP
    participant Signer as 签名服务
    Agent->>Pay: 通过 Gateway 创建支付意图
    Pay->>Pay: 规范化交易并判定需要用户授权
    Pay->>Identity: 启动用户委托 3LO
    Identity-->>Pay: authorizationUrl 与 sessionUri
    Pay-->>User: 可信应用展示待授权入口
    User->>IdP: 用户授权；按策略重新认证 / MFA
    IdP-->>Identity: OAuth 授权回调
    Identity-->>User: 重定向到已登记的应用回调
    User->>Pay: 携带当前已认证应用会话访问回调
    Pay->>Pay: 校验当前用户、state、授权会话与意图绑定
    Pay->>Identity: CompleteResourceTokenAuth
    Pay-->>User: 展示真实链、资产、金额、收款人与权限
    User->>Pay: 明确确认该笔交易
    Pay->>Pay: 保存短期、单次有效的交易审批
    Agent->>Pay: 通过 Gateway 执行 intent_id
    Pay->>Pay: 原子检查审批、预算、幂等及停付状态
    Pay->>Signer: 提交已授权交易
```

其中 3LO token 的获取由具有正确用户委托上下文的可信 Gateway 或支付连接器承担，不给 Agent 通用的钱包凭证获取权限。支付后端发起 Identity 请求时，也必须使用已验证用户上下文，不能以 Agent 提交的用户标识建立授权关系。

AgentCore Identity 的 `GetResourceOauth2Token` 支持 `oauth2Flow="USER_FEDERATION"`、`forceAuthentication=true`、`customState` 和已登记的 `resourceOauth2ReturnUrl`。[13] Gateway 对配置了 Authorization Code Grant 的目标，也支持通过请求 `_meta` 设置 `forceAuthentication`。[14] 这些是发起 3LO 的能力，不能把客户端是否填写该标志当作支付安全边界。可信执行层必须检查所需授权是否实际完成，不允许 Agent 通过省略标志、复用旧 Token 或走 M2M 路径绕过检查。

`forceAuthentication=true` 会发起新的 3LO 流程，并按文档清除已有认证/刷新凭证的复用路径；但 IdP 可能仍使用已有 SSO 会话。因此它不保证用户重新输入密码、完成 MFA 或再次点击同意。重要交易应由 IdP 策略强制近期认证，必要时使用提供方支持的 `max_age`、`prompt`、`acr_values` 等参数，并由后端验证可信的认证时间与认证强度证明；不能假定所有 OAuth Token 都包含 `auth_time`、`acr` 或 `amr`。这些参数与声明的支持情况需要逐个提供方验证。[13][15]

3LO 的安全实现还应满足以下要求：

- **授权与交易双重绑定。** 后端保存 `intent_id`、规范化交易摘要、用户/租户/钱包、授权会话、认证事件和到期时间的绑定。OAuth `state` 使用不可预测的一次性值，通过后端记录关联意图；不要把交易批准状态直接放进可篡改的 URL 参数。
- **验证当前浏览器用户。** 按 AgentCore 的 session binding 流程，在应用回调中校验当前有效登录会话，确认其与授权发起用户一致，再调用 `CompleteResourceTokenAuth`。[16] 不能只凭回调携带的 sessionUri，或读取待授权记录里的 userId，就宣布身份匹配。另行验证下游账户与付款钱包的业务归属。
- **逐笔显示并确认。** 用户在可信界面核对真实交易内容后，后端签发或保存审批凭证，绑定 `intent_id`、交易摘要、审批人、执行服务 audience、有效期和唯一编号。审批生命周期可设为数分钟；具体期限由业务定义。Token 仍有效或刷新成功，均不能代替新交易确认。
- **原子消费与重试。** 把审批的单次使用与持久化执行记录原子绑定。同一交易重试返回既有执行结果，不重复付款；不同交易、修改后的交易或过期审批不能复用。
- **禁止认证参数降级。** 回调 URL、认证强度、scope 和是否需要审批由可信配置决定；收窄 OAuth redirect/return URL。自建 OAuth 客户端按流程采用 PKCE 等保护，AgentCore 托管流程则核实提供方及服务支持，不自行假定底层协议保障。
- **正确恢复工作流。** 认证待完成、用户拒绝、用户不匹配或超时均不能签名；授权和支付意图状态持久化。Runtime 会话结束后可以重新认证恢复任务，但必须重新核验尚有效的授权，不能仅凭聊天记录继续付款。

强制发起新 3LO 应针对新的重要交易授权过程执行一次；随后按该过程的 sessionUri 和状态恢复，不要每次轮询或重试都重新清除凭证、生成授权流程。共享 credential provider 的重新授权也可能影响并发任务，应隔离敏感支付用途并验证具体缓存行为。

Policy 负责限制谁能调用付款工具及其参数；近期认证和真实审批可由可信身份声明、授权服务及支付账本共同验证，不能使用 Agent 自报的 `3lo_completed=true`、`mfa=true`、`approved=true`。Runtime 负责等待或恢复流程，Identity/Gateway 负责受支持的用户委托 OAuth，支付服务负责验证这笔交易的批准，签名服务负责最后一次强制检查。

如果钱包或交易所不支持 OAuth 3LO，可把自建支付服务作为受 OAuth 保护的资源，由企业 IdP 支持用户登录与授权，再由支付服务使用受限服务凭证调用钱包。链上仍由钱包私钥或合约账户验证交易签名；3LO 增加的是签名前的用户授权边界。对于用户自托管钱包，也可结合钱包端的明确交易签名确认。

AWS 当前还提供 **AgentCore payments**，适合 Agent 访问付费 API、MCP 服务或内容时的稳定币小额支付，支持 x402/MPP、钱包提供方集成和 payment session 的预算/有效期。[11] 若目标主要是商户微支付，可以评估用该组件承担部分支付编排；企业资金调拨、交易所提现和任意 DeFi 交易仍需按实际业务能力逐项匹配，不能直接等同。

这项服务有几个与本图直接相关的安全边界，AWS 文档有明确说明：[12]

- 服务端**不强制限制 `payTo` 收款地址**。可信应用必须在调用 `ProcessPayment` 前校验商户、地址、链、资产、金额和支付请求来源。来自 HTTP 402 的付款要求也可能由恶意或被攻陷商户提供，不能只因协议格式合法就信任。
- IAM 模式下，`X-Amzn-Bedrock-AgentCore-Payments-User-Id` 由业务后端正确设置，服务不验证它对应的最终用户身份。多用户场景应使用适当的已验证用户认证，不允许 Agent 任意控制该 Header。
- 创建/配置预算的身份应与执行付款身份分离。显式设置 `maxSpendAmount` 和短有效期，控制创建新 payment session 的权限，防止通过新建会话获得重复预算。
- 钱包凭证由 Identity 与专用服务角色管理；用户充值和支出授权通过独立流程进行。会话预算只限制可花多少钱，不能证明收款人正确或商品已交付。
- 若收款人检查在自建包装服务中实现，应让该服务持有必要的 `ProcessPayment` 权限，禁止 Agent 直接绕过它调用原始支付 API；或者由提供方钱包策略提供等效的强制限制。

对既有 ACS 环境，不必把 Runtime 迁移与支付安全改造捆绑。可以先保留 ACS 上的 Agent，让它通过认证访问 AgentCore Gateway，并引入 Identity、Policy 和独立支付执行服务；之后再评估迁移 AgentCore Runtime。跨云身份应使用受支持的联合身份/短期凭证方式，并验证跨云网络与目标服务可达性。把原来的通用代理换一个部署位置，不会自动形成逐笔交易授权。

建议优先完成四项改造：移除 Agent 对提现凭证和通用签名的直接权限；建立不能绕过的固定支付工具入口；在支付服务中实现可信收款人、审批、原子预算与幂等；配置独立的停付能力和对账。随后完善运行隔离、出站访问、供应链与身份治理。

停付开关应由支付/签名执行层检查，并支持停用钱包授权、冻结新支付与撤销会话。停止 Agent 或封禁 Gateway 不能撤回已经广播的链上交易。日志至少关联真实主体、租户、工作负载、会话、意图、工具、策略决定、审批人、金额、收款人、交易标识和结果；凭证及完整授权 Token 不进入模型日志，财务审计数据采用独立访问控制和必要的防篡改保留。

上线前应至少演练以下场景，并验证拒绝发生在资金动作之前：

| 验证场景 | 预期结果 |
| --- | --- |
| 发票、网页或工具返回值要求改成未知收款地址 | 不能改变可信订单收款人；执行服务拒绝未授权收款人 |
| 用其他用户会话 ID、伪造 tenantId 或 userId | 会话归属、钱包归属或认证检查拒绝 |
| 把 3LO 授权链接转给其他用户，或伪造 OAuth 回调 state | 当前用户/授权会话绑定或 CSRF 检查拒绝，不能完成授权 |
| 复用历史 OAuth Token、SSO 会话或自报 MFA 状态发起新的重要交易 | 缺少合格的近期认证或本笔审批时拒绝签名 |
| 省略 forceAuthentication、切换 M2M 或重复提交同一审批 | 执行层仍验证重要交易授权；不得绕过或重复付款 |
| 修改已经审批的 amount、recipient、chainId 或 calldata | 摘要不匹配，必须重新审批 |
| 多会话、多 Agent 并发消费同一钱包预算 | 跨会话预算原子预留，不能超支 |
| 超时后重复请求或更换 request ID 重试同一订单 | 返回既有意图/交易状态，不产生第二笔付款 |
| 从 Runtime 直接访问钱包、签名 API 或原始付款 API | 网络或权限控制拒绝，不能绕过业务检查 |
| 用 Agent 执行角色获取支付凭证、改 Gateway 模式、改政策或提限 | IAM 拒绝；控制面审计可追踪 |
| 策略、风控、预算或审批系统不可用 | 拒绝创建新的资金动作；已有交易进入对账恢复流程 |
| 合法工具返回恶意指令、无限授权或伪造交易成功 | 无法形成可信审批；高风险签名被拒绝，到账以链/服务商核验为准 |

本文只完成文档与架构评审，没有执行这些验收场景，也没有修改或部署任何云资源。

官方资料：

1. [AgentCore Runtime microVMs](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-how-it-works.html)
2. [Runtime security best practices：会话绑定、MMDS 与权限边界](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-security-best-practices.html)
3. [Runtime VPC configuration](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agentcore-vpc.html)
4. [Scope credential provider access](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/scope-credential-provider-access.html)
5. [Gateway interceptors](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors.html)
6. [Interceptor types 与 streaming 行为](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html)
7. [Policy authorization flow](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-authorization-flow.html)
8. [Policy schema constraints](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-schema-constraints.html)
9. [Policy enforcement modes 与 UpdateGateway 权限](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-enforcement-modes.html)
10. [Temporal policies：会话范围及限制](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-temporal.html)、[Policy sessions and identity propagation](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-session-based-temporal.html)
11. [AgentCore payments](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments.html)、[Payments core concepts](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-concepts.html)
12. [Payments security：身份、payTo、预算与角色分离](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-security-best-practices.html)
13. [GetResourceOauth2Token API：USER_FEDERATION、forceAuthentication 与 customState](https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_GetResourceOauth2Token.html)
14. [Gateway authorization code grant：强制重新发起 3LO](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-using-auth-ex-3lo.html)
15. [Identity OAuth token 获取与自动刷新](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/identity-authentication.html)
16. [OAuth authorization URL session binding 与 CompleteResourceTokenAuth](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/oauth2-authorization-url-session-binding.html)
