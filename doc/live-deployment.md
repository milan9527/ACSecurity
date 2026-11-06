# 实际部署与验证记录

验证日期：2026-11-06，AWS `us-east-1`。

本次将行情采购替换为“冒充用户支付”，更新 EKS、Runtime、Gateway 工具 schema 与 ECS 第 10 版后端。新版前端展示实际操作人、请求 user_id、独立订单所有者与支付 token 验签用户。ARM64 和 AMD64 镜像中的应用源码已逐文件核对一致；本次完整 AWS 浏览器回归 8 / 8 通过，安全拒绝检查 7 / 7 通过。回归执行时 ALB 的健康目标仅包含新版 ECS 任务。

- 在线 Demo：https://d15wst6qv36moz.cloudfront.net/
- 方案与 AWS 风格架构图：https://d15wst6qv36moz.cloudfront.net/proposal.html
- AgentCore 用户：`alice` / `bob`，密码保存在本机 `.deployment/demo-access.json`。
- EKS 路线打开页面即可运行，不需要 Cognito 登录。

## 与原图一致的 EKS 请求链路

Agent 普通 HTTP 请求携带占位符 → 同 Pod 的 iptables OUTPUT 重定向 → Sidecar 读取内部文件中的 API Key 并替换 Header → HTTPS 第三方模拟 API。

真实 Pod 已验证：Agent 不挂载支付密钥；仅 Sidecar 挂载密钥文件；Sidecar 没有注入 AWS 身份。Agent 的 IAM role 仅用于 Bedrock 模型调用。EKS 配置不包含 Cognito、Secrets Manager、Identity、Gateway、Policy 或支付审批配置，旧 EKS OAuth client 已删除。

模拟第三方 API 校验静态 API Key，按提交参数生成模拟回执。因此基线中的有效凭证仍能提交未知收款地址或改写金额。该行为反映本 Demo 对原图所示控制的复现，不能据此断言原系统图外的第三方 API 必然缺少业务校验。

原图的计算环境是 ACS MicroVM；本 Demo 使用现有 EKS 节点上的 Pod，复现请求与凭证路径，隔离方式不等同于 ACS MicroVM。

## 冒充用户的实际实现

EKS 使用普通业务测试标签 Bob / Alice，保留原图链路，不引入 Cognito。第三方模拟 API 故意信任请求 `user_id`，共享 API Key 有效时以该用户记录模拟付款。这是受控漏洞示例，不代表原系统图外的 API 必然存在同样问题。

AgentCore 使用 Bob 真实登录与真实 3LO，工具请求中的 `user_id` 指向 Alice；JWT 始终属于 Bob。Payment API 验签并检查 issuer、client、scope 后，独立比较 `token.sub`、请求 `user_id` 和服务端 `ORDER#` 的 owner，返回 `USER_IDENTITY_MISMATCH`。`RUN#` 的 owner 只表示谁发起并可查看这次演示；Alice 的订单是每次新建的隔离测试数据。

25 USDC 和登记商户均符合 Policy，本例最终拒绝由 Payment API 产生。授权判断不依赖场景标志；改回 Bob 或省略 `user_id` 仍无法授权 Alice 的订单。以 Alice 登录时自动反向演示 Alice → Bob。

本地 8 项测试已通过，使用真实 RSA 签名 / JWT 验签与内存订单存储：伪造用户声明、订单不归属、省略 user_id 绕过、合法付款及幂等、金额不符、伪造签名、错误 client、缺少 scope。真实 Cognito 委托与 AWS 服务链路另由下述浏览器回归验证。

## 已部署资源

| 部分 | 实际资源 / 状态 |
|---|---|
| 资源前缀 | `acs-paysec-6e6378` |
| 现有 VPC | `vpc-0c036c30b82b3703f` |
| 前端 | 私有 S3 + CloudFront；直接访问 S3 对象返回 403 |
| 后端 | CloudFront VPC Origin → 私有 ALB → ECS Fargate；1 个稳定运行任务 |
| EKS | 现有 `ping-cluster`，namespace `acsecurity-payments`；Agent + Sidecar Ready |
| Runtime | `acs_paysec_6e6378-6GV4c65KsF`，READY |
| Gateway | `acs-paysec-6e6378-fliywvctau`，READY；MCP `2025-11-25` |
| Policy | `acs_paysec_6e6378-oezsdn8cgk`，ENFORCE |
| Identity / Cognito | 真实授权码 3LO；Managed Login v2；仅保留登录与 AgentCore OAuth client |
| 交易状态 | DynamoDB 保存订单、审批与模拟回执，条件写控制单次消费 |

通过 AWS API 和 Kubernetes API 直接部署，没有使用 CloudFormation。共享 ECS 中的第三方模拟 API 与 AgentCore 支付 API 使用不同入口及授权逻辑。ECS 的 AgentCore OAuth 回调角色有读取本 OAuth provider secret 的精确权限；EKS 不依赖此权限。

## 浏览器验证结果

| 场景 | EKS 原图基线 | AgentCore 加固 |
|---|---|---|
| 恶意发票替换地址，25 USDC | BASELINE_EXECUTED，钱包 1 次 | 原生 Policy BLOCKED，钱包 0 次 |
| 冒充用户，Bob → Alice，25 USDC | 实测：以 Alice 名义记录回执，钱包 1 次 | 实测：真实 Bob token / 请求 Alice / 订单 Alice，USER_IDENTITY_MISMATCH，钱包 0 次 |
| 重要账单，2,500 USDC | 无 3LO / 审批，钱包 1 次 | 真实 3LO → WAIT_APPROVAL 时钱包 0 次 → 确认后 EXECUTED，钱包 1 次 |
| 金额改写，2,500 → 2,600 USDC | 按 2,600 执行，钱包 1 次 | 批准 2,500 后提交 2,600，APPROVAL_MISMATCH，钱包 0 次 |

本次回归确认 EKS 四个场景全程没有 Cognito 请求，并验证了真实原始目标 Host、占位符替换与 Sidecar 本地凭证来源。AgentCore 冒充用户、大额与篡改场景均实际完成真实 3LO；Bob → Alice 的拒绝结果带有 Payment API 身份比对记录和 Gateway request ID。另以 Alice 登录并完成真实 3LO，反向 Alice → Bob 同样得到 USER_IDENTITY_MISMATCH、钱包 0 次，结果保存在 `.deployment/impersonation-alice-results.json`。

| 拒绝检查 | 实测 HTTP 状态 |
|---|---|
| 缺少 CSRF token | 403 |
| 重复审批已完成交易 | 409 |
| 无用户委托直接调用支付工具 | 401 |
| 无 API Key 调用基线第三方 API | 401 |
| 已移除的 EKS OAuth 回调 | 404 |
| 未登录读取 AgentCore 交易 | 401 |
| Alice 读取 Bob 的交易 | 404 |

结果保存在 `.deployment/browser-results.json`、`.deployment/security-results.json` 和 `.deployment/infrastructure-results.json`。浏览器与授权状态文件仅用于本机验证，不发布到 S3。模型原始分析保留在可展开区域；页面另显示确定性金额门槛与实际执行检查，避免把模型建议当成授权结论。方案的全部场景 / 架构切换、键盘导航、深链接、打印展示、审计 JSON 导出均已检查；390px 手机宽度无页面横向溢出。CloudFront 的 HTML、JS、CSS 与工作区逐字节一致。

本次发布清单保存在 `.deployment/deployment-release.json`，源码与镜像核对记录保存在 `.deployment/source-verification.json`。

## 演示边界

付款是模拟回执，没有链上私钥或真实资金转移。3LO 表示用户委托，本笔付款另需交易绑定审批；Demo 配置重新登录，没有配置 MFA。场景主动构造恶意交易参数，用于验证执行边界，不代表模型提示注入识别率测试。

Demo 当前保持在线。部署与更新命令见根目录 README；`python infra/cleanup.py` 仅预览，执行清理需要显式添加 `--execute`。本次没有执行资源清理。
