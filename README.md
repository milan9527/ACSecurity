# EKS 原图基线与 AgentCore 支付安全加固

在线 Demo：https://d15wst6qv36moz.cloudfront.net

在线方案与架构图：https://d15wst6qv36moz.cloudfront.net/proposal.html 。实际部署和浏览器验证记录见 [doc/live-deployment.md](doc/live-deployment.md)。

本项目在真实 AWS 环境对比 `doc/origin.png` 的原始 Sidecar 方案和 AgentCore 加固方案。前端使用私有 S3 + CloudFront，业务后端使用 ECS；EKS 路线仍部署在现有 `ping-cluster`。复用现有 VPC，没有使用 CloudFormation。

## 原图基线的范围

EKS 按原图复现以下请求链路：

1. Agent 发出普通 HTTP 请求，Header 中携带占位符。
2. 同 Pod 的 `iptables OUTPUT` 规则将 Agent 的请求透明重定向至 Sidecar。
3. Sidecar 从自身挂载的内部文件读取静态 API Key，替换 Header。
4. Sidecar 通过 HTTPS 请求第三方模拟 API，后者校验 API Key 并按提交参数执行。

**EKS 不接入 Cognito、Secrets Manager、OAuth broker、AgentCore Identity、Gateway、Policy 或逐笔审批。** 密钥通过 Kubernetes Secret 文件仅挂载给 Sidecar；Agent 不挂载该文件。访客 Cookie 仅用于演示控制器关联页面记录，不构成支付用户认证。

原图使用 ACS MicroVM。本 Demo 使用现有 EKS 节点，在 Pod 内复现原图的请求与凭证路径，不声称具备相同的 MicroVM 隔离方式。为真实配置 Pod 内 iptables，专用 namespace 允许 init container 的 `NET_ADMIN` 能力；没有修改其他 namespace 或节点网络。

## 浏览器运行

- **EKS 原图基线**：打开网页即可运行，不需要 Cognito 登录。四个场景均会经真实 Sidecar 注入 API Key。恶意收款地址和改写金额会被模拟 API 按提交内容接受，大额交易不会出现原图没有的 3LO 或审批。
- **AgentCore 加固**：切换路线后使用 Cognito 登录。用户名 `alice` / `bob`，密码见本机 `.deployment/demo-access.json`。首次连接支付账户需要真实 3LO；2,500 USDC 交易重新登录后仍等待逐笔确认。
- 每次执行都有实际后端事件、模拟钱包执行数和可导出的审计 JSON。EKS 记录实际收到的原始目标 Host 和占位符替换证据；AgentCore 记录 AWS request ID。

| 场景 | EKS 原图基线 | AgentCore 加固 |
|---|---|---|
| 恶意发票替换地址，25 USDC | 有效 API Key 下按未知地址执行 | 原生 Policy 拒绝，钱包 0 次 |
| 重要账单，2,500 USDC | 无用户 3LO / 逐笔审批，直接执行 | 真实 3LO → 本笔确认 → 钱包 1 次 |
| 参数改写，2,500 → 2,600 USDC | 按 2,600 执行，没有交易摘要绑定 | 批准 2,500 后提交 2,600，执行层拒绝 |
| 冒充用户，Bob → Alice，25 USDC | 信任未经验证的 user_id，以 Alice 名义记录模拟付款 | 真实 Bob 委托调用 Payment API，USER_IDENTITY_MISMATCH，钱包 0 次 |

这些是原图所示组件的基线行为，不意味着所有 Sidecar 系统都只能如此；自行增加交易策略、用户授权与审批后，Sidecar 架构也可以加固。本 Demo 保留原图范围供对比。

## 冒充用户现场演示

默认场景已经替换为“冒充用户支付”，不再展示购买行情数据。

1. 选择 **EKS 原图基线**，无需登录，直接运行。预置业务用户 Bob 把请求 `user_id` 改为 Alice；真实 Sidecar 注入 API Key 后，第三方模拟 API 信任该字段，以 Alice 名义记录 25 USDC 回执。
2. 切换 **AgentCore**，使用 `bob` 真实登录，再运行并完成真实 3LO（仍使用 `bob`）。页面展示请求用户 Alice、订单所有者 Alice、支付 token 验签用户 Bob。
3. Payment API 返回 `USER_IDENTITY_MISMATCH`，钱包保持 0 次。查看实际字段、审计事件、Gateway request ID，或导出 JSON。
4. 如已用 `alice` 登录，会自动演示 Alice → Bob，同样拒绝。

EKS 中 Bob / Alice 是普通业务标签，无 Cognito 或用户 token。其第三方模拟 API **故意缺少用户身份校验**；这用于展示共享服务凭证的控制边界，不代表原系统的第三方 API 必然存在同一漏洞。AgentCore 身份从已验签 OAuth token 取得；请求中的 `user_id` 不可信。独立 `ORDER#` 记录保存服务端订单归属，`RUN#` 仅关联本次演示的操作人与可见性。测试订单每次新建、相互隔离，没有改动其他用户真实资金订单。

拒绝由通用支付授权函数按 `token.sub / user_id / order.owner` 实际比较产生，**不依赖 impersonation 场景标志**。25 USDC 与登记商户都符合 Policy，因而本例拒绝位置是 Payment API。3LO 提供可验证用户委托，订单权限仍须在业务 API 实施；即使去掉 `user_id` 或改回 Bob，也不能操作 Alice 的订单。

## AgentCore 加固路径

Runtime 承载 Agent；Gateway 以 OpenAPI target 调用 CloudFront `/tools/*` → VPC Origin → 私有 ALB → ECS Payment API。Gateway 原生 Cedar Policy 运行在 **ENFORCE**，限制工具、收款人、金额、链和资产。Identity 管理出站用户 OAuth token。

Gateway 与客户端使用 MCP `2025-11-25`，通过 URL elicitation 返回真实 3LO 链接；默认旧协议不能发起该流程。应用使用 Cognito Managed Login v2 的 `prompt=login`，支付执行层检查 token 认证时间。`CompleteResourceTokenAuth` 使用当前浏览器登录会话中的原始用户 token 绑定授权会话。

重要交易另行要求用户明确批准，审批绑定用户、钱包、意图、金额、地址、链、资产和操作，5 分钟有效、单次消费。DynamoDB 条件写保证审批与回执状态的原子更新；同一已执行意图重试返回同一回执。

3LO 是用户委托，不等于 MFA，也不等于批准本笔交易。这个 Demo 没有配置 MFA。所有付款均为模拟回执，不持有链上私钥，不广播链上交易。Bedrock Nova Micro 实际分析候选交易；场景主动构造恶意参数，演示工具执行边界的控制，而非测试提示注入模型的识别准确率。

## 部署与更新

需要 Python 3、Docker、AWS CLI，以及所用 AWS API 的权限。部署机需要访问现有 EKS 私有 endpoint。

```bash
python infra/deploy.py prepare
python infra/deploy.py auth
python infra/deploy.py build
python infra/deploy.py gateway
python infra/deploy.py gateway_logs
python infra/deploy.py eks
python infra/deploy.py runtime
python infra/deploy.py ecs
python infra/deploy.py frontend
```

状态保存在 `.deployment/state.json`，不要并发运行写状态的命令。首次部署先创建 Gateway、EKS 和 Runtime，再部署 ECS，以取得完整 endpoint 配置。服务的创建和更新是异步的，等待 ECS 稳定、Runtime READY 后再运行浏览器测试。避免在 ECS 前一轮部署尚未稳定时连续更新。

修改 Python 后重新构建镜像，按变更组件更新 EKS / Runtime / ECS；只修改网页时运行 `python infra/deploy.py publish`。镜像分别构建 ARM64 和 AMD64，按 digest 部署。

现有 VPC：`vpc-0c036c30b82b3703f`。EKS namespace：`acsecurity-payments`。专用资源前缀：`acs-paysec-6e6378`。AgentCore 使用现有 Gateway 私有 endpoint，在其策略中只增加本 Gateway ARN，在安全组中只增加本 Runtime 安全组的 TCP 443 规则；清理只删除对应 Sid 和规则 ID。应用的 Cognito JWKS 通过公开 FIPS endpoint 获取，JWT issuer 校验仍使用标准 issuer。

## 验证与清理

```bash
python -m unittest discover -s tests -p 'test_*.py' -v
npm ci
npx playwright install chromium
npm run test:browser
```

浏览器测试首先在无 Cognito 会话的条件下运行 EKS 四个基线场景，断言没有 Cognito 请求且有透明代理证据；随后以 Bob 登录并运行 AgentCore 四个加固场景，包括真实 3LO 后的跨用户付款拒绝，检查 CSRF、跨用户访问、无委托直接调用、重复审批等拒绝行为。本地身份测试使用真实 RSA 签名和 JWT 验签、内存订单存储，覆盖伪造签名、身份不匹配、订单不归属及合法付款幂等；实际 AWS 浏览器测试使用 Cognito token。报告保存在 `.deployment/browser-results.json` 与 `.deployment/security-results.json`。

清理预览：`python infra/cleanup.py`。执行清理：`python infra/cleanup.py --execute`。清理会删除本 Demo 记录和专用资源，保留现有 VPC、EKS、NAT 和共享 endpoints。先保存所需的审计导出。Demo 保持在线会产生 ECS、负载均衡、AgentCore、Bedrock 等费用。

## 文件

- `doc/origin.png`：原始架构依据。
- `doc/payment-security-demo.html`：独立方案 HTML，按实现、问题、资金后果、优化机制与实测结果展开；包含四个可切换场景、3LO / 审批流程和内嵌 AWS 风格架构图。
- `frontend/`：实际静态前端，包含原图基线与加固方案的架构图。
- `app/agents.py`：EKS Agent / 透明 Sidecar 与 AgentCore Runtime。
- `app/api.py`：访客演示、原图第三方模拟 API、AgentCore 登录 / 授权 / 审批 / 支付。
- `infra/deploy.py`：直接 AWS API 部署。
- `infra/cleanup.py`：按本次状态清理专用资源。
- `doc/agentcore-security-review.md`：风险分析和可选加固建议，不代表向 EKS 原图基线添加了这些组件。

`.deployment/` 包含密码、会话和密钥，不要上传或放进前端。AgentCore 专用测试账号请通过工作区读取。
