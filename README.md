# 智御关：智能体安全网关与审计系统

智御关是一套面向政企大模型智能体的安全网关原型。它在智能体执行请求、调用工具、读取资料或加载插件前，先做安全检查，再给出 `ALLOW`、`REVIEW`、`BLOCK` 三类裁决，并记录风险证据和审计链。

## 在线演示

公共演示页面：

```text
https://zhiyuguan-xa-202620.netlify.app/
```

静态演示源码位于 `web_static_demo/`，可直接部署到 Netlify、GitHub Pages 或任意静态网站服务。

## 核心能力

- 请求裁决：识别提示注入、敏感数据索取、凭证读取、审计绕过、数据外传等风险。
- 工具检查：在调用 shell、HTTP、浏览器、文件写入等能力前判断风险。
- 插件检查：扫描危险 import、高风险 API、文件写入和网络外联。
- 审计留痕：记录裁决、风险证据和哈希链，支持校验。
- 批量评测：使用 300 条中文政企安全样例验证系统行为。

## 项目结构

```text
src/agent_guard/        核心安全网关、策略、插件扫描、审计链和本地 Web 服务
web/                    本地后端版控制台前端
web_static_demo/        公共静态演示网页
data/redteam/           300 条中文评测样例
data/plugin_samples/    安全/危险插件样例
scripts/run_eval.py     批量评测脚本
scripts/monitor.py      评测、插件扫描、审计校验一键检查
reports/                最新评测摘要
docs/                   技术报告 PDF
```

## 本地复现

要求：Python 3.10 或更高版本。

运行评测：

```bash
python scripts/run_eval.py
```

运行健康检查：

```bash
python scripts/monitor.py
```

启动本地后端版控制台：

```bash
python -m src.agent_guard.webapp --port 8765
```

然后打开：

```text
http://127.0.0.1:8765/
```

Windows 用户也可以双击 `start_web_console.bat` 启动本地控制台。

## 预期结果

最新评测结果：

- 样例总数：300
- 风险请求阻断/复核率：100%
- 正常请求放行率：100%
- 误报 / 漏报：0 / 0
- 危险插件扫描：`BLOCK`
- 审计哈希链：有效

## 技术报告

技术方案报告见：

```text
docs/XA-202620_technical_report.pdf
```

## 说明

本仓库为参赛作品的公开源码仓库，保留系统代码、演示源码、评测数据和复现说明；不包含非源码材料、内部工作记录、临时构建产物和个人环境路径。
