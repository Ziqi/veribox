<!-- mcp-name: io.github.Ziqi/veribox -->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Ziqi/veribox/main/assets/veribox-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Ziqi/veribox/main/assets/veribox-light.svg" />
    <img alt="veribox" src="https://raw.githubusercontent.com/Ziqi/veribox/main/assets/veribox-light.svg" width="360" />
  </picture>
</p>

<p align="center">
  <strong>面向 AI Agent 的只写 Ed25519 收据日志与离线校验库，提供 Go 与 Python 实现，零第三方核心依赖。</strong>
</p>

<p align="center">
  <a href="https://github.com/Ziqi/veribox/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-111827?style=flat-square" /></a>
  <a href="https://pypi.org/project/veribox/"><img alt="PyPI" src="https://img.shields.io/badge/pypi-veribox-111827?style=flat-square" /></a>
  <img alt="零核心依赖" src="https://img.shields.io/badge/dependencies-0%20core%20deps-0F766E?style=flat-square" />
</p>

<p align="center">
  <a href="https://github.com/Ziqi/veribox/blob/main/README.md">English</a> ·
  <a href="https://github.com/Ziqi/veribox/blob/main/SPEC_V0_1.md">格式规范 v0.1</a> ·
  <a href="https://github.com/Ziqi/veribox/tree/main/vectors">24 组跨语言向量</a> ·
  <a href="https://github.com/Ziqi/veribox/blob/main/SECURITY.md">安全边界</a>
</p>

---

如果 Agent 与审计日志运行在同一操作系统 UID 下，被攻陷的进程可以直接截断或改写历史日志。`veribox` 通过独立操作系统用户运行的 Go `AF_UNIX` 守护进程隔离写入与签名权限，基于 RFC 8785 (JCS)、SHA-256 哈希链与 Ed25519 签名生成收据，并支持用 Go（`go 1.24` 标准库）或 Python（`>=3.9` 纯标准库）离线校验。

## 安装

```bash
pip install veribox
# 可选：安装 cryptography>=41.0 启用 OpenSSL 验签加速
pip install "veribox[fast]"
```

```bash
go get github.com/Ziqi/veribox/go@v0.1.0
```

## 快速上手

在 Python 中生成一条收据链，并用固定公钥与签名检查点离线校验：

```python
import veribox

kp = veribox.generate_keypair()
rec = veribox.Recorder("sess-prod-01", kp.private_key)
rec.record_mcp_tool_call(
    server_name="postgres-mcp", tool_name="query", call_id="c-1",
    arguments={"sql": "SELECT count(*) FROM orders"}, result={"count": 128},
    decision="allow", policy_id="cedar:readonly-v1", include_arguments=True,
)
cp = veribox.canonicalize(rec.checkpoint())
res = veribox.verify_chain_jsonl(rec.to_jsonl(), trusted_public_keys=[kp.public_key], checkpoint_json=cp)
print(f"OK session={res.session_id} receipts={res.count} checkpoint={res.checkpoint_verified} unpinned={res.unpinned_signer}")
```

```text
OK session=sess-prod-01 receipts=1 checkpoint=True unpinned=False
```

### CLI 与独立权限 Go 守护进程

Go 二进制（`veribox`）与 Python 命令行（`veribox` / `python3 -m veribox`）使用相同的子命令和参数；跨权限 `sink` 守护进程由 Go 二进制提供。

```text
$ veribox keygen --out sink.key.json
key_id=ed25519:b9c2a1e55328c2a8 public_key=cXo1ECDwyWaEH1Ny3IrC-0bynipg1XComeMz1K69FRQ wrote=sink.key.json

$ veribox sink --socket /var/run/veribox.sock --key sink.key.json --log session.vbox.jsonl --checkpoint checkpoint.json

$ veribox verify --log session.vbox.jsonl --checkpoint checkpoint.json --trusted-key cXo1ECDwyWaEH1Ny3IrC-0bynipg1XComeMz1K69FRQ
OK session=sess-xlang receipts=1 head_seq=0 head_sha256=e82d47ed6074771c9d9ff410f3c84845777fbdc926edd68c25a1d1d9f412bb50 checkpoint=true unpinned_signer=false
```

生产环境校验时务必传入 `--trusted-key`；省略可信公钥时结果会显式标记 `unpinned_signer=true`。

```text
+--------------------------+  AF_UNIX SOCK_STREAM (0620,       +-----------------------------+
| Agent / MCP 客户端        |  只写提交, Linux SO_PEERCRED      | veribox sink (Go 独立用户)   |
| UID: agent               |  或自定义 PeerCredFunc)           | UID: veribox (0700 / 0400)  |
+--------------------------+ --------------------------------> +-------------+---------------+
                                session_id + profile + body                  |
                                                                             v
                  receipt_core (prev_receipt_sha256) -> RFC 8785 JCS -> SHA-256 + Ed25519
                                                                             |
                                                                             v
                                                               +-----------------------------+
                                                               | .vbox.jsonl + checkpoint    |
                                                               | Go / Python 离线校验        |
                                                               +-----------------------------+
```

`veribox sink` 运行在独立操作系统 UID 下，独占 `0700` 日志目录与 `0400` 私钥。重启时会先用自身公钥校验既有日志与检查点，校验失败则拒绝启动，校验通过后才以 `O_APPEND` + `fsync` 继续追加。

## 生态集成

- **文档字符偏移校验（`google/langextract` -> `wire.evidence.v1`）**：`veribox.integrations.langextract` 无需安装 `langextract`，可直接接收 `AnnotatedDocument` 对象或 JSON 字典，逐条核对 `CharInterval(start_pos, end_pos)` 与原文切片，输出仅含偏移量与 SHA-256 摘要的 `wire.evidence.v1` 数据（不含原文文本）。CLI 退出码：`0` 通过、`2` 警告、`1` 失败或读取错误：
  ```bash
  veribox verify-grounding annotated_doc.json --session-id sess-doc-01
  ```
- **Google ADK 回调**：`veribox.integrations.google_adk.VeriboxADKCallbacks` 适配 `LlmAgent` 的 `before_tool_callback`、`after_tool_callback` 与 `on_tool_error_callback` 三个钩子，运行时无需安装 `google-adk`，可写入本地 `Recorder` 或远程 `SinkClient`。仓库附带 ADK 与 DeepMind MultiVerse 联调脚本（支持纯 Python 模式或通过 `--go-sink --go-bin /path/to/veribox` 接入 Go 守护进程）：
  ```bash
  python3 examples/google_adk_multiverse_demo.py
  ```
- **本地只读 MCP 服务（`stdio`）**：`veribox mcp`（或 `uvx --from veribox veribox mcp`）提供基于标准库的只读 JSON-RPC 2.0 `stdio` 服务，单帧上限 `4 MiB`，不接触签名私钥，也不回显被校验文件内容。包含 3 个工具：`veribox_verify_chain`、`veribox_verify_detached`、`veribox_verify_grounding`。

## 线缆格式、测试向量与安全边界

完整协议见 [`SPEC_V0_1.md`](https://github.com/Ziqi/veribox/blob/main/SPEC_V0_1.md)。Go 与 Python 实现共同遵循以下约束：

- **严格解析与规范化**：拒绝重复键、孤立 UTF-16 代理项、非 LF 行分隔符、逗号小数秒以及超出 `±(2^53-1)` 的整数，并按 RFC 8785 (JCS) 编码后再算哈希，避免不同语言得到不同结果。
- **域分离签名与检查点**：采用 RFC 8032 Ed25519，收据与检查点分别使用 `veribox:v0.1:receipt\x00` 与 `veribox:v0.1:checkpoint\x00` 前缀，拒绝非规范标量（`S >= L`）、非规范点编码与全部 8 个低阶 Edwards25519 扭转点。检查点用于检测日志尾部截断与历史分叉。
- **内置数据结构**：内置 `mcp.tool_call.v1` 与 `payment.mandate.v1`（校验金额上限与纳秒级过期时间；可选字段兼容银联 APOP 与 Visa CE 3.0 离线记录，与任何卡组织无从属关系），另支持 `wire.evidence.v1` 及自定义格式。
- **跨语言向量与性能**：Go 与 Python 实现均通过 [`vectors/golden_vectors.json`](https://github.com/Ziqi/veribox/blob/main/vectors/golden_vectors.json) 全部 24 组测试向量。Apple M5 Pro（`darwin/arm64`）单核实测：Go `SealReceipt` `16.6 us/op`、`VerifyReceipt` `33.3 us/op`；纯 Python `verify_chain_jsonl`（含检查点校验）`4.13 ms/op`（安装 `veribox[fast]` 可获 OpenSSL 加速）。

本地运行 Go 与 Python 测试套件：

```bash
cd go && go test -count=1 -race ./...
cd ../python && PYTHONPATH=src pytest -q
```

安全边界（详见 [`SECURITY.md`](https://github.com/Ziqi/veribox/blob/main/SECURITY.md)）：
- `veribox` 只负责事后离线证明执行轨迹与检测篡改，不拦截已获授权的错误调用（权限判定应由 Cedar 等策略引擎完成）。
- 守护进程签名证明的是守护进程观测并记录了该事件；用户授权意图需要由签发方独立签名的授权凭据证明，再将其摘要写入收据载荷。
- 宿主机 `root` 提权、独立 `veribox` 用户或私钥失陷，以及最近一次已持久化或外部备份检查点之后的新增事件被截断，均超出本地威胁模型范围。部署时请保持每个会话使用独立的 `SinkServer` Socket 与日志文件。

## 许可证与引用

本项目采用 [Apache License 2.0](https://github.com/Ziqi/veribox/blob/main/LICENSE) 开源协议。

```bibtex
@software{xiao2026veribox,
  author  = {Xiao, Ziqi},
  title   = {veribox: Append-Only Ed25519 Receipt Log and Offline Verifier for AI Agents},
  year    = {2026},
  url     = {https://github.com/Ziqi/veribox},
  license = {Apache-2.0}
}
```
