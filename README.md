# pathproof


[![ci](https://github.com/xuange-hu/pathproof/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/pathproof/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/pathproof/releases/tag/v1)

Network reachability proof engine。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

First-match semantics are explicit; the proof trace lists every rule considered. / Shadowing is proved by network containment, not by string equality.

## 三步跑通

```bash
cd pathproof
python -m pip install "pathproof @ git+https://github.com/xuange-hu/pathproof@v1"
python -m pathproof --rules config/example.rules --query "10.1.2.3 10.0.0.9 22"
python -m pathproof --rules config/example.rules --format json
python -m pathproof --rules config/example.rules --query "192.168.1.5 10.0.0.9 22"
```

第一条命令输出：

```text
pathproof report
  rules       : 3
  query       : 10.1.2.3 10.0.0.9 22
  verdict     : ALLOW
  findings    : 1
  trace: line 2: ALLOW matched -> ALLOW
  [critical] PP002 example.rules:4 broad allow to sensitive port
             evidence: ALLOW 0.0.0.0/0 10.0.0.9 22 port=22
  note: first-match semantics assumed; verify your firewall's actual evaluation order
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制 findings 退出码；解析或 I/O 错误固定退出 2。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- First-match semantics are explicit; the proof trace lists every rule considered.
- Shadowing is proved by network containment, not by string equality.
- A world-allow to an administrative port is critical even if a later deny exists.

## 许可

MIT
