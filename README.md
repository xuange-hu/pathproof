# pathproof

Network reachability proof engine。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

First-match semantics are explicit; the proof trace lists every rule considered. / Shadowing is proved by network containment, not by string equality.

## 三步跑通

```bash
cd pathproof
python -m pip install -e .
python -m pathproof --rules config/example.rules --query "10.1.2.3 10.0.0.9 22"
python -m pathproof --rules config/example.rules --format json
python -m pathproof --rules config/example.rules --query "192.168.1.5 10.0.0.9 22"
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制退出码。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- First-match semantics are explicit; the proof trace lists every rule considered.
- Shadowing is proved by network containment, not by string equality.
- A world-allow to an administrative port is critical even if a later deny exists.

## 许可

MIT
