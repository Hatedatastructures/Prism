---
name: recognition-audit
description: 修改协议识别、preread、TLS ClientHello/ServerHello、ALPN、SNI、ECH、回落或 scheme 执行时，审查识别正确性、握手兼容性和数据保全。
---

# 协议识别与 TLS 审计

## 当前入口

识别流程位于 `Include/Prism/Runtime/Recognition/`、`Src/Prism/Runtime/Recognition/` 和 `Src/Prism/Runtime/Session/Recognition/`。入口探测、TLS record/ClientHello 分析、admission、typed protocol/carrier binding 和回落由不同 owner 负责；先读取真实入口和 preread 所有权。

## 审计流程

1. 记录每个检测入口、最短输入、最多预读量、可能的误判和未知结果。
2. 检查 preread 是否完整交给后续握手，未消费数据不会丢失、重复或跨 owner 失效。
3. 核对 TLS record、handshake、extension、key share、ALPN 和 SNI 的长度与边界。
4. 检查客户端、服务端和回落路径的角色语义，不混用 ALPN/SNI 要求。
5. 检查 ECH、TLS 伪装、scheme 失败和未知协议的状态转换、缓冲区和关闭顺序。
6. 检查识别失败不会绕过认证、错误拨号、开放转发或回显内部实现与密钥材料。

## 约束

- 检测结果不是认证结果，handler 仍必须完成认证和输入校验。
- 回落必须是显式设计，不是所有认证失败的默认动作。
- 不固定要求某个浏览器指纹、扩展顺序或后量子 key share 长度；以当前源码、库定义和规范为准。
- 不用固定响应长度或伪造 Web 服务替代协议兼容性证明。

## 验证

覆盖每种已支持协议、未知首包、最短/截断输入、TLS 内协议、错误 SNI、ALPN 不匹配、ECH 失败、scheme 失败、认证失败和 preread 重放。兼容性结论应与抓包、TLS 测试或互操作结果交叉验证。

## 相关 Skill

协议接入见 `protocol-handler`，密码学见 `crypto-audit`，认证重放见 `replay-audit`，敏感输出见 `error-leak-audit`。
