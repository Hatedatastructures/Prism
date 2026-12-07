---
name: crypto-audit
description: 修改 Prism AEAD、X25519、HKDF、BLAKE3、密钥派生、随机数、证书处理，或协议认证、salt、nonce、时间戳与 AEAD 首包时使用。按协议和实现审查密码学边界与重放边界。
---

# 密码学与重放审计

## 审计原则

先确定协议规范、现有实现和测试向量，再提出要求。HKDF salt、info、随机数来源、密钥长度和 nonce 规则不能凭通用口号强行统一，必须以具体协议和密钥生命周期为依据。

## 先按协议分组

不同协议的认证材料和重放语义不同，不要混用判据：

- **Shadowsocks 2022** — salt 出现在握手与密钥派生层，AEAD nonce 出现在 chunk 编解码层。
- **VMess** — 每 chunk 独立推进的加解密 nonce，配 UUID 凭据。
- **Trojan / VLESS** — 以密码或 UUID 为凭据，重放语义由传输层和上层协议决定。
- **QUIC 与各 TLS 伪装方案** — 认证由 TLS/QUIC 栈承担，不在 Prism 层重复实现。

先确认目标协议、会话范围、密钥范围和实现中的状态容器，再决定是否需要跨连接记忆。

<!-- prism-anchor:shadowsocks2022-salt
type=symbol-set
source=Include/Prism/Protocols/Proxy/Shadowsocks2022/Session/Handshake.hpp, Include/Prism/Protocols/Proxy/Shadowsocks2022/Wire/KeyDerive.hpp
-->
Salt
<!-- /prism-anchor -->

<!-- prism-anchor:shadowsocks2022-nonce
type=symbol-set
source=Include/Prism/Protocols/Proxy/Shadowsocks2022/Wire/Chunk.hpp
-->
Nonce
<!-- /prism-anchor -->

<!-- prism-anchor:vmess-auth-material
type=symbol-set
source=Include/Prism/Protocols/Proxy/Vmess/Wire/Chunk.hpp
-->
Nonce
<!-- /prism-anchor -->

<!-- prism-anchor:trojan-auth-material
type=symbol-set
source=Include/Prism/Protocols/Proxy/Trojan/Wire/Credential.hpp
-->
Password
<!-- /prism-anchor -->

<!-- prism-anchor:vless-auth-material
type=symbol-set
source=Include/Prism/Protocols/Proxy/Vless/Types.hpp
-->
Uuid
<!-- /prism-anchor -->

## 审计步骤

1. 画出输入密钥、派生密钥、salt、info、nonce、associated data 和输出的流向。
2. 核对 BoringSSL API、算法、密钥长度、nonce 长度、tag 长度和失败返回值。
3. 检查 nonce/计数器在同一密钥下不会重复，重置、移动、并发和重连不会破坏状态。
4. 标记认证材料的生成、传输、校验、消费和失效时间点。
5. 确认 nonce、salt、计数器或时间戳在协议规定的作用域内满足唯一性和窗口要求。
6. 检查认证失败发生在明文使用、目标拨号和状态修改之前，且在拨号、写入状态和启动业务流量前返回。
7. 检查重连、并发、进程重启、时钟偏移、缓存过期和内存上限。
8. 检查密钥、私钥和中间材料的存活时间、拷贝、日志和错误传播。
9. 检查 salt/nonce 记忆容器的淘汰、锁定、allocator 和关闭生命周期。

## 禁止未经证实的结论

- 不要求所有 HKDF salt 都随机或所有 info 都采用同一格式。
- 不用密码哈希替代协议规定的密码、UUID、PSK 或密钥派生流程。
- 不把固定算法、固定窗口或"浏览器行为"当作密码学正确性。
- 不记录密钥、明文认证材料或可重放的完整握手数据；完整清单见 `Docs/Standards/Coding.md` 的"敏感数据"。
- 不统一写死 72 小时之类的重放时间窗口；窗口必须来自协议、配置或现有实现。
- 不把只对确实需要跨会话去重的协议持久化历史状态；会话 nonce 不应被无依据地持久化。
- 不用无界容器做防重放缓存；必须有容量和过期策略。

## 验证

每个受影响协议至少覆盖首次请求、重复请求、过期材料、未来时间、错误 tag、重连和并发重复，并运行已有 golden vector、互操作和错误矩阵测试。报告必须引用协议规范、源码调用点或测试向量，区分算法错误、API 误用、密钥生命周期风险和部署配置风险。

## 相关入口

识别和回落见 `recognition-audit`，敏感输出见 `error-leak-audit`。代码风格与接口契约见 `prism-coding-style`。
