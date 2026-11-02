---
name: enforce-coding
description: 编写或修改 Prism C++ 代码时，使用当前命名、签名、格式、协程和资源规则，并运行仓库检查器。
---

# Prism C++ 编码执行

## 执行顺序

1. 读取目标文件、相邻公共/私有头、所属模块 CMake 和相邻测试。
2. 以根目录 `AGENTS.md` 为唯一项目规则来源；本 skill 只负责执行，不复制规则。
3. 先观察目标目录现状，再在修改范围内采用一致的 PascalCase、限定深度和资源模型。
4. 新增公共头、私有头或 `.cpp` 时同步 owner CMake；纯大小写改名使用两步法并检查 Linux 大小写。
5. 修改完成后运行与改动对应的 Style、Conventions、Boundary、Reachability、DocPaths 或 citations 检查。

## 必查点

- 公共声明的输入所有权、输出/错误、取消、半关闭、最终关闭者和 executor 完整。
- 参数默认不超过 2 个，复杂边界最多 3 个；第 4 个参数前先提取职责或 options 结构。
- 有意义的返回值和命名谓词添加 `[[nodiscard]]`；返回类型、`const`、`noexcept` 和 `-> void` 保持项目尾随签名格式。
- 热路径不新增阻塞 I/O、同步 DNS、线程睡眠、忙等待、重复字符串查找或无关类型擦除。
- 跨 `co_await` 的引用、迭代器、span、string_view 和裸指针必须重新取得或转为拥有型捕获。
- 不在签名中新增项目类型别名；短写只使用已登记的 namespace 别名。
- 公共声明使用中文 Doxygen，`.cpp` 只写必要的职责、边界和失败说明。

## 验证

- `node Scripts/CheckPrismStyle.mjs`
- `node Scripts/CheckPrismConventions.mjs`
- `node Scripts/CheckPrismBoundaryEdges.mjs`
- `node Scripts/CheckPrismReachability.mjs`
- `node Scripts/CheckPrismDocPaths.mjs`

构建、测试和进程清理遵守 `AGENTS.md` 的授权边界。检查器结果必须按实际执行范围和已知假阳性解释。

## 相关 Skill

异步与生命周期见 `async-audit`，资源分配见 `audit-memory`，测试见 `test-workflow`，协议接入见 `protocol-handler`。
