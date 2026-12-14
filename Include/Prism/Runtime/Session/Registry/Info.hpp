/**
 * @file Info.hpp
 * @brief SessionRegistry 的公开值模型。
 */

#pragma once

#include <Prism/Account/Runtime.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <cstdint>
#include <string>

namespace Prism::Runtime
{

    /**
     * @struct SessionInfo
     * @brief 按值保存的会话登记信息，快照可整体复制。
     */
    struct SessionInfo
    {
        /** @brief 会话标识。 */
        std::uint64_t Id{0};
        /** @brief 类型化账户身份。 */
        Prism::AccountId AccountId{};
        /** @brief 实际账户租约所属的运行时身份。 */
        Prism::Account::AccountRuntimeIdentity AccountRuntime{};
        /** @brief 接入数据面提供的身份标识。 */
        std::string identity{};
        /** @brief 远端地址。 */
        std::string peer{};
        /** @brief 目标地址。 */
        std::string Target{};
        /** @brief 接入数据面协议类型的数值。 */
        std::uint16_t Protocol{0};
        /** @brief steady_clock 原始 tick，仅供进程内耗时，不得对外序列化。 */
        std::uint64_t StartedAt{0};
        /** @brief TCP accept 的 UTC Unix 毫秒；非正值记为零。 */
        std::uint64_t StartedAtUnixMilliseconds{0};
        /** @brief listener 选定的 worker 身份。 */
        Prism::WorkerId Worker{};
        /** @brief 注册所属配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 接收此会话的 TCP 监听序号，从 1 开始。 */
        std::uint64_t IngressSlot{0};
    };

} // namespace Prism::Runtime
