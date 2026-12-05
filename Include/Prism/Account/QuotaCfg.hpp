/** @file QuotaCfg.hpp
 * @brief 并发使用可选上限；字节字段仍表示可归还的内存预约量。
 */
#pragma once
#include <cstdint>
#include <optional>

namespace Prism::Account
{
    /** @brief 账户并发连接、子流和可归还字节预约的限制。 */
    struct QuotaCfg final
    {
        /** @brief 并发连接数上限；空值不施加配置上限，零表示不准入。 */
        std::optional<std::uint32_t> MaxConnections;
        /** @brief 并发子流数上限；空值不施加配置上限，零表示不准入。 */
        std::optional<std::uint32_t> MaxStreams;
        /** @brief 可归还的字节预约上限；零不施加配置上限。 */
        std::uint64_t MaxBytes{0U};
    };
} // namespace Prism::Account
