/**
 * @file HistogramCatalog.hpp
 * @brief 发布代次的数值归属到持久配置身份映射。
 */
#pragma once

#include <Prism/Telemetry/Statistics/Analysis/HistogramModels.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace Prism::Statistics
{
    /** @brief 账户运行时标识到历史资源标识的映射。 */
    struct HistoryAccount final
    {
        /** @brief 账户运行时数值标识。 */
        std::uint64_t NumericId{0};
        /** @brief 账户的历史资源标识。 */
        std::string Key;
        /** @brief 账户组的历史资源标识。 */
        std::string GroupKey;
    };

    /** @brief 协议实例运行时标识到历史资源标识的映射。 */
    struct HistoryProtocol final
    {
        /** @brief 协议实例的运行时数值标识。 */
        std::uint64_t NumericId{0};
        /** @brief 协议实例的历史资源标识。 */
        std::string Key;
        /** @brief 协议类型的数值标识。 */
        std::uint64_t Type{0};
    };

    /** @brief 入站入口运行时标识到历史资源标识的映射。 */
    struct HistoryIngress final
    {
        /** @brief 入站入口的运行时数值标识。 */
        std::uint64_t NumericId{0};
        /** @brief 入站入口的历史资源标识。 */
        std::string Key;
        /** @brief 用于区分入口的传输类型数值。 */
        std::uint8_t Transport{0};
    };

    /** @brief 冷路径按本代配置编译；观察热路径只携带数值，不查字符串。 */
    struct HistogramCatalog final
    {
        /** @brief 持久实例标识。 */
        std::string InstanceKey;
        /** @brief 本次进程启动的标识。 */
        std::string Incarnation;
        /** @brief 对应的配置代次。 */
        std::uint64_t Generation{0};
        /** @brief 本代账户映射。 */
        std::vector<HistoryAccount> Accounts;
        /** @brief 本代协议实例映射。 */
        std::vector<HistoryProtocol> Protocols;
        /** @brief 本代入站入口映射。 */
        std::vector<HistoryIngress> Ingresses;
        /** @brief 当前工作线程数。 */
        std::uint64_t Workers{0};
        /** @brief 配置采样周期，单位为毫秒。 */
        std::uint64_t Interval{1'000U};
        /** @brief 内存历史字节预算；零表示使用默认内存记录上限。 */
        std::uint64_t MemoryBudgetBytes{0U};
    };
} // namespace Prism::Statistics
