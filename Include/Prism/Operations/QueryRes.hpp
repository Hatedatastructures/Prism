/**
 * @file QueryRes.hpp
 * @brief Operations 查询结果状态和值模型。
 */

#pragma once

#include <Prism/Statistics/Statistics.hpp>
#include <Prism/Operations/Metrics.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Operations/QueryPage.hpp>
#include <Prism/Operations/ScopeModel.hpp>
#include <Prism/Operations/AdminModel.hpp>

#include <cstdint>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Operations
{
    /** @brief 管理查询唯一结果状态。 */
    enum class QueryStatus : std::uint8_t
    {
        /** @brief 查询成功，结果可携带对应值。 */
        Ok,
        /** @brief 查询处理器或所需能力不可用。 */
        Unavailable,
        /** @brief 请求的目标未找到。 */
        NotFound,
        /** @brief 查询处理失败。 */
        Failed,
        /** @brief 查询参数或范围无效。 */
        Invalid,
    };

    /** @brief 查询结果的空值、快照、分页或管理模型。 */
    using QueryPayload =
        std::variant<std::monostate, Prism::Statistics::HealthSnapshot, MetricsSnapshot,
                     Prism::Statistics::GenerationSnapshot, ConfigurationSnapshot,
                     Page<Prism::Statistics::WorkerSnapshot>, Page<Prism::Statistics::AccountSnapshot>,
                     Page<Prism::Statistics::SessionSnapshot>, Page<Prism::Statistics::StreamSnapshot>,
                     Page<Prism::Statistics::TaskSnapshot>, Prism::Statistics::EventPage, ManagementPayload>;

    /** @brief owning 查询结果、公开消息与固定 fault 值。 */
    struct QueryRes final
    {
        /** @brief 对应请求的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 本次查询的结果状态。 */
        QueryStatus Status{QueryStatus::Unavailable};
        /** @brief 按值持有的结果载荷；无载荷时可为 monostate。 */
        QueryPayload Value{};
        /** @brief 可公开的结果说明；工厂方法设置固定消息或空文本。 */
        std::string Message{};
        /** @brief 查询关联的领域及原生失败值，默认表示成功。 */
        Prism::Fault::Failure Failure{};

        /**
         * @brief 构造能力不可用的查询结果。
         * @param Correlation 对应请求的关联标识。
         * @return 状态为 Unavailable、载荷为空且消息为 handler_unavailable 的结果。
         */
        [[nodiscard]] static auto Unavailable(const Prism::RequestId Correlation)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Unavailable, std::monostate{},
                               "handler_unavailable"};
        }

        /**
         * @brief 构造目标未找到的查询结果。
         * @param Correlation 对应请求的关联标识。
         * @return 状态为 NotFound、载荷为空且消息为 stream_not_found 的结果。
         */
        [[nodiscard]] static auto NotFound(const Prism::RequestId Correlation)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::NotFound, std::monostate{}, "stream_not_found"};
        }

        /**
         * @brief 构造查询无效的结果。
         * @param Correlation 对应请求的关联标识。
         * @return 状态为 Invalid、载荷为空且消息为 invalid_query 的结果。
         */
        [[nodiscard]] static auto Invalid(const Prism::RequestId Correlation)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Invalid, std::monostate{}, "invalid_query"};
        }

        /**
         * @brief 构造查询失败的结果。
         * @param Correlation 对应请求的关联标识。
         * @param Failure 按值接收并保留的失败值。
         * @return 状态为 Failed、载荷为空且消息为 handler_failed 的结果。
         */
        [[nodiscard]] static auto Failed(const Prism::RequestId Correlation, Prism::Fault::Failure Failure)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Failed, std::monostate{}, "handler_failed", Failure};
        }

        /**
         * @brief 构造携带会话分页的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的会话分页。
         * @return 状态为 Ok、载荷拥有该分页的结果。
         */
        [[nodiscard]] static auto Sessions(const Prism::RequestId Correlation,
                                           Page<Prism::Statistics::SessionSnapshot> Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带健康快照的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的健康快照。
         * @return 状态为 Ok、载荷拥有该快照的结果。
         */
        [[nodiscard]] static auto Health(const Prism::RequestId Correlation,
                                         Prism::Statistics::HealthSnapshot Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带指标快照的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的指标快照。
         * @return 状态为 Ok、载荷拥有该快照的结果。
         */
        [[nodiscard]] static auto Metrics(const Prism::RequestId Correlation, MetricsSnapshot Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带配置代次快照的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的代次快照。
         * @return 状态为 Ok、载荷拥有该快照的结果。
         */
        [[nodiscard]] static auto Generation(const Prism::RequestId Correlation,
                                             Prism::Statistics::GenerationSnapshot Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带公开配置快照的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的配置快照；写入方须保证 JSON 不含内联秘密。
         * @return 状态为 Ok、载荷拥有该快照的结果。
         */
        [[nodiscard]] static auto Configuration(const Prism::RequestId Correlation,
                                                ConfigurationSnapshot Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带工作线程分页的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的工作线程分页。
         * @return 状态为 Ok、载荷拥有该分页的结果。
         */
        [[nodiscard]] static auto Workers(const Prism::RequestId Correlation,
                                          Page<Prism::Statistics::WorkerSnapshot> Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带账户分页的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的账户分页。
         * @return 状态为 Ok、载荷拥有该分页的结果。
         */
        [[nodiscard]] static auto Accounts(const Prism::RequestId Correlation,
                                           Page<Prism::Statistics::AccountSnapshot> Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带流分页的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的流分页。
         * @return 状态为 Ok、载荷拥有该分页的结果。
         */
        [[nodiscard]] static auto Streams(const Prism::RequestId Correlation,
                                          Page<Prism::Statistics::StreamSnapshot> Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带任务分页的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的任务分页。
         * @return 状态为 Ok、载荷拥有该分页的结果。
         */
        [[nodiscard]] static auto Tasks(const Prism::RequestId Correlation,
                                        Page<Prism::Statistics::TaskSnapshot> Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }

        /**
         * @brief 构造携带事件分页的成功结果。
         * @param Correlation 对应请求的关联标识。
         * @param Value 按值接收的事件分页。
         * @return 状态为 Ok、载荷拥有该分页的结果。
         */
        [[nodiscard]] static auto Events(const Prism::RequestId Correlation,
                                         Prism::Statistics::EventPage Value)
            -> QueryRes
        {
            return QueryRes{Correlation, QueryStatus::Ok, std::move(Value), {}};
        }
    };
} // namespace Prism::Operations
