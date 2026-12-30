/**
 * @file Admin.hpp
 * @brief Overview、入口、组、协议、Operation 与 Trace 查询。
 */
#pragma once

#include <Prism/Application/Admin/Model/Admin.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Commands/Query/SnapshotBuilder.hpp>
#include <Prism/Application/Configuration/Model/Config.hpp>
#include <Prism/Application/RunSnapshot.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Infra/Memory/Metrics.hpp>
#include <Prism/Runtime/Network/TrafficCounter.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Application::OperationsManagementQueries
{
    /** @brief 管理查询的拥有型结果。 */
    using QueryRes = Prism::Operations::QueryRes;

    /**
     * @brief 从当前目录定位绑定的账本所有者。
     * @param State 控制线程借用的应用状态。
     * @param Key 已配置的稳定账户键。
     * @return 账户不存在或未装配持久化时为空。
     */
    [[nodiscard]] auto FindBudget(const RuntimeState& State, std::string_view Key)
        -> std::shared_ptr<Prism::Account::XferBudget>;

    /**
     * @brief 将已授权的额度调整提交到当前代次的账户账本。
     * @param State 按值保活的控制线程运行状态。
     * @param Command 拥有账户、代次、周期、修订、调整参数和幂等键的命令。
     * @return 等待持久回执，返回完成、冲突、拒绝或不可用状态。
     */
    [[nodiscard]] auto AdjustUsage(std::shared_ptr<RuntimeState> State, Prism::Operations::AdjustCommand Command)
        -> boost::asio::awaitable<Prism::Operations::CommandResult>;

    /**
     * @brief 查询同一时刻的历史序列。
     * @param State 控制线程同步借用的状态。
     * @param Read 按顺序读取的查询条件。
     * @param Correlation 关联请求的编号。
     * @return 返回历史窗口，未启用统计时不可用。
     */
    [[nodiscard]] auto MakeHistory(const RuntimeState& State, const Prism::Operations::HistoryRead& Read,
        Prism::RequestId Correlation)
        -> QueryRes;

    /**
     * @brief 查询已发布账户的当前周期。
     * @param State 按值保活的运行时。
     * @param Read 自持有的账户键。
     * @param Correlation 关联请求的编号。
     * @return 等待账本读取，未找到、持久化失败或代次变化时返回对应查询状态。
     */
    [[nodiscard]] auto ReadUsage(std::shared_ptr<RuntimeState> State, Prism::Operations::UsageRead Read,
        Prism::RequestId Correlation)
        -> boost::asio::awaitable<QueryRes>;

    /**
     * @brief 检索当前代次的公开目录，会话只按精确编号查询。
     * @param State 当前控制线程借用的运行时。
     * @param Read 搜索文本与条数限制。
     * @param Correlation 关联请求的编号。
     * @return 匹配项或运行时不可用状态。
     */
    [[nodiscard]] auto Search(const RuntimeState& State, const Prism::Operations::SearchRead& Read,
        Prism::RequestId Correlation)
        -> QueryRes;

    /**
     * @brief 在控制线程为新发布代次建立资源与延迟采样目录。
     * @param State 当前运行状态，未启用统计或管理服务时不采集。
     */
    auto ConfigureHistory(RuntimeState& State)
        -> void;

    /**
     * @brief 读取当前系统时钟的 Unix 毫秒时间。
     * @return 从 Unix 纪元起的毫秒数。
     */
    [[nodiscard]] auto UnixMilliseconds()
        -> std::uint64_t;

    /**
     * @brief 将网络端点格式化为地址和端口。
     * @param Endpoint 同步借用的端点。
     * @return 地址和端口文本；包含冒号的地址加方括号。
     */
    [[nodiscard]] inline auto EndpointText(const auto& Endpoint)
        -> std::string
    {
        auto Address = Endpoint.address().to_string();
        if (Address.find(':') != std::string::npos)
            Address = "[" + Address + "]";
        return Address + ":" + std::to_string(Endpoint.port());
    }

    /**
     * @brief 从值列表按偏移游标复制一页。
     * @tparam Range 可查询大小并可重复遍历的值序列。
     * @param Values 同步借用的有序值序列。
     * @param Request 偏移游标与分页上限。
     * @return 拥有元素副本、下一个偏移和更多标志的分页；越界游标返回空页。
     */
    template <typename Range>
    [[nodiscard]] inline auto PageByOffset(const Range& Values, const Prism::Operations::PageRequest& Request)
        -> Prism::Operations::Page<std::ranges::range_value_t<const Range>>
    {
        Prism::Operations::Page<std::ranges::range_value_t<const Range>> Result;
        const std::size_t Size = std::ranges::size(Values);
        const auto Start = static_cast<std::size_t>((std::min<std::uint64_t>)(Request.Cursor, Size));
        const auto Count = (std::min)(Request.BoundedLimit(), Size - Start);
        if (Count != 0U)
        {
            using Distance = std::ranges::range_difference_t<const Range>;
            const auto First = std::ranges::next(std::ranges::begin(Values), static_cast<Distance>(Start));
            Result.Items.assign(First, std::ranges::next(First, static_cast<Distance>(Count)));
        }
        Result.NextCursor = Start + Count;
        Result.HasMore = Result.NextCursor < Size;
        return Result;
    }

    /**
     * @brief 按协议装配使用的内建目录查找统计身份。
     * @param Builtin 同步借用的内建协议键，独立于用户配置的实例名称。
     * @return 匹配协议时返回统计类型数值，载体或未知项返回空值。
     */
    [[nodiscard]] auto ProtocolTypeForBuiltin(const std::string_view Builtin)
        -> std::optional<std::uint64_t>;

    /**
     * @brief 从配置代次和运行状态生成协议快照。
     * @param State 同步借用的应用运行状态。
     * @param Generation 同步借用的运行代次，须持有配置代次。
     * @return 每个配置协议的快照；QUIC 活动会话计数保持不可用。
     */
    [[nodiscard]] auto MakeProtocolSnapshots(const RuntimeState& State,
        const Prism::Application::RunGenSnap& Generation)
        -> std::vector<Prism::Operations::ProtocolSnapshot>;

    /**
     * @brief 将可用的进程和 worker 内存数据写入快照。
     * @param State 同步借用的运行状态。
     * @param[in,out] Result 接收可用内存数据的快照。
     * @note worker 条目追加到 Result；无进程资源时仅尝试读取系统进程内存。
     */
    auto PopulateMemorySnapshot(const RuntimeState& State, Prism::Operations::MemorySnapshot& Result)
        -> void;

    /**
     * @brief 汇总进程、代次及资源的管理总览。
     * @param State 同步借用的运行时句柄，可为空。
     * @param Correlation 结果关联标识。
     * @param Health 用于总览的健康快照。
     * @return 总览结果；运行时、进程或活动代次不可用时返回 Unavailable。
     */
    [[nodiscard]] auto MakeOverview(const std::shared_ptr<RuntimeState>& State,
        const Prism::RequestId Correlation, const Prism::Statistics::HealthSnapshot& Health)
        -> QueryRes;

    /**
     * @brief 汇总并分页返回配置账户组。
     * @param State 同步借用的运行时句柄，可为空。
     * @param QueryValue 分页查询条件。
     * @param Correlation 结果关联标识。
     * @return 账户组分页；运行时或活动代次不可用时返回 Unavailable。
     */
    [[nodiscard]] auto MakeGroups(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::GroupsRead& QueryValue, const Prism::RequestId Correlation)
        -> QueryRes;

    /**
     * @brief 汇总并分页返回监听入口。
     * @param State 同步借用的运行时句柄，可为空。
     * @param Request 入口分页条件、健康快照和关联标识。
     * @return 入口分页；运行时或活动代次不可用时返回 Unavailable。
     */
    [[nodiscard]] auto MakeIngresses(const std::shared_ptr<RuntimeState>& State,
        const IngressesQueryRequest& Request)
        -> QueryRes;

    /**
     * @brief 按操作标识降序返回当前保留事件中的管理操作。
     * @details 最新受理定受理时间，末次写入定当前状态。
     * @param State 同步借用的运行时句柄，可为空。
     * @param QueryValue 分页查询条件。
     * @param Correlation 结果关联标识。
     * @return 操作分页；运行时或事件环不可用时返回 Unavailable。
     */
    [[nodiscard]] auto MakeOperations(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::OperationsRead& QueryValue, const Prism::RequestId Correlation)
        -> QueryRes;

    /**
     * @brief 将会话追踪阶段转换为管理名称。
     * @param Stage 会话追踪阶段。
     * @return 静态名称视图；未识别阶段返回 unknown。
     */
    [[nodiscard]] auto StageName(const Prism::Runtime::SessionTraceStage Stage)
        -> std::string_view;

    /**
     * @brief 查询并转换会话追踪记录。
     * @param State 同步借用的运行时句柄，可为空。
     * @param Read 进程、会话、游标及分页条件。
     * @param Correlation 结果关联标识。
     * @return 追踪分页；运行时、进程不可用或进程不匹配时返回 Unavailable。
     */
    [[nodiscard]] auto MakeTrace(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::SessionTraceRead& Read, const Prism::RequestId Correlation)
        -> QueryRes;

    /**
     * @brief 读取、筛选并分页返回管理事件。
     * @param State 同步借用的运行时句柄，可为空。
     * @param Read 事件筛选、详情和分页条件。
     * @param Correlation 结果关联标识。
     * @return 事件分页及丢失信息；运行时或事件环不可用时返回 Unavailable。
     */
    [[nodiscard]] auto MakeEvents(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::EventsRead& Read, const Prism::RequestId Correlation)
        -> QueryRes;

    /** @brief 按查询类型分派管理请求并借用运行状态和健康快照。 */
    struct ManagementQueryDispatcher final
    {
        /** @brief 同步分派期间借用的运行时句柄。 */
        const std::shared_ptr<RuntimeState>& State;
        /** @brief 同步分派期间借用的管理查询。 */
        const Prism::Operations::ManagementQuery& Query;
        /** @brief 同步分派期间借用的健康快照。 */
        const Prism::Statistics::HealthSnapshot& Health;

        /**
         * @brief 按查询变体选择对应的管理结果构造器。
         * @tparam ValueObject 当前查询值类型。
         * @param Value 同步借用的查询值。
         * @return 相应查询结果；部分必需资源不可用时返回 Unavailable。
         */
        template <typename ValueObject>
        [[nodiscard]] auto operator()(const ValueObject& Value) const
            -> QueryRes
        {
            using ValueType = std::remove_cvref_t<ValueObject>;
            if constexpr (std::is_same_v<ValueType, Prism::Operations::OverviewRead>)
                return MakeOverview(State, Query.Correlation, Health);
            else if constexpr (std::is_same_v<ValueType, Prism::Operations::IngressesRead>)
                return MakeIngresses(State, IngressesQueryRequest{Value, Health, Query.Correlation});
            else if constexpr (std::is_same_v<ValueType, Prism::Operations::GroupsRead>)
                return MakeGroups(State, Value, Query.Correlation);
            else if constexpr (std::is_same_v<ValueType, Prism::Operations::ProtocolsRead>)
            {
                if (!State)
                {
                    return QueryRes::Unavailable(Query.Correlation);
                }
                const auto Generation = State->ActiveGenerationSnapshot();
                if (!Generation)
                    return QueryRes::Unavailable(Query.Correlation);
                auto Items = MakeProtocolSnapshots(*State, *Generation);
                return QueryRes{Query.Correlation, Prism::Operations::QueryStatus::Ok,
                    Prism::Operations::ManagementPayload{PageByOffset(Items, Value.Page)}, {}};
            }
            else if constexpr (std::is_same_v<ValueType, Prism::Operations::OperationsRead>)
                return MakeOperations(State, Value, Query.Correlation);
            else if constexpr (std::is_same_v<ValueType, Prism::Operations::SessionTraceRead>)
                return MakeTrace(State, Value, Query.Correlation);
            else if constexpr (std::is_same_v<ValueType, Prism::Operations::EventsRead>)
            {
                return MakeEvents(State, Value, Query.Correlation);
            }
            else
            {
                return QueryRes::Invalid(Query.Correlation);
            }
        }
    };

    /**
     * @brief 同步分派管理查询。
     * @param State 调用期间借用的运行时句柄，可为空。
     * @param QueryValue 管理查询和关联标识。
     * @param Health 可用于查询结果的健康快照。
     * @return 查询变体对应的管理结果。
     */
    [[nodiscard]] inline auto Dispatch(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::ManagementQuery& QueryValue, const Prism::Statistics::HealthSnapshot& Health)
        -> QueryRes
    {
        return std::visit(ManagementQueryDispatcher{State, QueryValue, Health}, QueryValue.Value);
    }
} // namespace Prism::Application::OperationsManagementQueries
