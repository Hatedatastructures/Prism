/** @file Retirement.hpp @brief mux root 的 engine/carrier 物理退休回执。 */
#pragma once
#include <Prism/Protocols/Mux/Root/State.hpp>
#include <exception>
#include <expected>
#include <memory>

namespace Prism::Mux::Detail
{
    /** @brief 根引擎排空尝试的退休状态和失败。 */
    struct RootEngineDrainReceipt final
    {
        /** @brief 没有根引擎或根引擎已退休时为 true。 */
        bool Retired{true};
        /** @brief H2 引擎是否已退休并覆盖载体排空。 */
        bool H2Retired{false};
        /** @brief 排空期间保留的失败原因。 */
        Prism::Fault::Failure Failure;
    };
    /** @brief 根载体排空尝试的退休状态和失败。 */
    struct RootCarrierDrainReceipt final
    {
        /** @brief 载体是否已退休或由引擎退休回执覆盖。 */
        bool Retired{false};
        /** @brief 排空期间保留的失败原因。 */
        Prism::Fault::Failure Failure;
    };
    /**
     * @brief 合并根资源排空失败，并优先保留非取消错误。
     * @param[in,out] Primary 已记录的失败，可被首个非取消错误替换。
     * @param Next 待合并的失败；成功值会被忽略。
     */
    auto PreserveRootDrainFailure(
        Prism::Fault::Failure &Primary,
        const Prism::Fault::Failure &Next) noexcept
        -> void;
    /**
     * @brief 关闭多路复用服务端会话并查询退休状态。
     * @tparam Server 服务端类型。
     * @param State 根状态共享句柄，须保持有效至协程结束。
     * @param ServerValue 服务端共享句柄，须保持有效至协程结束。
     * @return 等待关闭尝试结束后返回引擎退休状态及失败。
     */
    template<class Server>
    [[nodiscard]] inline auto DrainMuxServerTasks(
        const std::shared_ptr<RootState> &State,
        const std::shared_ptr<Server> &ServerValue)
        -> Net::awaitable<RootEngineDrainReceipt>
    {
        RootEngineDrainReceipt Receipt;
        Receipt.Retired = false;
        if (!State || !ServerValue)
        {
            Receipt.Failure = {Prism::Fault::Code::Blocked};
            co_return Receipt;
        }
        const auto Session = ServerValue->Session();
        if (!Session)
        {
            Receipt.Failure = {Prism::Fault::Code::Blocked};
            co_return Receipt;
        }
        try
        {
            const auto Closed = co_await Session->Close();
            if (!Closed)
                PreserveRootDrainFailure(Receipt.Failure, Closed.error());
        }
        catch (...)
        {
            PreserveRootDrainFailure(Receipt.Failure, ControlFailureFromException(std::current_exception()));
        }
        Receipt.Retired = Session->IsRetired();
        if (State->IsExpectedRetirementCancellation(Receipt.Failure, Receipt.Retired))
        {
            Receipt.Failure = {};
        }
        if (!Receipt.Retired && !Receipt.Failure.Failed())
            Receipt.Failure = {Prism::Fault::Code::Blocked};
        co_return Receipt;
    }

    /**
     * @brief 尝试排空根引擎并查询其退休状态。
     * @param State 非空根状态的共享句柄，须保持有效至协程结束。
     * @return 等待排空尝试结束，返回引擎退休状态及失败。
     */
    auto DrainRootEngine(const std::shared_ptr<RootState>& State)
        -> Net::awaitable<RootEngineDrainReceipt>;

    /**
     * @brief 在引擎未覆盖时尝试排空根载体活动。
     * @param State 非空根状态的共享句柄，须保持有效至协程结束。
     * @param CoveredByEngine 是否已由引擎退休回执覆盖载体。
     * @return 等待排空尝试结束，返回载体退休状态及失败。
     */
    auto DrainRootCarrier(
        const std::shared_ptr<RootState> &State,
        bool CoveredByEngine)
        -> Net::awaitable<RootCarrierDrainReceipt>;

    /**
     * @brief 按根状态尝试释放 Run 退出后的资源。
     * @param State 按值持有的非空根状态。
     * @param Result Run 已取得的结果。
     * @return 等待资源处理结束后返回原结果或资源释放失败。
     */
    auto FinalizeRootRunResources(
        std::shared_ptr<RootState> State,
        std::expected<void, Prism::Fault::Failure> Result)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
}
