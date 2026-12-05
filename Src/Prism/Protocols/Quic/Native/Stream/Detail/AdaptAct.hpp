/**
 * @file AdaptAct.hpp
 * @brief QUIC stream adapter 的私有活动生命周期声明。
 */
#pragma once

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>

namespace Prism::Quic::Detail
{

    /** @brief 汇合 adapter 前门与单流 provider 的真实退休回执。 */
    class AdaptAct final : public Prism::Contract::CarrAct,
        public std::enable_shared_from_this<AdaptAct>
    {
        /** @brief 持有两个活动回执的共享状态。 */
        struct State;

    public:
        /**
         * @brief 汇合 adapter 和单流 provider 的活动回执。
         * @param Parent adapter 前门的活动回执，不能为空。
         * @param Provider 单流 provider 的活动回执，不能为空。
         * @throws std::invalid_argument 任一回执为空。
         */
        AdaptAct(
            std::shared_ptr<Prism::Contract::CarrAct> Parent,
            std::shared_ptr<Prism::Contract::CarrAct> Provider);

        /** @brief 释放组合活动的共享状态。 */
        ~AdaptAct() override;

        /** @brief 封止 adapter 前门的活动预约。 */
        auto Seal() noexcept -> void override;

        /**
         * @brief 获取 adapter 前门的执行器。
         * @return 前门活动回执使用的执行器。
         */
        [[nodiscard]] auto Executor() const -> boost::asio::any_io_executor override;

        /**
         * @brief 查询两个活动回执的退休状态。
         * @return 两者均已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept -> bool override;

        /**
         * @brief 依次等待 adapter 与 provider 活动排空。
         * @return 两者均退休时成功；活动失败或尚未退休时返回错误。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    private:
        /**
         * @brief 校验并持有两个活动回执。
         * @param Parent adapter 前门回执。
         * @param Provider 单流 provider 回执。
         * @return 持有两个回执的共享状态。
         * @throws std::invalid_argument 任一回执为空。
         */
        [[nodiscard]] static auto MakeState(
            std::shared_ptr<Prism::Contract::CarrAct> Parent,
            std::shared_ptr<Prism::Contract::CarrAct> Provider)
            -> std::shared_ptr<State>;

        /**
         * @brief 保活状态并等待两个活动回执排空。
         * @param Owner 按值持有的组合活动状态。
         * @return 等待结束；成功表示两者已退休，失败返回排空错误。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 组合活动的共享状态。 */
        std::shared_ptr<State> State_;
    };

} // namespace Prism::Quic::Detail
