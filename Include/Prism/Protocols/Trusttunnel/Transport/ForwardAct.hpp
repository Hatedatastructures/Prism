/**
 * @file ForwardAct.hpp
 * @brief TrustTunnel IoCarrier 装饰器的下层 close 回执。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Contract/Io/CarrClsAck.hpp>

#include <memory>
#include <expected>
#include <utility>

namespace Prism::Trusttunnel::Detail
{
    /**
     * @brief 等待下层退休后确认装饰层关闭回执。
     * @details 只持有活动和回执，不持有载体对象。
     */
    class ForwardAct final : public Prism::Contract::CarrAct
    {
        /** @brief 保存转发活动及其关闭回执。 */
        struct State final
        {
            /**
             * @brief 保存前门、子层活动和关闭投递回执。
             * @param Front 按值持有的前门活动。
             * @param Child 按值持有的可选子层活动。
             * @param Receipt 按值持有的关闭回执。
             */
            State(std::shared_ptr<Prism::Contract::CarrAct> Front,
                  std::shared_ptr<Prism::Contract::CarrAct> Child,
                  std::shared_ptr<Prism::Contract::CarrClsAck> Receipt)
                : Front(std::move(Front)), Child(std::move(Child)), Receipt(std::move(Receipt))
            {
            }

            /** @brief 当前装饰层的前门活动。 */
            std::shared_ptr<Prism::Contract::CarrAct> Front;
            /** @brief 可选的下层活动。 */
            std::shared_ptr<Prism::Contract::CarrAct> Child;
            /** @brief 确认关闭已投递的回执。 */
            std::shared_ptr<Prism::Contract::CarrClsAck> Receipt;
        };

    public:
        /**
         * @brief 保存前门活动、可选子活动及关闭回执。
         * @param Front 前门活动，不能为空。
         * @param Child 可选的上游活动。
         * @param Receipt 前门关闭回执，不能为空。
         */
        ForwardAct(std::shared_ptr<Prism::Contract::CarrAct> Front,
                          std::shared_ptr<Prism::Contract::CarrAct> Child,
                          std::shared_ptr<Prism::Contract::CarrClsAck> Receipt);

        /** @brief 解除对子活动的跟踪，不关闭子层。 */
        auto ReleaseChild() noexcept
            -> void;

        /** @brief 只封止当前装饰层；子层在其 Close 预约提交后由子层 owner 封止。 */
        auto Seal() noexcept
            -> void override;

        /**
         * @brief 获取前门活动的执行器。
         * @return 前门活动使用的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return State_->Front->Executor();
        }

        /**
         * @brief 检查前门和可选子活动的退休状态。
         * @return 前门及存在的子活动均已退休返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return State_->Front->IsRetired() && (!State_->Child || State_->Child->IsRetired());
        }

        /**
         * @brief 等待关闭投递、子活动和前门活动的排空。
         * @return 等待完成后成功无值；排空失败或资源未退休时返回错误。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    private:
        /**
         * @brief 持有共享状态并排空关闭回执、子层和前门活动。
         * @param Value 按值持有至协程完成的共享状态。
         * @return 等待排空尝试；成功无值，失败或未退休返回错误。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Value)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 共享持有的前门、子活动及关闭回执状态。 */
        std::shared_ptr<State> State_;
    };
}
