/**
 * @file TransportAction.hpp
 * @brief TrustTunnel accepted 传输 的真实退栈回执。
 */
#pragma once

#include <Prism/Contracts/Io/CloseAck.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>

#include <boost/asio/this_coro.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Trusttunnel::Detail
{
    /**
     * @brief 聚合接入承载和前门活动，交付真实关闭回执。
     * @tparam Owner 负责关闭和排空底层承载的类型。
     * @details 关闭确认只在承载退休后交付。
     */
    template <class Owner>
    class TransportAction final : public Prism::Contract::TransportAction
    {
        /** @brief 保存排空期间所需的前门、承载和关闭回执。 */
        struct State final
        {
            /**
             * @brief 接管前门活动、底层 owner 和关闭回执。
             * @param Front 外层前门活动。
             * @param OwnerValue 底层承载 owner。
             * @param ReceiptValue 外层关闭分派和完成回执。
             */
            State(std::shared_ptr<Prism::Contract::TransportAction> Front, std::shared_ptr<Owner> OwnerValue,
                std::shared_ptr<Prism::Contract::TransportCloseAck> ReceiptValue)
                : Front(std::move(Front)), OwnerHandle(std::move(OwnerValue)),
                  Receipt(std::move(ReceiptValue))
            {
            }

            /** @brief 外层前门活动。 */
            std::shared_ptr<Prism::Contract::TransportAction> Front;
            /** @brief 底层承载 owner。 */
            std::shared_ptr<Owner> OwnerHandle;
            /** @brief 外层关闭分派和完成回执。 */
            std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt;
        };

    public:
        /**
         * @brief 接收前门活动、承载和关闭回执的共享所有权。
         * @param Front 外层前门活动。
         * @param OwnerValue 底层承载 owner。
         * @param ReceiptValue 外层关闭回执。
         */
        TransportAction(std::shared_ptr<Prism::Contract::TransportAction> Front,
            std::shared_ptr<Owner> OwnerValue,
            std::shared_ptr<Prism::Contract::TransportCloseAck> ReceiptValue)
            : State_(
                  std::make_shared<State>(std::move(Front), std::move(OwnerValue), std::move(ReceiptValue)))
        {
        }

        /** @brief 封闭外层前门活动。 */
        auto Seal() noexcept
            -> void override
        {
            State_->Front->Seal();
        }

        /**
         * @brief 查询底层承载使用的执行器。
         * @return 底层承载的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return State_->OwnerHandle->Executor();
        }

        /**
         * @brief 查询承载和前门活动是否均已退休。
         * @return 两层均退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return State_->OwnerHandle->IsRetired() && State_->Front->IsRetired();
        }

        /**
         * @brief 等待关闭分派和各层排空，承载退休后确认外层关闭。
         * @return 等待排空结束；成功返回空结果，失败保留首次错误。
         * @details 排空期间禁用协程取消。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return DrainState(State_);
        }

    private:
        /**
         * @brief 等待关闭分派、owner 退休和外层活动排空。
         * @param Value 排空期间保持存活的组合状态。
         * @return 全部退休时成功；失败或未退休时返回首因。
         * @details 等待期间禁用协程取消。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Value)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await boost::asio::this_coro::throw_if_cancelled(false);
            co_await boost::asio::this_coro::reset_cancellation_state(boost::asio::disable_cancellation());

            Value->Front->Seal();
            auto FirstFailure = Prism::Fault::Failure{};
            const auto CloseDispatch = co_await Value->Receipt->AwaitCloseDispatch();
            if (!CloseDispatch)
                FirstFailure = CloseDispatch.error();
            const auto Layers = co_await Value->OwnerHandle->Drain();
            if (!Layers && FirstFailure.Succeeded())
                FirstFailure = Layers.error();
            if (!Value->OwnerHandle->IsRetired())
            {
                if (FirstFailure.Succeeded())
                    FirstFailure = {Prism::Fault::Code::Blocked};
                co_return std::unexpected(FirstFailure);
            }

            Value->Receipt->ConfirmExternalClose();
            const auto Front = co_await Value->Front->Drain();
            if (!Front && FirstFailure.Succeeded())
                FirstFailure = Front.error();
            if (!Value->Front->IsRetired() && FirstFailure.Succeeded())
                FirstFailure = {Prism::Fault::Code::Blocked};

            if (FirstFailure.Failed())
                co_return std::unexpected(FirstFailure);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 排空期间保持存活的共享组合状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Trusttunnel::Detail
