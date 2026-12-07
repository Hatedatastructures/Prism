/**
 * @file AcceptLink.hpp
 * @brief XHTTP accepted stream 的唯一传输与关闭回执。
 */
#pragma once

#include <Prism/Contracts/Io/CloseAck.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Transport/Xhttp/Detail/Retirement.hpp>

#include <boost/asio/this_coro.hpp>

#include <chrono>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Xhttp::Detail
{
    /**
     * @brief 保存接受后的传输活动及其退休资源。
     * @tparam State 由退休对象管理的会话状态类型。
     */
    template <class State>
    struct AcceptedActivityResources final
    {
        /** @brief 外层载体的活动记录。 */
        std::shared_ptr<Prism::Contract::TransportAction> Front;
        /** @brief 会话状态的退休对象。 */
        std::shared_ptr<RetireCtrl<State>> Retirement;
        /** @brief 共享持有的内层传输。 */
        Prism::SharedIoTransport Inner;
        /** @brief 外层载体的关闭回执。 */
        std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt;
    };

    /**
     * @brief 协调内层状态退休和外层载体活动排空。
     * @tparam State 由退休对象管理的会话状态类型。
     */
    template <class State>
    class AcceptedActivity final : public Prism::Contract::TransportAction
    {
        /** @brief 本活动所持有的会话退休控制类型。 */
        using RetirementType = RetireCtrl<State>;

        /** @brief 共享持有接入活动、内层传输、退休控制和关闭回执。 */
        struct Owner final
        {
            /**
             * @brief 接管接入活动所需的共享资源。
             * @param Resources 按值移交的活动、退休、传输和回执资源。
             */
            explicit Owner(AcceptedActivityResources<State> Resources)
                : Front(std::move(Resources.Front)), Retirement(std::move(Resources.Retirement)),
                  Inner(std::move(Resources.Inner)), Receipt(std::move(Resources.Receipt))
            {
            }

            /** @brief 外层载体的活动记录。 */
            std::shared_ptr<Prism::Contract::TransportAction> Front;

            /** @brief 会话状态的共享退休控制。 */
            std::shared_ptr<RetirementType> Retirement;

            /** @brief 共享持有的内层传输。 */
            Prism::SharedIoTransport Inner;

            /** @brief 外层载体的关闭回执。 */
            std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt;
        };

    public:
        /**
         * @brief 创建接受后活动协作者。
         * @param Resources 按值移交的活动、退休、传输和回执资源。
         */
        explicit AcceptedActivity(AcceptedActivityResources<State> Resources)
            : Owner_(std::make_shared<Owner>(std::move(Resources)))
        {
        }

        /** @brief 封止外层载体的新活动准入。 */
        auto Seal() noexcept
            -> void override
        {
            Owner_->Front->Seal();
        }

        /**
         * @brief 获取外层活动执行器。
         * @return 外层活动使用的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return Owner_->Front->Executor();
        }

        /**
         * @brief 查询状态和外层活动是否均已退休。
         * @return 两者都退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Owner_->Retirement->IsRetired() && Owner_->Front->IsRetired();
        }

        /**
         * @brief 关闭内层传输，等待状态退休和外层活动排空。
         * @return 等待成功返回空值；退休未完成或关闭、排空失败时返回错误。
         * @note 状态尚未退休时不确认外部关闭回执。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return DrainOwner(Owner_);
        }

    private:
        /**
         * @brief 关闭内层传输并完成两层退休。
         * @param Value 非空共享活动 owner。
         * @return 等待两层排空结束；成功无值，失败时返回首因。
         * @details 禁用调用方取消；状态退休后才确认回执。
         */
        [[nodiscard]] static auto DrainOwner(std::shared_ptr<Owner> Value)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await boost::asio::this_coro::throw_if_cancelled(false);
            co_await boost::asio::this_coro::reset_cancellation_state(boost::asio::disable_cancellation());
            Value->Front->Seal();

            Prism::Fault::Failure Cause;
            const auto Closed = Value->Inner->Close();
            if (!Closed)
                Cause = Closed.error();
            const auto Failure = co_await Value->Retirement->Retire(Cause);
            if (!Value->Retirement->IsRetired())
            {
                if (Failure.Failed())
                    co_return std::unexpected(Failure);
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }

            Value->Receipt->ConfirmExternalClose();
            const auto Front = co_await Value->Front->Drain();
            auto FirstFailure = Failure;
            if (!Front && FirstFailure.Succeeded())
                FirstFailure = Front.error();
            if (!Value->Front->IsRetired() && FirstFailure.Succeeded())
                FirstFailure = {Prism::Fault::Code::Blocked};
            if (FirstFailure.Failed())
                co_return std::unexpected(FirstFailure);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 共享持有的活动、退休、传输和回执状态。 */
        std::shared_ptr<Owner> Owner_;
    };

    /**
     * @brief 将接受后的 XHTTP 传输和状态退休对象合成载体入口。
     * @tparam State 由退休对象管理的会话状态类型。
     * @note 外部关闭回执在状态退休后确认。
     */
    template <class State>
    class AcceptLink final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 组合可接受传输和会话退休控制。
         * @param Retirement 非空会话状态退休 owner。
         * @param Inner 非空内层 Stream-one 传输。
         */
        AcceptLink(std::shared_ptr<RetireCtrl<State>> Retirement, Prism::SharedIoTransport Inner)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)),
              Activity_(std::make_shared<AcceptedActivity<State>>(AcceptedActivityResources<State>{
                  Prism::IoTransport::Activity(), std::move(Retirement), Inner_, CloseReceipt()}))
        {
        }

        /**
         * @brief 获取内层传输执行器。
         * @return 内层载体使用的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 获取组合后的活动回执。
         * @return 共享持有的组合活动。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 查询是否依赖外部关闭回执。
         * @return 固定返回 true。
         */
        [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
            -> bool override
        {
            return true;
        }

        /**
         * @brief 在内层传输发起一次部分读取。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至 Handler 完成。
         * @param Handler 一次性完成回调，接收字节数及失败。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 在内层传输发起一次部分写入。
         * @param Buffer 借用的只读缓冲，须保持有效且不变至 Handler 完成。
         * @param Handler 一次性完成回调，接收字节数及失败。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 在内层传输发起写方向半关闭。
         * @param Handler 一次性完成回调，接收关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 封止活动并关闭内层传输。
         * @return 内层关闭命令的成功值或失败原因。
         * @note 不等待状态或外层活动的物理退休。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Activity_->Seal();
            return Inner_->Close();
        }

        /**
         * @brief 请求内层传输取消。
         * @return 内层取消命令的成功值或失败原因。
         * @note 不封止组合活动，也不等待外部关闭回执。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

        /**
         * @brief 将超时设置转发给内层传输。
         * @param Timeout 要设置的超时期限。
         */
        auto SetTimeout(std::chrono::milliseconds Timeout)
            -> void override
        {
            Inner_->SetTimeout(Timeout);
        }

        /**
         * @brief 查询内层传输是否打开。
         * @return 内层打开时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        /**
         * @brief 获取内层传输提供的中继字节流。
         * @return 支持时返回持有内层传输的适配器；不支持时为 null。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            return Inner_->AcquireRelayStream();
        }

        /**
         * @brief 获取可变内层载体。
         * @return 非拥有的内层指针；本对象存活期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 获取只读内层载体。
         * @return 非拥有的内层指针；本对象存活期间有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

    private:
        /** @brief 共享持有的内层传输。 */
        Prism::SharedIoTransport Inner_;

        /** @brief 协调状态退休和外层排空的共享活动。 */
        std::shared_ptr<AcceptedActivity<State>> Activity_;
    };
} // namespace Prism::Xhttp::Detail
