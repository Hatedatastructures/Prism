/** @file TransferSessionTestSupport.hpp @brief TransferSession 测试的真实 socket 读取观察辅助。 */
#pragma once

#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/ActivityGroupFactory.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Test::Relay
{
    namespace Net = boost::asio;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Tcp = Net::ip::tcp;

    /**
     * @brief 在真实 Reliable socket 上报告已登记且无待读数据的原生读。
     * @details 本层只用于测试。socket、取消和最终关闭仍由被持有的 Reliable 负责；
     *          armed 事件只在该轮 async_read_some 已发起且读取前后 available 均为零时发送。
     */
    class ReadArmedTransmission final : public Prism::Transmission
    {
    public:
        explicit ReadArmedTransmission(std::shared_ptr<Prism::Transport::Reliable> Inner)
            : Transmission(Inner->Executor()), Inner_(std::move(Inner)),
              Observation_(std::make_shared<Observation>(Inner_->Executor()))
        {
        }

        [[nodiscard]] auto NextLayer() noexcept -> Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_->IsOpen();
        }

        [[nodiscard]] auto ArmedReads() noexcept -> Signal&
        {
            return Observation_->Armed;
        }

        [[nodiscard]] auto HasPendingArmedRead() const noexcept -> bool
        {
            return Observation_->Pending.load(std::memory_order_acquire);
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            if (!Inner_->IsOpen())
            {
                PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::InvalidArgument}});
                return;
            }

            auto& Socket = Inner_->NativeSocket();
            boost::system::error_code BeforeError;
            const auto Before = Socket.available(BeforeError);
            Socket.async_read_some(Net::buffer(Buffer.data(), Buffer.size()),
                ProbeReadCompletion(Observation_, std::move(Handler)));
            boost::system::error_code AfterError;
            const auto After = Socket.available(AfterError);
            // 异步 completion 不会在 StartRead 内联；两端均无待读数据时，该轮读仍在挂起。
            if (!BeforeError && !AfterError && Before == 0U && After == 0U)
            {
                Observation_->Pending.store(true, std::memory_order_release);
                (void)Observation_->Armed.try_send(boost::system::error_code{});
            }
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            if (!Inner_->IsOpen())
            {
                PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::InvalidArgument}});
                return;
            }
            Inner_->NativeSocket().async_write_some(Net::buffer(Buffer.data(), Buffer.size()),
                Prism::Transport::Detail::NativeCompletion(std::move(Handler)));
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            boost::system::error_code Error;
            if (Inner_->IsOpen())
                Inner_->NativeSocket().shutdown(Tcp::socket::shutdown_send, Error);
            else
                Error = Net::error::bad_descriptor;
            PostResult(Executor(), std::move(Handler),
                {0, Prism::Fault::FromNative(static_cast<std::error_code>(Error))});
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        struct Observation final
        {
            explicit Observation(ExecutorType Executor)
                : Executor(std::move(Executor)), Armed(this->Executor, 16U)
            {
            }

            ExecutorType Executor;
            Signal Armed;
            std::atomic_bool Pending{false};
        };

        class ProbeReadCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            ProbeReadCompletion(std::shared_ptr<Observation> Observation, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Observation_(std::move(Observation))
            {
            }

            auto operator()(boost::system::error_code Error, std::size_t Bytes) -> void
            {
                Observation_->Pending.store(false, std::memory_order_release);
                std::move(Handler_)({Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))});
            }

        private:
            std::shared_ptr<Observation> Observation_;
        };

        std::shared_ptr<Prism::Transport::Reliable> Inner_;
        std::shared_ptr<Observation> Observation_;
    };

    /**
     * @brief 让第二方向在首次冷准备时失去读取快照，随后仍透传真实 socket I/O。
     * @details 第一次快照供 RelaySession::Open 成功建链，第二次快照供 Relay::Run 在
     *          PrepareStream 中稳定失败。该层只报告空前缀，实际预读、取消和关闭仍由 Inner 负责。
     */
    class SecondTransferSnapshotFailure final : public Prism::Transmission
    {
    public:
        explicit SecondTransferSnapshotFailure(Prism::SharedTransmission Inner)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner)),
              Activity_(Prism::Transmission::Activity(), Inner_->Activity())
        {
        }

        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrierActivity> override
        {
            return Activity_.Activity();
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        [[nodiscard]] auto SnapshotCalls() const noexcept -> std::size_t
        {
            return SnapshotCalls_.load(std::memory_order_acquire);
        }

    protected:
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte>) noexcept -> std::size_t override
        {
            return 0;
        }

        [[nodiscard]] auto AcquireTransferNext() noexcept -> Prism::SharedTransmission override
        {
            return Inner_;
        }

        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<Prism::Transmission::TransferReadState> override
        {
            const auto Call = SnapshotCalls_.fetch_add(1, std::memory_order_acq_rel) + 1U;
            if (Call == 2U)
                return std::nullopt;
            return Prism::Transmission::TransferReadState{};
        }

        auto CommitTransferRead() noexcept -> void override
        {
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            const auto Closed = Inner_->Close();
            if (Closed)
                Activity_.RequireChildDrain();
            return Closed;
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        Prism::SharedTransmission Inner_;
        mutable std::atomic_size_t SnapshotCalls_{0};
        Prism::Transport::ForwardActivityOwner Activity_;
    };
} // namespace Prism::Test::Relay
