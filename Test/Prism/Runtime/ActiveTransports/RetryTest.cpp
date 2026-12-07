#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Packet/Session.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ProtocolAction.hpp>
#include <Prism/Runtime/Control/ConnectionDrain.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Network/TransportDomain.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <thread>
#include <utility>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    using Failure = Prism::Fault::Failure;

    /** @brief 记录可重试关闭测试中的错误、尝试次数和关闭状态。 */
    struct RetryableCloseState final
    {
        /**
         * @brief 保存用于模拟关闭失败的原生错误。
         * @param FailureValue 按值接收的原生错误码。
         */
        explicit RetryableCloseState(std::error_code FailureValue) : NativeFailure(std::move(FailureValue))
        {
        }

        /** @brief 底层尚未关闭时排空返回的原生错误。 */
        const std::error_code NativeFailure;
        /** @brief 取消调用次数。 */
        std::atomic<std::size_t> CancelAttempts{0};
        /** @brief 关闭调用次数。 */
        std::atomic<std::size_t> CloseAttempts{0};
        /** @brief 排空调用次数。 */
        std::atomic<std::size_t> DrainAttempts{0};
        /** @brief 测试底层资源是否已标记关闭。 */
        std::atomic<bool> NativeClosed{false};
    };

    /** @brief 按关闭 owner 的实际完成状态报告 native cause，而不是仅报告请求已投递。 */
    class RetryableCloseActivity final : public Prism::Contract::TransportAction
    {
    public:
        /**
         * @brief 创建持有执行器和共享状态的测试活动。
         * @param Executor 按值接收的执行器。
         * @param State 按值持有的非空关闭测试状态。
         */
        RetryableCloseActivity(Net::any_io_executor Executor, std::shared_ptr<RetryableCloseState> State)
            : Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        /** @brief 设置活动封止标志。 */
        auto Seal() noexcept
            -> void override
        {
            Sealed_.store(true, std::memory_order_release);
        }

        /**
         * @brief 查询封止及底层关闭状态。
         * @return 两项均已标记时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Sealed_.load(std::memory_order_acquire) &&
                State_->NativeClosed.load(std::memory_order_acquire);
        }

        /**
         * @brief 获取活动保存的执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 按封止和底层关闭状态返回测试排空结果。
         * @return 未封止返回 InvalidArgument；未关闭返回配置的原生错误；已关闭返回成功。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            State_->DrainAttempts.fetch_add(1, std::memory_order_relaxed);
            if (!Sealed_.load(std::memory_order_acquire))
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (!State_->NativeClosed.load(std::memory_order_acquire))
            {
                co_return std::unexpected(Prism::Fault::FromNative(State_->NativeFailure));
            }
            co_return std::expected<void, Failure>{};
        }

    private:
        /** @brief 构造时保存的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 共享的关闭测试状态。 */
        std::shared_ptr<RetryableCloseState> State_;
        /** @brief 活动是否已封止。 */
        std::atomic<bool> Sealed_{false};
    };

    /** @brief 复现 typed Run 与可重试 Activity close 的真实失败 owner。 */
    class RetryableCloseDatagram final : public Prism::Contract::DatagramSession
    {
    public:
        /**
         * @brief 创建持有测试状态和活动的数据报会话。
         * @param Executor 按值接收的活动执行器。
         * @param State 按值持有的非空关闭测试状态。
         */
        RetryableCloseDatagram(Net::any_io_executor Executor, std::shared_ptr<RetryableCloseState> State)
            : State_(std::move(State)),
              Activity_(std::make_shared<RetryableCloseActivity>(std::move(Executor), State_))
        {
        }

        /**
         * @brief 获取会话的测试活动。
         * @return 共享持有的活动对象。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 立即完成测试会话运行。
         * @return 等待协程结束并返回成功。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 记录一次取消调用。 */
        auto Cancel() noexcept
            -> void override
        {
            State_->CancelAttempts.fetch_add(1, std::memory_order_relaxed);
        }

        /** @brief 记录关闭调用；第二次及之后标记底层已关闭。 */
        auto Close() noexcept
            -> void override
        {
            const auto Attempts = State_->CloseAttempts.fetch_add(1, std::memory_order_acq_rel) + 1U;
            if (Attempts >= 2U)
                State_->NativeClosed.store(true, std::memory_order_release);
        }

    private:
        /** @brief 会话共享的关闭测试状态。 */
        std::shared_ptr<RetryableCloseState> State_;
        /** @brief 会话持有的测试活动。 */
        std::shared_ptr<RetryableCloseActivity> Activity_;
    };

    /** @brief 记录底层排空测试的错误和尝试状态。 */
    struct NativeDrainState final
    {
        /**
         * @brief 保存排空故障注入使用的原生错误。
         * @param Failure 按值接收的原生错误码。
         */
        explicit NativeDrainState(std::error_code Failure) : NativeError(std::move(Failure))
        {
        }

        /** @brief 首次内层排空成功后注入的原生错误。 */
        const std::error_code NativeError;
        /** @brief 排空调用次数。 */
        std::atomic<std::size_t> Attempts{0};
        /** @brief 是否已注入过配置的错误。 */
        std::atomic<bool> FailedOnce{false};
    };

    /** @brief 内层首次成功排空后注入保留原生错误身份的观测失败。 */
    class FailOnceNativeActivity final : public Prism::Contract::TransportAction
    {
    public:
        /**
         * @brief 创建持有内层活动和故障状态的包装。
         * @param Inner 按值持有的非空内层活动。
         * @param State 按值持有的非空故障注入状态。
         */
        FailOnceNativeActivity(std::shared_ptr<Prism::Contract::TransportAction> Inner,
            std::shared_ptr<NativeDrainState> State)
            : Inner_(std::move(Inner)), State_(std::move(State))
        {
        }

        /** @brief 委托内层活动封止。 */
        auto Seal() noexcept
            -> void override
        {
            Inner_->Seal();
        }

        /**
         * @brief 查询内层活动的退休状态。
         * @return 返回内层活动报告的状态。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Inner_->IsRetired();
        }

        /**
         * @brief 获取内层活动执行器。
         * @return 内层活动报告的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 等待内层排空，并在首次成功后注入一次错误。
         * @return 内层失败时返回其错误；首次内层成功返回配置的原生错误，之后成功。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            State_->Attempts.fetch_add(1, std::memory_order_relaxed);
            auto Result = co_await Inner_->Drain();
            if (!Result)
                co_return std::unexpected(Result.error());
            if (!State_->FailedOnce.exchange(true, std::memory_order_acq_rel))
            {
                co_return std::unexpected(Prism::Fault::FromNative(State_->NativeError));
            }
            co_return std::expected<void, Failure>{};
        }

    private:
        /** @brief 共享持有的内层活动。 */
        std::shared_ptr<Prism::Contract::TransportAction> Inner_;
        /** @brief 共享的排空故障注入状态。 */
        std::shared_ptr<NativeDrainState> State_;
    };

    /** @brief 通过真实 IoTransport control/Activity owner 测试 listener drain 的可重试边界。 */
    class RetryableDrainTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建包装真实载体活动的测试传输。
         * @param Executor 按值接收的载体执行器。
         * @param State 按值持有的非空故障注入状态。
         */
        RetryableDrainTransmission(Net::any_io_executor Executor, std::shared_ptr<NativeDrainState> State)
            : Prism::IoTransport(std::move(Executor)),
              Activity_(
                  std::make_shared<FailOnceNativeActivity>(Prism::IoTransport::Activity(), std::move(State)))
        {
        }

        /**
         * @brief 获取活动执行器。
         * @return 测试活动报告的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Activity_->Executor();
        }

        /**
         * @brief 获取包装后的测试活动。
         * @return 共享持有的活动对象。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 查询测试载体类型。
         * @return 始终返回 Tcp 类型。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Tcp;
        }

        /**
         * @brief 查询测试载体是否仍打开。
         * @return 尚未标记关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_.load(std::memory_order_acquire);
        }

        /** @brief 底层关闭钩子的调用次数。 */
        std::atomic<std::size_t> CloseCalls{0};

    protected:
        /**
         * @brief 向执行器投递零字节 EOF 读取结果。
         * @param 1 未使用的读取缓冲。
         * @param Handler 按值接收的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        /**
         * @brief 向执行器投递默认写入结果。
         * @param 1 未使用的写入缓冲。
         * @param Handler 按值接收的完成回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 向执行器投递默认写半关闭结果。
         * @param Handler 按值接收的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 记录关闭并设置关闭标志。
         * @return 返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            CloseCalls.fetch_add(1, std::memory_order_relaxed);
            Closed_.store(true, std::memory_order_release);
            return {};
        }

        /**
         * @brief 接受测试取消请求。
         * @return 返回成功；不修改测试状态。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 包装后的共享测试活动。 */
        std::shared_ptr<FailOnceNativeActivity> Activity_;
        /** @brief 底层关闭钩子是否已设置关闭标志。 */
        std::atomic<bool> Closed_{false};
    };

    TEST(ActiveTransports, ClosingStoreReleasesOutboundAfterPhysicalDrainFailure)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        const auto NativeError = std::make_error_code(std::errc::connection_reset);
        auto State = std::make_shared<NativeDrainState>(NativeError);
        auto Outbound = std::make_shared<RetryableDrainTransmission>(Executor, State);
        std::weak_ptr<RetryableDrainTransmission> WeakOutbound = Outbound;
        const auto Domain =
            Prism::Runtime::TransportDomain::Create(Outbound->Executor(), Outbound->Activity());
        ASSERT_TRUE(Domain);

        auto Active = std::make_unique<Prism::Runtime::ActTrans>();
        ASSERT_TRUE(Active->RequestClose());
        const auto Stored = Active->StoreOutbound(std::move(Outbound), *Domain);
        ASSERT_FALSE(Stored);
        EXPECT_EQ(Stored.error().Code, Prism::Fault::Code::Canceled);
        EXPECT_FALSE(Outbound);

        Context->Io.run();

        EXPECT_EQ(State->Attempts.load(std::memory_order_relaxed), 1U);
        EXPECT_TRUE(WeakOutbound.expired());
        EXPECT_EQ(Storage->Pending(), 0U);
        EXPECT_TRUE(State->FailedOnce.load(std::memory_order_acquire));
        Active.reset();
        EXPECT_TRUE(WeakOutbound.expired());
    }

    TEST(ActiveTransports, RetriesNativeCloseBeforeReleasingResource)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        const auto NativeError = std::make_error_code(std::errc::connection_reset);
        auto State = std::make_shared<RetryableCloseState>(NativeError);
        auto Datagram = std::make_shared<RetryableCloseDatagram>(Executor, State);
        std::weak_ptr<RetryableCloseDatagram> WeakDatagram = Datagram;
        auto Domain = Prism::Runtime::TransportDomain::Create(Executor, Datagram->Activity());
        ASSERT_TRUE(Domain);

        auto Active = std::make_unique<Prism::Runtime::ActTrans>();
        auto Stored = Active->StoreDatagram(Datagram, *Domain);
        ASSERT_TRUE(Stored);
        Stored->reset();
        Datagram.reset();

        std::expected<void, Failure> Finalized;
        std::exception_ptr Fatal;
        Net::co_spawn(Context->Io, Active->Finalize(),
            [&Fatal, &Finalized](std::exception_ptr Error, std::expected<void, Failure> Result)
            {
                Fatal = std::move(Error);
                Finalized = std::move(Result);
            });
        Context->Io.run();

        ASSERT_FALSE(Fatal);
        ASSERT_FALSE(Finalized);
        EXPECT_EQ(Finalized.error().Native, NativeError);
        EXPECT_EQ(State->CancelAttempts.load(std::memory_order_relaxed), 1U);
        EXPECT_EQ(State->CloseAttempts.load(std::memory_order_relaxed), 1U);
        EXPECT_EQ(State->DrainAttempts.load(std::memory_order_relaxed), 1U);
        EXPECT_FALSE(State->NativeClosed.load(std::memory_order_acquire));
        EXPECT_FALSE(Storage->IsSealed());

        Context->Io.restart();
        Storage->Retry();
        Context->Io.run();
        Storage->Collect();

        EXPECT_EQ(State->CancelAttempts.load(std::memory_order_relaxed), 1U);
        EXPECT_EQ(State->CloseAttempts.load(std::memory_order_relaxed), 2U);
        EXPECT_EQ(State->DrainAttempts.load(std::memory_order_relaxed), 2U);
        EXPECT_TRUE(State->NativeClosed.load(std::memory_order_acquire));
        EXPECT_EQ(Storage->Pending(), 0U);

        Active.reset();
        EXPECT_TRUE(WeakDatagram.expired());
    }

    TEST(ListenerConnectionDrain, ReleasesQuotaAfterPhysicalDrainFailure)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        const auto NativeError = std::make_error_code(std::errc::connection_reset);
        auto State = std::make_shared<NativeDrainState>(NativeError);
        auto Transport = std::make_shared<RetryableDrainTransmission>(Executor, State);
        std::weak_ptr<RetryableDrainTransmission> WeakTransport = Transport;
        auto ObservedTransport = Transport;
        const auto Activity = Transport->Activity();
        auto Quota = std::make_shared<Prism::Runtime::Detail::ConnectionGate::Quota>(1, Executor);
        ASSERT_TRUE(Prism::Runtime::Detail::ConnectionGate::TryAcquire(Quota));
        auto Reservation =
            std::make_shared<Prism::Runtime::Detail::ConnectionGate::Reservation>(Quota, Storage);
        auto Drain = Prism::Runtime::Detail::ConnectionDrain::Make({Transport, Reservation, {}, {}});
        Transport.reset();

        Drain->Start();
        Context->Io.run();

        EXPECT_TRUE(Activity->IsRetired());
        EXPECT_TRUE(Drain->IsRetired());
        EXPECT_FALSE(Drain->IsDispatchUnavailable());
        EXPECT_FALSE(Storage->IsSealed());
        EXPECT_FALSE(Quota->Drain.IsBlocked());
        EXPECT_EQ(Quota->Active.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(Quota->Drain.Active(), 0U);
        ASSERT_EQ(State->Attempts.load(std::memory_order_relaxed), 1U);
        EXPECT_TRUE(State->FailedOnce.load(std::memory_order_acquire));
        EXPECT_EQ(ObservedTransport->CloseCalls.load(std::memory_order_relaxed), 1U);
        EXPECT_EQ(Storage->Pending(), 0U);
        ObservedTransport.reset();
        Drain.reset();
        EXPECT_TRUE(WeakTransport.expired());
    }

} // namespace
