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
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>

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

namespace Prism::Runtime
{
    /** @brief 为测试准备会话可重试排空状态。 */
    class SessionDrainTestAccess final
    {
    public:
        static auto PrepareRetryableDrain(Session& Owner, Prism::Fault::Failure Failure) noexcept
            -> void
        {
            Owner.RunFailure_ = Failure;
            Owner.DrainReady_.store(true, std::memory_order_release);
            Owner.RetryableDrain_.store(true, std::memory_order_release);
        }
    };
} // namespace Prism::Runtime

namespace
{

    namespace Net = boost::asio;
    using Failure = Prism::Fault::Failure;

    /** @brief 记录取消结果与底层资源退休事实。 */
    struct CanceledRetirementReceipt final
    {
        std::atomic<bool> AllowRetirement{true};
        std::atomic<bool> ReturnedCanceled{false};
        std::atomic<bool> UnderlyingRetired{false};
        Failure DrainFailure{Prism::Fault::Code::Canceled};
    };

    /** @brief 底层真实退休后返回取消结果，供 listener owner 核对物理回执。 */
    class RetiredCanceledActivity final : public Prism::Contract::TransportAction
    {
    public:
        RetiredCanceledActivity(std::shared_ptr<Prism::Contract::TransportAction> Underlying,
            std::shared_ptr<CanceledRetirementReceipt> Receipt)
            : Underlying_(std::move(Underlying)), Receipt_(std::move(Receipt))
        {
        }

        auto Seal() noexcept
            -> void override
        {
            Underlying_->Seal();
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Underlying_->Executor();
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Receipt_->ReturnedCanceled.load(std::memory_order_acquire) &&
                Receipt_->UnderlyingRetired.load(std::memory_order_acquire) && Underlying_->IsRetired();
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            const auto Drained = co_await Underlying_->Drain();
            if (!Drained)
                co_return std::unexpected(Drained.error());
            Receipt_->UnderlyingRetired.store(Underlying_->IsRetired() &&
                    Receipt_->AllowRetirement.load(std::memory_order_acquire),
                std::memory_order_release);
            Receipt_->ReturnedCanceled.store(true, std::memory_order_release);
            co_return std::unexpected(Receipt_->DrainFailure);
        }

    private:
        std::shared_ptr<Prism::Contract::TransportAction> Underlying_;
        std::shared_ptr<CanceledRetirementReceipt> Receipt_;
    };

    /** @brief listener cleanup 使用的无 I/O transport；关闭时回报已退休的取消结果。 */
    class RetiredCanceledTransmission final : public Prism::IoTransport
    {
    public:
        RetiredCanceledTransmission(Net::any_io_executor Executor,
            std::shared_ptr<CanceledRetirementReceipt> Receipt)
            : Prism::IoTransport(std::move(Executor)),
              Activity_(std::make_shared<RetiredCanceledActivity>(Prism::IoTransport::Activity(),
                  std::move(Receipt)))
        {
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Tcp;
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_.store(true, std::memory_order_release);
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::shared_ptr<Prism::Contract::TransportAction> Activity_;
        std::atomic<bool> Closed_{false};
    };

    TEST(ListenerConnectionDrain, AcceptsCanceledDrainAfterPhysicalRetirement)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto Receipt = std::make_shared<CanceledRetirementReceipt>();
        auto Transport = std::make_shared<RetiredCanceledTransmission>(Executor, Receipt);
        std::weak_ptr<RetiredCanceledTransmission> WeakTransport = Transport;
        auto Quota = std::make_shared<Prism::Runtime::Detail::ConnectionGate::Quota>(1, Executor);
        ASSERT_TRUE(Prism::Runtime::Detail::ConnectionGate::TryAcquire(Quota));
        auto Reservation =
            std::make_shared<Prism::Runtime::Detail::ConnectionGate::Reservation>(Quota, Storage);
        auto Session = std::make_shared<Prism::Runtime::Detail::SessionAdmissionState>();
        Session->Started.store(true, std::memory_order_release);
        Session->Drained.store(true, std::memory_order_release);
        auto Drain = Prism::Runtime::Detail::ConnectionDrain::Make({Transport, Reservation, {}, Session});
        Transport.reset();

        Drain->Start();
        Context->Io.run();
        Storage->Collect();

        EXPECT_TRUE(Receipt->ReturnedCanceled.load(std::memory_order_acquire));
        EXPECT_TRUE(Receipt->UnderlyingRetired.load(std::memory_order_acquire));
        EXPECT_TRUE(Drain->IsRetired());
        EXPECT_EQ(Quota->Active.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(Quota->Drain.Active(), 0U);
        EXPECT_EQ(Storage->Pending(), 0U);

        Reservation.reset();
        Drain.reset();
        EXPECT_TRUE(WeakTransport.expired());
    }

    TEST(ListenerConnectionDrain, RetryableSessionContinuesBeforeReturningQuota)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto Receipt = std::make_shared<CanceledRetirementReceipt>();
        auto Transport = std::make_shared<RetiredCanceledTransmission>(Executor, Receipt);
        auto Quota = std::make_shared<Prism::Runtime::Detail::ConnectionGate::Quota>(1, Executor);
        ASSERT_TRUE(Prism::Runtime::Detail::ConnectionGate::TryAcquire(Quota));
        auto Reservation =
            std::make_shared<Prism::Runtime::Detail::ConnectionGate::Reservation>(Quota, Storage);
        auto State = std::make_shared<Prism::Runtime::Detail::SessionAdmissionState>();
        auto Control = std::make_shared<Prism::Runtime::SessionControl>(Executor);
        ASSERT_TRUE(Control->SetCloseAction([]() -> std::expected<void, Failure> { return {}; }));
        ASSERT_TRUE(Control->CloseOnce());
        Prism::Runtime::SessionOptions Options;
        Options.Control = Control;
        auto Session = std::make_shared<Prism::Runtime::Session>(std::move(Options));
        const Failure Original{Prism::Fault::Code::Timeout};
        Prism::Runtime::SessionDrainTestAccess::PrepareRetryableDrain(*Session, Original);
        auto Drain = Prism::Runtime::Detail::ConnectionDrain::Make({Transport, Reservation, {}, State});
        Drain->RetainSession(Session);
        Drain->MarkSessionStarted();
        Drain->MarkSessionRetryableFailure(Original);
        EXPECT_FALSE(Drain->IsRetired());
        EXPECT_EQ(Quota->Active.load(), 1U);
        Storage->Retry();
        Context->Io.run();
        Storage->Collect();
        EXPECT_TRUE(Session->IsDrained());
        EXPECT_FALSE(Session->HasRetryableDrain());
        EXPECT_TRUE(Drain->IsRetired());
        EXPECT_EQ(Quota->Active.load(), 0U);
        EXPECT_EQ(Quota->Drain.Active(), 0U);
        EXPECT_EQ(Storage->Pending(), 0U);
    }

    TEST(ListenerConnectionDrain, TerminalSessionFailureKeepsSharedAdmissionOpen)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto Receipt = std::make_shared<CanceledRetirementReceipt>();
        auto Transport = std::make_shared<RetiredCanceledTransmission>(Executor, Receipt);
        auto Quota = std::make_shared<Prism::Runtime::Detail::ConnectionGate::Quota>(0, Executor);
        ASSERT_TRUE(Prism::Runtime::Detail::ConnectionGate::TryAcquire(Quota));
        auto Reservation =
            std::make_shared<Prism::Runtime::Detail::ConnectionGate::Reservation>(Quota, Storage);
        auto Session = std::make_shared<Prism::Runtime::Detail::SessionAdmissionState>();
        Session->Started.store(true, std::memory_order_release);
        auto Drain = Prism::Runtime::Detail::ConnectionDrain::Make({Transport, Reservation, {}, Session});

        Drain->MarkSessionTerminalFailure(Failure{Prism::Fault::Code::Timeout});
        Context->Io.run();
        Storage->Collect();

        EXPECT_FALSE(Drain->IsRetired());
        EXPECT_TRUE(Receipt->UnderlyingRetired.load(std::memory_order_acquire));
        EXPECT_FALSE(Quota->Drain.IsBlocked());
        EXPECT_EQ(Quota->Drain.Active(), 1U);
        EXPECT_TRUE(Prism::Runtime::Detail::ConnectionGate::TryAcquire(Quota));
        Prism::Runtime::Detail::ConnectionGate::ReturnQuota(Quota);

        Session->Terminal.store(false, std::memory_order_release);
        Session->Drained.store(true, std::memory_order_release);
        Drain->MarkSessionDrained();
        Context->Io.restart();
        Context->Io.run();
        Storage->Collect();

        EXPECT_TRUE(Drain->IsRetired());
        EXPECT_EQ(Quota->Drain.Active(), 0U);
        EXPECT_FALSE(Quota->Drain.IsBlocked());
        EXPECT_EQ(Storage->Pending(), 0U);
    }

    TEST(ListenerConnectionDrain, ReleasesAfterConnectionFailureWithPhysicalRetirement)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto Receipt = std::make_shared<CanceledRetirementReceipt>();
        Receipt->DrainFailure = Failure{Prism::Fault::Code::ConnectionAborted};
        auto Transport = std::make_shared<RetiredCanceledTransmission>(Executor, Receipt);
        auto Quota = std::make_shared<Prism::Runtime::Detail::ConnectionGate::Quota>(1, Executor);
        ASSERT_TRUE(Prism::Runtime::Detail::ConnectionGate::TryAcquire(Quota));
        auto Reservation =
            std::make_shared<Prism::Runtime::Detail::ConnectionGate::Reservation>(Quota, Storage);
        auto Drain = Prism::Runtime::Detail::ConnectionDrain::Make({Transport, Reservation, {}, {}});

        Drain->Start();
        Context->Io.run();
        Storage->Collect();

        EXPECT_TRUE(Receipt->UnderlyingRetired.load(std::memory_order_acquire));
        EXPECT_TRUE(Drain->IsRetired());
        EXPECT_EQ(Quota->Active.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(Quota->Drain.Active(), 0U);
        EXPECT_FALSE(Quota->Drain.IsBlocked());
        EXPECT_EQ(Storage->Pending(), 0U);
    }

    TEST(ListenerConnectionDrain, RetainsCanceledDrainUntilPhysicalRetirement)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto Receipt = std::make_shared<CanceledRetirementReceipt>();
        Receipt->AllowRetirement.store(false, std::memory_order_release);
        auto Transport = std::make_shared<RetiredCanceledTransmission>(Executor, Receipt);
        std::weak_ptr<RetiredCanceledTransmission> WeakTransport = Transport;
        auto Quota = std::make_shared<Prism::Runtime::Detail::ConnectionGate::Quota>(1, Executor);
        ASSERT_TRUE(Prism::Runtime::Detail::ConnectionGate::TryAcquire(Quota));
        auto Reservation =
            std::make_shared<Prism::Runtime::Detail::ConnectionGate::Reservation>(Quota, Storage);
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Lease = UseState->Acquire();
        ASSERT_TRUE(Lease);
        Reservation->AdoptGenerationUse(std::move(*Lease));
        auto Session = std::make_shared<Prism::Runtime::Detail::SessionAdmissionState>();
        Session->Started.store(true, std::memory_order_release);
        Session->Drained.store(true, std::memory_order_release);
        auto Drain = Prism::Runtime::Detail::ConnectionDrain::Make({Transport, Reservation, {}, Session});
        Transport.reset();

        Drain->Start();
        Context->Io.run();

        EXPECT_FALSE(Drain->IsRetired());
        EXPECT_FALSE(Receipt->UnderlyingRetired.load(std::memory_order_acquire));
        EXPECT_EQ(Quota->Active.load(std::memory_order_acquire), 1U);
        EXPECT_EQ(UseState->Outstanding(), 1U);
        EXPECT_GT(Storage->Pending(), 0U);

        Receipt->AllowRetirement.store(true, std::memory_order_release);
        Context->Io.restart();
        Storage->Retry();
        Context->Io.run();
        Storage->Collect();

        EXPECT_TRUE(Receipt->ReturnedCanceled.load(std::memory_order_acquire));
        EXPECT_TRUE(Receipt->UnderlyingRetired.load(std::memory_order_acquire));
        EXPECT_TRUE(Drain->IsRetired());
        EXPECT_EQ(Quota->Active.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(UseState->Outstanding(), 0U);
        EXPECT_EQ(Storage->Pending(), 0U);

        Reservation.reset();
        Drain.reset();
        EXPECT_FALSE(Quota->Drain.IsBlocked());
        EXPECT_TRUE(WeakTransport.expired());
    }

} // namespace
