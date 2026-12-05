/** @file Deadline.cpp @brief SS2022 解析与发送共享绝对 relay 截止时间。 */
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <new>
#include <utility>

#include "../../../Integration/Session/Shadowsocks2022/GateFix.hpp"

namespace Prism::Testing::Shadowsocks2022Gateway
{
    /** @brief 在收到流量完成事件时通知测试等待者。 */
    class DeadlineTraffic final : public Prism::Testing::TrafficRecorder
    {
    public:
        std::shared_ptr<Signal> Completed;

        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            Prism::Testing::TrafficRecorder::Report(Event);
            if (Event.Kind == Prism::Foundation::TrafficEventKind::Completed)
                Notify(Completed);
        }
    };

    /** @brief 模拟挂起或抛出异常的数据报目标解析。 */
    class HoldingResolver final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        explicit HoldingResolver(std::shared_ptr<ObservedAssociationFactory> Inner) : Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto Open(Net::any_io_executor Executor,
                                Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>,
                             Prism::Fault::Failure> override
        {
            return Inner_->Open(std::move(Executor), Limits);
        }

        [[nodiscard]] auto Resolve(Prism::Network::Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            if (Throw)
                throw std::bad_alloc{};
            co_await Net::this_coro::throw_if_cancelled(false);
            Net::steady_timer Wait(co_await Net::this_coro::executor);
            Wait.expires_after(std::chrono::seconds(30));
            boost::system::error_code Error;
            co_await Wait.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            Aborted.store(Error == Net::error::operation_aborted, std::memory_order_release);
            if (ReturnAfterCancel)
                co_return Udp::endpoint(Net::ip::address_v4::loopback(), 9U);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }

        std::atomic<bool> Aborted{false};
        bool ReturnAfterCancel{false};
        bool Throw{false};

    private:
        std::shared_ptr<ObservedAssociationFactory> Inner_;
    };

    /** @brief 包装关联并在发送时注入异常、记录调用。 */
    class ThrowingSend final : public Prism::Contract::DgramAssoc
    {
    public:
        ThrowingSend(std::unique_ptr<Prism::Contract::DgramAssoc> Inner,
                     std::shared_ptr<std::atomic<std::size_t>> Calls)
            : Inner_(std::move(Inner)), Calls_(std::move(Calls))
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Send(Udp::endpoint, std::span<const std::uint8_t>)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            ++*Calls_;
            if (Inner_)
                throw std::bad_alloc{};
            co_return Prism::Contract::DatagramSendResult{};
        }

        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
                                   std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            return Inner_->Receive(Family, Buffer);
        }

        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
                                         std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            return Inner_->ReceivePacket(Family, Buffer);
        }

        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return Inner_->Drain();
        }

    private:
        std::unique_ptr<Prism::Contract::DgramAssoc> Inner_;
        std::shared_ptr<std::atomic<std::size_t>> Calls_;
    };

    /** @brief 创建注入发送异常的数据报关联。 */
    class ThrowingSendFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        explicit ThrowingSendFactory(std::shared_ptr<ObservedAssociationFactory> Inner)
            : Calls(std::make_shared<std::atomic<std::size_t>>(0U)), Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto Open(Net::any_io_executor Executor,
                                Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>,
                             Prism::Fault::Failure> override
        {
            auto Inner = Inner_->Open(std::move(Executor), Limits);
            if (!Inner)
                return std::unexpected(Inner.error());
            return std::unique_ptr<Prism::Contract::DgramAssoc>(
                new ThrowingSend(std::move(*Inner), Calls));
        }

        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            return Inner_->Resolve(std::move(Target));
        }

        std::shared_ptr<std::atomic<std::size_t>> Calls;

    private:
        std::shared_ptr<ObservedAssociationFactory> Inner_;
    };

    [[nodiscard]] auto DomainPacket(GateFix& F)
        -> Prism::Contract::DatagramPacket
    {
        const Ss::Address Target{Ss::AddressType::Domain, "fixture.invalid", 9U};
        const std::array<std::uint8_t, 1> Payload{0x41};
        std::array<std::uint8_t, Ss::SessionIdLen> Session{};
        const auto Wire = Ss::BuildUdpPacket(Ss::UdpBuildInput{F.Key, 0U, &Target, Payload, Session});
        Prism::Contract::DatagramPacket Packet{
            {reinterpret_cast<const std::byte*>(Wire.data()),
             reinterpret_cast<const std::byte*>(Wire.data() + Wire.size())},
            F.Client.local_endpoint(),
            0U};
        auto Lease = F.UseState->Acquire();
        EXPECT_TRUE(Lease);
        if (Lease)
            Packet.GenerationUse = std::move(*Lease);
        return Packet;
    }

    /** @brief 指定期限场景的解析分支和预期错误。 */
    struct DeadlineScenario final
    {
        bool Resolve;
        Prism::Fault::Code Expected;
    };

    auto ExerciseDeadline(GateFix& F, std::shared_ptr<DeadlineTraffic> Traffic, DeadlineScenario Scenario)
        -> Net::awaitable<void>
    {
        if (Scenario.Resolve)
        {
            F.Consume(DomainPacket(F));
        }
        else
        {
            F.Consume(F.Packet(F.Key));
        }
        Net::steady_timer Watchdog(F.Io);
        Watchdog.expires_after(std::chrono::seconds(8));
        using Net::experimental::awaitable_operators::operator||;
        const auto Result = co_await (Traffic->Completed->async_receive(Net::use_awaitable) ||
                                      Watchdog.async_wait(Net::use_awaitable));
        EXPECT_EQ(Result.index(), 0U);
        if (Result.index() == 0U)
            EXPECT_EQ(Traffic->LastEvent.Failure.Code, Scenario.Expected);
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
        EXPECT_EQ(F.UseState->Outstanding(), 0U);
    }

    TEST(Ss2022GatewayDeadline, CancelsHungResolutionAtRelayDeadline)
    {
        const auto Associations = std::make_shared<ObservedAssociationFactory>();
        const auto Resolver = std::make_shared<HoldingResolver>(Associations);
        const auto Traffic = std::make_shared<DeadlineTraffic>();
        GateFix F({.Associations = Resolver, .Traffic = Traffic});
        Associations->State()->Observe(F.Context);
        Traffic->Completed = std::make_shared<Signal>(F.Io, 1U);
        F.Run(ExerciseDeadline(F, Traffic, {true, Prism::Fault::Code::Timeout}));
        EXPECT_TRUE(Resolver->Aborted.load(std::memory_order_acquire));
        EXPECT_EQ(Associations->State()->Sends.load(), 0U);
    }

    TEST(Ss2022GatewayDeadline, CancelsHungSendAtRelayDeadline)
    {
        const auto Associations = std::make_shared<ObservedAssociationFactory>();
        const auto Traffic = std::make_shared<DeadlineTraffic>();
        GateFix F({.Associations = Associations, .Traffic = Traffic});
        Associations->State()->Observe(F.Context);
        Associations->State()->Scripted = true;
        Associations->State()->HoldSend = true;
        Traffic->Completed = std::make_shared<Signal>(F.Io, 1U);
        F.Run(ExerciseDeadline(F, Traffic, {false, Prism::Fault::Code::Timeout}));
        EXPECT_EQ(Associations->State()->Sends.load(), 1U);
        EXPECT_TRUE(Associations->State()->SendAborted.load());
    }

    TEST(Ss2022GatewayDeadline, LateSuccessfulResolutionDoesNotStartSend)
    {
        const auto Associations = std::make_shared<ObservedAssociationFactory>();
        const auto Resolver = std::make_shared<HoldingResolver>(Associations);
        Resolver->ReturnAfterCancel = true;
        const auto Traffic = std::make_shared<DeadlineTraffic>();
        GateFix F({.Associations = Resolver, .Traffic = Traffic});
        Associations->State()->Observe(F.Context);
        Traffic->Completed = std::make_shared<Signal>(F.Io, 1U);
        F.Run(ExerciseDeadline(F, Traffic, {true, Prism::Fault::Code::Timeout}));
        EXPECT_TRUE(Resolver->Aborted.load(std::memory_order_acquire));
        EXPECT_EQ(Associations->State()->Sends.load(), 0U);
    }

    TEST(Ss2022GatewayDeadline, ResolutionExceptionPreservesTypedFailure)
    {
        const auto Associations = std::make_shared<ObservedAssociationFactory>();
        const auto Resolver = std::make_shared<HoldingResolver>(Associations);
        Resolver->Throw = true;
        const auto Traffic = std::make_shared<DeadlineTraffic>();
        GateFix F({.Associations = Resolver, .Traffic = Traffic});
        Associations->State()->Observe(F.Context);
        Traffic->Completed = std::make_shared<Signal>(F.Io, 1U);
        F.Run(ExerciseDeadline(F, Traffic, {true, Prism::Fault::Code::ResourceUnavailable}));
        EXPECT_EQ(Associations->State()->Sends.load(), 0U);
    }

    TEST(Ss2022GatewayDeadline, SendExceptionPreservesTypedFailure)
    {
        const auto Associations = std::make_shared<ObservedAssociationFactory>();
        Associations->State()->Scripted = true;
        const auto Factory = std::make_shared<ThrowingSendFactory>(Associations);
        const auto Traffic = std::make_shared<DeadlineTraffic>();
        GateFix F({.Associations = Factory, .Traffic = Traffic});
        Associations->State()->Observe(F.Context);
        Traffic->Completed = std::make_shared<Signal>(F.Io, 1U);
        F.Run(ExerciseDeadline(F, Traffic, {false, Prism::Fault::Code::ResourceUnavailable}));
        EXPECT_EQ(Factory->Calls->load(), 1U);
    }
} // namespace Prism::Testing::Shadowsocks2022Gateway
