/**
 * @file PeerChangeContractTest.cpp
 * @brief 验证 typed peer-change handler 从 ingress lease 到 lifecycle/Native options 的传播。
 */

#include <Prism/Protocols/Quic/QuicConnectionLifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <expected>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;
    using PeerChangeResult = std::expected<void, Prism::Fault::Failure>;
    static_assert(std::is_same_v<Prism::Contract::QuicPeerChangeHandler,
        Prism::Quic::ServerOptions::PeerChangeHandler>);

    struct PeerChangeRequest final
    {
        Udp::endpoint Current;
        Udp::endpoint Candidate;
    };

    class ProbeLifecycle final : public Prism::Protocols::QuicConnectionLifecycle
    {
    public:
        explicit ProbeLifecycle(Prism::Protocols::QuicConnectionPreparation Input)
            : Prism::Protocols::QuicConnectionLifecycle(std::move(Input))
        {
        }

        [[nodiscard]] auto NativeOptions() -> Prism::Quic::ServerOptions
        {
            return Options();
        }

        [[nodiscard]] auto ProtocolExecutorForTest() const -> Net::any_io_executor
        {
            return ProtocolExecutor();
        }

    protected:
        auto CloseProtocol() -> void override
        {
        }

        [[nodiscard]] auto DrainProtocol() -> Net::awaitable<PeerChangeResult> override
        {
            co_return PeerChangeResult{};
        }
    };

    [[nodiscard]] auto MakeLifecycle(Net::io_context& Control, Net::io_context& Protocol)
        -> std::shared_ptr<ProbeLifecycle>
    {
        Prism::Protocols::QuicConnectionPreparation Input;
        Input.Listener.Executor = Control.get_executor();
        Input.Listener.ProtocolExecutor = Protocol.get_executor();
        return std::make_shared<ProbeLifecycle>(std::move(Input));
    }

    [[nodiscard]] auto RunPeerChange(Net::io_context& Io,
        Prism::Quic::ServerOptions::PeerChangeHandler Handler, PeerChangeRequest Request) -> PeerChangeResult
    {
        PeerChangeResult Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        Net::co_spawn(
            Io,
            [&Result, Handler = std::move(Handler), Request]() -> Net::awaitable<void>
            {
                Result = Handler(Request.Current, Request.Candidate);
                co_return;
            },
            Net::detached);
        Io.run();
        return Result;
    }

    TEST(QuicPeerChangeContract, LeaseInstallReachesOptionsBuiltBeforeInstallation)
    {
        Net::io_context Control;
        Net::io_context Protocol;
        auto Lifecycle = MakeLifecycle(Control, Protocol);
        auto NativeOptions = Lifecycle->NativeOptions();
        ASSERT_TRUE(NativeOptions.OnPeerChange);
        EXPECT_EQ(NativeOptions.Executor, Lifecycle->ProtocolExecutorForTest());

        const Udp::endpoint Current(Net::ip::address_v4::loopback(), 4500);
        const Udp::endpoint Candidate(Net::ip::address_v4::loopback(), 4600);
        bool Called = false;
        Udp::endpoint ObservedCurrent;
        Udp::endpoint ObservedCandidate;
        Prism::Contract::QuicConnectionLease Lease{Lifecycle};
        ASSERT_TRUE(Lease.SetPeerChangeHandler(
            [&](const Udp::endpoint& CurrentValue, const Udp::endpoint& CandidateValue) -> PeerChangeResult
            {
                Called = true;
                ObservedCurrent = CurrentValue;
                ObservedCandidate = CandidateValue;
                return PeerChangeResult{};
            }));

        const auto Result =
            RunPeerChange(Protocol, NativeOptions.OnPeerChange, PeerChangeRequest{Current, Candidate});
        EXPECT_TRUE(Result);
        EXPECT_TRUE(Called);
        EXPECT_EQ(ObservedCurrent, Current);
        EXPECT_EQ(ObservedCandidate, Candidate);
    }

    TEST(QuicPeerChangeContract, MissingHandlerRejectsMigrationWithoutAuthorizingNativeCommit)
    {
        Net::io_context Control;
        Net::io_context Protocol;
        auto Lifecycle = MakeLifecycle(Control, Protocol);
        auto NativeOptions = Lifecycle->NativeOptions();

        const auto Result = RunPeerChange(Protocol, NativeOptions.OnPeerChange,
            PeerChangeRequest{Udp::endpoint(Net::ip::address_v4::loopback(), 4500),
                Udp::endpoint(Net::ip::address_v4::loopback(), 4600)});
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::NotSupported);
    }

    TEST(QuicPeerChangeContract, HandlerFailureIsReturnedWithoutTranslation)
    {
        Net::io_context Control;
        Net::io_context Protocol;
        auto Lifecycle = MakeLifecycle(Control, Protocol);
        auto NativeOptions = Lifecycle->NativeOptions();
        const Prism::Fault::Failure Expected{Prism::Fault::Code::ResourceUnavailable,
            std::make_error_code(std::errc::not_enough_memory)};
        Prism::Contract::QuicConnectionLease Lease{Lifecycle};
        ASSERT_TRUE(Lease.SetPeerChangeHandler(
            [Expected](const Udp::endpoint&, const Udp::endpoint&) -> PeerChangeResult
            { return std::unexpected(Expected); }));

        const auto Result = RunPeerChange(Protocol, NativeOptions.OnPeerChange,
            PeerChangeRequest{Udp::endpoint(Net::ip::address_v4::loopback(), 4500),
                Udp::endpoint(Net::ip::address_v4::loopback(), 4600)});
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Code, Expected.Code);
        EXPECT_EQ(Result.error().Native, Expected.Native);
    }

    TEST(QuicPeerChangeContract, HandlerExceptionReturnsTypedGenericFailure)
    {
        Net::io_context Control;
        Net::io_context Protocol;
        auto Lifecycle = MakeLifecycle(Control, Protocol);
        auto NativeOptions = Lifecycle->NativeOptions();
        Prism::Contract::QuicConnectionLease Lease{Lifecycle};
        ASSERT_TRUE(
            Lease.SetPeerChangeHandler([](const Udp::endpoint&, const Udp::endpoint&) -> PeerChangeResult
                { throw std::runtime_error("rejected"); }));

        const auto Result = RunPeerChange(Protocol, NativeOptions.OnPeerChange,
            PeerChangeRequest{Udp::endpoint(Net::ip::address_v4::loopback(), 4500),
                Udp::endpoint(Net::ip::address_v4::loopback(), 4600)});
        ASSERT_FALSE(Result);
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::GenericError);
    }

    TEST(QuicPeerChangeContract, InstallationIsSingleUseAndClosesBeforeStart)
    {
        Net::io_context Control;
        Net::io_context Protocol;
        auto Lifecycle = MakeLifecycle(Control, Protocol);
        Prism::Contract::QuicConnectionLease Lease{Lifecycle};
        const auto Empty = Lease.SetPeerChangeHandler({});
        ASSERT_FALSE(Empty);
        EXPECT_EQ(Empty.error().Code, Prism::Fault::Code::InvalidArgument);
        ASSERT_TRUE(
            Lease.SetPeerChangeHandler([](const Udp::endpoint&, const Udp::endpoint&) -> PeerChangeResult
                { return PeerChangeResult{}; }));
        const auto Duplicate =
            Lease.SetPeerChangeHandler([](const Udp::endpoint&, const Udp::endpoint&) -> PeerChangeResult
                { return PeerChangeResult{}; });
        ASSERT_FALSE(Duplicate);
        EXPECT_EQ(Duplicate.error().Code, Prism::Fault::Code::Blocked);

        auto Other = MakeLifecycle(Control, Protocol);
        Prism::Contract::QuicConnectionLease OtherLease{Other};
        Other->Start();
        const auto Late =
            OtherLease.SetPeerChangeHandler([](const Udp::endpoint&, const Udp::endpoint&) -> PeerChangeResult
                { return PeerChangeResult{}; });
        ASSERT_FALSE(Late);
        EXPECT_EQ(Late.error().Code, Prism::Fault::Code::Blocked);
    }
} // namespace
