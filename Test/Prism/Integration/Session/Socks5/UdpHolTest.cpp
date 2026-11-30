#include <Prism/Net/Services/StreamEgress.hpp>

#include <TestSupport/Prism/ProviderBindings.hpp>

/**
 * @file UdpHolTest.cpp
 * @brief SOCKS5 UDP association 跨目标 head-of-line 诊断。
 * @details 在一个真实 TCP control 和一个 UDP_ASSOCIATE 中先发送慢目标，再发送
 *          快速目标，记录目标接收、目标回复与客户端完成时间。
 */

#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Runtime/Listener.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/RuntimeTestHelpers.hpp>
#include <utility>
#include <vector>

#include "UdpE2ETestSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Network = Prism::Network;
    namespace Runtime = Prism::Runtime;
    namespace Socks5 = Prism::Socks5;
    using Udp = Net::ip::udp;
    using Clock = std::chrono::steady_clock;
    using Prism::Testing::RunCoro;

    inline constexpr std::uint16_t SlowMarkerPort = 53001;
    inline constexpr std::uint16_t FastMarkerPort = 53002;
    inline constexpr auto SlowReplyDelay = std::chrono::milliseconds(250);

    struct ClientReply final
    {
        std::string Payload;
        Clock::time_point ReceivedAt;
    };

    struct HolObservation final
    {
        explicit HolObservation(Net::io_context& Io)
            : SlowDone(Io.get_executor(), 1), FastDone(Io.get_executor(), 1)
        {
        }

        Clock::time_point Start{};
        std::optional<Clock::time_point> SlowTargetReceivedAt;
        std::optional<Clock::time_point> SlowTargetRepliedAt;
        std::optional<Clock::time_point> FastTargetReceivedAt;
        std::optional<Clock::time_point> FastTargetRepliedAt;
        std::vector<ClientReply> ClientReplies;
        std::exception_ptr SlowFailure;
        std::exception_ptr FastFailure;
        Net::experimental::channel<void(boost::system::error_code)> SlowDone;
        Net::experimental::channel<void(boost::system::error_code)> FastDone;
        std::string SlowPayload;
        std::string FastPayload;
        bool HandshakeSucceeded{false};
        bool SlowSendSucceeded{false};
        bool FastSendSucceeded{false};
    };

    /** @brief 接收一次目标请求并按固定延迟回复，用于制造慢目标。 */
    auto RunSlowTarget(std::shared_ptr<Udp::socket> Socket, std::shared_ptr<HolObservation> Observation)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1024> Buffer{};
        Udp::endpoint Source;
        boost::system::error_code ErrorCode;
        const auto Received = co_await Socket->async_receive_from(Net::buffer(Buffer), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw boost::system::system_error(ErrorCode);
        }
        Observation->SlowTargetReceivedAt = Clock::now();
        Observation->SlowPayload.assign(reinterpret_cast<const char*>(Buffer.data()), Received);
        Net::steady_timer Delay(Socket->get_executor());
        Delay.expires_after(SlowReplyDelay);
        co_await Delay.async_wait(Net::use_awaitable);
        Observation->SlowTargetRepliedAt = Clock::now();
        constexpr std::string_view Reply = "slow reply";
        co_await Socket->async_send_to(Net::buffer(Reply), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw boost::system::system_error(ErrorCode);
        }
    }

    /** @brief 接收一次目标请求并立即回复，用于制造快速目标。 */
    auto RunFastTarget(std::shared_ptr<Udp::socket> Socket, std::shared_ptr<HolObservation> Observation)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1024> Buffer{};
        Udp::endpoint Source;
        boost::system::error_code ErrorCode;
        const auto Received = co_await Socket->async_receive_from(Net::buffer(Buffer), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw boost::system::system_error(ErrorCode);
        }
        Observation->FastTargetReceivedAt = Clock::now();
        Observation->FastPayload.assign(reinterpret_cast<const char*>(Buffer.data()), Received);
        Observation->FastTargetRepliedAt = Clock::now();
        constexpr std::string_view Reply = "fast reply";
        co_await Socket->async_send_to(Net::buffer(Reply), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw boost::system::system_error(ErrorCode);
        }
    }

    /** @brief 保存目标协程完成状态并唤醒等待者。 */
    auto CompleteSlowTarget(std::shared_ptr<HolObservation> Observation, std::exception_ptr Exception) -> void
    {
        Observation->SlowFailure = std::move(Exception);
        (void)Observation->SlowDone.try_send(boost::system::error_code{});
    }

    /** @brief 保存快速目标协程完成状态并唤醒等待者。 */
    auto CompleteFastTarget(std::shared_ptr<HolObservation> Observation, std::exception_ptr Exception) -> void
    {
        Observation->FastFailure = std::move(Exception);
        (void)Observation->FastDone.try_send(boost::system::error_code{});
    }

    auto StartTargets(Net::io_context& Io, std::shared_ptr<Udp::socket> Slow,
        std::shared_ptr<Udp::socket> Fast, std::shared_ptr<HolObservation> Observation) -> void
    {
        Net::co_spawn(Io, RunSlowTarget(std::move(Slow), Observation),
            [Observation](std::exception_ptr Exception)
            { CompleteSlowTarget(Observation, std::move(Exception)); });
        Net::co_spawn(Io, RunFastTarget(std::move(Fast), Observation),
            [Observation](std::exception_ptr Exception)
            { CompleteFastTarget(Observation, std::move(Exception)); });
    }

    auto CloseTargets(const std::shared_ptr<Udp::socket>& Slow,
        const std::shared_ptr<Udp::socket>& Fast) noexcept -> void
    {
        boost::system::error_code ErrorCode;
        if (Slow->is_open())
        {
            Slow->cancel(ErrorCode);
            Slow->close(ErrorCode);
        }
        ErrorCode.clear();
        if (Fast->is_open())
        {
            Fast->cancel(ErrorCode);
            Fast->close(ErrorCode);
        }
    }

    auto AwaitTargets(std::shared_ptr<HolObservation> Observation) -> Net::awaitable<void>
    {
        (void)co_await Observation->SlowDone.async_receive(Net::use_awaitable);
        (void)co_await Observation->FastDone.async_receive(Net::use_awaitable);
        if (Observation->SlowFailure)
        {
            std::rethrow_exception(Observation->SlowFailure);
        }
        if (Observation->FastFailure)
        {
            std::rethrow_exception(Observation->FastFailure);
        }
    }

    auto ReceiveClientReply(Udp::socket& Client, std::chrono::milliseconds Timeout)
        -> Net::awaitable<std::optional<ClientReply>>
    {
        std::array<std::byte, 65535> Buffer{};
        Udp::endpoint Source;
        boost::system::error_code ErrorCode;
        Net::steady_timer Watchdog(Client.get_executor());
        Watchdog.expires_after(Timeout);
        auto Receive = Client.async_receive_from(Net::buffer(Buffer), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        auto Wait = Watchdog.async_wait(Net::use_awaitable);
        auto Result =
            co_await Net::experimental::awaitable_operators::operator||(std::move(Receive), std::move(Wait));
        if (Result.index() == 1U || ErrorCode)
        {
            co_return std::nullopt;
        }
        const auto Received = std::get<0>(Result);
        Socks5::Address ReplyTarget;
        std::span<const std::uint8_t> Payload;
        const auto* Data = reinterpret_cast<const std::uint8_t*>(Buffer.data());
        if (Socks5::ParseUdpDatagram(std::span<const std::uint8_t>(Data, Received), ReplyTarget, Payload) !=
            Prism::Error::None)
        {
            co_return std::nullopt;
        }
        ClientReply Reply;
        Reply.Payload.assign(reinterpret_cast<const char*>(Payload.data()), Payload.size());
        Reply.ReceivedAt = Clock::now();
        co_return Reply;
    }

    struct HolScenario final
    {
        Net::io_context& Io;
        Runtime::TcpListener& Listener;
        std::shared_ptr<Udp::socket> Slow;
        std::shared_ptr<Udp::socket> Fast;
        std::shared_ptr<HolObservation> Observation;
        Udp::endpoint SlowEndpoint;
        Udp::endpoint FastEndpoint;
    };

    auto RunHolScenario(HolScenario Scenario) -> Net::awaitable<void>
    {
        boost::system::error_code ErrorCode;
        const auto Started = co_await Scenario.Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        if (Started != Fault::Code::Success)
        {
            co_return;
        }
        Network::StreamEgress Dialer({Scenario.Io.get_executor(), {}, std::chrono::seconds(5)});
        auto Dialed = co_await Dialer.Connect(
            {*Network::ParseHost("127.0.0.1"), Scenario.Listener.LocalEndpoint().port()});
        if (!Dialed || !*Dialed)
        {
            co_await Scenario.Listener.Shutdown();
            co_return;
        }
        auto Connected = co_await Socks5::Connect({std::move(*Dialed), Socks5::ClientConfig{},
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", 0}, Socks5::Command::UdpAssociate});
        if (!Connected || !*Connected)
        {
            co_await Scenario.Listener.Shutdown();
            co_return;
        }
        auto Connection = std::move(*Connected);
        Scenario.Observation->HandshakeSucceeded = static_cast<bool>(Connection->BindEndpoint().Port);
        const auto Bind = Connection->BindEndpoint();
        const Udp::endpoint BindEndpoint(Net::ip::make_address(Bind.Host), Bind.Port);
        Udp::socket Client(Scenario.Io.get_executor());
        Client.open(Udp::v4(), ErrorCode);
        Client.bind(Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0), ErrorCode);
        if (ErrorCode)
        {
            (void)Connection->Close();
            co_await Scenario.Listener.Shutdown();
            co_return;
        }

        StartTargets(Scenario.Io, Scenario.Slow, Scenario.Fast, Scenario.Observation);
        Scenario.Observation->Start = Clock::now();
        const auto SlowFrame = Socks5UdpTestSupport::MakeFrame(
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", SlowMarkerPort}, "slow request");
        co_await Client.async_send_to(Net::buffer(SlowFrame), BindEndpoint,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        Scenario.Observation->SlowSendSucceeded = !ErrorCode;
        Net::steady_timer Spacing(Scenario.Io.get_executor());
        Spacing.expires_after(std::chrono::milliseconds(40));
        co_await Spacing.async_wait(Net::use_awaitable);
        ErrorCode.clear();
        const auto FastFrame = Socks5UdpTestSupport::MakeFrame(
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", FastMarkerPort}, "fast request");
        co_await Client.async_send_to(Net::buffer(FastFrame), BindEndpoint,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        Scenario.Observation->FastSendSucceeded = !ErrorCode;

        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            auto Reply = co_await ReceiveClientReply(Client, std::chrono::seconds(3));
            if (!Reply)
            {
                break;
            }
            Scenario.Observation->ClientReplies.push_back(std::move(*Reply));
        }
        Client.close();
        (void)Connection->Close();
        co_await Scenario.Listener.Shutdown();
        CloseTargets(Scenario.Slow, Scenario.Fast);
        co_await AwaitTargets(Scenario.Observation);
    }

    struct EchoTargetObservation final
    {
        explicit EchoTargetObservation(Net::io_context& Io) : Done(Io.get_executor(), 1)
        {
        }

        std::string Payload;
        std::exception_ptr Failure;
        Net::experimental::channel<void(boost::system::error_code)> Done;
    };

    auto RunOneShotEcho(std::shared_ptr<Udp::socket> Socket,
        std::shared_ptr<EchoTargetObservation> Observation) -> Net::awaitable<void>
    {
        std::array<std::byte, 1024> Buffer{};
        Udp::endpoint Source;
        boost::system::error_code ErrorCode;
        const auto Received = co_await Socket->async_receive_from(Net::buffer(Buffer), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw boost::system::system_error(ErrorCode);
        }
        Observation->Payload.assign(reinterpret_cast<const char*>(Buffer.data()), Received);
        constexpr std::string_view Reply = "family reply";
        co_await Socket->async_send_to(Net::buffer(Reply), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw boost::system::system_error(ErrorCode);
        }
    }

    auto StartEchoTarget(Net::io_context& Io, std::shared_ptr<Udp::socket> Socket,
        std::shared_ptr<EchoTargetObservation> Observation) -> void
    {
        Net::co_spawn(Io, RunOneShotEcho(std::move(Socket), Observation),
            [Observation](std::exception_ptr Exception)
            {
                Observation->Failure = std::move(Exception);
                (void)Observation->Done.try_send(boost::system::error_code{});
            });
    }

    auto AwaitEchoTarget(std::shared_ptr<EchoTargetObservation> Observation) -> Net::awaitable<void>
    {
        (void)co_await Observation->Done.async_receive(Net::use_awaitable);
        if (Observation->Failure)
        {
            std::rethrow_exception(Observation->Failure);
        }
    }

    struct FamilySwitchScenario final
    {
        Net::io_context& Io;
        Runtime::TcpListener& Listener;
        std::shared_ptr<Udp::socket> Ipv4Target;
        std::shared_ptr<Udp::socket> Ipv6Target;
        std::shared_ptr<EchoTargetObservation> Ipv4Observation;
        std::shared_ptr<EchoTargetObservation> Ipv6Observation;
        Udp::endpoint Ipv4Endpoint;
        Udp::endpoint Ipv6Endpoint;
        std::vector<ClientReply> Replies;
        bool HandshakeSucceeded{false};
    };

    auto RunFamilySwitchScenario(FamilySwitchScenario& Scenario) -> Net::awaitable<void>
    {
        const auto Started = co_await Scenario.Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        if (Started != Fault::Code::Success)
        {
            co_return;
        }
        Network::StreamEgress Dialer({Scenario.Io.get_executor(), {}, std::chrono::seconds(5)});
        auto Dialed = co_await Dialer.Connect(
            {*Network::ParseHost("127.0.0.1"), Scenario.Listener.LocalEndpoint().port()});
        if (!Dialed || !*Dialed)
        {
            co_await Scenario.Listener.Shutdown();
            co_return;
        }
        auto Connected = co_await Socks5::Connect({std::move(*Dialed), Socks5::ClientConfig{},
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", 0}, Socks5::Command::UdpAssociate});
        if (!Connected || !*Connected)
        {
            co_await Scenario.Listener.Shutdown();
            co_return;
        }
        auto Connection = std::move(*Connected);
        Scenario.HandshakeSucceeded = Connection->BindEndpoint().Port != 0U;
        const auto Bind = Connection->BindEndpoint();
        const Udp::endpoint BindEndpoint(Net::ip::make_address(Bind.Host), Bind.Port);
        Udp::socket Client(Scenario.Io.get_executor());
        boost::system::error_code ErrorCode;
        Client.open(Udp::v4(), ErrorCode);
        Client.bind(Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0), ErrorCode);
        if (ErrorCode)
        {
            (void)Connection->Close();
            co_await Scenario.Listener.Shutdown();
            co_return;
        }

        StartEchoTarget(Scenario.Io, Scenario.Ipv4Target, Scenario.Ipv4Observation);
        const auto Ipv4Frame = Socks5UdpTestSupport::MakeFrame(
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", SlowMarkerPort}, "IPv4 request");
        co_await Client.async_send_to(Net::buffer(Ipv4Frame), BindEndpoint,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        auto Ipv4Reply = co_await ReceiveClientReply(Client, std::chrono::seconds(2));
        if (Ipv4Reply)
        {
            Scenario.Replies.push_back(std::move(*Ipv4Reply));
        }

        StartEchoTarget(Scenario.Io, Scenario.Ipv6Target, Scenario.Ipv6Observation);
        ErrorCode.clear();
        const auto Ipv6Frame = Socks5UdpTestSupport::MakeFrame(
            Socks5::Address{Socks5::AddressType::Ipv6, "::1", FastMarkerPort}, "IPv6 request");
        co_await Client.async_send_to(Net::buffer(Ipv6Frame), BindEndpoint,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        auto Ipv6Reply = co_await ReceiveClientReply(Client, std::chrono::seconds(2));
        if (Ipv6Reply)
        {
            Scenario.Replies.push_back(std::move(*Ipv6Reply));
        }

        Client.close();
        (void)Connection->Close();
        co_await Scenario.Listener.Shutdown();
        CloseTargets(Scenario.Ipv4Target, Scenario.Ipv6Target);
        co_await AwaitEchoTarget(Scenario.Ipv4Observation);
        co_await AwaitEchoTarget(Scenario.Ipv6Observation);
    }

    auto MakeBoundSocket(Net::io_context& Io, const Net::ip::address& Address, Udp::endpoint& Endpoint)
        -> std::shared_ptr<Udp::socket>
    {
        auto Socket = std::make_shared<Udp::socket>(Io.get_executor());
        boost::system::error_code ErrorCode;
        Socket->open(Address.is_v6() ? Udp::v6() : Udp::v4(), ErrorCode);
        Socket->bind(Udp::endpoint(Address, 0), ErrorCode);
        EXPECT_FALSE(ErrorCode);
        Endpoint = Socket->local_endpoint();
        return Socket;
    }

    auto MakeConnectedSocket(Net::io_context& Io, Udp::endpoint& Endpoint) -> std::shared_ptr<Udp::socket>
    {
        return MakeBoundSocket(Io, Net::ip::make_address("127.0.0.1"), Endpoint);
    }

    auto FindReply(const HolObservation& Observation, std::string_view Payload) -> const ClientReply*
    {
        const auto Reply = std::find_if(Observation.ClientReplies.begin(), Observation.ClientReplies.end(),
            [Payload](const ClientReply& Value) { return Value.Payload == Payload; });
        return Reply == Observation.ClientReplies.end() ? nullptr : &*Reply;
    }

    auto ElapsedUs(Clock::time_point Start, Clock::time_point Finish) -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::microseconds>(Finish - Start).count();
    }

    TEST(Socks5UdpHolDiagnostic, FastTargetBypassesSlowReply)
    {
        Net::io_context Io;
        auto Observation = std::make_shared<HolObservation>(Io);
        Udp::endpoint SlowEndpoint;
        Udp::endpoint FastEndpoint;
        auto Slow = MakeConnectedSocket(Io, SlowEndpoint);
        auto Fast = MakeConnectedSocket(Io, FastEndpoint);
        ASSERT_NE(SlowEndpoint.port(), 0U);
        ASSERT_NE(FastEndpoint.port(), 0U);

        const auto Resolve =
            [SlowEndpoint, FastEndpoint](
                Network::Target Target) -> Net::awaitable<std::expected<Udp::endpoint, Fault::Failure>>
        {
            if (Target.Port == SlowMarkerPort)
            {
                co_return SlowEndpoint;
            }
            co_return FastEndpoint;
        };
        Runtime::TcpListener Listener(Runtime::TcpListener::Options{.Executor = Io.get_executor(),
            .Factory = Socks5UdpTestSupport::Socks5UdpSessionFactory{0, std::chrono::seconds(2), {}, Resolve},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{359})});
        HolScenario Scenario{Io, Listener, Slow, Fast, Observation, SlowEndpoint, FastEndpoint};
        RunCoro(Io, RunHolScenario(Scenario));

        ASSERT_TRUE(Observation->HandshakeSucceeded);
        EXPECT_TRUE(Observation->SlowSendSucceeded);
        EXPECT_TRUE(Observation->FastSendSucceeded);
        EXPECT_EQ(Observation->SlowPayload, "slow request");
        EXPECT_EQ(Observation->FastPayload, "fast request");
        EXPECT_EQ(Observation->ClientReplies.size(), 2U);
        ASSERT_TRUE(Observation->SlowTargetReceivedAt);
        ASSERT_TRUE(Observation->SlowTargetRepliedAt);
        ASSERT_TRUE(Observation->FastTargetReceivedAt);
        ASSERT_TRUE(Observation->FastTargetRepliedAt);

        const auto* SlowReply = FindReply(*Observation, "slow reply");
        const auto* FastReply = FindReply(*Observation, "fast reply");
        ASSERT_NE(SlowReply, nullptr);
        ASSERT_NE(FastReply, nullptr);
        EXPECT_LT(*Observation->FastTargetReceivedAt, *Observation->SlowTargetRepliedAt);
        EXPECT_LT(*Observation->FastTargetRepliedAt, *Observation->SlowTargetRepliedAt);
        EXPECT_LT(FastReply->ReceivedAt, SlowReply->ReceivedAt);

        std::cout << "T359 slow_target_us="
                  << ElapsedUs(Observation->Start, *Observation->SlowTargetReceivedAt)
                  << " slow_reply_us=" << ElapsedUs(Observation->Start, *Observation->SlowTargetRepliedAt)
                  << " fast_target_us=" << ElapsedUs(Observation->Start, *Observation->FastTargetReceivedAt)
                  << " fast_before_slow_reply_us="
                  << ElapsedUs(*Observation->FastTargetReceivedAt, *Observation->SlowTargetRepliedAt)
                  << " slow_client_us=" << ElapsedUs(Observation->Start, SlowReply->ReceivedAt)
                  << " fast_client_us=" << ElapsedUs(Observation->Start, FastReply->ReceivedAt) << '\n';
    }

    TEST(Socks5UdpHolDiagnostic, AssociationSwitchesIpv4AndIpv6AfterDrain)
    {
        Net::io_context Io;
        Udp::endpoint Ipv4Endpoint;
        Udp::endpoint Ipv6Endpoint;
        auto Ipv4Target = MakeBoundSocket(Io, Net::ip::make_address("127.0.0.1"), Ipv4Endpoint);
        auto Ipv6Target = MakeBoundSocket(Io, Net::ip::make_address("::1"), Ipv6Endpoint);
        ASSERT_NE(Ipv4Endpoint.port(), 0U);
        ASSERT_NE(Ipv6Endpoint.port(), 0U);
        const auto Resolve =
            [Ipv4Endpoint, Ipv6Endpoint](
                Network::Target Target) -> Net::awaitable<std::expected<Udp::endpoint, Fault::Failure>>
        {
            if (Target.Port == SlowMarkerPort)
            {
                co_return Ipv4Endpoint;
            }
            co_return Ipv6Endpoint;
        };
        Runtime::TcpListener Listener(Runtime::TcpListener::Options{.Executor = Io.get_executor(),
            .Factory = Socks5UdpTestSupport::Socks5UdpSessionFactory{0, std::chrono::seconds(2), {}, Resolve},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{360})});
        FamilySwitchScenario Scenario{Io, Listener, Ipv4Target, Ipv6Target,
            std::make_shared<EchoTargetObservation>(Io), std::make_shared<EchoTargetObservation>(Io),
            Ipv4Endpoint, Ipv6Endpoint};
        RunCoro(Io, RunFamilySwitchScenario(Scenario));

        EXPECT_TRUE(Scenario.HandshakeSucceeded);
        EXPECT_EQ(Scenario.Ipv4Observation->Payload, "IPv4 request");
        EXPECT_EQ(Scenario.Ipv6Observation->Payload, "IPv6 request");
        ASSERT_EQ(Scenario.Replies.size(), 2U);
        EXPECT_EQ(Scenario.Replies[0].Payload, "family reply");
        EXPECT_EQ(Scenario.Replies[1].Payload, "family reply");
    }
} // namespace
