/**
 * @file RetireTest.cpp
 * @brief SOCKS5 UDP_ASSOCIATE 显式取消与真实退役回执测试。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Protocols/Socks5/UdpAssoc.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <gtest/gtest.h>

#include "TcpPair.hpp"

namespace
{
    namespace TestSupport = Prism::Socks5UdpTestSupport;
    namespace Net = boost::asio;
    namespace Socks5 = Prism::Socks5;
    using Tcp = Net::ip::tcp;
    using Udp = Net::ip::udp;
    using Failure = Prism::Fault::Failure;
    using RunResult = std::expected<void, Failure>;
    using BindResult = Socks5::ReplyResult<std::size_t>;
    using Prism::Error;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;

    /** @brief 场景结束时使用的关联退出请求。 */
    enum class RetirementRequest
    {
        /** @brief 请求取消关联。 */
        Cancel,
        /** @brief 请求关闭关联。 */
        Close,
    };

    /** @brief 保存关联运行协程的结果和完成信号。 */
    struct UdpAssocCompletion final
    {
        explicit UdpAssocCompletion(Net::any_io_executor Executor) : Finished(std::move(Executor), 1)
        {
        }

        /** @brief 运行协程完成后发出的信号。 */
        Net::experimental::channel<void(boost::system::error_code)> Finished;
        /** @brief 运行协程交付的结果，完成前为 Blocked。 */
        RunResult Result{std::unexpected(Failure{Prism::Fault::Code::Blocked})};
        /** @brief 运行协程交付的异常。 */
        std::exception_ptr Exception;
    };

    /** @brief 保存模拟取消回执和底层退休状态。 */
    struct CanceledDrainReceipt final
    {
        /** @brief 是否已经准备返回取消错误。 */
        std::atomic<bool> ReturnedCanceled{false};
        /** @brief 底层排空后观察到的退休状态。 */
        std::atomic<bool> UnderlyingRetired{false};
    };

    /** @brief 模拟底层排空后返回取消错误的载体活动。 */
    class CanceledAfterRetiredActivity final : public Prism::Contract::CarrAct
    {
    public:
        CanceledAfterRetiredActivity(std::shared_ptr<Prism::Contract::CarrAct> Underlying,
                                     std::shared_ptr<CanceledDrainReceipt> Receipt)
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
            -> Net::awaitable<RunResult> override
        {
            const auto Drained = co_await Underlying_->Drain();
            if (!Drained)
                co_return std::unexpected(Drained.error());
            Receipt_->UnderlyingRetired.store(Underlying_->IsRetired(), std::memory_order_release);
            Receipt_->ReturnedCanceled.store(true, std::memory_order_release);
            co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        }

    private:
        std::shared_ptr<Prism::Contract::CarrAct> Underlying_;
        std::shared_ptr<CanceledDrainReceipt> Receipt_;
    };

    /** @brief 透传 TCP I/O，并为该层提供独立的取消退休回执。 */
    class CanceledDrainTransmission final : public Prism::IoCarrier
    {
    public:
        CanceledDrainTransmission(std::shared_ptr<Prism::IoCarrier> Underlying,
                                  std::shared_ptr<CanceledDrainReceipt> Receipt)
            : Prism::IoCarrier(Underlying->Executor()), Underlying_(std::move(Underlying)),
              Activity_(std::make_shared<CanceledAfterRetiredActivity>(Prism::IoCarrier::Activity(),
                                                                       std::move(Receipt)))
        {
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Underlying_->IsOpen();
        }

        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return Underlying_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return Underlying_.get();
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Underlying_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Underlying_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Underlying_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Underlying_->Close();
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Underlying_->Cancel();
        }

        [[nodiscard]] auto OwnsClose() const noexcept
            -> bool override
        {
            return false;
        }

    private:
        std::shared_ptr<Prism::IoCarrier> Underlying_;
        std::shared_ptr<Prism::Contract::CarrAct> Activity_;
    };

    /** @brief 记录 UDP 关联运行、排空、流量和退休状态。 */
    struct UdpAssocScenario final
    {
        RunResult ActivityDrain{std::unexpected(Failure{Prism::Fault::Code::Blocked})};
        RunResult RunResultValue{std::unexpected(Failure{Prism::Fault::Code::Blocked})};
        RetirementRequest Request{RetirementRequest::Cancel};
        bool BindReplyReceived{false};
        bool UploadObserved{false};
        bool TargetReceived{false};
        bool EchoReply{false};
        bool ReplyReceived{false};
        bool ActivityRetired{false};
        std::shared_ptr<CanceledDrainReceipt> CanceledDrain;
        std::shared_ptr<class UploadBarrierTrafficSink> Traffic;
    };

    /** @brief 等待上行流量并记录完成事件和退休可见性。 */
    class UploadBarrierTrafficSink final : public Prism::Foundation::FlowSink
    {
    public:
        explicit UploadBarrierTrafficSink(Net::any_io_executor Executor) : Uploads_(std::move(Executor), 1)
        {
        }

        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            if (Event.Kind == Prism::Foundation::TrafficEventKind::Bytes && Event.Up != 0)
                (void)Uploads_.try_send(boost::system::error_code{});
            if (Event.Kind == Prism::Foundation::TrafficEventKind::Completed)
            {
                ++CompletedCalls;
                Completed = Event;
                RetirementVisible = Activity && Activity->IsRetired();
            }
        }

        auto Retire(Prism::Foundation::TrafficRetirement)
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            co_return std::expected<void, Failure>{};
        }

        [[nodiscard]] auto WaitForUpload()
            -> Net::awaitable<void>
        {
            co_await Uploads_.async_receive(Net::use_awaitable);
        }

        auto Pin(const std::shared_ptr<Prism::Contract::CarrAct>& Value) noexcept
            -> void
        {
            Activity = Value;
        }

        std::size_t CompletedCalls{0};
        std::optional<Prism::Foundation::TrafficEvent> Completed;
        bool RetirementVisible{false};

    private:
        Net::experimental::channel<void(boost::system::error_code)> Uploads_;
        std::shared_ptr<Prism::Contract::CarrAct> Activity;
    };

    auto SendUdpEcho(Udp::socket& Target, const Udp::endpoint& Peer, std::span<const std::uint8_t> Payload)
        -> Net::awaitable<bool>
    {
        boost::system::error_code ErrorCode;
        const auto Sent = co_await Target.async_send_to(Net::buffer(Payload.data(), Payload.size()), Peer,
                                                        Net::redirect_error(Net::use_awaitable, ErrorCode));
        co_return !ErrorCode && Sent == Payload.size();
    }

    auto ReceiveUdpEcho(Udp::socket& Client, std::span<const std::uint8_t> Expected, std::uint16_t Port)
        -> Net::awaitable<bool>
    {
        using boost::asio::experimental::awaitable_operators::operator||;
        Net::steady_timer Watchdog(Client.get_executor());
        Watchdog.expires_after(std::chrono::seconds(2));
        std::array<std::uint8_t, 65535> Frame{};
        Udp::endpoint Peer;
        boost::system::error_code ErrorCode;
        const auto Race =
            co_await (Client.async_receive_from(Net::buffer(Frame), Peer,
                                                Net::redirect_error(Net::use_awaitable, ErrorCode)) ||
                      Watchdog.async_wait(Net::use_awaitable));
        Watchdog.cancel();
        const bool HasReceiveFailure = Race.index() != 0U || static_cast<bool>(ErrorCode);
        if (HasReceiveFailure)
            co_return false;

        Socks5::Address Target;
        std::span<const std::uint8_t> Payload;
        const auto ParseError = Socks5::ParseUdpDatagram(
            std::span<const std::uint8_t>(Frame.data(), std::get<0>(Race)), Target, Payload);
        const bool IsExpectedFrame = ParseError == Error::None && Target.Port == Port;
        if (!IsExpectedFrame)
            co_return false;
        const bool IsExpectedPayload =
            Payload.size() == Expected.size() && std::equal(Payload.begin(), Payload.end(), Expected.begin());
        co_return IsExpectedPayload;
    }

    auto RunScenario(Net::io_context& Io, UdpAssocScenario& Scenario)
        -> Net::awaitable<void>
    {
        Udp::socket DropTarget(Io.get_executor());
        boost::system::error_code ErrorCode;
        DropTarget.open(Udp::v4(), ErrorCode);
        if (ErrorCode)
            co_return;
        DropTarget.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0), ErrorCode);
        if (ErrorCode)
            co_return;
        const auto Target = DropTarget.local_endpoint(ErrorCode);
        if (ErrorCode)
            co_return;

        Udp::socket ClientDatagrams(Io.get_executor());
        ClientDatagrams.open(Udp::v4(), ErrorCode);
        if (ErrorCode)
            co_return;
        ClientDatagrams.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0), ErrorCode);
        if (ErrorCode)
            co_return;

        TestSupport::TcpPair Pair(Io.get_executor());
        co_await TestSupport::MakeTcpPair(Io, Pair);
        auto& ClientControl = Pair.Client;
        auto& ServerControl = Pair.Server;
        std::shared_ptr<Prism::IoCarrier> Carrier =
            std::make_shared<Prism::Transport::Reliable>(std::move(ServerControl));
        if (Scenario.CanceledDrain)
        {
            Carrier = std::make_shared<CanceledDrainTransmission>(std::move(Carrier), Scenario.CanceledDrain);
        }
        auto Connection = std::make_shared<Socks5::Conn<>>(std::move(Carrier));
        Socks5::UdpAssocOptions Options;
        Options.IdleTimeout = std::chrono::milliseconds::zero();
        auto Traffic = std::make_shared<UploadBarrierTrafficSink>(Io.get_executor());
        Options.Traffic = Traffic;
        Scenario.Traffic = Traffic;
        auto Association =
            std::make_shared<Socks5::UdpAssoc>(Io.get_executor(), std::move(Connection), std::move(Options));
        const auto Activity = Association->Activity();
        Traffic->Pin(Activity);
        auto Completion = std::make_shared<UdpAssocCompletion>(Io.get_executor());
        Net::co_spawn(Io, Association->Run(),
                      [Completion](std::exception_ptr Exception, RunResult Result)
                      {
                          Completion->Exception = std::move(Exception);
                          Completion->Result = std::move(Result);
                          (void)Completion->Finished.try_send(boost::system::error_code{});
                      });

        using boost::asio::experimental::awaitable_operators::operator||;
        std::array<std::byte, 10> Reply{};
        Net::steady_timer BindWatchdog(Io.get_executor());
        BindWatchdog.expires_after(std::chrono::seconds(2));
        auto BindRace = co_await (Net::async_read(ClientControl, Net::buffer(Reply),
                                                  Net::redirect_error(Net::use_awaitable, ErrorCode)) ||
                                  BindWatchdog.async_wait(Net::use_awaitable));
        BindWatchdog.cancel();
        Scenario.BindReplyReceived =
            BindRace.index() == 0 && !ErrorCode && std::get<0>(BindRace) == Reply.size();
        if (Scenario.BindReplyReceived)
        {
            const std::array<std::uint8_t, 1> Payload{0x5a};
            const auto Frame =
                Socks5::BuildUdpDatagram({Socks5::AddressType::Ipv4, "127.0.0.1", Target.port()}, Payload);
            co_await ClientDatagrams.async_send_to(Net::buffer(Frame), Association->BindEndpoint(),
                                                   Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (!ErrorCode)
            {
                using boost::asio::experimental::awaitable_operators::operator||;
                Net::steady_timer Watchdog(Io.get_executor());
                Watchdog.expires_after(std::chrono::seconds(2));
                auto UploadRace =
                    co_await (Traffic->WaitForUpload() || Watchdog.async_wait(Net::use_awaitable));
                Watchdog.cancel();
                Scenario.UploadObserved = UploadRace.index() == 0;
                if (Scenario.UploadObserved)
                {
                    co_await Net::post(Io.get_executor(), Net::use_awaitable);
                }

                Watchdog.expires_after(std::chrono::seconds(2));
                std::array<std::uint8_t, 8> Received{};
                Udp::endpoint Peer;
                auto Receive = DropTarget.async_receive_from(
                    Net::buffer(Received), Peer, Net::redirect_error(Net::use_awaitable, ErrorCode));
                auto ReceiveRace = co_await (std::move(Receive) || Watchdog.async_wait(Net::use_awaitable));
                Watchdog.cancel();
                if (ReceiveRace.index() == 0)
                {
                    const auto Size = std::get<0>(ReceiveRace);
                    Scenario.TargetReceived =
                        !ErrorCode && Size == Payload.size() && Received[0] == Payload[0];
                    if (Scenario.EchoReply && Scenario.TargetReceived)
                    {
                        const auto EchoPayload = std::span<const std::uint8_t>(Received.data(), Size);
                        if (co_await SendUdpEcho(DropTarget, Peer, EchoPayload))
                            Scenario.ReplyReceived =
                                co_await ReceiveUdpEcho(ClientDatagrams, Payload, Target.port());
                    }
                }
            }
        }

        if (Scenario.Request == RetirementRequest::Cancel)
            Association->Cancel();
        else
            Association->Close();
        Scenario.ActivityDrain = co_await Activity->Drain();
        Scenario.ActivityRetired = Activity->IsRetired();
        boost::system::error_code Ignore;
        ClientControl.close(Ignore);
        co_await Completion->Finished.async_receive(Net::redirect_error(Net::use_awaitable, Ignore));
        if (Completion->Exception)
            std::rethrow_exception(Completion->Exception);
        Scenario.RunResultValue = Completion->Result;
    }

    auto RunCoroutine(Net::io_context& Io, Net::awaitable<void> Scenario)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(Io, std::move(Scenario),
                      [&Exception](std::exception_ptr Value) { Exception = std::move(Value); });
        Io.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }

    auto ExpectPhysicalRetirement(const UdpAssocScenario& Scenario)
        -> void
    {
        EXPECT_TRUE(Scenario.BindReplyReceived);
        EXPECT_TRUE(Scenario.UploadObserved);
        EXPECT_TRUE(Scenario.TargetReceived);
        if (!Scenario.ActivityDrain)
        {
            const auto Cause = Scenario.ActivityDrain.error();
            ADD_FAILURE() << "Activity::Drain returned code=" << static_cast<unsigned>(Cause.Code)
                          << " native=" << Cause.Native.category().name() << ':' << Cause.Native.value()
                          << " retired=" << Scenario.ActivityRetired;
        }
        ASSERT_TRUE(Scenario.ActivityDrain);
        EXPECT_TRUE(Scenario.ActivityRetired);
    }

    TEST(Socks5UdpAssocRetirement, ExplicitCancelWaitsForPhysicalRetirement)
    {
        Net::io_context Io;
        UdpAssocScenario Scenario;
        RunCoroutine(Io, RunScenario(Io, Scenario));
        ExpectPhysicalRetirement(Scenario);
        ASSERT_FALSE(Scenario.RunResultValue);
        EXPECT_EQ(Scenario.RunResultValue.error().Code, Prism::Fault::Code::Canceled);
        ASSERT_EQ(Scenario.Traffic->CompletedCalls, 1U);
        ASSERT_TRUE(Scenario.Traffic->Completed);
        EXPECT_EQ(Scenario.Traffic->Completed->Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Scenario.Traffic->RetirementVisible);
    }

    TEST(Socks5UdpAssocRetirement, ForwardsUdpEchoReply)
    {
        Net::io_context Io;
        UdpAssocScenario Scenario;
        Scenario.EchoReply = true;
        RunCoroutine(Io, RunScenario(Io, Scenario));
        ExpectPhysicalRetirement(Scenario);
        EXPECT_TRUE(Scenario.ReplyReceived);
        ASSERT_FALSE(Scenario.RunResultValue);
        EXPECT_EQ(Scenario.RunResultValue.error().Code, Prism::Fault::Code::Canceled);
        ASSERT_TRUE(Scenario.Traffic->Completed);
        EXPECT_EQ(Scenario.Traffic->Completed->Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Scenario.Traffic->RetirementVisible);
    }

    TEST(Socks5UdpAssocRetirement, CloseWaitsForPhysicalRetirement)
    {
        Net::io_context Io;
        UdpAssocScenario Scenario;
        Scenario.Request = RetirementRequest::Close;
        RunCoroutine(Io, RunScenario(Io, Scenario));
        ExpectPhysicalRetirement(Scenario);
        EXPECT_TRUE(Scenario.RunResultValue);
        ASSERT_TRUE(Scenario.Traffic->Completed);
        EXPECT_TRUE(Scenario.Traffic->Completed->Failure.Succeeded());
        EXPECT_TRUE(Scenario.Traffic->RetirementVisible);
    }

    TEST(Socks5UdpAssocRetirement, AcceptsCanceledTcpDrainAfterPhysicalRetirement)
    {
        Net::io_context Io;
        UdpAssocScenario Scenario;
        Scenario.CanceledDrain = std::make_shared<CanceledDrainReceipt>();
        RunCoroutine(Io, RunScenario(Io, Scenario));

        ExpectPhysicalRetirement(Scenario);
        EXPECT_TRUE(Scenario.CanceledDrain->ReturnedCanceled.load(std::memory_order_acquire));
        EXPECT_TRUE(Scenario.CanceledDrain->UnderlyingRetired.load(std::memory_order_acquire));
        ASSERT_FALSE(Scenario.RunResultValue);
        EXPECT_EQ(Scenario.RunResultValue.error().Code, Prism::Fault::Code::Canceled);
        ASSERT_TRUE(Scenario.Traffic->Completed);
        EXPECT_EQ(Scenario.Traffic->Completed->Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Scenario.Traffic->RetirementVisible);
    }

    constexpr auto ReplySize = std::size_t{10};
    constexpr auto WatchdogDuration = std::chrono::seconds{1};

    /** @brief 记录绑定失败时的应答、排空和关闭结果。 */
    struct BindFailureOutcome final
    {
        BindResult Result;
        std::array<std::byte, ReplySize> Wire{};
        std::size_t WireBytes{0U};
        Failure WireFailure;
        bool WireTimedOut{false};
        std::byte ExtraByte{};
        std::size_t ExtraBytes{0U};
        Failure ExtraFailure;
        bool ExtraTimedOut{false};
        bool DrainSucceeded{false};
        Failure DrainFailure;
        bool ActivityRetired{false};
        bool ControlClosed{false};
        bool PeerCloseSucceeded{false};
        bool PeerDrainSucceeded{false};
    };

    /** @brief 记录原生绑定错误及关联排空、控制连接关闭结果。 */
    struct NativeBindFailureOutcome final
    {
        BindResult Result;
        std::error_code ExpectedNative;
        boost::system::error_code SocketOpenError;
        boost::system::error_code SocketBindError;
        boost::system::error_code RemoteEndpointError;
        bool DrainSucceeded{false};
        Failure DrainFailure;
        bool ActivityRetired{false};
        bool ControlClosed{false};
    };

    auto RunMemoryBindFailure(Net::io_context& IoContext)
        -> Net::awaitable<BindFailureOutcome>
    {
        using Net::experimental::awaitable_operators::operator||;
        auto [PeerEndpoint, ControlEndpoint] = MakeMemoryPair(IoContext.get_executor());
        auto Peer = std::make_shared<MemStream>(std::move(PeerEndpoint));
        auto Control = std::make_shared<MemStream>(std::move(ControlEndpoint));
        auto Connection = std::make_shared<Socks5::Conn<>>(Control);
        auto Association = std::make_shared<Socks5::UdpAssoc>(IoContext.get_executor(), Connection,
                                                              Socks5::UdpAssocOptions{});
        const auto Activity = Association->Activity();

        BindFailureOutcome Outcome;
        Outcome.Result = co_await Association->BindAndReply();

        Net::steady_timer Watchdog(IoContext.get_executor());
        Watchdog.expires_after(WatchdogDuration);
        const auto ReplyRace = co_await (Peer->ReadExact(std::span<std::byte>(Outcome.Wire)) ||
                                         Watchdog.async_wait(Net::use_awaitable));
        Watchdog.cancel();
        Outcome.WireTimedOut = ReplyRace.index() != 0U;
        if (!Outcome.WireTimedOut)
        {
            const auto Read = std::get<0>(ReplyRace);
            Outcome.WireBytes = Read.Bytes;
            Outcome.WireFailure = Read.Failure;
        }

        const auto Drain = co_await Activity->Drain();
        Outcome.DrainSucceeded = Drain.has_value();
        if (!Drain)
            Outcome.DrainFailure = Drain.error();
        Outcome.ActivityRetired = Activity->IsRetired();
        Outcome.ControlClosed = !Control->IsOpen();

        Watchdog.expires_after(WatchdogDuration);
        const auto ExtraRace = co_await (Peer->ReadSome(std::span<std::byte>{&Outcome.ExtraByte, 1U}) ||
                                         Watchdog.async_wait(Net::use_awaitable));
        Watchdog.cancel();
        Outcome.ExtraTimedOut = ExtraRace.index() != 0U;
        if (!Outcome.ExtraTimedOut)
        {
            const auto Read = std::get<0>(ExtraRace);
            Outcome.ExtraBytes = Read.Bytes;
            Outcome.ExtraFailure = Read.Failure;
        }

        const auto PeerClose = Peer->Close();
        Outcome.PeerCloseSucceeded = PeerClose.has_value();
        const auto PeerDrain = co_await Peer->Activity()->Drain();
        Outcome.PeerDrainSucceeded = PeerDrain.has_value();
        co_return Outcome;
    }

    auto RunNativeBindFailure(Net::io_context& IoContext)
        -> Net::awaitable<NativeBindFailureOutcome>
    {
        auto NativeSocket = Tcp::socket(IoContext.get_executor());
        NativeBindFailureOutcome Outcome;
        NativeSocket.open(Tcp::v4(), Outcome.SocketOpenError);
        if (Outcome.SocketOpenError)
            co_return Outcome;
        NativeSocket.bind(Tcp::endpoint(Net::ip::address_v4::loopback(), 0), Outcome.SocketBindError);
        if (Outcome.SocketBindError)
            co_return Outcome;

        (void)NativeSocket.remote_endpoint(Outcome.RemoteEndpointError);
        Outcome.ExpectedNative = static_cast<std::error_code>(Outcome.RemoteEndpointError);
        auto Reliable = std::make_shared<Prism::Transport::Reliable>(std::move(NativeSocket));
        auto Connection = std::make_shared<Socks5::Conn<>>(Reliable);
        auto Association = std::make_shared<Socks5::UdpAssoc>(IoContext.get_executor(), Connection,
                                                              Socks5::UdpAssocOptions{});
        const auto Activity = Association->Activity();

        Outcome.Result = co_await Association->BindAndReply();
        const auto Drain = co_await Activity->Drain();
        Outcome.DrainSucceeded = Drain.has_value();
        if (!Drain)
            Outcome.DrainFailure = Drain.error();
        Outcome.ActivityRetired = Activity->IsRetired();
        Outcome.ControlClosed = !Reliable->IsOpen();
        co_return Outcome;
    }

    template <typename T>
    auto RunCoroutine(Net::io_context& IoContext, Net::awaitable<T> Coroutine)
        -> T
    {
        std::exception_ptr Exception;
        std::optional<T> Result;
        Net::co_spawn(IoContext, std::move(Coroutine),
                      [&](std::exception_ptr ErrorValue, T Value)
                      {
                          Exception = std::move(ErrorValue);
                          if (!Exception)
                              Result.emplace(std::move(Value));
                          IoContext.stop();
                      });
        IoContext.run();
        if (Exception)
            std::rethrow_exception(Exception);
        return std::move(*Result);
    }

    TEST(Socks5UdpAssocBindFailure, SetupFailureWritesOneGeneralFailureReplyAndDrains)
    {
        Net::io_context IoContext;
        const auto Outcome = RunCoroutine(IoContext, RunMemoryBindFailure(IoContext));

        ASSERT_FALSE(Outcome.Result);
        EXPECT_EQ(Outcome.Result.error().Protocol, Error::IoError);
        EXPECT_EQ(Outcome.Result.error().Transport.Code, Prism::Fault::Code::IoError);
        EXPECT_FALSE(Outcome.Result.error().Transport.Native);
        EXPECT_EQ(Outcome.Result.error().Bytes, 0U);
        EXPECT_FALSE(Outcome.WireTimedOut);
        EXPECT_FALSE(Outcome.WireFailure.Failed());
        EXPECT_EQ(Outcome.WireBytes, ReplySize);
        const std::array<std::uint8_t, ReplySize> Expected{0x05, 0x01, 0x00, 0x01, 0x00,
                                                           0x00, 0x00, 0x00, 0x00, 0x00};
        for (std::size_t Index = 0; Index < Expected.size(); ++Index)
        {
            EXPECT_EQ(std::to_integer<std::uint8_t>(Outcome.Wire[Index]), Expected[Index]);
        }
        EXPECT_FALSE(Outcome.ExtraTimedOut);
        EXPECT_EQ(Outcome.ExtraBytes, 0U);
        EXPECT_EQ(Outcome.ExtraFailure.Code, Prism::Fault::Code::Eof);
        EXPECT_FALSE(Outcome.ExtraFailure.Native);
        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::Code::IoError);
        EXPECT_FALSE(Outcome.DrainFailure.Native);
        EXPECT_TRUE(Outcome.ActivityRetired);
        EXPECT_TRUE(Outcome.ControlClosed);
        EXPECT_TRUE(Outcome.PeerCloseSucceeded);
        EXPECT_TRUE(Outcome.PeerDrainSucceeded);
    }

    TEST(Socks5UdpAssocBindFailure, NativeSetupFailureSurvivesGeneralFailureWriteFailure)
    {
        Net::io_context IoContext;
        const auto Outcome = RunCoroutine(IoContext, RunNativeBindFailure(IoContext));

        ASSERT_FALSE(Outcome.SocketOpenError);
        ASSERT_FALSE(Outcome.SocketBindError);
        EXPECT_EQ(Outcome.RemoteEndpointError, Net::error::not_connected);
        EXPECT_EQ(Outcome.ExpectedNative, static_cast<std::error_code>(Outcome.RemoteEndpointError));
        ASSERT_FALSE(Outcome.Result);
        EXPECT_EQ(Outcome.Result.error().Protocol, Error::IoError);
        EXPECT_EQ(Outcome.Result.error().Transport.Code, Prism::Fault::ToCode(Outcome.ExpectedNative));
        EXPECT_EQ(Outcome.Result.error().Transport.Native, Outcome.ExpectedNative);
        EXPECT_EQ(Outcome.Result.error().Bytes, 0U);
        EXPECT_FALSE(Outcome.DrainSucceeded);
        EXPECT_EQ(Outcome.DrainFailure.Code, Prism::Fault::ToCode(Outcome.ExpectedNative));
        EXPECT_EQ(Outcome.DrainFailure.Native, Outcome.ExpectedNative);
        EXPECT_TRUE(Outcome.ActivityRetired);
        EXPECT_TRUE(Outcome.ControlClosed);
    }

}
