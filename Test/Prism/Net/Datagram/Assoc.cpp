/** @file Assoc.cpp @brief 持久 UDP association 的真实 socket 边界回归。 */
#include <Prism/Contract/Services/Datagram/DgramAssoc.hpp>
#include <Prism/Net/Datagram/AssocFact.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 记录收到的数据报字节数、来源和载荷。 */
    struct CapturedDatagram final
    {
        std::size_t Bytes{0};
        Net::ip::udp::endpoint Source;
        std::array<std::uint8_t, 8> Payload{};
    };

    /** @brief 持有待完成接收的信号和接收缓冲。 */
    struct PendingReceive final
    {
        explicit PendingReceive(Net::any_io_executor Executor)
            : Started(Executor, 1), Done(std::move(Executor), 1),
              Buffer(Prism::Contract::DgramAssoc::ReceiveBufferBytes)
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Started;
        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::vector<std::uint8_t> Buffer;
        Prism::Contract::DatagramReceiveResult Result;
        std::exception_ptr Exception;
        bool Returned{false};
        bool Completed{false};
    };

    /** @brief 持有待完成报文接收的开始与完成信号。 */
    struct PendingPacketReceive final
    {
        explicit PendingPacketReceive(Net::any_io_executor Executor)
            : Started(Executor, 1), Done(std::move(Executor), 1)
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Started;
        Net::experimental::channel<void(boost::system::error_code)> Done;
        Prism::Contract::DatagramPacketResult Result;
        std::exception_ptr Exception;
        bool Returned{false};
        bool Completed{false};
    };

    /** @brief 保存数据报突发场景的完成信号和结果。 */
    struct ReadyBurst final
    {
        explicit ReadyBurst(Net::any_io_executor Executor) : Done(std::move(Executor), 1)
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::vector<Prism::Contract::DatagramPacketResult> Results;
        std::exception_ptr Exception;
        std::size_t CountAtYield{0};
        bool YieldObserved{false};
    };

    /** @brief 借用两个关联与目标 socket 驱动收包场景。 */
    struct PacketReceiveScenario final
    {
        Prism::Contract::DgramAssoc& First;
        Prism::Contract::DgramAssoc& Second;
        Net::ip::udp::socket& FirstTarget;
        Net::ip::udp::socket& SecondTarget;
        std::vector<std::uint8_t>& Scratch;
    };

    [[nodiscard]] auto OpenLoopbackSocket(Net::io_context& Io)
        -> Net::ip::udp::socket
    {
        Net::ip::udp::socket Socket(Io);
        Socket.open(Net::ip::udp::v4());
        Socket.bind(Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        return Socket;
    }

    [[nodiscard]] auto CaptureDatagram(Net::ip::udp::socket& Socket)
        -> Net::awaitable<CapturedDatagram>
    {
        CapturedDatagram Result;
        Result.Bytes = co_await Socket.async_receive_from(Net::buffer(Result.Payload), Result.Source,
                                                          Net::use_awaitable);
        co_return Result;
    }

    auto CloseAndDrain(Prism::Contract::DgramAssoc& Association)
        -> Net::awaitable<void>
    {
        const auto Closed = Association.Close();
        EXPECT_TRUE(Closed.has_value());
        const auto Drained = co_await Association.Drain();
        EXPECT_TRUE(Drained.has_value());
    }

    auto RunCoro(Net::any_io_executor Executor, Net::io_context& Io, Net::awaitable<void> Scenario)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(Executor, std::move(Scenario),
                      [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 发起一次待完成的接收并保存结果。
     * @param Association 借用的关联对象，须存活至协程完成。
     * @param State 借用的共享指针变量，须连同其状态保持有效至协程完成。
     * @return 等待接收返回并记录结果。
     */
    auto WaitForPendingReceive(Prism::Contract::DgramAssoc& Association,
                               const std::shared_ptr<PendingReceive>& State)
        -> Net::awaitable<void>
    {
        (void)State->Started.try_send(boost::system::error_code{});
        State->Result = co_await Association.Receive(Prism::Contract::DatagramAddressFamily::Ipv4,
                                                     std::span<std::uint8_t>(State->Buffer));
        State->Returned = true;
    }

    /**
     * @brief 发起一次数据报接收并保存拥有型结果。
     * @param Association 借用的关联对象，须存活至协程完成。
     * @param State 借用的共享指针变量，须连同其状态保持有效至协程完成。
     * @param Scratch 借用的接收缓冲，须保持有效至协程完成。
     * @return 等待接收返回并记录结果。
     */
    auto WaitForPendingPacketReceive(Prism::Contract::DgramAssoc& Association,
                                     const std::shared_ptr<PendingPacketReceive>& State,
                                     const std::span<std::uint8_t> Scratch)
        -> Net::awaitable<void>
    {
        (void)State->Started.try_send(boost::system::error_code{});
        State->Result =
            co_await Association.ReceivePacket(Prism::Contract::DatagramAddressFamily::Ipv4, Scratch);
        State->Returned = true;
    }

    /**
     * @brief 启动待完成的接收，并通过 Done 通知协程完成。
     * @param Association 借用的关联对象，须存活至接收协程完成。
     * @param State 借用的共享指针变量，须存活至接收协程完成；回调另持有状态。
     * @param Scratch 借用的接收缓冲，须保持有效至接收协程完成。
     */
    auto StartPendingPacketReceive(Prism::Contract::DgramAssoc& Association,
                                   const std::shared_ptr<PendingPacketReceive>& State,
                                   const std::span<std::uint8_t> Scratch)
        -> void
    {
        Net::co_spawn(Association.Executor(), WaitForPendingPacketReceive(Association, State, Scratch),
                      [State](std::exception_ptr Error)
                      {
                          State->Exception = std::move(Error);
                          State->Completed = true;
                          (void)State->Done.try_send(boost::system::error_code{});
                      });
    }

    [[nodiscard]] auto SendFromTarget(Net::ip::udp::socket& Socket,
                                      const std::span<const std::uint8_t> Payload,
                                      const Net::ip::udp::endpoint& Target)
        -> Net::awaitable<bool>
    {
        const auto Sent = co_await Socket.async_send_to(Net::buffer(Payload), Target, Net::use_awaitable);
        EXPECT_EQ(Sent, Payload.size());
        co_return Sent == Payload.size();
    }

    auto RunMultiTargetAndSourceFilter(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto TargetA = OpenLoopbackSocket(Io);
        auto TargetB = OpenLoopbackSocket(Io);
        auto Uncontacted = OpenLoopbackSocket(Io);
        Prism::Network::AssocFact Factory(std::shared_ptr<Prism::Network::Dns::Resolver>{});
        auto Opened = Factory.Open(Io.get_executor(), Prism::Contract::DatagramAssociationLimits{});
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
        {
            co_return;
        }
        auto Association = std::move(*Opened);

        constexpr std::array<std::uint8_t, 3> RequestA{0x11, 0x12, 0x13};
        constexpr std::array<std::uint8_t, 3> RequestB{0x21, 0x22, 0x23};
        const auto EndpointA = TargetA.local_endpoint();
        const auto EndpointB = TargetB.local_endpoint();
        const auto SentA = co_await Association->Send(EndpointA, std::span<const std::uint8_t>(RequestA));
        const auto SentB = co_await Association->Send(EndpointB, std::span<const std::uint8_t>(RequestB));
        EXPECT_EQ(SentA.Bytes, RequestA.size());
        EXPECT_EQ(SentA.Failure.Code, Prism::Fault::Code::Success);
        EXPECT_EQ(SentB.Bytes, RequestB.size());
        EXPECT_EQ(SentB.Failure.Code, Prism::Fault::Code::Success);
        if (SentA.Failure.Failed() || SentB.Failure.Failed())
        {
            co_await CloseAndDrain(*Association);
            co_return;
        }

        const auto ReceivedA = co_await CaptureDatagram(TargetA);
        const auto ReceivedB = co_await CaptureDatagram(TargetB);
        EXPECT_EQ(ReceivedA.Bytes, RequestA.size());
        EXPECT_EQ(ReceivedB.Bytes, RequestB.size());
        EXPECT_EQ(ReceivedA.Source, ReceivedB.Source);
        EXPECT_TRUE(std::equal(RequestA.begin(), RequestA.end(), ReceivedA.Payload.begin()));
        EXPECT_TRUE(std::equal(RequestB.begin(), RequestB.end(), ReceivedB.Payload.begin()));

        constexpr std::array<std::uint8_t, 4> Spoofed{0xee, 0xee, 0xee, 0xee};
        constexpr std::array<std::uint8_t, 4> ReplyB1{0xb1, 0xb1, 0xb1, 0xb1};
        constexpr std::array<std::uint8_t, 4> ReplyA{0xaa, 0xaa, 0xaa, 0xaa};
        constexpr std::array<std::uint8_t, 4> ReplyB2{0xb2, 0xb2, 0xb2, 0xb2};
        const auto AssociationEndpoint = ReceivedA.Source;
        const auto SpoofSent =
            co_await Uncontacted.async_send_to(Net::buffer(Spoofed), AssociationEndpoint, Net::use_awaitable);
        const auto ReplyB1Sent =
            co_await TargetB.async_send_to(Net::buffer(ReplyB1), AssociationEndpoint, Net::use_awaitable);
        const auto ReplyASent =
            co_await TargetA.async_send_to(Net::buffer(ReplyA), AssociationEndpoint, Net::use_awaitable);
        const auto ReplyB2Sent =
            co_await TargetB.async_send_to(Net::buffer(ReplyB2), AssociationEndpoint, Net::use_awaitable);
        EXPECT_EQ(SpoofSent, Spoofed.size());
        EXPECT_EQ(ReplyB1Sent, ReplyB1.size());
        EXPECT_EQ(ReplyASent, ReplyA.size());
        EXPECT_EQ(ReplyB2Sent, ReplyB2.size());
        if (ReplyB1Sent != ReplyB1.size() || ReplyASent != ReplyA.size() || ReplyB2Sent != ReplyB2.size())
        {
            co_await CloseAndDrain(*Association);
            co_return;
        }

        std::vector<std::uint8_t> Buffer(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        const auto First = co_await Association->Receive(Prism::Contract::DatagramAddressFamily::Ipv4,
                                                         std::span<std::uint8_t>(Buffer));
        EXPECT_EQ(First.Bytes, ReplyB1.size());
        EXPECT_EQ(First.Failure.Code, Prism::Fault::Code::Success);
        EXPECT_EQ(First.Source, EndpointB);
        EXPECT_TRUE(std::equal(ReplyB1.begin(), ReplyB1.end(), Buffer.begin()));

        const auto Second = co_await Association->Receive(Prism::Contract::DatagramAddressFamily::Ipv4,
                                                          std::span<std::uint8_t>(Buffer));
        EXPECT_EQ(Second.Bytes, ReplyA.size());
        EXPECT_EQ(Second.Failure.Code, Prism::Fault::Code::Success);
        EXPECT_EQ(Second.Source, EndpointA);
        EXPECT_TRUE(std::equal(ReplyA.begin(), ReplyA.end(), Buffer.begin()));

        const auto Third = co_await Association->Receive(Prism::Contract::DatagramAddressFamily::Ipv4,
                                                         std::span<std::uint8_t>(Buffer));
        EXPECT_EQ(Third.Bytes, ReplyB2.size());
        EXPECT_EQ(Third.Failure.Code, Prism::Fault::Code::Success);
        EXPECT_EQ(Third.Source, EndpointB);
        EXPECT_TRUE(std::equal(ReplyB2.begin(), ReplyB2.end(), Buffer.begin()));
        co_await CloseAndDrain(*Association);
    }

    /**
     * @brief 使用真实 socket 验证任意来源策略保留两端的载荷和来源。
     * @param Io 驱动真实 UDP socket 的事件循环。
     * @return 等待数据报接收与关联排空；打开或发送失败时提前结束。
     */
    auto RunAnySource(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Contacted = OpenLoopbackSocket(Io);
        auto Stranger = OpenLoopbackSocket(Io);
        Prism::Network::AssocFact Factory(std::shared_ptr<Prism::Network::Dns::Resolver>{});
        Prism::Contract::DatagramAssociationLimits Limits;
        Limits.Sources = Prism::Contract::DatagramSourcePolicy::Any;
        auto Opened = Factory.Open(Io.get_executor(), Limits);
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
        {
            co_return;
        }
        auto Association = std::shared_ptr<Prism::Contract::DgramAssoc>(std::move(*Opened));
        constexpr std::array<std::uint8_t, 1> Request{0x11};
        const auto Sent = co_await Association->Send(Contacted.local_endpoint(), Request);
        EXPECT_TRUE(Sent.Failure.Succeeded());
        EXPECT_EQ(Sent.Bytes, Request.size());
        if (Sent.Failure.Failed())
        {
            co_await CloseAndDrain(*Association);
            co_return;
        }
        const auto Probe = co_await CaptureDatagram(Contacted);
        const auto Timeout = std::make_shared<Net::steady_timer>(Io);
        Timeout->expires_after(std::chrono::seconds(5));
        Timeout->async_wait([Association](const boost::system::error_code& Error)
        {
            if (!Error)
            {
                (void)Association->Close();
            }
        });

        constexpr std::array<std::uint8_t, 1> UnknownReply{0xb1};
        constexpr std::array<std::uint8_t, 1> KnownReply{0xa1};
        std::vector<std::uint8_t> Buffer(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        EXPECT_TRUE(co_await SendFromTarget(Stranger, UnknownReply, Probe.Source));
        const auto First = co_await Association->Receive(
            Prism::Contract::DatagramAddressFamily::Ipv4, Buffer);
        EXPECT_TRUE(First.Failure.Succeeded());
        EXPECT_EQ(First.Bytes, UnknownReply.size());
        EXPECT_EQ(First.Source, Stranger.local_endpoint());
        EXPECT_EQ(Buffer[0], UnknownReply[0]);
        if (First.Failure.Succeeded())
        {
            EXPECT_TRUE(co_await SendFromTarget(Contacted, KnownReply, Probe.Source));
            const auto Second = co_await Association->Receive(
                Prism::Contract::DatagramAddressFamily::Ipv4, Buffer);
            EXPECT_TRUE(Second.Failure.Succeeded());
            EXPECT_EQ(Second.Bytes, KnownReply.size());
            EXPECT_EQ(Second.Source, Contacted.local_endpoint());
            EXPECT_EQ(Buffer[0], KnownReply[0]);
        }
        (void)Timeout->cancel();
        co_await CloseAndDrain(*Association);
    }

    auto RunCloseCancelsAndDrains(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Target = OpenLoopbackSocket(Io);
        Prism::Network::AssocFact Factory(std::shared_ptr<Prism::Network::Dns::Resolver>{});
        auto Opened = Factory.Open(Io.get_executor(), Prism::Contract::DatagramAssociationLimits{});
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
        {
            co_return;
        }
        auto Association = std::move(*Opened);
        constexpr std::array<std::uint8_t, 2> Payload{0x31, 0x32};
        auto ReservedSend =
            Association->Send(Target.local_endpoint(), std::span<const std::uint8_t>(Payload));
        auto State = std::make_shared<PendingReceive>(Io.get_executor());
        Net::co_spawn(Io, WaitForPendingReceive(*Association, State),
                      [State](std::exception_ptr Error)
                      {
                          State->Exception = std::move(Error);
                          State->Completed = true;
                          (void)State->Done.try_send(boost::system::error_code{});
                      });

        co_await State->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Io, Net::use_awaitable);
        const auto Closed = Association->Close();
        EXPECT_TRUE(Closed.has_value());

        const auto SendResult = co_await std::move(ReservedSend);
        EXPECT_EQ(SendResult.Bytes, 0U);
        EXPECT_EQ(SendResult.Failure.Code, Prism::Fault::Code::Canceled);

        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Exception);
        EXPECT_TRUE(State->Completed);
        EXPECT_TRUE(State->Returned);
        EXPECT_EQ(State->Result.Bytes, 0U);
        EXPECT_EQ(State->Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(State->Result.Failure.Native,
                  static_cast<std::error_code>(Net::error::make_error_code(Net::error::operation_aborted)));

        const auto Drained = co_await Association->Drain();
        EXPECT_TRUE(Drained.has_value());
    }

    auto RejectLimits(Prism::Network::AssocFact& Factory, Net::any_io_executor Executor,
                      Prism::Contract::DatagramAssociationLimits Limits)
        -> Net::awaitable<void>
    {
        auto Opened = Factory.Open(std::move(Executor), Limits);
        EXPECT_FALSE(Opened.has_value());
        if (!Opened)
        {
            EXPECT_EQ(Opened.error().Code, Prism::Fault::Code::InvalidArgument);
            co_return;
        }
        auto Unexpected = std::move(*Opened);
        const auto Closed = Unexpected->Close();
        EXPECT_TRUE(Closed.has_value());
        const auto Drained = co_await Unexpected->Drain();
        EXPECT_TRUE(Drained.has_value());
    }

    auto RunInputAndCapacityBoundaries(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        Prism::Network::AssocFact Factory(std::shared_ptr<Prism::Network::Dns::Resolver>{});
        auto InvalidPayloadLimits = Prism::Contract::DatagramAssociationLimits{};
        InvalidPayloadLimits.MaxPayloadBytes = 0;
        co_await RejectLimits(Factory, Io.get_executor(), InvalidPayloadLimits);
        auto InvalidPeerLimits = Prism::Contract::DatagramAssociationLimits{};
        InvalidPeerLimits.MaxPeers = 4097;
        co_await RejectLimits(Factory, Io.get_executor(), InvalidPeerLimits);

        auto TargetA = OpenLoopbackSocket(Io);
        auto TargetB = OpenLoopbackSocket(Io);
        auto Limits = Prism::Contract::DatagramAssociationLimits{};
        Limits.MaxPayloadBytes = 3;
        Limits.MaxPeers = 1;
        auto Opened = Factory.Open(Io.get_executor(), Limits);
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
        {
            co_return;
        }
        auto Association = std::move(*Opened);
        const auto EndpointA = TargetA.local_endpoint();
        constexpr std::array<std::uint8_t, 3> Payload{0x41, 0x42, 0x43};
        const auto Sent = co_await Association->Send(EndpointA, std::span<const std::uint8_t>(Payload));
        EXPECT_EQ(Sent.Bytes, Payload.size());
        EXPECT_EQ(Sent.Failure.Code, Prism::Fault::Code::Success);
        if (Sent.Failure.Failed())
        {
            co_await CloseAndDrain(*Association);
            co_return;
        }

        const auto Request = co_await CaptureDatagram(TargetA);
        EXPECT_EQ(Request.Bytes, Payload.size());
        EXPECT_TRUE(std::equal(Payload.begin(), Payload.end(), Request.Payload.begin()));
        const auto AssociationEndpoint = Request.Source;

        const auto EmptySent = co_await Association->Send(EndpointA, std::span<const std::uint8_t>{});
        EXPECT_EQ(EmptySent.Bytes, 0U);
        EXPECT_EQ(EmptySent.Failure.Code, Prism::Fault::Code::Success);
        if (EmptySent.Failure.Failed())
        {
            co_await CloseAndDrain(*Association);
            co_return;
        }
        const auto EmptyRequest = co_await CaptureDatagram(TargetA);
        EXPECT_EQ(EmptyRequest.Bytes, 0U);
        EXPECT_EQ(EmptyRequest.Source, AssociationEndpoint);

        const auto PeerOverflow =
            co_await Association->Send(TargetB.local_endpoint(), std::span<const std::uint8_t>(Payload));
        EXPECT_EQ(PeerOverflow.Bytes, 0U);
        EXPECT_EQ(PeerOverflow.Failure.Code, Prism::Fault::Code::ResourceUnavailable);

        auto InvalidEndpoint = EndpointA;
        InvalidEndpoint.port(0);
        const auto InvalidTarget =
            co_await Association->Send(InvalidEndpoint, std::span<const std::uint8_t>(Payload));
        EXPECT_EQ(InvalidTarget.Bytes, 0U);
        EXPECT_EQ(InvalidTarget.Failure.Code, Prism::Fault::Code::InvalidArgument);

        constexpr std::array<std::uint8_t, 4> OversizedPayload{0x51, 0x52, 0x53, 0x54};
        const auto OversizedSend =
            co_await Association->Send(EndpointA, std::span<const std::uint8_t>(OversizedPayload));
        EXPECT_EQ(OversizedSend.Bytes, 0U);
        EXPECT_EQ(OversizedSend.Failure.Code, Prism::Fault::Code::OversizedMsg);

        std::array<std::uint8_t, 16> ShortBuffer{};
        const auto ShortReceive = co_await Association->Receive(Prism::Contract::DatagramAddressFamily::Ipv4,
                                                                std::span<std::uint8_t>(ShortBuffer));
        EXPECT_EQ(ShortReceive.Bytes, 0U);
        EXPECT_EQ(ShortReceive.Failure.Code, Prism::Fault::Code::InvalidArgument);

        const auto OversizedReplySent = co_await TargetA.async_send_to(
            Net::buffer(OversizedPayload), AssociationEndpoint, Net::use_awaitable);
        EXPECT_EQ(OversizedReplySent, OversizedPayload.size());
        if (OversizedReplySent != OversizedPayload.size())
        {
            co_await CloseAndDrain(*Association);
            co_return;
        }
        std::vector<std::uint8_t> Buffer(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        const auto OversizedReply = co_await Association->Receive(
            Prism::Contract::DatagramAddressFamily::Ipv4, std::span<std::uint8_t>(Buffer));
        EXPECT_EQ(OversizedReply.Bytes, OversizedPayload.size());
        EXPECT_EQ(OversizedReply.Failure.Code, Prism::Fault::Code::OversizedMsg);
        EXPECT_EQ(OversizedReply.Source, EndpointA);
        EXPECT_TRUE(std::equal(OversizedPayload.begin(), OversizedPayload.end(), Buffer.begin()));
        co_await CloseAndDrain(*Association);
        EXPECT_TRUE(Association->Close());
        EXPECT_TRUE(co_await Association->Drain());
        Net::ip::udp::socket Reopened(Io);
        boost::system::error_code ReopenError;
        Reopened.open(Net::ip::udp::v4(), ReopenError);
        EXPECT_FALSE(ReopenError);
        Reopened.bind(Net::ip::udp::endpoint(Net::ip::udp::v4(), AssociationEndpoint.port()), ReopenError);
        EXPECT_FALSE(ReopenError);
    }

    [[nodiscard]] auto RunSharedPacketReceive(PacketReceiveScenario& Scenario)
        -> Net::awaitable<bool>
    {
        const auto FirstEndpoint = Scenario.FirstTarget.local_endpoint();
        const auto SecondEndpoint = Scenario.SecondTarget.local_endpoint();
        constexpr std::array<std::uint8_t, 1> Contact{0x61};
        const auto SentFirst =
            co_await Scenario.First.Send(FirstEndpoint, std::span<const std::uint8_t>(Contact));
        const auto SentSecond =
            co_await Scenario.Second.Send(SecondEndpoint, std::span<const std::uint8_t>(Contact));
        EXPECT_TRUE(SentFirst.Failure.Succeeded());
        EXPECT_TRUE(SentSecond.Failure.Succeeded());
        if (SentFirst.Failure.Failed() || SentSecond.Failure.Failed())
        {
            co_return false;
        }

        const auto RequestFirst = co_await CaptureDatagram(Scenario.FirstTarget);
        const auto RequestSecond = co_await CaptureDatagram(Scenario.SecondTarget);
        EXPECT_EQ(RequestFirst.Bytes, Contact.size());
        EXPECT_EQ(RequestSecond.Bytes, Contact.size());
        if (RequestFirst.Bytes != Contact.size() || RequestSecond.Bytes != Contact.size())
        {
            co_return false;
        }

        const auto Executor = Scenario.First.Executor();
        auto StateFirst = std::make_shared<PendingPacketReceive>(Executor);
        auto StateSecond = std::make_shared<PendingPacketReceive>(Executor);
        StartPendingPacketReceive(Scenario.First, StateFirst, std::span<std::uint8_t>(Scenario.Scratch));
        StartPendingPacketReceive(Scenario.Second, StateSecond, std::span<std::uint8_t>(Scenario.Scratch));
        (void)co_await StateFirst->Started.async_receive(Net::use_awaitable);
        (void)co_await StateSecond->Started.async_receive(Net::use_awaitable);
        EXPECT_FALSE(StateFirst->Returned);
        EXPECT_FALSE(StateSecond->Returned);

        constexpr std::array<std::uint8_t, 3> ReplyFirst{0xa1, 0xa2, 0xa3};
        if (!co_await SendFromTarget(Scenario.FirstTarget, ReplyFirst, RequestFirst.Source))
        {
            co_return false;
        }
        (void)co_await StateFirst->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(StateFirst->Exception);
        EXPECT_TRUE(StateFirst->Completed);
        EXPECT_TRUE(StateFirst->Returned);
        EXPECT_TRUE(StateFirst->Result.Failure.Succeeded());
        EXPECT_EQ(StateFirst->Result.Source, FirstEndpoint);
        EXPECT_TRUE(std::equal(ReplyFirst.begin(), ReplyFirst.end(), StateFirst->Result.Payload.begin(),
                               StateFirst->Result.Payload.end()));

        constexpr std::array<std::uint8_t, 4> ReplySecond{0xb1, 0xb2, 0xb3, 0xb4};
        if (!co_await SendFromTarget(Scenario.SecondTarget, ReplySecond, RequestSecond.Source))
        {
            co_return false;
        }
        (void)co_await StateSecond->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(StateSecond->Exception);
        EXPECT_TRUE(StateSecond->Completed);
        EXPECT_TRUE(StateSecond->Returned);
        EXPECT_TRUE(StateSecond->Result.Failure.Succeeded());
        EXPECT_EQ(StateSecond->Result.Source, SecondEndpoint);
        EXPECT_TRUE(std::equal(ReplySecond.begin(), ReplySecond.end(), StateSecond->Result.Payload.begin(),
                               StateSecond->Result.Payload.end()));
        EXPECT_TRUE(std::equal(ReplyFirst.begin(), ReplyFirst.end(), StateFirst->Result.Payload.begin(),
                               StateFirst->Result.Payload.end()));

        const auto EmptySent = co_await Scenario.SecondTarget.async_send_to(
            Net::buffer(Scenario.Scratch.data(), 0U), RequestSecond.Source, Net::use_awaitable);
        EXPECT_EQ(EmptySent, 0U);
        if (EmptySent != 0U)
        {
            co_return false;
        }
        const auto Empty = co_await Scenario.Second.ReceivePacket(
            Prism::Contract::DatagramAddressFamily::Ipv4, std::span<std::uint8_t>(Scenario.Scratch));
        EXPECT_TRUE(Empty.Failure.Succeeded());
        EXPECT_EQ(Empty.Source, SecondEndpoint);
        EXPECT_TRUE(Empty.Payload.empty());
        co_return true;
    }

    auto RunReceivePacketContract(Net::io_context& Io, Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto FirstTarget = OpenLoopbackSocket(Io);
        auto SecondTarget = OpenLoopbackSocket(Io);
        Prism::Network::AssocFact Factory(std::shared_ptr<Prism::Network::Dns::Resolver>{});
        auto OpenedFirst = Factory.Open(Executor, Prism::Contract::DatagramAssociationLimits{});
        auto OpenedSecond = Factory.Open(Executor, Prism::Contract::DatagramAssociationLimits{});
        EXPECT_TRUE(OpenedFirst.has_value());
        EXPECT_TRUE(OpenedSecond.has_value());
        if (!OpenedFirst || !OpenedSecond)
        {
            if (OpenedFirst)
                co_await CloseAndDrain(**OpenedFirst);
            if (OpenedSecond)
                co_await CloseAndDrain(**OpenedSecond);
            co_return;
        }
        auto AssociationFirst = std::move(*OpenedFirst);
        auto AssociationSecond = std::move(*OpenedSecond);
        std::vector<std::uint8_t> Scratch(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        PacketReceiveScenario Scenario{*AssociationFirst, *AssociationSecond, FirstTarget, SecondTarget,
                                       Scratch};
        if (!co_await RunSharedPacketReceive(Scenario))
        {
            co_await CloseAndDrain(*AssociationFirst);
            co_await CloseAndDrain(*AssociationSecond);
            co_return;
        }

        auto Closing = std::make_shared<PendingPacketReceive>(Executor);
        StartPendingPacketReceive(*AssociationFirst, Closing, std::span<std::uint8_t>(Scratch));
        (void)co_await Closing->Started.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Closing->Returned);
        co_await Net::post(Executor, Net::use_awaitable);
        const auto Closed = AssociationFirst->Close();
        EXPECT_TRUE(Closed.has_value());
        (void)co_await Closing->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Closing->Exception);
        EXPECT_TRUE(Closing->Completed);
        EXPECT_TRUE(Closing->Returned);
        EXPECT_EQ(Closing->Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Closing->Result.Failure.Native,
                  static_cast<std::error_code>(Net::error::make_error_code(Net::error::operation_aborted)));
        const auto Drained = co_await AssociationFirst->Drain();
        EXPECT_TRUE(Drained.has_value());
        co_await CloseAndDrain(*AssociationSecond);
    }

    auto RunReadyPacketReceive(Net::io_context& Io, Net::any_io_executor Executor, bool& ReturnedBeforeYield)
        -> Net::awaitable<void>
    {
        auto Target = OpenLoopbackSocket(Io);
        Prism::Network::AssocFact Factory(std::shared_ptr<Prism::Network::Dns::Resolver>{});
        auto Opened = Factory.Open(Executor, Prism::Contract::DatagramAssociationLimits{});
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
            co_return;
        auto Association = std::move(*Opened);
        constexpr std::array<std::uint8_t, 1> Request{0x10};
        const auto Sent = co_await Association->Send(Target.local_endpoint(), Request);
        EXPECT_TRUE(Sent.Failure.Succeeded());
        const auto RequestAtTarget = co_await CaptureDatagram(Target);
        constexpr std::array<std::uint8_t, 2> First{0x21, 0x22};
        constexpr std::array<std::uint8_t, 3> Second{0x31, 0x32, 0x33};
        EXPECT_TRUE(co_await SendFromTarget(Target, First, RequestAtTarget.Source));
        EXPECT_TRUE(co_await SendFromTarget(Target, Second, RequestAtTarget.Source));
        std::vector<std::uint8_t> Scratch(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        const auto FirstResult =
            co_await Association->ReceivePacket(Prism::Contract::DatagramAddressFamily::Ipv4, Scratch);
        EXPECT_TRUE(FirstResult.Failure.Succeeded());
        EXPECT_EQ(FirstResult.Payload, (std::vector<std::uint8_t>{First.begin(), First.end()}));

        auto Pending = std::make_shared<PendingPacketReceive>(Executor);
        StartPendingPacketReceive(*Association, Pending, Scratch);
        ReturnedBeforeYield = Pending->Returned;
        (void)co_await Pending->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Pending->Exception);
        EXPECT_TRUE(Pending->Result.Failure.Succeeded());
        EXPECT_EQ(Pending->Result.Source, Target.local_endpoint());
        EXPECT_EQ(Pending->Result.Payload, (std::vector<std::uint8_t>{Second.begin(), Second.end()}));
        co_await CloseAndDrain(*Association);
    }

    auto ReadReadyBurst(Prism::Contract::DgramAssoc& Association, std::shared_ptr<ReadyBurst> State,
                        std::span<std::uint8_t> Scratch)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0; Index < 16U; ++Index)
        {
            State->Results.push_back(
                co_await Association.ReceivePacket(Prism::Contract::DatagramAddressFamily::Ipv4, Scratch));
        }
    }

    auto RunReadyBurst(Net::io_context& Io, Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Target = OpenLoopbackSocket(Io);
        Prism::Network::AssocFact Factory(std::shared_ptr<Prism::Network::Dns::Resolver>{});
        auto Opened = Factory.Open(Executor, Prism::Contract::DatagramAssociationLimits{});
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
            co_return;
        auto Association = std::move(*Opened);
        constexpr std::array<std::uint8_t, 1> Request{0x10};
        const auto Sent = co_await Association->Send(Target.local_endpoint(), Request);
        EXPECT_TRUE(Sent.Failure.Succeeded());
        const auto RequestAtTarget = co_await CaptureDatagram(Target);
        for (std::uint8_t Index = 0; Index < 16U; ++Index)
        {
            const std::array<std::uint8_t, 1> Reply{Index};
            EXPECT_TRUE(co_await SendFromTarget(Target, Reply, RequestAtTarget.Source));
        }

        auto State = std::make_shared<ReadyBurst>(Executor);
        std::vector<std::uint8_t> Scratch(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        Net::post(Executor,
                  [State]
                  {
                      State->YieldObserved = true;
                      State->CountAtYield = State->Results.size();
                  });
        Net::co_spawn(Executor, ReadReadyBurst(*Association, State, Scratch),
                      [State](std::exception_ptr Error)
                      {
                          State->Exception = std::move(Error);
                          (void)State->Done.try_send(boost::system::error_code{});
                      });
        (void)co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Exception);
        EXPECT_TRUE(State->YieldObserved);
        EXPECT_GT(State->CountAtYield, 0U);
        EXPECT_LT(State->CountAtYield, 16U);
        EXPECT_EQ(State->Results.size(), 16U);
        for (std::size_t Index = 0; Index < State->Results.size(); ++Index)
        {
            EXPECT_TRUE(State->Results[Index].Failure.Succeeded());
            EXPECT_EQ(State->Results[Index].Payload,
                      (std::vector<std::uint8_t>{static_cast<std::uint8_t>(Index)}));
        }
        co_await CloseAndDrain(*Association);
    }

    TEST(DatagramAssociation, MultipleTargetsOutOfOrderRepliesAndContactedSourceFilter)
    {
        Net::io_context Io;
        RunCoro(Io.get_executor(), Io, RunMultiTargetAndSourceFilter(Io));
    }

    TEST(DatagramAssociation, AnySourceAcceptsUncontactedAndContactedPeers)
    {
        Net::io_context Io;
        RunCoro(Io.get_executor(), Io, RunAnySource(Io));
    }

    TEST(DatagramAssociation, CloseCancelsPendingReceiveAndRetiresReservedSend)
    {
        Net::io_context Io;
        RunCoro(Io.get_executor(), Io, RunCloseCancelsAndDrains(Io));
    }

    TEST(DatagramAssociation, InputPeerAndPayloadLimitsUseRealSockets)
    {
        Net::io_context Io;
        RunCoro(Io.get_executor(), Io, RunInputAndCapacityBoundaries(Io));
    }

    TEST(DatagramAssociation, ReceivePacketSharesScratchOwnsPayloadAndClosesCleanly)
    {
        Net::io_context Io;
        const Net::any_io_executor Executor = Net::make_strand(Io);
        RunCoro(Executor, Io, RunReceivePacketContract(Io, Executor));
    }

    TEST(DatagramAssociation, AlreadyQueuedPacketCompletesBeforeYieldAndPreservesBoundary)
    {
        Net::io_context Io;
        const Net::any_io_executor Executor = Net::make_strand(Io);
        bool ReturnedBeforeYield = false;
        RunCoro(Executor, Io, RunReadyPacketReceive(Io, Executor, ReturnedBeforeYield));
        EXPECT_TRUE(ReturnedBeforeYield);
    }

    TEST(DatagramAssociation, QueuedPacketBurstYieldsWithoutLosingDatagrams)
    {
        Net::io_context Io;
        const Net::any_io_executor Executor = Net::make_strand(Io);
        RunCoro(Executor, Io, RunReadyBurst(Io, Executor));
    }
} // namespace
