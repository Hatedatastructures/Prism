/**
 * @file ErrorTest.cpp
 * @brief TUIC 数据报编解码、传输错误与取消测试。
 */

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <Prism/Protocols/Tuic/Tuic.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace Tuic = Prism::Tuic;
    using Prism::Error;
    using Prism::MockTrans;
    using Prism::IoCarrier;

    /**
     * @brief 驱动测试协程并重抛完成时的异常。
     * @tparam A 测试协程或协程工厂类型。
     * @param IoContext 驱动协程的事件循环；协程完成时停止。
     * @param Coroutine 待运行的测试协程或工厂。
     */
    template <typename A>
    auto RunCoroutine(Net::io_context& IoContext, A Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Coroutine),
                      [&](std::exception_ptr ErrorValue)
                      {
                          Exception = ErrorValue;
                          IoContext.stop();
                      });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    [[nodiscard]] auto SelectAlternatingAssocId(const std::size_t Index)
        -> std::uint16_t
    {
        if ((Index & 1U) == 0U)
        {
            return 0x1234U;
        }
        return 0xBEEFU;
    }
    /**
     * @brief 创建输入耗尽后返回 EOF 的数据报测试桩。
     * @param Executor 测试桩使用的执行器。
     * @return 新建的测试传输。
     */
    auto MakeMock(Net::any_io_executor Executor)
        -> std::shared_ptr<MockTrans>
    {
        auto Mock = std::make_shared<MockTrans>(Executor);
        Mock->EofOnDrain = true;
        Mock->TransportKind = Prism::IoCarrier::Type::Udp;
        return Mock;
    }
    /**
     * @brief 构造测试用的 TUIC IPv4 目标地址。
     * @return 地址 1.2.3.4 和端口 80。
     */
    auto MakeTuicAddress()
        -> Tuic::Address
    {
        Tuic::Address Address{};
        Address.Type = Tuic::AddressType::Ipv4;
        Address.Host = "1.2.3.4";
        Address.Port = 80;
        return Address;
    }
    /**
     * @brief 构造带指定地址类型的 TUIC v5 数据报头。
     * @param AddressType 地址类型字节。
     * @return 构造的协议头字节。
     */
    auto MakeTuicHead(std::uint8_t AddressType)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Head{0x05, 0x02, 0, 0, 0, 0, 1, 0, 0, 0};
        Head.push_back(AddressType);
        return Head;
    }

} // namespace

namespace
{
    auto RunSendWriteFail(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(std::move(Executor));
        Raw->FailNextWrite = true;
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        const std::string Payload = "x";
        Tuic::DatagramSendRequest Request{
            0U, MakeTuicAddress(), std::vector<std::uint8_t>(Payload.begin(), Payload.end())};
        const auto ErrorValue = co_await Datagram->AsyncSendTo(std::move(Request));
        EXPECT_EQ(ErrorValue.Code, Prism::Fault::Code::IoError);
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }

    auto RunReceiveBadAtyp(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(IoContext.get_executor());
        const auto Head = MakeTuicHead(0x99);
        Raw->ToRead.assign(Head.begin(), Head.end());
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        Tuic::ReceivedDatagram Packet;
        const auto Result = co_await Datagram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(Result.Native, static_cast<std::error_code>(Prism::make_error_code(Error::BadMessage)));
    }

    auto RunReceivePayloadIoError(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(IoContext.get_executor());
        Raw->ToRead = {
            0x05, 0x02, 0, 0, 0, 0, 1, 0, 0, 1,
            0x01, 1, 2, 3, 4, 0x00, 0x50};
        Raw->FailNextRead = true;
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        Tuic::ReceivedDatagram Packet;
        const auto Result = co_await Datagram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(Result.Code, Prism::Fault::Code::IoError);
    }

    auto RunReceiveIpv6Truncated(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(IoContext.get_executor());
        const auto Head = MakeTuicHead(0x02);
        std::vector<std::uint8_t> Wire(Head.begin(), Head.end());
        Wire.insert(Wire.end(), 8, 0x21);
        Raw->ToRead = std::move(Wire);
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        Tuic::ReceivedDatagram Packet;
        const auto Result = co_await Datagram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(Result.Native, static_cast<std::error_code>(Prism::make_error_code(Error::NeedMore)));
    }

    auto RunClosedStateOperations(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(IoContext.get_executor());
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        const auto Close = Datagram->Close();
        EXPECT_TRUE(Close);
        if (!Close)
        {
            co_return;
        }
        const auto Activity = Datagram->Activity();
        EXPECT_TRUE(Activity);
        if (!Activity)
        {
            co_return;
        }
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        if (!Drained)
        {
            co_return;
        }
        const std::string PayloadText = "x";
        Tuic::DatagramSendRequest Request{
            0U, MakeTuicAddress(), std::vector<std::uint8_t>(PayloadText.begin(), PayloadText.end())};
        const auto SendResult = co_await Datagram->AsyncSendTo(std::move(Request));
        EXPECT_EQ(SendResult.Native, static_cast<std::error_code>(Prism::make_error_code(Error::IoError)));
        Tuic::ReceivedDatagram Packet;
        const auto ReceiveResult =
            co_await Datagram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(ReceiveResult.Native, static_cast<std::error_code>(Prism::make_error_code(Error::IoError)));
    }

    auto RunNativeFailures(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(IoContext.get_executor());
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        Tuic::ReceivedDatagram Packet;
        Packet.AssocId = 0x7777U;
        Packet.Target.Port = 7U;
        Packet.Payload = {'s'};
        const auto Canceled = std::make_error_code(std::errc::operation_canceled);
        const auto Reset = std::make_error_code(std::errc::connection_reset);

        Raw->SetReadError(Canceled);
        const auto ReadCanceled = co_await Datagram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(ReadCanceled.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(ReadCanceled.Native, Canceled);
        EXPECT_EQ(Packet.AssocId, 0x7777U);
        EXPECT_EQ(Packet.Target.Port, 7U);
        EXPECT_EQ(std::vector<std::uint8_t>(Packet.Payload.begin(), Packet.Payload.end()),
            (std::vector<std::uint8_t>{'s'}));

        Raw->SetReadError(Reset);
        const auto ReadReset = co_await Datagram->AsyncReceiveFrom(Packet);
        EXPECT_EQ(ReadReset.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(ReadReset.Native, Reset);
        Tuic::Message Message;
        Message.Cmd = Tuic::CmdPacket;
        Message.AssocId = 0x1234U;
        Message.dst = MakeTuicAddress();
        constexpr std::string_view MessagePayload{"ok"};
        Message.payload.assign(MessagePayload.begin(), MessagePayload.end());
        Raw->InjectRead(Tuic::Build(Message));
        const auto Recovered = co_await Datagram->AsyncReceiveFrom(Packet);
        EXPECT_TRUE(Recovered.Succeeded());
        EXPECT_EQ(Packet.AssocId, 0x1234U);
        EXPECT_EQ(std::vector<std::uint8_t>(Packet.Payload.begin(), Packet.Payload.end()),
            (std::vector<std::uint8_t>{'o', 'k'}));

        Raw->WriteErrorBytes = 1U;
        Raw->SetWriteError(Canceled);
        Tuic::DatagramSendRequest CancelRequest{
            0x1234U, MakeTuicAddress(), Tuic::DatagramPayload{'x'}};
        const auto WriteCanceled = co_await Datagram->AsyncSendTo(std::move(CancelRequest));
        EXPECT_EQ(WriteCanceled.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(WriteCanceled.Native, Canceled);
        EXPECT_EQ(Raw->Written.size(), 1U);
        EXPECT_EQ(Raw->WritesDone, 0U);

        Raw->WriteErrorBytes = 0U;
        Raw->SetWriteError(Reset);
        Tuic::DatagramSendRequest ResetRequest{
            0x1234U, MakeTuicAddress(), Tuic::DatagramPayload{'x'}};
        const auto WriteReset = co_await Datagram->AsyncSendTo(std::move(ResetRequest));
        EXPECT_EQ(WriteReset.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(WriteReset.Native, Reset);
        EXPECT_EQ(Raw->Written.size(), 1U);
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }

    auto RunStreamShortWritesWithOwnedRequest(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Raw = MakeMock(IoContext.get_executor());
        Raw->TransportKind = IoCarrier::Type::Tcp;
        Raw->MaxWrite = 3U;
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        std::vector<std::uint8_t> Payload{'p', 'a', 'y'};
        auto Pending = Datagram->AsyncSendTo(Tuic::DatagramSendRequest{0x4321U, MakeTuicAddress(), Payload});
        Payload[0] = 'X';
        const auto Status = co_await std::move(Pending);
        EXPECT_TRUE(Status.Succeeded());
        EXPECT_GT(Raw->WritesDone, 1U);
        Tuic::Message Parsed;
        std::size_t Consumed = 0;
        EXPECT_EQ(Tuic::Parse(Raw->Written, Parsed, Consumed), Error::None);
        EXPECT_EQ(Consumed, Raw->Written.size());
        EXPECT_EQ(Parsed.AssocId, 0x4321U);
        EXPECT_EQ(Parsed.dst.Host, "1.2.3.4");
        EXPECT_EQ(std::string(Parsed.payload.begin(), Parsed.payload.end()), "pay");
        EXPECT_EQ(Payload, (std::vector<std::uint8_t>{'X', 'a', 'y'}));
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }

    auto RunCancellationSlot(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        const auto Executor = IoContext.get_executor();
        auto Raw = MakeMock(Executor);
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        Tuic::ReceivedDatagram Packet;
        Packet.AssocId = 0x4567U;
        Packet.Payload = {'x'};
        Net::cancellation_signal Cancellation;
        Net::experimental::channel<void(boost::system::error_code)> Done(Executor, 1);
        std::exception_ptr Exception;
        Prism::Fault::Failure Result{Prism::Fault::Code::IoError};
        Raw->OnReadStarted = [&Cancellation] { Cancellation.emit(Net::cancellation_type::all); };
        Net::co_spawn(Executor, Datagram->AsyncReceiveFrom(Packet),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Exception, &Result](std::exception_ptr Failure, Prism::Fault::Failure Value)
                {
                    Exception = std::move(Failure);
                    Result = Value;
                    (void)Done.try_send(boost::system::error_code{});
                }));
        co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Exception);
        EXPECT_EQ(Result.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Packet.AssocId, 0x4567U);
        EXPECT_EQ(std::vector<std::uint8_t>(Packet.Payload.begin(), Packet.Payload.end()),
            (std::vector<std::uint8_t>{'x'}));
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }

    auto RunPacketIdWrap(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        constexpr std::size_t Count = 0x10001U;
        auto Raw = MakeMock(IoContext.get_executor());
        Raw->TransportKind = IoCarrier::Type::Tcp;
        auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
        std::size_t Sent = 0;
        for (; Sent < Count; ++Sent)
        {
            const auto AssocId = SelectAlternatingAssocId(Sent);
            Tuic::DatagramSendRequest Request{
                AssocId, MakeTuicAddress(), Tuic::DatagramPayload{'x'}};
            const auto Status = co_await Datagram->AsyncSendTo(std::move(Request));
            if (Status.Failed())
            {
                break;
            }
        }
        EXPECT_EQ(Sent, Count);
        EXPECT_EQ(Raw->WritesDone, Count);
        Tuic::Message Reference;
        Reference.Cmd = Tuic::CmdPacket;
        Reference.dst = MakeTuicAddress();
        Reference.payload.push_back(static_cast<std::uint8_t>('x'));
        const auto FrameSize = Tuic::Build(Reference).size();
        EXPECT_EQ(Raw->Written.size(), Count * FrameSize);
        for (const auto Index : {std::size_t{0U}, std::size_t{0xFFFFU}, std::size_t{0x10000U}})
        {
            if (Raw->Written.size() < (Index + 1U) * FrameSize)
            {
                continue;
            }
            Tuic::Message Parsed;
            std::size_t Consumed = 0;
            const auto Frame = std::span<const std::uint8_t>(Raw->Written)
                                   .subspan(Index * FrameSize, FrameSize);
            EXPECT_EQ(Tuic::Parse(Frame, Parsed, Consumed), Error::None);
            EXPECT_EQ(Consumed, FrameSize);
            EXPECT_EQ(Parsed.PktId, static_cast<std::uint16_t>(Index));
            EXPECT_EQ(Parsed.AssocId, SelectAlternatingAssocId(Index));
            EXPECT_EQ(std::string(Parsed.payload.begin(), Parsed.payload.end()), "x");
        }
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }
}

TEST(TuicDgramErr, SendWriteFail)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc, RunSendWriteFail(Ioc.get_executor()));
}

TEST(TuicDgramErr, ReceiveHeadEof)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc,
             [&]() -> Net::awaitable<void>
             {
                 auto Raw = MakeMock(Ioc.get_executor());
                 auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
                 Tuic::ReceivedDatagram Packet;
                 const auto ErrorValue = co_await Datagram->AsyncReceiveFrom(Packet);
                 EXPECT_EQ(ErrorValue.Code, Prism::Fault::Code::Eof);
             });
}

TEST(TuicDgramErr, ReceiveShortHead)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc,
             [&]() -> Net::awaitable<void>
             {
                 auto Raw = MakeMock(Ioc.get_executor());
                 Raw->ToRead = {0x05, 0x02, 0, 0, 0};
                 auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
                 Tuic::ReceivedDatagram Packet;
                 const auto ErrorValue = co_await Datagram->AsyncReceiveFrom(Packet);
                 EXPECT_EQ(ErrorValue.Native,
                     static_cast<std::error_code>(Prism::make_error_code(Error::NeedMore)));
             });
}

TEST(TuicDgramErr, ReceiveBadVersion)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc,
             [&]() -> Net::awaitable<void>
             {
                 auto Raw = MakeMock(Ioc.get_executor());
                 Raw->ToRead = {0x04, 0x02, 0, 0, 0, 0, 1, 0, 0, 0, 0x01};
                 auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
                 Tuic::ReceivedDatagram Packet;
                 const auto ErrorValue = co_await Datagram->AsyncReceiveFrom(Packet);
                 EXPECT_EQ(ErrorValue.Native,
                     static_cast<std::error_code>(Prism::make_error_code(Error::BadMagic)));
             });
}

TEST(TuicDgramErr, ReceiveBadCommand)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc,
             [&]() -> Net::awaitable<void>
             {
                 auto Raw = MakeMock(Ioc.get_executor());
                 Raw->ToRead = {0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0};
                 auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
                 Tuic::ReceivedDatagram Packet;
                 const auto ErrorValue = co_await Datagram->AsyncReceiveFrom(Packet);
                 EXPECT_EQ(ErrorValue.Native,
                     static_cast<std::error_code>(Prism::make_error_code(Error::BadMessage)));
             });
}

TEST(TuicDgramErr, ReceiveBadAtyp)
{
    Net::io_context Ioc;
    RunCoroutine(Ioc, RunReceiveBadAtyp(Ioc));
}

TEST(TuicDgramErr, ReceiveDomainTruncated)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc,
             [&]() -> Net::awaitable<void>
             {
                 auto Raw = MakeMock(Ioc.get_executor());
                 Raw->ToRead = {0x05, 0x02, 0, 0, 0, 0, 1, 0, 0, 0, 0x00, 0x05, 'a', 'b'};
                 auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
                 Tuic::ReceivedDatagram Packet;
                 const auto ErrorValue = co_await Datagram->AsyncReceiveFrom(Packet);
                 EXPECT_EQ(ErrorValue.Native,
                     static_cast<std::error_code>(Prism::make_error_code(Error::NeedMore)));
             });
}

TEST(TuicDgramErr, ReceivePortEof)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc,
             [&]() -> Net::awaitable<void>
             {
                 auto Raw = MakeMock(Ioc.get_executor());
                 Raw->ToRead = {0x05, 0x02, 0, 0, 0, 0, 1, 0, 0, 0, 0x01, 1, 2, 3, 4};
                 auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
                 Tuic::ReceivedDatagram Packet;
                 const auto ErrorValue = co_await Datagram->AsyncReceiveFrom(Packet);
                 EXPECT_EQ(ErrorValue.Native,
                     static_cast<std::error_code>(Prism::make_error_code(Error::NeedMore)));
             });
}

TEST(TuicDgramErr, ReceivePayloadIoError)
{
    Net::io_context Ioc;
    RunCoroutine(Ioc, RunReceivePayloadIoError(Ioc));
}

TEST(TuicDgramErr, ReceivePayloadEof)
{
    Net::io_context Ioc;

    RunCoroutine(Ioc,
             [&]() -> Net::awaitable<void>
             {
                 auto Raw = MakeMock(Ioc.get_executor());
                 Raw->ToRead = {0x05, 0x02, 0, 0, 0, 0, 1, 0, 0, 1, 0x01, 1, 2, 3, 4, 0x00, 0x50};
                 auto Datagram = std::make_shared<Tuic::Dgram<>>(Raw);
                 Tuic::ReceivedDatagram Packet;
                 const auto ErrorValue = co_await Datagram->AsyncReceiveFrom(Packet);
                 EXPECT_EQ(ErrorValue.Native,
                     static_cast<std::error_code>(Prism::make_error_code(Error::NeedMore)));
             });
}

TEST(TuicDgramErr, ReceiveIpv6Truncated)
{
    Net::io_context Ioc;
    RunCoroutine(Ioc, RunReceiveIpv6Truncated(Ioc));
}

TEST(TuicDgramErr, ClosedStateOperations)
{
    Net::io_context Ioc;
    RunCoroutine(Ioc, RunClosedStateOperations(Ioc));
}

TEST(TuicDgramErr, NativeFailuresAndCancellationKeepIdentity)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, RunNativeFailures(IoContext));
}

TEST(TuicDgramErr, StreamShortWritesKeepOwnedRequest)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, RunStreamShortWritesWithOwnedRequest(IoContext));
}

TEST(TuicDgramErr, CancellationSlotReturnsCanceledWithoutChangingPacket)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, RunCancellationSlot(IoContext));
}

TEST(TuicDgramErr, PacketIdWrapKeepsAssociationExplicit)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, RunPacketIdWrap(IoContext));
}

