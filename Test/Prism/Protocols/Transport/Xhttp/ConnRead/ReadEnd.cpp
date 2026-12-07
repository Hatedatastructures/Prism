/**
 * @file ReadEnd.cpp
 * @brief XHTTP HTTP/2 部分 DATA 与输出失败顺序测试。
 */

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Xhttp/H2Read.hpp>
#include <Prism/Protocols/Transport/Xhttp/SplitIo/Io.hpp>
#include <Prism/Protocols/Transport/Xhttp/StreamIo/Io.hpp>
#include <Prism/Protocols/Transport/Xhttp/WireWriter.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include "../StreamMatrix/MatrixHelp.hpp"

namespace
{
    /** @brief 保存测试写入回调收到的字节和调用次数。 */
    struct WireAttempt final
    {
        /** @brief 最近一次写入回调收到的字节。 */
        std::vector<std::byte> Bytes;
        /** @brief 写入回调的调用次数。 */
        std::size_t Calls{0};
    };

    [[nodiscard]] auto HasSettingsAck(const std::span<const std::byte> Wire)
        -> bool
    {
        std::size_t Offset = 0;
        while (Wire.size() - Offset >= 9U)
        {
            const auto Length =
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset])) << 16U) |
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 1U])) << 8U) |
                static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 2U]));
            if (Length > Wire.size() - Offset - 9U)
                return false;
            const auto Type = std::to_integer<std::uint8_t>(Wire[Offset + 3U]);
            const auto Flags = std::to_integer<std::uint8_t>(Wire[Offset + 4U]);
            if (Type == 4U && Flags == 1U && Length == 0U)
                return true;
            Offset += 9U + Length;
        }
        return false;
    }

    [[nodiscard]] auto SelectWriteFailure(const Prism::Xhttp::Detail::WireWriter::WriteResult& Written,
        const Prism::Fault::Failure& ExpectedFailure)
        -> Prism::Fault::Failure
    {
        if (Written)
        {
            return ExpectedFailure;
        }
        return Written.error();
    }

    template <typename Expected>
    [[nodiscard]] auto SelectFailureOrSuccess(const Expected& Value)
        -> Prism::Fault::Failure
    {
        if (Value)
        {
            return Prism::Fault::Failure{};
        }
        return Value.error();
    }

    [[nodiscard]] auto SelectLogicalError(const bool Malformed, const Prism::Fault::Failure& Failure)
        -> std::error_code
    {
        if (Malformed)
        {
            return Prism::Fault::ToNative(Failure);
        }
        return std::make_error_code(std::errc::broken_pipe);
    }

    [[nodiscard]] auto SelectCreditFailure(const bool NotifyFirst, const Prism::Fault::Failure& First,
        const Prism::Fault::Failure& Later)
        -> Prism::Fault::Failure
    {
        if (NotifyFirst)
        {
            return Later;
        }
        return First;
    }

    [[nodiscard]] auto SelectRelay(const bool UseRelay,
        const std::shared_ptr<Prism::Xhttp::Detail::StreamIo>& Carrier)
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        if (UseRelay)
        {
            return Carrier->AcquireRelayStream();
        }
        return nullptr;
    }

    /**
     * @brief 验证 ACK 写入失败时已接收数据先于错误交付。
     * @tparam Transport 待测的 XHTTP 传输类型。
     * @param Executor 驱动会话和写入回调的执行器。
     * @param Carrier 接收 DATA 帧的传输。
     * @param FailureCallback 可选的写入失败回调。
     * @return 等待读取、关闭和排空断言结束；前置条件失败时提前结束。
     */
    template <typename Transport>
    auto VerifyQueuedDataBeforeAckFailure(boost::asio::any_io_executor Executor,
        std::shared_ptr<Transport> Carrier,
        Prism::Xhttp::Detail::WireWriter::FailureCallback FailureCallback = {})
        -> boost::asio::awaitable<void>
    {
        namespace H2 = Prism::Http2;
        namespace Xhttp = Prism::Xhttp::Detail;
        H2::Session Sender(Executor, false);
        Sender.SendSettings();
        const auto Stream = Sender.OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        EXPECT_TRUE(Stream.has_value());
        if (!Stream)
            co_return;
        const std::array<std::byte, 7> Payload{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}, std::byte{'d'},
            std::byte{'e'}, std::byte{'f'}, std::byte{'g'}};
        EXPECT_EQ(Sender.SubmitData(*Stream, Payload, true), H2::SubmitDataStatus::Accepted);
        std::vector<std::byte> Input;
        EXPECT_TRUE(Sender.Collect(Input));
        if (Input.empty())
            co_return;

        H2::Session Receiver(Executor, true);
        Receiver.OnData = [Carrier](std::int32_t, const std::span<const std::byte> Data)
        { Carrier->Push(Data); };
        const auto Read = Prism::IoResult{Input.size(), Prism::Fault::Failure{Prism::Fault::Code::Eof}};
        if constexpr (requires { Carrier->PreserveAcceptedDataForOutputFailure(); })
        {
            Carrier->PreserveAcceptedDataForOutputFailure();
        }
        const auto Step = Xhttp::ProcessHttp2ReadCompletion(Receiver, Input, Read);
        EXPECT_TRUE(Step.ReadTerminal);
        EXPECT_EQ(Step.Failure.Code, Prism::Fault::Code::Eof);
        if (!Step.ReadTerminal)
            co_return;

        std::vector<std::byte> Ack;
        EXPECT_TRUE(Receiver.Collect(Ack));
        EXPECT_FALSE(Ack.empty());
        if (Ack.empty())
            co_return;
        EXPECT_TRUE(HasSettingsAck(Ack));
        const auto WriteFailure =
            Prism::Fault::Failure{Prism::Fault::Code::IoError, std::make_error_code(std::errc::broken_pipe)};
        auto Attempt = std::make_shared<WireAttempt>();
        auto Writer = std::make_shared<Xhttp::WireWriter>(
            Executor,
            [Attempt, WriteFailure](const std::span<const std::byte> Bytes)
                -> boost::asio::awaitable<Xhttp::WireWriter::WriteResult>
            {
                ++Attempt->Calls;
                Attempt->Bytes.assign(Bytes.begin(), Bytes.end());
                co_return std::unexpected(WriteFailure);
            },
            std::move(FailureCallback));
        const auto Written = co_await Writer->Write(Ack);
        EXPECT_FALSE(Written);
        const auto ObservedWriteFailure = SelectWriteFailure(Written, WriteFailure);
        Xhttp::NotifyHttp2OutputFailure(*Carrier, Step, ObservedWriteFailure);
        EXPECT_TRUE(Carrier->DrainTerminalPending());
        Writer->Close();
        const auto WriterDrain = co_await Writer->Drain();
        EXPECT_FALSE(WriterDrain);
        const auto WriterDrainFailure = SelectFailureOrSuccess(WriterDrain);
        EXPECT_EQ(WriterDrainFailure.Native, WriteFailure.Native);
        EXPECT_TRUE(Writer->IsRetired());
        EXPECT_EQ(Attempt->Calls, 1U);
        EXPECT_TRUE(HasSettingsAck(Attempt->Bytes));
        std::vector<std::byte> Received;
        std::array<std::byte, 2> Buffer{};
        constexpr std::array<std::size_t, 4> ExpectedCounts{2U, 2U, 2U, 1U};
        for (const auto ExpectedCount : ExpectedCounts)
        {
            const auto Part = co_await Carrier->ReadSome(Buffer);
            EXPECT_EQ(Part.Bytes, ExpectedCount);
            EXPECT_FALSE(Part.Failure.Failed());
            Received.insert(Received.end(), Buffer.begin(),
                Buffer.begin() + static_cast<std::ptrdiff_t>(Part.Bytes));
        }
        EXPECT_EQ(Received, std::vector<std::byte>(Payload.begin(), Payload.end()));
        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            const auto Part = co_await Carrier->ReadSome(Buffer);
            EXPECT_EQ(Part.Bytes, 0U);
            EXPECT_EQ(Part.Failure.Code, ObservedWriteFailure.Code);
            EXPECT_EQ(Part.Failure.Native, ObservedWriteFailure.Native);
        }
        const auto Closed = Carrier->Close();
        EXPECT_TRUE(Closed);
        const auto Activity = Carrier->Activity();
        EXPECT_TRUE(Activity);
        if (!Activity)
            co_return;
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
    }

    auto MakeSplitTransport(boost::asio::any_io_executor Executor)
        -> std::shared_ptr<Prism::Xhttp::Detail::SplitIo>
    {
        namespace Xhttp = Prism::Xhttp::Detail;
        return std::make_shared<Xhttp::SplitIo>(std::move(Executor), Xhttp::SplitIo::WriteCb(DiscardWire),
            Xhttp::SplitIo::CloseCb{});
    }

    template <typename Transport>
    auto VerifyLogicalEndBeforeFailure(boost::asio::any_io_executor Executor,
        std::shared_ptr<Transport> Carrier, const bool Malformed)
        -> boost::asio::awaitable<void>
    {
        namespace H2 = Prism::Http2;
        namespace Xhttp = Prism::Xhttp::Detail;
        H2::Session Sender(Executor, false);
        Sender.SendSettings();
        const auto Stream = Sender.OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        EXPECT_TRUE(Stream);
        if (!Stream)
            co_return;
        const std::array<std::byte, 4> Payload{std::byte{'t'}, std::byte{'a'}, std::byte{'i'},
            std::byte{'l'}};
        EXPECT_EQ(Sender.SubmitData(*Stream, Payload, true), H2::SubmitDataStatus::Accepted);
        std::vector<std::byte> Input;
        EXPECT_TRUE(Sender.Collect(Input));
        if (Malformed)
        {
            const std::array<std::byte, 10> InvalidSettings{std::byte{0}, std::byte{0}, std::byte{1},
                std::byte{4}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
                std::byte{0}};
            Input.insert(Input.end(), InvalidSettings.begin(), InvalidSettings.end());
        }
        H2::Session Receiver(Executor, true);
        Receiver.OnData = [Carrier](std::int32_t, const std::span<const std::byte> Data)
        { Carrier->Push(Data); };
        Receiver.OnStreamClose = [Carrier](const H2::StreamReceiveClosure& Closure)
        {
            if (Closure.Kind == H2::StreamReceiveClosureKind::EndStream)
                Carrier->NotifyEof();
        };
        const auto Step = Xhttp::ProcessHttp2ReadCompletion(Receiver, Input, {Input.size(), {}});
        EXPECT_EQ(Step.Failure.Failed(), Malformed);
        const auto Error = SelectLogicalError(Malformed, Step.Failure);
        EXPECT_TRUE(Error);
        if constexpr (requires { Carrier->NotifyOutputFailure(Prism::Fault::Failure{}); })
        {
            if (Malformed)
                Carrier->NotifyError(Error);
            else
                Carrier->NotifyOutputFailure(Prism::Fault::FromNative(Error));
        }
        else
            Carrier->NotifyError(Error);
        EXPECT_TRUE(Carrier->DrainTerminalPending());
        std::array<std::byte, 2> Buffer{};
        std::vector<std::byte> Received;
        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            const auto Part = co_await Carrier->ReadSome(Buffer);
            EXPECT_EQ(Part.Bytes, Buffer.size());
            EXPECT_FALSE(Part.Failure.Failed());
            Received.insert(Received.end(), Buffer.begin(), Buffer.end());
        }
        EXPECT_EQ(Received, std::vector<std::byte>(Payload.begin(), Payload.end()));
        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            const auto Terminal = co_await Carrier->ReadSome(Buffer);
            EXPECT_EQ(Terminal.Bytes, 0U);
            EXPECT_EQ(Terminal.Failure.Native, Error);
            EXPECT_EQ(Terminal.Failure.Code, Prism::Fault::ToCode(Error));
        }
        const auto Written = co_await Carrier->WriteSome(Payload);
        EXPECT_EQ(Written.Failure.Native, Error);
        EXPECT_TRUE(Carrier->Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
        EXPECT_TRUE(Carrier->Activity()->IsRetired());
    }

    /** @brief 记录流控额度归还，并模拟先后发生的写入错误。 */
    struct CreditReturnProbe final
    {
        /** @brief 通知输出错误的传输弱引用。 */
        std::weak_ptr<Prism::Xhttp::Detail::StreamIo> Carrier;
        /** @brief 最先交付或直接返回的错误。 */
        Prism::Fault::Failure First;
        /** @brief 先通知错误后由回调返回的错误。 */
        Prism::Fault::Failure Later;
        /** @brief 额度归还回调的调用次数。 */
        std::size_t Calls{0U};
        /** @brief 额度归还回调收到的字节总数。 */
        std::size_t Bytes{0U};
        /** @brief 是否先向传输通知 First，再返回 Later。 */
        bool NotifyFirst{false};
    };

    auto FailCreditReturn(std::shared_ptr<CreditReturnProbe> Probe, std::size_t Bytes)
        -> boost::asio::awaitable<Prism::Xhttp::Detail::StreamIo::WriteResult>
    {
        ++Probe->Calls;
        Probe->Bytes += Bytes;
        if (Probe->NotifyFirst)
        {
            const auto Carrier = Probe->Carrier.lock();
            EXPECT_TRUE(Carrier);
            if (Carrier)
                Carrier->NotifyOutputFailure(Probe->First);
        }
        co_return std::unexpected(SelectCreditFailure(Probe->NotifyFirst, Probe->First, Probe->Later));
    }

    auto RetireCreditTransport(std::shared_ptr<Prism::Xhttp::Detail::StreamIo> Carrier)
        -> boost::asio::awaitable<void>
    {
        EXPECT_TRUE(Carrier->Close());
        EXPECT_TRUE(co_await Carrier->DrainWriter());
        EXPECT_TRUE(Carrier->WriterIsRetired());
        const auto Activity = Carrier->Activity();
        EXPECT_TRUE(Activity);
        if (Activity)
        {
            EXPECT_TRUE(co_await Activity->Drain());
            EXPECT_TRUE(Activity->IsRetired());
        }
    }

    auto VerifyFinCreditFailure(boost::asio::any_io_executor Executor, bool UseRelay, bool NotifyFirst)
        -> boost::asio::awaitable<void>
    {
        namespace H2 = Prism::Http2;
        namespace Xhttp = Prism::Xhttp::Detail;
        auto Probe = std::make_shared<CreditReturnProbe>();
        Probe->First = Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe));
        Probe->Later = Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled));
        Probe->NotifyFirst = NotifyFirst;
        Xhttp::StreamIo::Options Options;
        Options.Executor = Executor;
        Options.Consume = [Probe](std::size_t Count) { return FailCreditReturn(Probe, Count); };
        auto Carrier = std::make_shared<Xhttp::StreamIo>(std::move(Options));
        Probe->Carrier = Carrier;

        H2::Session Sender(Executor, false);
        Sender.SendSettings();
        const auto Stream = Sender.OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        EXPECT_TRUE(Stream);
        if (!Stream)
        {
            co_await RetireCreditTransport(Carrier);
            co_return;
        }
        const std::array<std::byte, 7> Payload{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}, std::byte{'d'},
            std::byte{'e'}, std::byte{'f'}, std::byte{'g'}};
        EXPECT_EQ(Sender.SubmitData(*Stream, std::span(Payload).first(3U), false),
            H2::SubmitDataStatus::Accepted);
        EXPECT_EQ(Sender.SubmitData(*Stream, std::span(Payload).subspan(3U), true),
            H2::SubmitDataStatus::Accepted);
        std::vector<std::byte> Input;
        EXPECT_TRUE(Sender.Collect(Input));
        H2::Session Receiver(Executor, true, H2::ReceiveCreditPolicy::Deferred);
        bool EndSeen = false;
        std::size_t DataEvents = 0U;
        Receiver.OnData = [Carrier, &DataEvents](std::int32_t, std::span<const std::byte> Data)
        {
            ++DataEvents;
            Carrier->Push(Data);
        };
        Receiver.OnStreamClose = [Carrier, &EndSeen](const H2::StreamReceiveClosure& Closure)
        {
            if (Closure.Kind == H2::StreamReceiveClosureKind::EndStream)
            {
                EndSeen = true;
                Carrier->NotifyEof();
            }
        };
        const auto Step = Xhttp::ProcessHttp2ReadCompletion(Receiver, Input, {Input.size(), {}});
        EXPECT_FALSE(Step.Failure.Failed());
        EXPECT_EQ(DataEvents, 2U);
        EXPECT_TRUE(EndSeen);
        EXPECT_EQ(Probe->Calls, 0U);
        if (!EndSeen)
        {
            co_await RetireCreditTransport(Carrier);
            co_return;
        }

        auto Relay = SelectRelay(UseRelay, Carrier);
        if (UseRelay)
            EXPECT_TRUE(Relay);
        std::vector<std::byte> Received;
        std::array<std::byte, 2> Buffer{};
        for (const auto Expected : std::array<std::size_t, 4>{2U, 2U, 2U, 1U})
        {
            Prism::IoResult Part;
            if (Relay)
            {
                Part = co_await Relay->ReadSome(Buffer);
            }
            else
            {
                Part = co_await Carrier->ReadSome(Buffer);
            }
            EXPECT_EQ(Part.Bytes, Expected);
            EXPECT_FALSE(Part.Failure.Failed());
            const auto Count = (std::min)(Part.Bytes, Buffer.size());
            Received.insert(Received.end(), Buffer.begin(),
                Buffer.begin() + static_cast<std::ptrdiff_t>(Count));
        }
        EXPECT_EQ(Received, std::vector<std::byte>(Payload.begin(), Payload.end()));
        EXPECT_EQ(Probe->Calls, 1U);
        EXPECT_EQ(Probe->Bytes, 2U);
        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            Prism::IoResult Terminal;
            if (Relay)
            {
                Terminal = co_await Relay->ReadSome(Buffer);
            }
            else
            {
                Terminal = co_await Carrier->ReadSome(Buffer);
            }
            EXPECT_EQ(Terminal.Bytes, 0U);
            EXPECT_EQ(Terminal.Failure.Code, Probe->First.Code);
            EXPECT_EQ(Terminal.Failure.Native, Probe->First.Native);
        }
        Relay.reset();
        co_await RetireCreditTransport(std::move(Carrier));
    }

} // namespace

TEST(XhttpErrorMatrix, ReadCompletionPreservesPartialDataBeforeEof)
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;
    Net::io_context IoContext;
    H2::Session Sender(IoContext.get_executor(), false);
    Sender.SendSettings();
    const auto Stream = Sender.OpenStream({{":method", "POST"}, {":path", "/"}}, false);
    ASSERT_TRUE(Stream);
    const std::array<std::byte, 3> CompletePayload{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
    const std::array<std::byte, 4> PartialPayload{std::byte{'d'}, std::byte{'e'}, std::byte{'f'},
        std::byte{'g'}};
    ASSERT_EQ(Sender.SubmitData(*Stream, CompletePayload, false), H2::SubmitDataStatus::Accepted);
    ASSERT_EQ(Sender.SubmitData(*Stream, PartialPayload, true), H2::SubmitDataStatus::Accepted);
    std::vector<std::byte> Wire;
    ASSERT_TRUE(Sender.Collect(Wire));
    ASSERT_GT(Wire.size(), 1U);
    Wire.pop_back();

    H2::Session Receiver(IoContext.get_executor(), true);
    std::vector<std::byte> Received;
    Receiver.OnData = [&Received](std::int32_t, const std::span<const std::byte> Data)
    { Received.insert(Received.end(), Data.begin(), Data.end()); };
    const auto Step = Prism::Xhttp::Detail::ProcessHttp2ReadCompletion(Receiver, Wire,
        Prism::IoResult{Wire.size(), {Prism::Fault::Code::Eof}});

    EXPECT_TRUE(Step.ReadTerminal);
    EXPECT_EQ(Step.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Received, std::vector<std::byte>(CompletePayload.begin(), CompletePayload.end()));
}

TEST(XhttpErrorMatrix, StreamTransportDrainsDataBeforeEofAckWriteFailure)
{
    boost::asio::io_context IoContext;
    auto Transport = MakeTransport(IoContext.get_executor());
    bool CallbackObservedDrainTerminal = false;
    const Prism::Xhttp::Detail::WireWriter::FailureCallback FailureCallback{
        [Transport, &CallbackObservedDrainTerminal](const Prism::Fault::Failure Failure)
        {
            Transport->HandleOutputFailure(Failure,
                [Transport, &CallbackObservedDrainTerminal]
                {
                    CallbackObservedDrainTerminal = Transport->DrainTerminalPending();
                    if (!Transport->DrainTerminalPending())
                        (void)Transport->Close();
                });
        }};
    RunCoroutine(IoContext,
        VerifyQueuedDataBeforeAckFailure(IoContext.get_executor(), std::move(Transport), FailureCallback));
    EXPECT_TRUE(CallbackObservedDrainTerminal);
}

TEST(XhttpErrorMatrix, SplitTransportDrainsDataBeforeEofAckWriteFailure)
{
    boost::asio::io_context IoContext;
    auto Transport = MakeSplitTransport(IoContext.get_executor());
    RunCoroutine(IoContext, VerifyQueuedDataBeforeAckFailure(IoContext.get_executor(), std::move(Transport)));
}

TEST(XhttpErrorMatrix, StreamLogicalEndPreservesDataBeforeLaterFailures)
{
    for (const bool Malformed : {false, true})
    {
        boost::asio::io_context Io;
        RunCoroutine(Io,
            VerifyLogicalEndBeforeFailure(Io.get_executor(), MakeTransport(Io.get_executor()), Malformed));
    }
}

TEST(XhttpErrorMatrix, SplitLogicalEndPreservesDataBeforeLaterFailures)
{
    for (const bool Malformed : {false, true})
    {
        boost::asio::io_context Io;
        RunCoroutine(Io,
            VerifyLogicalEndBeforeFailure(Io.get_executor(), MakeSplitTransport(Io.get_executor()),
                Malformed));
    }
}

TEST(XhttpErrorMatrix, StreamCreditFailureAfterFinDrainsAcceptedTail)
{
    for (const bool UseRelay : {false, true})
    {
        for (const bool NotifyFirst : {false, true})
        {
            const char* TransportName = "transmission front door";
            if (UseRelay)
            {
                TransportName = "relay byte stream";
            }
            const char* FailureOrder = "credit return first";
            if (NotifyFirst)
            {
                FailureOrder = "output callback first";
            }
            SCOPED_TRACE(TransportName);
            SCOPED_TRACE(FailureOrder);
            boost::asio::io_context Io;
            RunCoroutine(Io, VerifyFinCreditFailure(Io.get_executor(), UseRelay, NotifyFirst));
        }
    }
}
