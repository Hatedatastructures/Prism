/**
 * @file CloseTest.cpp
 * @brief gRPC stream 在 RST 与写半关闭时保留已提交数据和完成回执。
 */

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Http/V2/Types.hpp>
#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>
#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Transport/Gun/MessageParser.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "CloseWire.hpp"

namespace
{
    /** @brief 记录 gRPC 流关闭场景的读取与关闭结果。 */
    struct ScenarioResult final
    {
        bool Accepted{false};
        Prism::Fault::Failure AcceptFailure{};
        std::string Payload;
        Prism::IoResult MessageRead{};
        Prism::IoResult FirstTerminal{};
        Prism::IoResult SecondTerminal{};
        std::size_t CloseCountBeforeWrapperClose{0};
        Prism::IoResult ResponseWrite{};
        Prism::IoResult ShutdownResult{};
        bool ShutdownCompletedBeforeWriteRelease{false};
        bool ShutdownCompletionReceived{false};
        bool DataOnWire{false};
        bool EndStreamHeadersOnWire{false};
        bool EndStreamHeadersAfterData{false};
        bool CloseAccepted{false};
        bool DrainSucceeded{false};
        bool ActivityRetired{false};
        Prism::Fault::Failure DrainFailure{};
    };

    [[nodiscard]] auto MakeOpenRequestWire(Net::io_context& Io, bool ZeroWindow = false,
        bool EndStream = false)
        -> std::vector<std::byte>
    {
        H2::Session Client(Io.get_executor(), false);
        if (ZeroWindow)
        {
            const std::array<H2::SettingsEntry, 1> Settings{{{H2::SettingsInitialWindowSize, 0U}}};
            Client.SendSettings(Settings);
        }
        else
            Client.SendSettings();
        const auto Stream = Client.OpenStream(Grpc::MakeRequestHeaders("/GunService/Tun", "gun"), false);
        if (!Stream)
        {
            return {};
        }
        if (EndStream && Client.SubmitData(*Stream, {}, true) != H2::SubmitDataStatus::Accepted)
            return {};
        std::vector<std::byte> Wire;
        if (Client.Collect(Wire))
        {
            return Wire;
        }
        return std::vector<std::byte>{};
    }

    [[nodiscard]] auto MakeResetDataWire(Net::any_io_executor Executor, const std::string_view Payload)
        -> std::vector<std::byte>
    {
        H2::Session Client(std::move(Executor), false);
        Client.SendSettings();
        const auto Stream = Client.OpenStream(Grpc::MakeRequestHeaders("/GunService/Tun", "gun"), false);
        if (!Stream)
        {
            return {};
        }
        std::vector<std::byte> Initial;
        if (!Client.Collect(Initial))
        {
            return {};
        }
        const auto Message = Grpc::EncodeMessage(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Payload.data()), Payload.size()));
        if (Client.SubmitData(*Stream, Message, false) != H2::SubmitDataStatus::Accepted)
        {
            return {};
        }
        std::vector<std::byte> Wire;
        if (!Client.Collect(Wire) || Wire.empty())
        {
            return {};
        }
        if (!Client.ResetStream(*Stream, H2::ErrorNoError))
        {
            return {};
        }
        std::vector<std::byte> Reset;
        if (!Client.Collect(Reset) || Reset.empty())
        {
            return {};
        }
        Wire.insert(Wire.end(), Reset.begin(), Reset.end());
        return Wire;
    }

    /**
     * @brief 查找指定类型和标志的首个完整 HTTP/2 帧。
     * @param Wire 调用期间借用的帧字节序列。
     * @param Type 要查找的帧类型。
     * @param RequiredFlags 必须同时设置的标志位。
     * @return 匹配帧的字节偏移；未找到或遇到截断帧时返回空值。
     */
    [[nodiscard]] auto FindFrameOffset(const std::span<const std::byte> Wire, const std::uint8_t Type,
        const std::uint8_t RequiredFlags = 0U)
        -> std::optional<std::size_t>
    {
        std::size_t Offset = 0;
        while (Wire.size() - Offset >= 9U)
        {
            const auto Length =
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset])) << 16U) |
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 1U])) << 8U) |
                static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 2U]));
            if (Length > Wire.size() - Offset - 9U)
            {
                return std::nullopt;
            }
            const auto Flags = std::to_integer<std::uint8_t>(Wire[Offset + 4U]);
            if (std::to_integer<std::uint8_t>(Wire[Offset + 3U]) == Type &&
                (Flags & RequiredFlags) == RequiredFlags)
            {
                return Offset;
            }
            Offset += 9U + Length;
        }
        return std::nullopt;
    }

    auto RunStreamRead(Prism::SharedIoTransport Stream, ReadCompletion Completion)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 128> Buffer{};
        *Completion.Result = co_await Stream->ReadSome(Buffer);
        const auto Count = (std::min)(Completion.Result->Bytes, Buffer.size());
        Completion.Bytes->assign(Buffer.begin(), Buffer.begin() + static_cast<std::ptrdiff_t>(Count));
        (void)Completion.Notify->try_send(boost::system::error_code{});
    }

    [[nodiscard]] auto RunResetScenario(const std::shared_ptr<CloseWire>& Lower,
        const std::string_view Payload)
        -> Net::awaitable<ScenarioResult>
    {
        ScenarioResult Result;
        auto Accepted = co_await Grpc::GrpcStream::Accept(Lower, Grpc::Config{});
        if (!Accepted)
        {
            Result.AcceptFailure = Accepted.error();
            co_return Result;
        }
        Result.Accepted = true;
        auto Stream = std::move(*Accepted);
        const bool LowerReadPending = co_await Lower->WaitForPendingRead();
        const auto ResetData = MakeResetDataWire(Stream->Executor(), Payload);
        if (!LowerReadPending || ResetData.empty())
        {
            Result.AcceptFailure = {Prism::Fault::Code::IoError};
            (void)Stream->Close();
            const auto Drained = co_await Stream->Activity()->Drain();
            Result.DrainSucceeded = static_cast<bool>(Drained);
            co_return Result;
        }

        auto ReadCapture = std::make_shared<Prism::IoResult>();
        auto ReadBytes = std::make_shared<std::vector<std::byte>>();
        auto ReadNotify = std::make_shared<ReadNotifyChannel>(Stream->Executor(), 1);
        Net::co_spawn(Stream->Executor(),
            RunStreamRead(Stream, ReadCompletion{ReadCapture, ReadBytes, ReadNotify}), Net::detached);
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        const bool InputCompleted = co_await Lower->CompletePendingInput(ResetData);
        if (!InputCompleted)
        {
            Result.AcceptFailure = {Prism::Fault::Code::IoError};
            (void)Stream->Close();
            const auto Drained = co_await Stream->Activity()->Drain();
            Result.DrainSucceeded = static_cast<bool>(Drained);
            co_return Result;
        }
        boost::system::error_code ReadError;
        co_await ReadNotify->async_receive(Net::redirect_error(Net::use_awaitable, ReadError));
        Result.MessageRead = *ReadCapture;
        if (!ReadError)
        {
            Result.Payload.assign(reinterpret_cast<const char*>(ReadBytes->data()), ReadBytes->size());
        }
        std::array<std::byte, 1> TerminalBuffer{};
        Result.FirstTerminal = co_await Stream->ReadSome(TerminalBuffer);
        Result.SecondTerminal = co_await Stream->ReadSome(TerminalBuffer);
        Result.CloseCountBeforeWrapperClose = Lower->CloseCount();
        Result.CloseAccepted = static_cast<bool>(Stream->Close());
        const auto Drained = co_await Stream->Activity()->Drain();
        Result.DrainSucceeded = static_cast<bool>(Drained);
        if (!Drained)
        {
            Result.DrainFailure = Drained.error();
        }
        Result.ActivityRetired = Stream->Activity()->IsRetired();
        co_return Result;
    }

    [[nodiscard]] auto RunShutdownScenario(const std::shared_ptr<CloseWire>& Lower)
        -> Net::awaitable<ScenarioResult>
    {
        ScenarioResult Result;
        auto Accepted = co_await Grpc::GrpcStream::Accept(Lower, Grpc::Config{});
        if (!Accepted)
        {
            Result.AcceptFailure = Accepted.error();
            co_return Result;
        }
        Result.Accepted = true;
        auto Stream = std::move(*Accepted);
        constexpr std::string_view Response{"shutdown-barrier-data"};
        const auto Bytes =
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Response.data()), Response.size());
        Result.ResponseWrite = co_await Stream->WriteSome(Bytes);
        if (!co_await Lower->WaitForPendingDataWrite())
        {
            Result.AcceptFailure = {Prism::Fault::Code::IoError};
            (void)Stream->Close();
            const auto Drained = co_await Stream->Activity()->Drain();
            Result.DrainSucceeded = static_cast<bool>(Drained);
            co_return Result;
        }

        auto ShutdownNotify =
            std::make_shared<Net::experimental::channel<void(boost::system::error_code, Prism::IoResult)>>(
                Stream->Executor(), 1);
        co_await Net::dispatch(Stream->Executor(), Net::use_awaitable);
        Stream->WriteShutdown([ShutdownNotify](const Prism::IoResult Value)
            { (void)ShutdownNotify->try_send(boost::system::error_code{}, Value); });
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        Result.ShutdownCompletedBeforeWriteRelease = ShutdownNotify->ready();
        if (!co_await Lower->ReleasePendingDataWrite())
        {
            Result.AcceptFailure = {Prism::Fault::Code::IoError};
            (void)Stream->Close();
            const auto Drained = co_await Stream->Activity()->Drain();
            Result.DrainSucceeded = static_cast<bool>(Drained);
            co_return Result;
        }
        boost::system::error_code ShutdownError;
        Result.ShutdownResult =
            co_await ShutdownNotify->async_receive(Net::redirect_error(Net::use_awaitable, ShutdownError));
        Result.ShutdownCompletionReceived = !ShutdownError;
        const auto& Wire = Lower->Written();
        const auto DataOffset = FindFrameOffset(Wire, 0U);
        const auto EndStreamOffset = FindFrameOffset(Wire, 1U, 1U);
        Result.DataOnWire = DataOffset.has_value();
        Result.EndStreamHeadersOnWire = EndStreamOffset.has_value();
        Result.EndStreamHeadersAfterData = DataOffset && EndStreamOffset && *DataOffset < *EndStreamOffset;
        Result.CloseAccepted = static_cast<bool>(Stream->Close());
        const auto Drained = co_await Stream->Activity()->Drain();
        Result.DrainSucceeded = static_cast<bool>(Drained);
        if (!Drained)
        {
            Result.DrainFailure = Drained.error();
        }
        Result.ActivityRetired = Stream->Activity()->IsRetired();
        co_return Result;
    }

    [[nodiscard]] auto RunInContext(Net::io_context& Io, Net::awaitable<ScenarioResult> Operation)
        -> ScenarioResult
    {
        std::optional<ScenarioResult> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Io, std::move(Operation),
            [&Result, &Exception](std::exception_ptr Error, ScenarioResult Value)
            {
                Exception = std::move(Error);
                if (!Exception)
                    Result.emplace(std::move(Value));
            });
        Io.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
        if (Result)
        {
            return std::move(*Result);
        }
        return ScenarioResult{};
    }

    auto RunBlockedWriteShutdown(const std::shared_ptr<CloseWire>& Lower, const bool CancelInstead = false)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await Grpc::GrpcStream::Accept(Lower, Grpc::Config{});
        EXPECT_TRUE(Accepted);
        if (!Accepted)
            co_return;
        auto Stream = std::move(*Accepted);
        EXPECT_TRUE(co_await Lower->WaitForPendingRead());
        using ResultChannel = Net::experimental::channel<void(boost::system::error_code, Prism::IoResult)>;
        auto Written = std::make_shared<ResultChannel>(Stream->Executor(), 1);
        auto Shutdown = std::make_shared<ResultChannel>(Stream->Executor(), 1);
        const std::array<std::byte, 2> Payload{std::byte{'o'}, std::byte{'k'}};
        Net::co_spawn(Stream->Executor(), Stream->WriteSome(Payload),
            [Written](std::exception_ptr Error, Prism::IoResult Result)
            {
                if (Error)
                    Result.Failure = {Prism::Fault::Code::IoError};
                (void)Written->try_send(boost::system::error_code{}, Result);
            });
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        Stream->WriteShutdown([Shutdown](Prism::IoResult Result)
            { (void)Shutdown->try_send(boost::system::error_code{}, Result); });
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Written->ready());
        EXPECT_FALSE(Shutdown->ready());
        if (CancelInstead)
        {
            EXPECT_TRUE(Stream->Cancel());
            const auto Write = co_await Written->async_receive(Net::use_awaitable);
            const auto Fin = co_await Shutdown->async_receive(Net::use_awaitable);
            EXPECT_EQ(Write.Bytes, 0U);
            EXPECT_EQ(Write.Failure.Code, Prism::Fault::Code::Canceled);
            EXPECT_EQ(Fin.Failure.Code, Prism::Fault::Code::Canceled);
            EXPECT_TRUE(Stream->Close());
            const auto Drained = co_await Stream->Activity()->Drain();
            EXPECT_FALSE(Drained);
            if (!Drained)
                EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::Canceled);
            EXPECT_TRUE(Stream->Activity()->IsRetired());
            co_return;
        }
        const auto Credit = H2::Detail::EncodeWindowUpdate(64U);
        const auto Update = H2::Detail::BuildFrame({H2::Detail::FrameType::WindowUpdate, 0, 1, Credit});
        EXPECT_TRUE(co_await Lower->CompletePendingInput(Update));
        const auto Write = co_await Written->async_receive(Net::use_awaitable);
        const auto Fin = co_await Shutdown->async_receive(Net::use_awaitable);
        EXPECT_EQ(Write.Bytes, Payload.size());
        EXPECT_FALSE(Write.Failure.Failed());
        EXPECT_FALSE(Fin.Failure.Failed());
        const auto Data = FindFrameOffset(Lower->Written(), 0U);
        const auto Trailers = FindFrameOffset(Lower->Written(), 1U, 1U);
        EXPECT_TRUE(Data);
        EXPECT_TRUE(Trailers);
        if (Data && Trailers)
            EXPECT_LT(*Data, *Trailers);
        EXPECT_TRUE(Stream->Close());
        EXPECT_TRUE(co_await Stream->Activity()->Drain());
    }
} // namespace

TEST(GunStreamTransportTerminal, CompleteMessagePrecedesHttp2ResetAndResetIsSticky)
{
    constexpr std::string_view Payload{"request-message-before-stream-reset"};
    Net::io_context Io;
    auto Wire = MakeOpenRequestWire(Io);
    ASSERT_FALSE(Wire.empty());
    auto Lower = std::make_shared<CloseWire>(Net::make_strand(Io.get_executor()),
        ScriptedInput{std::move(Wire), true, false});

    const auto Result = RunInContext(Io, RunResetScenario(Lower, Payload));

    ASSERT_TRUE(Result.Accepted) << static_cast<int>(Result.AcceptFailure.Code);
    EXPECT_EQ(Result.Payload, Payload);
    EXPECT_EQ(Result.MessageRead.Bytes, Payload.size());
    EXPECT_FALSE(Result.MessageRead.Failure.Failed());
    EXPECT_EQ(Result.FirstTerminal.Bytes, 0U);
    EXPECT_EQ(Result.FirstTerminal.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Result.SecondTerminal.Bytes, 0U);
    EXPECT_EQ(Result.SecondTerminal.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Result.CloseCountBeforeWrapperClose, 1U);
    EXPECT_EQ(Lower->ReadCount(), 2U);
    EXPECT_EQ(Lower->CloseCount(), 1U);
    EXPECT_TRUE(Result.CloseAccepted);
    EXPECT_FALSE(Result.DrainSucceeded);
    EXPECT_EQ(Result.DrainFailure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_TRUE(Result.ActivityRetired);
}

TEST(GunStreamTransportTerminal, WriteShutdownCompletesAfterTrailersReachLower)
{
    Net::io_context Io;
    auto Wire = MakeOpenRequestWire(Io);
    ASSERT_FALSE(Wire.empty());
    auto Lower = std::make_shared<CloseWire>(Net::make_strand(Io.get_executor()),
        ScriptedInput{std::move(Wire), true, true});

    const auto Result = RunInContext(Io, RunShutdownScenario(Lower));

    ASSERT_TRUE(Result.Accepted) << static_cast<int>(Result.AcceptFailure.Code);
    EXPECT_EQ(Result.ResponseWrite.Bytes, std::string_view{"shutdown-barrier-data"}.size());
    EXPECT_FALSE(Result.ResponseWrite.Failure.Failed());
    EXPECT_FALSE(Result.ShutdownCompletedBeforeWriteRelease);
    EXPECT_TRUE(Result.ShutdownCompletionReceived);
    EXPECT_FALSE(Result.ShutdownResult.Failure.Failed());
    EXPECT_TRUE(Result.DataOnWire);
    EXPECT_TRUE(Result.EndStreamHeadersOnWire);
    EXPECT_TRUE(Result.EndStreamHeadersAfterData);
    EXPECT_TRUE(Result.CloseAccepted);
    EXPECT_TRUE(Result.DrainSucceeded);
    EXPECT_TRUE(Result.ActivityRetired);
    EXPECT_EQ(Lower->CloseCount(), 1U);
}

TEST(GunStreamTransportTerminal, ZeroWindowDataIsAcceptedBeforeTrailersCloseStream)
{
    Net::io_context Io;
    auto Wire = MakeOpenRequestWire(Io, true);
    ASSERT_FALSE(Wire.empty());
    auto Lower = std::make_shared<CloseWire>(Net::make_strand(Io.get_executor()),
        ScriptedInput{std::move(Wire), true, false});
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunBlockedWriteShutdown(Lower),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Exception);
}

TEST(GunStreamTransportTerminal, RequestFinStillAllowsLateWindowUpdateForResponse)
{
    Net::io_context Io;
    auto Wire = MakeOpenRequestWire(Io, true, true);
    ASSERT_FALSE(Wire.empty());
    auto Lower = std::make_shared<CloseWire>(Net::make_strand(Io.get_executor()),
        ScriptedInput{std::move(Wire), true, false});
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunBlockedWriteShutdown(Lower),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Exception);
}

TEST(GunStreamTransportTerminal, CancelStopsZeroWindowWriteAndQueuedShutdown)
{
    Net::io_context Io;
    auto Wire = MakeOpenRequestWire(Io, true);
    ASSERT_FALSE(Wire.empty());
    auto Lower = std::make_shared<CloseWire>(Net::make_strand(Io.get_executor()),
        ScriptedInput{std::move(Wire), true, false});
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunBlockedWriteShutdown(Lower, true),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Exception);
}

namespace
{
    auto CheckLargeMessageWire(const std::vector<std::byte>& Wire, const std::vector<std::byte>& Large)
        -> void
    {
        Grpc::MsgDecoder Decoder;
        std::vector<std::vector<std::byte>> Messages;
        bool Trailers = false;
        for (std::size_t Offset = 0; Offset + 9U <= Wire.size();)
        {
            const auto Length = (std::to_integer<std::size_t>(Wire[Offset]) << 16U) |
                (std::to_integer<std::size_t>(Wire[Offset + 1U]) << 8U) |
                std::to_integer<std::size_t>(Wire[Offset + 2U]);
            if (Length > Wire.size() - Offset - 9U)
            {
                ADD_FAILURE() << "truncated frame";
                break;
            }
            const auto Type = std::to_integer<unsigned>(Wire[Offset + 3U]);
            const auto Flags = std::to_integer<unsigned>(Wire[Offset + 4U]);
            if (Type == 0U)
            {
                EXPECT_FALSE(Trailers);
                EXPECT_TRUE(
                    Decoder.Feed(std::span<const std::byte>(Wire).subspan(Offset + 9U, Length), Messages));
            }
            if (Type == 1U && (Flags & 1U) != 0U)
                Trailers = true;
            Offset += 9U + Length;
        }
        EXPECT_TRUE(Trailers);
        EXPECT_EQ(Messages.size(), 1U);
        if (Messages.size() == 1U)
            EXPECT_EQ(Messages[0], Large);
    }

    auto RunLargeMessage(const std::shared_ptr<CloseWire>& Lower)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await Grpc::GrpcStream::Accept(Lower, Grpc::Config{});
        EXPECT_TRUE(Accepted);
        if (!Accepted)
            co_return;
        auto Stream = std::move(*Accepted);
        const std::vector<std::byte> Large(Grpc::DefaultMaxMessageBytes, std::byte{0x5a});
        using ResultChannel = Net::experimental::channel<void(boost::system::error_code, Prism::IoResult)>;
        auto First = std::make_shared<ResultChannel>(Stream->Executor(), 1);
        auto Fin = std::make_shared<ResultChannel>(Stream->Executor(), 1);
        Net::co_spawn(Stream->Executor(), Stream->WriteSome(Large),
            [First](std::exception_ptr Error, Prism::IoResult Value)
            {
                if (Error)
                    Value.Failure = {Prism::Fault::Code::IoError};
                (void)First->try_send(boost::system::error_code{}, Value);
            });
        EXPECT_TRUE(co_await Lower->WaitForPendingDataWrite());
        Stream->WriteShutdown(
            [Fin](Prism::IoResult Value) { (void)Fin->try_send(boost::system::error_code{}, Value); });
        co_await Net::post(Stream->Executor(), Net::use_awaitable);
        EXPECT_FALSE(First->ready());
        EXPECT_FALSE(Fin->ready());
        EXPECT_TRUE(co_await Lower->ReleasePendingDataWrite());
        const auto FirstResult = co_await First->async_receive(Net::use_awaitable);
        const auto FinResult = co_await Fin->async_receive(Net::use_awaitable);
        EXPECT_EQ(FirstResult.Bytes, Large.size());
        EXPECT_FALSE(FirstResult.Failure.Failed());
        EXPECT_FALSE(FinResult.Failure.Failed());
        CheckLargeMessageWire(Lower->Written(), Large);
        EXPECT_TRUE(Stream->Close());
        EXPECT_TRUE(co_await Stream->Activity()->Drain());
    }
} // namespace

TEST(GunStreamTransportTerminal, LargeMessageRemainsAtomicBeforeTrailers)
{
    Net::io_context Io;
    auto Wire = MakeOpenRequestWire(Io);
    ASSERT_FALSE(Wire.empty());
    const std::array<H2::SettingsEntry, 1> Settings{{{H2::SettingsInitialWindowSize, 32U * 1024U * 1024U}}};
    const auto Setting = H2::Detail::EncodeSettings(Settings);
    const auto SettingFrame = H2::Detail::BuildFrame({H2::Detail::FrameType::Settings, 0, 0, Setting});
    const auto Credit = H2::Detail::EncodeWindowUpdate(32U * 1024U * 1024U);
    const auto Update = H2::Detail::BuildFrame({H2::Detail::FrameType::WindowUpdate, 0, 0, Credit});
    Wire.insert(Wire.end(), SettingFrame.begin(), SettingFrame.end());
    Wire.insert(Wire.end(), Update.begin(), Update.end());
    auto Lower = std::make_shared<CloseWire>(Net::make_strand(Io.get_executor()),
        ScriptedInput{std::move(Wire), true, true});
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunLargeMessage(Lower),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Exception);
}
