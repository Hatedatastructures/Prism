/** @file RecvOwner.cpp @brief XHTTP 接收缓存与 HTTP/2 信用的组合契约。 */
#include <Prism/Protocols/Http2/Detail/Frame.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/StreamIo.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/Server.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <string_view>
#include <system_error>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;
    namespace Xhttp = Prism::Xhttp::Detail;

    /** @brief 保存 HTTP/2 接收所有权场景的会话与传输。 */
    struct ReceiveTrial final
    {
        std::shared_ptr<H2::Session> Session;
        std::shared_ptr<Xhttp::StreamIo> Transport;
        std::size_t Closed{0};
        std::size_t Consumed{0};
        std::exception_ptr Exception;
    };

    auto ReturnCredit(std::weak_ptr<ReceiveTrial> Weak, std::size_t Bytes)
        -> Net::awaitable<Xhttp::StreamIo::WriteResult>
    {
        if (const auto State = Weak.lock())
        {
            State->Consumed += Bytes;
            (void)State->Session->ConsumeData(1, Bytes);
        }
        co_return Xhttp::StreamIo::WriteResult{};
    }

    auto DiscardWrite(std::int32_t, std::span<const std::byte> Bytes)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return Prism::IoResult{Bytes.size(), {}};
    }

    [[nodiscard]] auto FeedData(H2::Session& Session, std::span<const std::byte> Data)
        -> bool
    {
        const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::Data, 0, 1, Data});
        std::error_code Error;
        const auto Accepted = Session.Feed(Frame, Error);
        EXPECT_FALSE(Error);
        return Accepted && !Error;
    }

    [[nodiscard]] auto ConnectionCredit(const std::vector<std::byte>& Wire)
        -> std::size_t
    {
        std::size_t Total = 0;
        std::size_t Offset = 0;
        while (Offset < Wire.size())
        {
            const auto Remaining = std::span<const std::byte>(Wire).subspan(Offset);
            const auto Header = H2::Detail::ParseFrameHeader(Remaining);
            if (!Header || Remaining.size() < H2::Detail::FrameHeaderSize + Header->Length)
                return 0;
            if (Header->Type == H2::Detail::FrameType::WindowUpdate && Header->StreamId == 0 &&
                Header->Length == 4)
                Total += H2::Detail::DecodeU31(Remaining.subspan(H2::Detail::FrameHeaderSize, 4));
            Offset += H2::Detail::FrameHeaderSize + Header->Length;
        }
        return Total;
    }

    auto CloseTrial(const std::shared_ptr<ReceiveTrial>& State)
        -> Net::awaitable<void>
    {
        EXPECT_TRUE(State->Transport->Close());
        EXPECT_TRUE(co_await State->Transport->Activity()->Drain());
        EXPECT_TRUE(State->Transport->Activity()->IsRetired());
    }

    auto RunWindowTrial(std::shared_ptr<ReceiveTrial> State)
        -> Net::awaitable<void>
    {
        constexpr std::size_t FrameSize = 16U * 1024U;
        constexpr std::size_t WindowSize = 1024U * 1024U;
        constexpr std::size_t Released = 64U * 1024U;
        std::vector<std::byte> Expected(WindowSize + Released);
        for (std::size_t Index = 0; Index < Expected.size(); ++Index)
            Expected[Index] = static_cast<std::byte>((Index * 17U + Index / FrameSize) & 0xffU);

        State->Session->SendSettings(Xhttp::WideDataSettings);
        std::vector<std::byte> Initial;
        EXPECT_TRUE(State->Session->Collect(Initial));
        constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
        std::error_code Error;
        EXPECT_TRUE(State->Session->Feed(std::as_bytes(std::span(Preface)), Error));
        const auto Headers =
            H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, 1, {}});
        EXPECT_TRUE(State->Session->Feed(Headers, Error));
        EXPECT_FALSE(Error);
        State->Transport->BindStream(1);
        for (std::size_t Offset = 0; Offset < WindowSize; Offset += FrameSize)
            if (!FeedData(*State->Session, std::span<const std::byte>(Expected).subspan(Offset, FrameSize)))
            {
                co_await CloseTrial(State);
                co_return;
            }

        EXPECT_EQ(State->Closed, 0U);
        EXPECT_EQ(State->Consumed, 0U);
        std::vector<std::byte> Control;
        EXPECT_FALSE(State->Session->Collect(Control));
        std::vector<std::byte> Actual(Expected.size());
        const auto First = co_await State->Transport->ReadSome(std::span<std::byte>(Actual).first(Released));
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_EQ(First.Bytes, Released);
        if (First.Failure.Failed() || First.Bytes != Released)
        {
            co_await CloseTrial(State);
            co_return;
        }
        EXPECT_EQ(State->Consumed, Released);
        EXPECT_TRUE(State->Session->Collect(Control));
        EXPECT_EQ(ConnectionCredit(Control), Released);
        for (std::size_t Offset = WindowSize; Offset < Expected.size(); Offset += FrameSize)
            if (!FeedData(*State->Session, std::span<const std::byte>(Expected).subspan(Offset, FrameSize)))
            {
                co_await CloseTrial(State);
                co_return;
            }

        auto Offset = Released;
        while (Offset < Actual.size())
        {
            const auto Read =
                co_await State->Transport->ReadSome(std::span<std::byte>(Actual).subspan(Offset));
            EXPECT_FALSE(Read.Failure.Failed());
            EXPECT_GT(Read.Bytes, 0U);
            EXPECT_LE(Read.Bytes, Actual.size() - Offset);
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Actual.size() - Offset)
            {
                co_await CloseTrial(State);
                co_return;
            }
            Offset += Read.Bytes;
        }
        EXPECT_EQ(Actual, Expected);
        EXPECT_EQ(State->Consumed, Expected.size());
        EXPECT_EQ(State->Closed, 0U);
        co_await CloseTrial(State);
    }

    TEST(XhttpH2ReceiveOwnership, FullConnectionWindowResumesOnlyAfterConsumption)
    {
        Net::io_context Io;
        const auto State = std::make_shared<ReceiveTrial>();
        State->Session =
            std::make_shared<H2::Session>(Io.get_executor(), true, H2::ReceiveCreditPolicy::Deferred);
        const auto Weak = std::weak_ptr<ReceiveTrial>(State);
        State->Transport = std::make_shared<Xhttp::StreamIo>(Xhttp::StreamIo::Options{
            .Executor = Io.get_executor(),
            .Write = Xhttp::StreamIo::WriteCb(DiscardWrite),
            .CloseOwner = [Weak]() -> Prism::Fault::Failure
            {
                if (const auto Value = Weak.lock())
                    ++Value->Closed;
                return {};
            },
            .Consume = [Weak](std::size_t Bytes) { return ReturnCredit(Weak, Bytes); }});
        State->Session->OnData = [Weak](std::int32_t Id, std::span<const std::byte> Bytes)
        {
            if (const auto Value = Weak.lock(); Value && Id == 1)
                Value->Transport->Push(Bytes);
        };
        Net::co_spawn(Io, RunWindowTrial(State),
                      [State](std::exception_ptr Error) { State->Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(State->Exception);
    }

    auto RunResetTrial(std::shared_ptr<ReceiveTrial> State)
        -> Net::awaitable<void>
    {
        constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
        std::error_code Error;
        EXPECT_TRUE(State->Session->Feed(std::as_bytes(std::span(Preface)), Error));
        const auto Headers =
            H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, 1, {}});
        EXPECT_TRUE(State->Session->Feed(Headers, Error));
        State->Transport->BindStream(1);
        std::vector<std::byte> Expected;
        for (std::size_t Index = 0; Index < 79; ++Index)
        {
            std::array<std::byte, 512> Block{};
            Block.fill(static_cast<std::byte>(Index));
            Expected.insert(Expected.end(), Block.begin(), Block.end());
            EXPECT_TRUE(FeedData(*State->Session, Block));
        }
        const std::array<std::byte, 2> Tail{std::byte{0xa5}, std::byte{0x5a}};
        Expected.insert(Expected.end(), Tail.begin(), Tail.end());
        auto Wire = H2::Detail::BuildFrame({H2::Detail::FrameType::Data, 0, 1, Tail});
        const auto ResetPayload = H2::Detail::EncodeRstStream(H2::ErrorCancel);
        const auto Reset = H2::Detail::BuildFrame({H2::Detail::FrameType::RstStream, 0, 1, ResetPayload});
        Wire.insert(Wire.end(), Reset.begin(), Reset.end());
        EXPECT_TRUE(State->Session->Feed(Wire, Error));
        EXPECT_FALSE(Error);

        std::vector<std::byte> Actual(Expected.size());
        std::size_t Offset = 0;
        while (Offset < Actual.size())
        {
            const auto Read = co_await State->Transport->ReadSome(std::span(Actual).subspan(Offset));
            EXPECT_FALSE(Read.Failure.Failed());
            if (Read.Failure.Failed() || Read.Bytes == 0)
                break;
            Offset += Read.Bytes;
        }
        EXPECT_EQ(Offset, Expected.size());
        EXPECT_EQ(Actual, Expected);
        std::array<std::byte, 1> Buffer{};
        const auto Terminal = co_await State->Transport->ReadSome(Buffer);
        EXPECT_EQ(Terminal.Bytes, 0U);
        EXPECT_EQ(Terminal.Failure.Code, Prism::Fault::Code::ConnectionReset);
        const auto Write = co_await State->Transport->WriteSome(Buffer);
        EXPECT_TRUE(Write.Failure.Failed());
        EXPECT_EQ(Write.Bytes, 0U);
        co_await CloseTrial(State);
    }

    TEST(XhttpH2ReceiveOwnership, DataPrecedesCancelResetIncludingOverflow)
    {
        Net::io_context Io;
        const auto State = std::make_shared<ReceiveTrial>();
        State->Session =
            std::make_shared<H2::Session>(Io.get_executor(), true, H2::ReceiveCreditPolicy::Deferred);
        State->Transport = std::make_shared<Xhttp::StreamIo>(
            Xhttp::StreamIo::Options{.Executor = Io.get_executor(),
                                           .Write = Xhttp::StreamIo::WriteCb(DiscardWrite)});
        auto Server = std::make_shared<Xhttp::ServerState>();
        Server->Transport = State->Transport;
        const auto Weak = std::weak_ptr<ReceiveTrial>(State);
        State->Session->OnData = [Weak](std::int32_t, std::span<const std::byte> Bytes)
        {
            if (const auto Value = Weak.lock())
                Value->Transport->Push(Bytes);
        };
        State->Session->OnStreamClose = [Server](const H2::StreamReceiveClosure& Closure)
        { Xhttp::HandleServerClose(Server, Closure); };
        Net::co_spawn(Io, RunResetTrial(State),
                      [State](std::exception_ptr Error) { State->Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(State->Exception);
    }

    auto ReadFirstStream(std::shared_ptr<Xhttp::ServerState> Server, std::array<std::byte, 4> Payload)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 4> Received{};
        const auto Read = co_await Server->Transport->ReadSome(Received);
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_EQ(Received, Payload);
        EXPECT_TRUE(Server->Transport->Close());
        EXPECT_TRUE(co_await Server->Transport->Activity()->Drain());
    }

    TEST(XhttpH2ReceiveOwnership, SecondStreamIsRefusedAndFirstStreamSurvives)
    {
        Net::io_context Io;
        auto Server = std::make_shared<Xhttp::ServerState>();
        Server->Session =
            std::make_shared<H2::Session>(Io.get_executor(), true, H2::ReceiveCreditPolicy::Deferred);
        Server->Transport = std::make_shared<Xhttp::StreamIo>(
            Xhttp::StreamIo::Options{.Executor = Io.get_executor(),
                                           .Write = Xhttp::StreamIo::WriteCb(DiscardWrite)});
        Server->Session->SendSettings(Xhttp::WideDataSettings);
        std::vector<std::byte> Output;
        EXPECT_TRUE(Server->Session->Collect(Output));
        Output.clear();
        const std::weak_ptr<Xhttp::ServerState> Weak = Server;
        Server->Session->OnData = [Weak](std::int32_t Id, std::span<const std::byte> Bytes)
        { Xhttp::HandleServerData(Weak, Id, Bytes); };
        constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
        std::error_code Error;
        EXPECT_TRUE(Server->Session->Feed(std::as_bytes(std::span(Preface)), Error));
        const auto First =
            H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, 1, {}});
        EXPECT_TRUE(Server->Session->Feed(First, Error));
        Server->Transport->BindStream(1);
        Server->Session->OnHeaders = [Weak](std::int32_t Id, const H2::HeaderList& Headers, bool End)
        { Xhttp::HandleServerHeaders(Weak, Xhttp::ServerHeadersEvent{Id, Headers, End}); };
        auto Second =
            H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, 3, {}});
        const std::array<std::byte, 4> Payload{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const auto LateData = H2::Detail::BuildFrame({H2::Detail::FrameType::Data, 0, 3, Payload});
        Second.insert(Second.end(), LateData.begin(), LateData.end());
        EXPECT_TRUE(Server->Session->Feed(Second, Error));
        EXPECT_FALSE(Error);
        EXPECT_TRUE(Server->Session->Collect(Output));
        bool Refused = false;
        for (std::size_t Offset = 0; Offset < Output.size();)
        {
            const auto Remaining = std::span<const std::byte>(Output).subspan(Offset);
            const auto Header = H2::Detail::ParseFrameHeader(Remaining);
            ASSERT_TRUE(Header);
            ASSERT_GE(Remaining.size(), H2::Detail::FrameHeaderSize + Header->Length);
            if (Header->Type == H2::Detail::FrameType::RstStream && Header->StreamId == 3 &&
                Header->Length == 4)
                Refused = H2::Detail::DecodeU31(Remaining.subspan(H2::Detail::FrameHeaderSize, 4)) ==
                    H2::ErrorRefusedStream;
            Offset += H2::Detail::FrameHeaderSize + Header->Length;
        }
        EXPECT_TRUE(Refused);
        EXPECT_EQ(ConnectionCredit(Output), Payload.size());
        EXPECT_TRUE(FeedData(*Server->Session, Payload));
        std::exception_ptr Exception;
        Net::co_spawn(Io, ReadFirstStream(Server, Payload),
                      [&Exception](std::exception_ptr ErrorValue) { Exception = std::move(ErrorValue); });
        Io.run();
        EXPECT_FALSE(Exception);
    }
} // namespace
