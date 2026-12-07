/**
 * @file IoOrder.cpp
 * @brief HTTP/1.1 读取路径的 Bytes 与同次终态顺序回归测试。
 */

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V1/Forward.hpp>
#include <Prism/Protocols/Http/V1/Parser.hpp>
#include <Prism/Protocols/Http/V1/ServerSession.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>

#include "HttpHelp.hpp"

namespace
{
    namespace Net = boost::asio;

    /** @brief 按预设字节与终态交付读取结果的测试载体。 */
    class IoScript final : public Prism::IoTransport
    {
    public:
        IoScript(Net::any_io_executor Executor, std::string Bytes, Prism::Fault::Failure Terminal)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), Bytes_(std::move(Bytes)),
              Terminal_(std::move(Terminal))
        {
        }

        auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t
        {
            return CloseCalls_;
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCalls_;
            Prism::IoResult Result;
            if (!Sent_)
            {
                const auto Count = (std::min)(Buffer.size(), Bytes_.size() - Offset_);
                if (Count != 0U)
                {
                    std::memcpy(Buffer.data(), Bytes_.data() + Offset_, Count);
                    Offset_ += Count;
                    Result.Bytes = Count;
                }
                if (Offset_ == Bytes_.size())
                {
                    Result.Failure = Terminal_;
                    Sent_ = true;
                }
            }
            else
            {
                Result.Failure = {Prism::Fault::Code::WouldBlock};
            }
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), std::move(Result));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
        }

    protected:
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++CloseCalls_;
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        Net::any_io_executor Executor_;
        std::string Bytes_;
        Prism::Fault::Failure Terminal_;
        std::size_t Offset_{0};
        std::size_t ReadCalls_{0};
        std::size_t CloseCalls_{0};
        bool Sent_{false};
    };

    /** @brief 记录转发载体连续两次读取的输入和结果。 */
    struct ForwardReadCase final
    {
        std::shared_ptr<IoScript> Inner;
        Prism::SharedIoTransport Forwarded;
        Prism::Testing::Http11::ReadUntilEofResult First;
        Prism::Testing::Http11::ReadUntilEofResult Second;
    };

    /** @brief 记录完整读取转发载体的输入与结果。 */
    struct ForwardReadAllCase final
    {
        Prism::SharedIoTransport Forwarded;
        Prism::Testing::Http11::ReadUntilEofResult Result;
    };

    auto RunForwardReadAll(ForwardReadAllCase* State)
        -> Net::awaitable<void>
    {
        State->Result = co_await Prism::Testing::Http11::ReadUntilEof(State->Forwarded);
    }

    auto RunForwardReads(ForwardReadCase* State)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 512> Buffer{};
        const auto First = co_await State->Forwarded->ReadSome(Buffer);
        Prism::Testing::Http11::CaptureRead(State->First, First, Buffer);
        const auto Second = co_await State->Forwarded->ReadSome(Buffer);
        Prism::Testing::Http11::CaptureRead(State->Second, Second, Buffer);
    }

    /** @brief 记录服务端请求解析与后续读取结果。 */
    struct ServerRequestCase final
    {
        std::shared_ptr<IoScript> Inner;
        Prism::SharedIoTransport Forwarded;
        Prism::Fault::Failure ReadRequestFailure;
        Prism::Testing::Http11::ReadUntilEofResult First;
        Prism::Testing::Http11::ReadUntilEofResult Second;
    };

    auto RunServerRequest(ServerRequestCase* State)
        -> Net::awaitable<void>
    {
        Prism::Http11::ServerSession Server(State->Inner, Prism::Testing::Http11::MakeBytePool());
        Prism::Http11::HttpRequest Request;
        State->ReadRequestFailure = co_await Server.ReadRequest(Request);
        if (State->ReadRequestFailure.Failed())
        {
            co_return;
        }
        State->Forwarded = Server.ReleaseForward();
        if (!State->Forwarded)
        {
            co_return;
        }
        std::array<std::byte, 512> Buffer{};
        const auto First = co_await State->Forwarded->ReadSome(Buffer);
        Prism::Testing::Http11::CaptureRead(State->First, First, Buffer);
        const auto Second = co_await State->Forwarded->ReadSome(Buffer);
        Prism::Testing::Http11::CaptureRead(State->Second, Second, Buffer);
    }

    /** @brief 记录读取携带终态时的请求解析及多次读取结果。 */
    struct TerminalServerRequestCase final
    {
        std::shared_ptr<IoScript> Inner;
        Prism::SharedIoTransport Forwarded;
        Prism::Fault::Failure ReadRequestFailure;
        std::optional<Prism::Http11::ProxyTarget> Target;
        Prism::Testing::Http11::ReadUntilEofResult First;
        Prism::Testing::Http11::ReadUntilEofResult Second;
        Prism::Testing::Http11::ReadUntilEofResult Third;
    };

    auto RunTerminalServerRequest(TerminalServerRequestCase* State)
        -> Net::awaitable<void>
    {
        Prism::Http11::ServerSession Server(State->Inner, Prism::Testing::Http11::MakeBytePool());
        Prism::Http11::HttpRequest Request;
        State->ReadRequestFailure = co_await Server.ReadRequest(Request);
        State->Target = Prism::Http11::ResolveTarget(Request);
        if (State->ReadRequestFailure.Failed())
        {
            co_return;
        }
        if (State->Target && State->Target->Form == Prism::Http11::RequestForm::Connect)
        {
            State->Forwarded = Server.Release();
        }
        else
        {
            State->Forwarded = Server.ReleaseForward();
        }
        if (!State->Forwarded)
        {
            co_return;
        }
        std::array<std::byte, 512> Buffer{};
        const auto First = co_await State->Forwarded->ReadSome(Buffer);
        Prism::Testing::Http11::CaptureRead(State->First, First, Buffer);
        const auto Second = co_await State->Forwarded->ReadSome(Buffer);
        Prism::Testing::Http11::CaptureRead(State->Second, Second, Buffer);
        const auto Third = co_await State->Forwarded->ReadSome(Buffer);
        Prism::Testing::Http11::CaptureRead(State->Third, Third, Buffer);
    }

    /** @brief 记录响应状态和正文读取结果。 */
    struct ResponseReadCase final
    {
        std::shared_ptr<IoScript> Inner;
        Prism::SharedIoTransport Transport;
        std::error_code Error;
        int Status{0};
        Prism::Testing::Http11::ReadUntilEofResult Body;
    };

    auto RunResponseRead(ResponseReadCase* State)
        -> Net::awaitable<void>
    {
        State->Status = co_await Prism::Http11::ReadResponse(State->Transport, State->Error,
            Prism::Testing::Http11::MakeBytePool());
        if (!State->Transport)
        {
            co_return;
        }
        std::array<std::byte, 64> Buffer{};
        const auto Result = co_await State->Transport->ReadSome(Buffer);
        Prism::Testing::Http11::CaptureRead(State->Body, Result, Buffer);
    }
} // namespace

TEST(Http11IoResultOrdering, ChunkDataReturnsBufferedBytesAndEofWithoutRefill)
{
    Net::io_context Io;
    ForwardReadCase State;
    State.Inner = std::make_shared<IoScript>(Io.get_executor(), "4\r\nWi",
        Prism::Fault::Failure{Prism::Fault::Code::Eof});
    Prism::Http11::ForwardRequestOptions Options;
    Options.Inner = State.Inner;
    Options.Header = "POST /upload HTTP/1.1\r\nHost: example.com\r\n"
                     "Transfer-Encoding: chunked\r\n\r\n";
    Options.BodyMode = Prism::Http11::ForwardBodyMode::Chunked;
    State.Forwarded = Prism::Http11::MakeForwardRequestTransport(std::move(Options));

    Prism::Testing::Http11::RunOwnedCase(Io, {State.Forwarded}, RunForwardReads(&State));

    EXPECT_EQ(State.First.Bytes,
        "POST /upload HTTP/1.1\r\nHost: example.com\r\n"
        "Transfer-Encoding: chunked\r\n\r\n4\r\nWi");
    EXPECT_EQ(Prism::Fault::ToNative(State.First.Failure),
        Prism::make_error_code(Prism::Error::UnexpectedEof));
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Code, State.First.Failure.Code);
    EXPECT_EQ(State.Second.Failure.Native, State.First.Failure.Native);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
}

TEST(Http11IoResultOrdering, RequestPreviewKeepsBytesAndNativeFailureFromOneRead)
{
    Net::io_context Io;
    ServerRequestCase State;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    State.Inner = std::make_shared<IoScript>(Io.get_executor(),
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\nWi",
        Prism::Fault::FromNative(Native));

    Prism::Testing::Http11::RunCoroutine(Io, RunServerRequest(&State));
    auto Cleanup = State.Forwarded;
    if (!Cleanup)
    {
        Cleanup = State.Inner;
    }
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, Cleanup));

    EXPECT_FALSE(State.ReadRequestFailure.Failed());
    EXPECT_EQ(State.First.Bytes, "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\nWi");
    EXPECT_EQ(State.First.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(State.First.Failure.Native, Native);
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Native, Native);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
}

TEST(Http11IoResultOrdering, ConnectWithoutBodyPreservesSameReadEof)
{
    Net::io_context Io;
    TerminalServerRequestCase State;
    State.Inner = std::make_shared<IoScript>(Io.get_executor(),
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n",
        Prism::Fault::Failure{Prism::Fault::Code::Eof});

    Prism::Testing::Http11::RunCoroutine(Io, RunTerminalServerRequest(&State));
    auto Cleanup = State.Forwarded;
    if (!Cleanup)
    {
        Cleanup = State.Inner;
    }
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, Cleanup));

    ASSERT_TRUE(State.ReadRequestFailure.Succeeded());
    ASSERT_TRUE(State.Target.has_value());
    EXPECT_EQ(State.Target->Host, "example.com");
    EXPECT_EQ(State.Target->Port, 443U);
    EXPECT_EQ(State.Target->Form, Prism::Http11::RequestForm::Connect);
    EXPECT_TRUE(State.First.Bytes.empty());
    EXPECT_EQ(State.First.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_TRUE(State.Third.Bytes.empty());
    EXPECT_EQ(State.Third.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
    EXPECT_EQ(State.Inner->CloseCalls(), 1U);
}

TEST(Http11IoResultOrdering, ConnectWithoutBodyPreservesSameReadNativeFailure)
{
    Net::io_context Io;
    TerminalServerRequestCase State;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    State.Inner = std::make_shared<IoScript>(Io.get_executor(),
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n",
        Prism::Fault::Failure{Prism::Fault::Code::IoError, Native});

    Prism::Testing::Http11::RunCoroutine(Io, RunTerminalServerRequest(&State));
    auto Cleanup = State.Forwarded;
    if (!Cleanup)
    {
        Cleanup = State.Inner;
    }
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, Cleanup));

    ASSERT_TRUE(State.ReadRequestFailure.Succeeded());
    ASSERT_TRUE(State.Target.has_value());
    EXPECT_EQ(State.Target->Host, "example.com");
    EXPECT_EQ(State.Target->Port, 443U);
    EXPECT_EQ(State.Target->Form, Prism::Http11::RequestForm::Connect);
    EXPECT_TRUE(State.First.Bytes.empty());
    EXPECT_EQ(State.First.Failure.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(State.First.Failure.Native, Native);
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(State.Second.Failure.Native, Native);
    EXPECT_TRUE(State.Third.Bytes.empty());
    EXPECT_EQ(State.Third.Failure.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(State.Third.Failure.Native, Native);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
    EXPECT_EQ(State.Inner->CloseCalls(), 1U);
}

TEST(Http11IoResultOrdering, ZeroLengthRequestPreservesSameReadNativeFailure)
{
    Net::io_context Io;
    TerminalServerRequestCase State;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    State.Inner = std::make_shared<IoScript>(Io.get_executor(),
        "GET /resource HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        Prism::Fault::Failure{Prism::Fault::Code::IoError, Native});

    Prism::Testing::Http11::RunCoroutine(Io, RunTerminalServerRequest(&State));
    auto Cleanup = State.Forwarded;
    if (!Cleanup)
    {
        Cleanup = State.Inner;
    }
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, Cleanup));

    ASSERT_TRUE(State.ReadRequestFailure.Succeeded());
    ASSERT_TRUE(State.Target.has_value());
    EXPECT_EQ(State.Target->Host, "example.com");
    EXPECT_EQ(State.Target->Port, 80U);
    EXPECT_EQ(State.Target->Form, Prism::Http11::RequestForm::Origin);
    EXPECT_FALSE(State.First.Bytes.empty());
    EXPECT_EQ(State.First.Bytes.find("GET /resource HTTP/1.1"), 0U);
    EXPECT_TRUE(State.First.Failure.Succeeded());
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(State.Second.Failure.Native, Native);
    EXPECT_TRUE(State.Third.Bytes.empty());
    EXPECT_EQ(State.Third.Failure.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(State.Third.Failure.Native, Native);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
    EXPECT_EQ(State.Inner->CloseCalls(), 1U);
}

TEST(Http11IoResultOrdering, UnframedGetPreservesSameReadEof)
{
    Net::io_context Io;
    TerminalServerRequestCase State;
    State.Inner =
        std::make_shared<IoScript>(Io.get_executor(), "GET /resource HTTP/1.1\r\nHost: example.com\r\n\r\n",
            Prism::Fault::Failure{Prism::Fault::Code::Eof});

    Prism::Testing::Http11::RunCoroutine(Io, RunTerminalServerRequest(&State));
    auto Cleanup = State.Forwarded;
    if (!Cleanup)
    {
        Cleanup = State.Inner;
    }
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, Cleanup));

    ASSERT_TRUE(State.ReadRequestFailure.Succeeded());
    ASSERT_TRUE(State.Target.has_value());
    EXPECT_EQ(State.Target->Host, "example.com");
    EXPECT_EQ(State.Target->Port, 80U);
    EXPECT_EQ(State.Target->Form, Prism::Http11::RequestForm::Origin);
    EXPECT_EQ(State.First.Bytes, "GET /resource HTTP/1.1\r\nHost: example.com\r\n\r\n");
    EXPECT_TRUE(State.First.Failure.Succeeded());
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_TRUE(State.Third.Bytes.empty());
    EXPECT_EQ(State.Third.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
    EXPECT_EQ(State.Inner->CloseCalls(), 1U);
}

TEST(Http11IoResultOrdering, IncompleteContentLengthWithSameReadTerminalIsRejected)
{
    Net::io_context Io;
    TerminalServerRequestCase State;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    State.Inner = std::make_shared<IoScript>(Io.get_executor(),
        "POST /resource HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nWi",
        Prism::Fault::FromNative(Native));

    Prism::Testing::Http11::RunCoroutine(Io, RunTerminalServerRequest(&State));
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, State.Inner));

    EXPECT_EQ(State.ReadRequestFailure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(State.ReadRequestFailure.Native, Native);
    EXPECT_FALSE(State.Forwarded);
    ASSERT_TRUE(State.Target.has_value());
    EXPECT_EQ(State.Target->Host, "example.com");
    EXPECT_EQ(State.Target->Port, 80U);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
    EXPECT_EQ(State.Inner->CloseCalls(), 1U);
}

TEST(Http11IoResultOrdering, IncompleteChunkedRequestWithSameReadEofIsRejected)
{
    Net::io_context Io;
    TerminalServerRequestCase State;
    State.Inner = std::make_shared<IoScript>(Io.get_executor(),
        "POST /resource HTTP/1.1\r\nHost: example.com\r\n"
        "Transfer-Encoding: chunked\r\n\r\n4\r\nWi",
        Prism::Fault::Failure{Prism::Fault::Code::Eof});

    Prism::Testing::Http11::RunCoroutine(Io, RunTerminalServerRequest(&State));
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, State.Inner));

    EXPECT_EQ(State.ReadRequestFailure.Code, Prism::Fault::Code::Eof);
    EXPECT_FALSE(State.Forwarded);
    ASSERT_TRUE(State.Target.has_value());
    EXPECT_EQ(State.Target->Form, Prism::Http11::RequestForm::Origin);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
    EXPECT_EQ(State.Inner->CloseCalls(), 1U);
}

TEST(Http11IoResultOrdering, CompleteChunkedRequestEofBecomesCleanBodyEnd)
{
    Net::io_context Io;
    ServerRequestCase State;
    const std::string Wire = "POST /chunked HTTP/1.1\r\nHost: example.com\r\n"
                             "Transfer-Encoding: chunked\r\n\r\n"
                             "4\r\nWiki\r\n0\r\n\r\n";
    State.Inner =
        std::make_shared<IoScript>(Io.get_executor(), Wire, Prism::Fault::Failure{Prism::Fault::Code::Eof});

    Prism::Testing::Http11::RunCoroutine(Io, RunServerRequest(&State));
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, State.Forwarded));

    EXPECT_FALSE(State.ReadRequestFailure.Failed());
    EXPECT_EQ(State.First.Bytes,
        "POST /chunked HTTP/1.1\r\nHost: example.com\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "4\r\nWiki\r\n0\r\n\r\n");
    EXPECT_TRUE(State.First.Failure.Succeeded());
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
}

TEST(Http11IoResultOrdering, CompleteChunkedUpgradeEofDoesNotRefill)
{
    Net::io_context Io;
    ServerRequestCase State;
    const std::string Wire = "POST /upgrade HTTP/1.1\r\nHost: example.com\r\n"
                             "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                             "Transfer-Encoding: chunked\r\n\r\n"
                             "4\r\nWiki\r\n0\r\n\r\n";
    State.Inner =
        std::make_shared<IoScript>(Io.get_executor(), Wire, Prism::Fault::Failure{Prism::Fault::Code::Eof});

    Prism::Testing::Http11::RunCoroutine(Io, RunServerRequest(&State));
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, State.Forwarded));

    EXPECT_FALSE(State.ReadRequestFailure.Failed());
    EXPECT_EQ(State.First.Bytes,
        "POST /upgrade HTTP/1.1\r\nHost: example.com\r\n"
        "Connection: Upgrade\r\nUpgrade: websocket\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "4\r\nWiki\r\n0\r\n\r\n");
    EXPECT_TRUE(State.First.Failure.Succeeded());
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
}

TEST(Http11IoResultOrdering, CompleteChunkedRequestNativeFailureFollowsWireBytes)
{
    Net::io_context Io;
    ServerRequestCase State;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    const std::string Wire = "POST /chunked HTTP/1.1\r\nHost: example.com\r\n"
                             "Transfer-Encoding: chunked\r\n\r\n"
                             "4\r\nWiki\r\n0\r\n\r\n";
    State.Inner = std::make_shared<IoScript>(Io.get_executor(), Wire, Prism::Fault::FromNative(Native));

    Prism::Testing::Http11::RunCoroutine(Io, RunServerRequest(&State));
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, State.Forwarded));

    EXPECT_FALSE(State.ReadRequestFailure.Failed());
    EXPECT_EQ(State.First.Bytes,
        "POST /chunked HTTP/1.1\r\nHost: example.com\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "4\r\nWiki\r\n0\r\n\r\n");
    EXPECT_EQ(State.First.Failure.Native, Native);
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Native, Native);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
}

TEST(Http11IoResultOrdering, CompleteChunkedRequestDoesNotConsumeNextRequestTail)
{
    Net::io_context Io;
    ServerRequestCase State;
    const std::string FirstRequest = "POST /chunked HTTP/1.1\r\nHost: example.com\r\n"
                                     "Transfer-Encoding: chunked\r\n\r\n"
                                     "4\r\nWiki\r\n0\r\n\r\n";
    const std::string NextRequest = "GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n";
    State.Inner = std::make_shared<IoScript>(Io.get_executor(), FirstRequest + NextRequest,
        Prism::Fault::FromNative(std::make_error_code(std::errc::connection_reset)));

    Prism::Testing::Http11::RunCoroutine(Io, RunServerRequest(&State));
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, State.Forwarded));

    EXPECT_FALSE(State.ReadRequestFailure.Failed());
    EXPECT_EQ(State.First.Bytes,
        "POST /chunked HTTP/1.1\r\nHost: example.com\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "4\r\nWiki\r\n0\r\n\r\n");
    EXPECT_TRUE(State.First.Failure.Succeeded());
    EXPECT_TRUE(State.Second.Bytes.empty());
    EXPECT_EQ(State.Second.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
}

TEST(Http11IoResultOrdering, ResponsePreviewReturnsBodyBytesBeforeNativeFailure)
{
    Net::io_context Io;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    ResponseReadCase State;
    State.Inner = std::make_shared<IoScript>(Io.get_executor(),
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc", Prism::Fault::FromNative(Native));
    State.Transport = State.Inner;

    Prism::Testing::Http11::RunCoroutine(Io, RunResponseRead(&State));
    Prism::Testing::Http11::CheckTransmissionClose(
        Prism::Testing::Http11::DriveCloseTransmission(Io, State.Transport));

    EXPECT_EQ(State.Status, 200);
    EXPECT_FALSE(State.Error);
    EXPECT_EQ(State.Body.Bytes, "abc");
    EXPECT_EQ(State.Body.Failure.Native, Native);
    EXPECT_EQ(State.Inner->ReadCalls(), 1U);
}

TEST(Http11IoResultOrdering, ChunkControlLineCrossesSourceBufferBoundary)
{
    Net::io_context Io;
    ForwardReadAllCase State;
    const std::string Header = "POST /upload HTTP/1.1\r\nHost: example.com\r\n"
                               "Transfer-Encoding: chunked\r\n\r\n";
    const std::string Body = "1;x=" + std::string(4100U, 'a') + "\r\nX\r\n0\r\n\r\n";
    State.Forwarded = Prism::Http11::MakeForwardRequestTransport(
        Prism::Http11::ForwardRequestOptions{.Inner = std::make_shared<IoScript>(Io.get_executor(), Body,
                                                 Prism::Fault::Failure{Prism::Fault::Code::Eof}),
            .Header = Header,
            .BodyMode = Prism::Http11::ForwardBodyMode::Chunked});

    Prism::Testing::Http11::RunOwnedCase(Io, {State.Forwarded}, RunForwardReadAll(&State));

    EXPECT_EQ(State.Result.Bytes, Header + Body);
    EXPECT_EQ(State.Result.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_FALSE(State.Result.Failure.Native);
}

TEST(Http11IoResultOrdering, ChunkControlLineOverLimitIsRejected)
{
    Net::io_context Io;
    ForwardReadAllCase State;
    const std::string Header = "POST /upload HTTP/1.1\r\nHost: example.com\r\n"
                               "Transfer-Encoding: chunked\r\n\r\n";
    const std::string Body = std::string(Prism::Http11::MaxHdrSize + 1U, 'a') + "\r\n0\r\n\r\n";
    State.Forwarded = Prism::Http11::MakeForwardRequestTransport(
        Prism::Http11::ForwardRequestOptions{.Inner = std::make_shared<IoScript>(Io.get_executor(), Body,
                                                 Prism::Fault::Failure{Prism::Fault::Code::Eof}),
            .Header = Header,
            .BodyMode = Prism::Http11::ForwardBodyMode::Chunked});

    Prism::Testing::Http11::RunOwnedCase(Io, {State.Forwarded}, RunForwardReadAll(&State));

    EXPECT_EQ(State.Result.Failure.Code, Prism::Fault::Code::BadMessage);
}

TEST(Http11IoResultOrdering, PartialChunkLineWithSameReadEofIsRejected)
{
    Net::io_context Io;
    ForwardReadAllCase State;
    const std::string Header = "POST /upload HTTP/1.1\r\nHost: example.com\r\n"
                               "Transfer-Encoding: chunked\r\n\r\n";
    const std::string Body = "4\r\nWi";
    State.Forwarded = Prism::Http11::MakeForwardRequestTransport(
        Prism::Http11::ForwardRequestOptions{.Inner = std::make_shared<IoScript>(Io.get_executor(), Body,
                                                 Prism::Fault::Failure{Prism::Fault::Code::Eof}),
            .Header = Header,
            .BodyMode = Prism::Http11::ForwardBodyMode::Chunked});

    Prism::Testing::Http11::RunOwnedCase(Io, {State.Forwarded}, RunForwardReadAll(&State));

    EXPECT_EQ(State.Result.Bytes, Header + Body);
    EXPECT_EQ(Prism::Fault::ToNative(State.Result.Failure),
        Prism::make_error_code(Prism::Error::UnexpectedEof));
}
