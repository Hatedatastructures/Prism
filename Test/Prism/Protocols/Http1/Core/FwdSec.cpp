/**
 * @file FwdSec.cpp
 * @brief HTTP/1.1 正向转发安全与消息边界测试
 */

#include <Prism/Protocols/Http1/Ingress.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Account/Failure.hpp>
#include <Prism/Foundation/ByteSpan.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include "HttpHelp.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include <gtest/gtest.h>
#include <TestSupport/Prism/ProvBind.hpp>

namespace
{
    namespace Net = boost::asio;
    using Prism::Testing::Http11::CheckTransmissionClose;
    using Prism::Testing::Http11::CloseTransmission;
    using Prism::Testing::Http11::InspectControl;
    using Prism::Testing::Http11::InspectExactWrite;
    using Prism::Testing::Http11::MakeBytePool;
    using Prism::Testing::Http11::RunMemoryCase;

    /** @brief 首次认证返回忙碌后委托内层认证器的测试替身。 */
    class BusyAuth final : public Prism::AuthPort
    {
    public:
        explicit BusyAuth(Prism::SharedAuthenticator Inner) : Inner_(std::move(Inner)) {}

        [[nodiscard]] auto InspectCredential(const Prism::Account::CredentialView &Credential) const noexcept
            -> std::expected<bool, Prism::Fault::Failure> override
        { return Inner_->InspectCredential(Credential); }

        [[nodiscard]] auto Authenticate(const Prism::AuthenticationRequest &Request) const noexcept
            -> Prism::AuthenticationResult override
        {
            if (Attempts_++ == 0)
                return std::unexpected(Prism::Account::MakeFailure(Prism::Account::FailureReason::Busy));
            return Inner_->Authenticate(Request);
        }

        [[nodiscard]] auto Attempts() const noexcept
            -> std::size_t { return Attempts_; }

    private:
        Prism::SharedAuthenticator Inner_;
        mutable std::size_t Attempts_{0};
    };

    /** @brief 记录 HTTP 入站错误、转发字节和客户端响应。 */
    struct HttpIngressCapture
    {
        Prism::Fault::Failure IngressFailure;
        Prism::Fault::Failure StreamFailure;
        std::string Bytes;
        std::string ClientResponse;
        bool ClientClosed{false};
    };

    /** @brief 保存已认证 HTTP 入站测试的传输、请求和观察状态。 */
    struct HttpIngressRequest final
    {
        std::shared_ptr<Prism::MemStream> Client;
        std::shared_ptr<Prism::MemStream> Server;
        std::string Request;
        std::shared_ptr<HttpIngressCapture> Capture;
        Prism::SharedAuthenticator Authenticator;
    };

    /**
     * @brief 保存限量读取载体及其输出位置。
     * @note 借用的输出须保持有效至协程结束。
     */
    struct CaptureStreamRequest final
    {
        Prism::SharedIoCarrier Transport;
        std::string *Output;
        std::size_t Limit;
        bool *Closed;
    };

    /**
     * @brief 读取并累计不超过指定上限的字节。
     * @param Request 传输和借用的输出指针；输出须保持有效至协程结束。
     * @return 等待读取结束后返回 EOF 或其他失败；无进度时返回 WouldBlock。
     */
    auto CaptureUntilEof(CaptureStreamRequest Request)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        std::array<std::byte, 97> Buffer{};
        while (Request.Output->size() <= Request.Limit)
        {
            const auto Read = co_await Request.Transport->ReadSome(Buffer);
            if (Read.Bytes > Buffer.size() ||
                Read.Bytes > Request.Limit - Request.Output->size())
            {
                co_return Prism::Fault::FromNative(
                    std::make_error_code(std::errc::protocol_error));
            }
            if (Read.Bytes != 0U)
            {
                Request.Output->append(
                    reinterpret_cast<const char *>(Buffer.data()), Read.Bytes);
            }
            if (Read.Failure.Failed())
            {
                if (Read.Failure.Code == Prism::Fault::Code::Eof)
                {
                    if (Request.Closed != nullptr)
                    {
                        *Request.Closed = true;
                    }
                    co_return Read.Failure;
                }
                co_return Read.Failure;
            }
            if (Read.Bytes == 0U)
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::WouldBlock};
            }
        }
        co_return Prism::Fault::FromNative(
            std::make_error_code(std::errc::message_size));
    }

    /** @brief 执行认证 ingress 的真实转发、响应和关闭观察。 */
    auto RunAuthenticatedHttpIngress(HttpIngressRequest Request)
        -> Net::awaitable<void>
    {
        auto Authenticator = std::move(Request.Authenticator);
        if (!Authenticator)
            Authenticator = Prism::Testing::ProviderAccount(Prism::Testing::ProviderAccountInput{
                Prism::AccountId{1U}, Prism::Account::Credential::Password("pass"), "user", "user", {}})->Authenticator;
        Prism::Http11::IngressOptions Config;
        Config.RequireAuth = true;
        Config.Authenticator = Authenticator;
        Prism::Http11::Ingress Handler(std::move(Config));

        const auto Write = co_await Request.Client->WriteExact(
            Prism::AsBytes(Request.Request));
        const auto WriteCheck = InspectExactWrite(Write, Request.Request.size());
        if (WriteCheck.Error)
        {
            ADD_FAILURE() << WriteCheck.Error.message();
            Request.Capture->StreamFailure = Prism::Fault::FromNative(WriteCheck.Error);
            Request.Capture->IngressFailure = Prism::Fault::FromNative(WriteCheck.Error);
            co_return;
        }
        const auto Shutdown = co_await Request.Client->WriteShutdown();
        const auto ShutdownError = InspectControl(Shutdown);
        if (ShutdownError)
        {
            Request.Capture->StreamFailure = Prism::Fault::FromNative(ShutdownError);
            Request.Capture->IngressFailure = Prism::Fault::FromNative(ShutdownError);
            co_return;
        }

        auto Result = co_await Handler.Accept(
            Prism::Contract::StreamAcceptInput{Request.Server, {}, MakeBytePool()});
        if (!Result)
        {
            Request.Capture->IngressFailure = Result.error();
            Request.Client->SetTimeout(std::chrono::milliseconds(250));
            const auto CaptureError = co_await CaptureUntilEof(CaptureStreamRequest{
                Request.Client, &Request.Capture->ClientResponse, 256U,
                &Request.Capture->ClientClosed});
            Request.Capture->StreamFailure = CaptureError;
            if (CaptureError.Code != Prism::Fault::Code::Eof || CaptureError.Native)
            {
                ADD_FAILURE() << "client response capture failed";
                Request.Capture->IngressFailure = CaptureError;
            }
            co_return;
        }

        auto Plane = std::move(*Result);
        const auto Transport = Plane.Transport();
        if (!Transport)
        {
            Request.Capture->IngressFailure = Prism::Fault::Failure{
                Prism::Fault::Code::IoError};
            co_return;
        }
        if (Request.Request.find("Upgrade:") != std::string::npos &&
            Request.Request.find("Connection:") != std::string::npos)
        {
            constexpr std::string_view UpgradeResponse =
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
            const auto UpgradeWrite = co_await Transport->WriteExact(
                Prism::AsBytes(UpgradeResponse));
            const auto CheckedUpgradeWrite = InspectExactWrite(
                UpgradeWrite, UpgradeResponse.size());
            if (CheckedUpgradeWrite.Error)
            {
                ADD_FAILURE() << CheckedUpgradeWrite.Error.message();
                Request.Capture->StreamFailure = Prism::Fault::FromNative(
                    CheckedUpgradeWrite.Error);
                Request.Capture->IngressFailure = Prism::Fault::FromNative(
                    CheckedUpgradeWrite.Error);
            }
        }
        if (Request.Capture->IngressFailure.Succeeded())
        {
            const auto CaptureError = co_await CaptureUntilEof(CaptureStreamRequest{
                Transport, &Request.Capture->Bytes, Request.Request.size() + 256U, nullptr});
            Request.Capture->StreamFailure = CaptureError;
            if (CaptureError.Code != Prism::Fault::Code::Eof || CaptureError.Native)
            {
                ADD_FAILURE() << "forwarded request capture failed";
                Request.Capture->IngressFailure = CaptureError;
            }
        }
        CheckTransmissionClose(co_await CloseTransmission(Transport));
    }

    auto CaptureAuthenticatedHttpIngress(std::string_view Request, Prism::SharedAuthenticator Authenticator = {})
        -> HttpIngressCapture
    {
        Net::io_context Io;
        const auto Pair = Prism::Testing::Http11::MakeOwnedMemoryPair(Io.get_executor());
        auto Client = Pair.First;
        auto Server = Pair.Second;
        auto Capture = std::make_shared<HttpIngressCapture>();
        RunMemoryCase(Io, Pair, RunAuthenticatedHttpIngress(HttpIngressRequest{
            Client, Server, std::string(Request), Capture, std::move(Authenticator)}));
        return *Capture;
    }
} // namespace

TEST(HttpForwardSecurity, AccountBusyRetriesAndStillRejectsWrongPassword)
{
    for (const bool Correct : {true, false})
    {
        const auto Directory = Prism::Testing::ProviderAccount(Prism::Testing::ProviderAccountInput{
            Prism::AccountId{1U}, Prism::Account::Credential::Password("pass"), "user", "user", {}});
        auto Authenticator = std::make_shared<BusyAuth>(Directory->Authenticator);
        auto Header = "Basic dXNlcjpiYWQ=";
        if (Correct)
        {
            Header = "Basic dXNlcjpwYXNz";
        }
        const auto Request = std::string("GET http://origin.example/ HTTP/1.1\r\n") +
            "Host: origin.example\r\nProxy-Authorization: " + Header + "\r\n\r\n";
        const auto Capture = CaptureAuthenticatedHttpIngress(Request, Authenticator);
        EXPECT_EQ(Authenticator->Attempts(), 2U);
        if (Correct)
        {
            EXPECT_TRUE(Capture.IngressFailure.Succeeded());
            EXPECT_NE(Capture.Bytes.find("GET / HTTP/1.1"), std::string::npos);
        }
        else
        {
            EXPECT_EQ(Capture.IngressFailure.Code, Prism::Fault::Code::AuthFailed);
            EXPECT_NE(Capture.ClientResponse.find("407"), std::string::npos);
        }
    }
}

TEST(HttpForwardSecurity, StripsProxyAndConnectionHeadersFromAuthenticatedAbsoluteForm)
{
    const std::string Request = "POST http://origin.example:8080/upload?q=1 HTTP/1.1\r\n"
                                "Host: attacker.example\r\n"
                                "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                "Proxy-Connection: keep-alive\r\n"
                                "Connection: X-Hop, keep-alive\r\n"
                                "Keep-Alive: timeout=5\r\n"
                                "X-Hop: hop-only\r\n"
                                "Authorization: Bearer origin-token\r\n"
                                "X-Duplicate: first\r\n"
                                "X-Duplicate: second\r\n"
                                "Content-Length: 7\r\n"
                                "\r\n"
                                "payload";

    const auto Capture = CaptureAuthenticatedHttpIngress(Request);

    ASSERT_TRUE(Capture.IngressFailure.Succeeded());
    EXPECT_EQ(Capture.StreamFailure.Code, Prism::Fault::Code::Eof);
    EXPECT_FALSE(Capture.StreamFailure.Native);
    EXPECT_EQ(Capture.Bytes,
              "POST /upload?q=1 HTTP/1.1\r\n"
              "Host: origin.example:8080\r\n"
              "Authorization: Bearer origin-token\r\n"
              "X-Duplicate: first\r\n"
              "X-Duplicate: second\r\n"
              "Content-Length: 7\r\n"
              "\r\n"
              "payload");
}

TEST(HttpForwardSecurity, RejectsUnsupportedHttpsAbsoluteFormBeforeDial)
{
    const std::string Request = "GET hTtPs://origin.example/private HTTP/1.1\r\n"
                                "Host: origin.example\r\n"
                                "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                "\r\n";

    const auto Capture = CaptureAuthenticatedHttpIngress(Request);

    EXPECT_EQ(Capture.IngressFailure.Code, Prism::Fault::Code::BadMessage);
    EXPECT_TRUE(Capture.Bytes.empty());
    EXPECT_EQ(Capture.ClientResponse, "HTTP/1.1 400 Bad Request\r\n"
                                     "Content-Length: 0\r\n"
                                     "\r\n");
    EXPECT_TRUE(Capture.ClientClosed);
}

TEST(HttpForwardSecurity, RejectsLiteralFragmentsBeforeForwarding)
{
    const std::array<std::string_view, 4> Targets = {
        "http://origin.example/path#fragment",
        "/path#fragment",
        "#fragment",
        "origin.example:443#fragment",
    };

    for (const auto Target : Targets)
    {
        std::string Method = "GET";
        if (Target.starts_with("origin."))
        {
            Method = "CONNECT";
        }
        const std::string Request = Method + " " + std::string(Target) + " HTTP/1.1\r\n"
                                    "Host: origin.example\r\n"
                                    "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                    "\r\n";
        const auto Capture = CaptureAuthenticatedHttpIngress(Request);

        EXPECT_EQ(Capture.IngressFailure.Code, Prism::Fault::Code::BadMessage) << Target;
        EXPECT_TRUE(Capture.Bytes.empty()) << Target;
        EXPECT_EQ(Capture.ClientResponse,
                  "HTTP/1.1 400 Bad Request\r\n"
                  "Content-Length: 0\r\n"
                  "\r\n")
            << Target;
        EXPECT_TRUE(Capture.ClientClosed) << Target;
    }
}

TEST(HttpForwardSecurity, PreservesOriginFormChunkedBodyAndRemovesHopFields)
{
    const std::string Request = "POST /chunked HTTP/1.1\r\n"
                                "Host: origin.example\r\n"
                                "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                "Proxy-Connection: Keep-Alive\r\n"
                                "Connection: X-Hop, close\r\n"
                                "X-Hop: hop-only\r\n"
                                "Keep-Alive: timeout=5\r\n"
                                "TE: trailers\r\n"
                                "Transfer-Encoding: chunked\r\n"
                                "\r\n"
                                "7\r\npayload\r\n0\r\n\r\n";

    const auto Capture = CaptureAuthenticatedHttpIngress(Request);

    ASSERT_TRUE(Capture.IngressFailure.Succeeded());
    EXPECT_EQ(Capture.StreamFailure.Code, Prism::Fault::Code::Eof);
    EXPECT_FALSE(Capture.StreamFailure.Native);
    EXPECT_EQ(Capture.Bytes,
              "POST /chunked HTTP/1.1\r\n"
              "Host: origin.example\r\n"
              "Transfer-Encoding: chunked\r\n"
              "\r\n"
              "7\r\npayload\r\n0\r\n\r\n");
}

TEST(HttpForwardSecurity, RetainsUpgradeHandshakeSemantics)
{
    const std::string Request = "GET http://origin.example/events HTTP/1.1\r\n"
                                "Host: ignored.example\r\n"
                                "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                "Connection: keep-alive, Upgrade, X-Hop\r\n"
                                "Upgrade: websocket\r\n"
                                "X-Hop: hop-only\r\n"
                                "\r\n";

    const auto Capture = CaptureAuthenticatedHttpIngress(Request);

    ASSERT_TRUE(Capture.IngressFailure.Succeeded());
    EXPECT_EQ(Capture.Bytes,
              "GET /events HTTP/1.1\r\n"
              "Host: origin.example\r\n"
              "Connection: Upgrade\r\n"
              "Upgrade: websocket\r\n"
              "\r\n");
}

TEST(HttpForwardSecurity, RejectsMissingCredentialsAndMalformedHeaders)
{
    const std::string MissingCredentials = "GET http://origin.example/private HTTP/1.1\r\n"
                                           "Host: origin.example\r\n"
                                           "\r\n";
    const std::string MalformedHeader = "GET http://origin.example/private HTTP/1.1\r\n"
                                        "Host: origin.example\r\n"
                                        "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                        "Bad Header: invalid\r\n"
                                        "\r\n";
    const std::string ConnectionNamesHost = "GET /private HTTP/1.1\r\n"
                                            "Host: origin.example\r\n"
                                            "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                            "Connection: Host\r\n"
                                            "\r\n";
    const std::string ConflictingFraming = "POST /private HTTP/1.1\r\n"
                                           "Host: origin.example\r\n"
                                           "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                           "Transfer-Encoding: chunked\r\n"
                                           "Content-Length: 7\r\n"
                                           "\r\n"
                                           "7\r\npayload\r\n0\r\n\r\n";
    const std::string UnboundedTransferCoding = "POST /private HTTP/1.1\r\n"
                                                "Host: origin.example\r\n"
                                                "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                                "Transfer-Encoding: gzip\r\n"
                                                "\r\n";

    EXPECT_EQ(CaptureAuthenticatedHttpIngress(MissingCredentials).IngressFailure.Code,
              Prism::Fault::Code::AuthFailed);
    EXPECT_EQ(CaptureAuthenticatedHttpIngress(MalformedHeader).IngressFailure.Code,
              Prism::Fault::Code::BadMessage);
    const auto HostHop = CaptureAuthenticatedHttpIngress(ConnectionNamesHost);
    EXPECT_EQ(HostHop.IngressFailure.Code, Prism::Fault::Code::BadMessage);
    EXPECT_TRUE(HostHop.Bytes.empty());
    EXPECT_EQ(CaptureAuthenticatedHttpIngress(ConflictingFraming).IngressFailure.Code,
              Prism::Fault::Code::BadMessage);
    EXPECT_EQ(CaptureAuthenticatedHttpIngress(UnboundedTransferCoding).IngressFailure.Code,
              Prism::Fault::Code::BadMessage);
}

TEST(HttpForwardSecurity, KeepsCoalescedConnectPayloadOnTunnelBranch)
{
    const std::string Payload = "first-tunnel-bytes";
    const std::string Request = "CONNECT origin.example:443 HTTP/1.1\r\n"
                                "Host: origin.example:443\r\n"
                                "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
                                "\r\n" +
                                Payload;

    const auto Capture = CaptureAuthenticatedHttpIngress(Request);

    ASSERT_TRUE(Capture.IngressFailure.Succeeded());
    EXPECT_EQ(Capture.Bytes, Payload);
}
