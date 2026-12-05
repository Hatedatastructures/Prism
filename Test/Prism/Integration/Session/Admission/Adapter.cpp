/**
 * @file Adapter.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include "AdaptHelp.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <system_error>
#include <vector>

#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Foundation/ByteSpan.hpp>
#include <TestSupport/Fixtures/Transport.hpp>
#include <TestSupport/Fixtures/Ss2022Wire.hpp>
#include <TestSupport/Fixtures/VmessWire.hpp>

namespace
{
    /** @brief 保存入站退休场景的端点、原因和观察结果。 */
    struct AdmissionRetireRun final
    {
        /** @brief 保持客户端端点存活。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 用于准备入站的服务端端点。 */
        std::shared_ptr<MemStream> Server;
        /** @brief 传给退休操作的原因。 */
        Fault::Failure Cause;
        /** @brief 准备失败或退休结束时记录的结果。 */
        Fault::Failure Result;
        /** @brief 是否成功准备入站。 */
        bool Prepared{false};
        /** @brief 服务端活动排空是否成功。 */
        bool Drained{false};
    };

    /**
     * @brief 准备入站并以指定原因退休，随后等待服务端活动排空。
     * @param State 协程持有的场景状态。
     * @return 准备失败或退休及排空尝试结束后完成。
     */
    auto RunAdmissionRetirement(std::shared_ptr<AdmissionRetireRun> State)
        -> Net::awaitable<void>
    {
        auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(State->Server);
        if (!Prepared)
        {
            State->Result = Prepared.error();
            co_return;
        }
        State->Prepared = true;
        auto Admission = std::move(*Prepared);
        State->Result = co_await Admission.Retire(State->Cause);
        const auto Drain = co_await State->Server->Activity()->Drain();
        State->Drained = static_cast<bool>(Drain);
    }

    auto RunFillContext(Net::io_context &IoContext)
        -> Net::awaitable<void>
    {
        auto [Client, Inbound] = MakePairShared(IoContext);
        const auto *Expected = Client.get();
        auto Accept = MakeStubAccept(SuccessResult(Client));
        Prism::Contract::ProtocolDataPlane Context;
        SharedIoCarrier Transport = Inbound;
        auto Accepted = co_await Accept->Accept(
            Prism::Testing::MakeAdapterAcceptInput(Transport));
        auto Code = Fault::Code::Success;
        if (!Accepted)
        {
            Code = Accepted.error().Code;
        }
        if (Accepted)
        {
            Context = std::move(*Accepted);
            Transport = Context.Transport();
        }
        EXPECT_EQ(Code, Fault::Code::Success);
        EXPECT_EQ(Context.Target.Host, *Prism::Network::ParseHost("example.com"));
        EXPECT_EQ(Context.Target.Port, 443);
        EXPECT_EQ(Context.Identity, "alice");
        EXPECT_TRUE(Context.ProtocolAuthenticated);
        EXPECT_TRUE(Context.IsDatagram());
        EXPECT_EQ(Transport.get(), Expected);
    }

    /** @brief 驱动 HTTP CONNECT 接入所需的传输和输出位置。 */
    struct HttpConnectRequest final
    {
        /** @brief 写入请求并读取响应的客户端传输。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 交给接入工厂的服务端传输。 */
        SharedIoCarrier Inbound;
        /** @brief 待调用的接入工厂。 */
        std::shared_ptr<Prism::Contract::StrmFact> Accept;
        /** @brief 接入成功时写入的数据面，须保持有效直至协程完成。 */
        Prism::Contract::ProtocolDataPlane *Context;
        /** @brief 响应输出位置，须保持有效直至协程完成。 */
        std::string *Response;
        /** @brief 隧道前缀输出位置，须保持有效直至协程完成。 */
        std::string *Prefix;
    };

    /**
     * @brief 驱动 CONNECT 接入、拨号回执和隧道前缀读取。
     * @param Request 按值接收的传输及输出位置；借用项须保持有效直至协程完成。
     * @return 场景步骤结束或记录失败后完成。
     */
    auto RunHttpConnect(HttpConnectRequest Request)
        -> Net::awaitable<void>
    {
        const std::string Wire = "CONNECT example.com:443 HTTP/1.1\r\n"
                                  "Host: example.com:443\r\n"
                                  "\r\n"
                                  "tunnel-prefix";
        std::error_code Error;
        const auto Write = co_await Request.Client->WriteExact(Prism::AsBytes(Wire));
        Error = Prism::Fault::ToNative(Write.Failure);
        if (Error)
        {
            ADD_FAILURE() << Error.message();
            co_return;
        }
        auto Accepted = co_await Request.Accept->Accept(
            Prism::Testing::MakeAdapterAcceptInput(Request.Inbound));
        auto Code = Fault::Code::Success;
        if (!Accepted)
        {
            Code = Accepted.error().Code;
        }
        if (Accepted)
        {
            *Request.Context = std::move(*Accepted);
            Request.Inbound = Request.Context->Transport();
        }
        if (Code != Fault::Code::Success || !Request.Context->PostDial)
        {
            ADD_FAILURE() << "HTTP CONNECT accept did not produce a post-dial callback";
            co_return;
        }
        const auto PostDialFailure = co_await Request.Context->PostDial(Request.Inbound, Fault::Failure{});
        EXPECT_TRUE(PostDialFailure.Succeeded());
        std::array<std::byte, 128> ResponseBuffer{};
        const auto ResponseRead = co_await Request.Client->ReadSome(ResponseBuffer);
        Error = Prism::Fault::ToNative(ResponseRead.Failure);
        const auto ResponseSize = ResponseRead.Bytes;
        if (Error)
        {
            ADD_FAILURE() << Error.message();
            co_return;
        }
        Request.Response->assign(
            reinterpret_cast<const char *>(ResponseBuffer.data()), ResponseSize);
        std::array<std::byte, 64> PrefixBuffer{};
        const auto PrefixRead = co_await Request.Inbound->ReadSome(PrefixBuffer);
        Error = Prism::Fault::ToNative(PrefixRead.Failure);
        const auto PrefixSize = PrefixRead.Bytes;
        if (Error)
        {
            ADD_FAILURE() << Error.message();
            co_return;
        }
        Request.Prefix->assign(reinterpret_cast<const char *>(PrefixBuffer.data()), PrefixSize);
    }

    /** @brief 驱动 HTTP 绝对形式请求所需的传输和输出位置。 */
    struct HttpForwardRequest final
    {
        /** @brief 写入请求的客户端传输。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 交给接入工厂的服务端传输。 */
        SharedIoCarrier Inbound;
        /** @brief 待调用的接入工厂。 */
        std::shared_ptr<Prism::Contract::StrmFact> Accept;
        /** @brief 接入成功时写入的数据面，须保持有效直至协程完成。 */
        Prism::Contract::ProtocolDataPlane *Context;
        /** @brief 转发请求输出位置，须保持有效直至协程完成。 */
        std::string *Forwarded;
    };

    /**
     * @brief 驱动 HTTP 绝对形式请求接入并读取转发字节。
     * @param Request 按值接收的传输及输出位置；借用项须保持有效直至协程完成。
     * @return 场景步骤结束或记录失败后完成。
     */
    auto RunHttpForward(HttpForwardRequest Request)
        -> Net::awaitable<void>
    {
        const std::string Wire = "POST http://example.com/upload HTTP/1.1\r\n"
                                  "Host: example.com\r\n"
                                  "Content-Length: 7\r\n"
                                  "\r\n"
                                  "payload";
        std::error_code Error;
        const auto Write = co_await Request.Client->WriteExact(Prism::AsBytes(Wire));
        Error = Prism::Fault::ToNative(Write.Failure);
        if (Error)
        {
            ADD_FAILURE() << Error.message();
            co_return;
        }
        auto Accepted = co_await Request.Accept->Accept(
            Prism::Testing::MakeAdapterAcceptInput(Request.Inbound));
        auto Code = Fault::Code::Success;
        if (!Accepted)
        {
            Code = Accepted.error().Code;
        }
        if (Accepted)
        {
            *Request.Context = std::move(*Accepted);
            Request.Inbound = Request.Context->Transport();
        }
        if (Code != Fault::Code::Success || !Request.Context->PostDial)
        {
            ADD_FAILURE() << "HTTP absolute-form accept did not complete";
            co_return;
        }
        const auto PostDialFailure = co_await Request.Context->PostDial(Request.Inbound, Fault::Failure{});
        EXPECT_TRUE(PostDialFailure.Succeeded());
        EXPECT_EQ(Request.Context->Target.Host, *Prism::Network::ParseHost("example.com"));
        EXPECT_EQ(Request.Context->Target.Port, 80);
        std::array<std::byte, 256> Buffer{};
        const auto Read = co_await Request.Inbound->ReadSome(Buffer);
        Error = Prism::Fault::ToNative(Read.Failure);
        const auto ForwardedSize = Read.Bytes;
        if (Error)
        {
            ADD_FAILURE() << Error.message();
            co_return;
        }
        Request.Forwarded->assign(reinterpret_cast<const char *>(Buffer.data()), ForwardedSize);
    }

    /** @brief 驱动 HTTP 认证失败场景所需的传输和输出位置。 */
    struct HttpAuthRequest final
    {
        /** @brief 写入请求并读取响应的客户端传输。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 交给接入工厂的服务端传输。 */
        SharedIoCarrier Inbound;
        /** @brief 待调用的接入工厂。 */
        std::shared_ptr<Prism::Contract::StrmFact> Accept;
        /** @brief 接入成功时写入的数据面，须保持有效直至协程完成。 */
        Prism::Contract::ProtocolDataPlane *Context;
        /** @brief 响应输出位置，须保持有效直至协程完成。 */
        std::string *Response;
        /** @brief 接入状态输出位置，须保持有效直至协程完成。 */
        Fault::Code *Code;
    };

    /**
     * @brief 读取响应直到传输报告失败。
     * @param Client 客户端共享指针的引用，须保持有效直至协程完成。
     * @return 返回失败前及同次读取累计的字节，不另行交付读取错误。
     */
    auto ReadHttpResponse(const std::shared_ptr<MemStream> &Client)
        -> Net::awaitable<std::string>
    {
        std::array<std::byte, 256> Buffer{};
        std::string Response;
        for (;;)
        {
            const auto Read = co_await Client->ReadSome(Buffer);
            if (Read.Bytes != 0U)
            {
                Response.append(reinterpret_cast<const char *>(Buffer.data()), Read.Bytes);
            }
            if (Read.Failure.Failed())
            {
                co_return Response;
            }
        }
    }

    /**
     * @brief 发送认证失败请求并读取拒绝响应。
     * @param Request 按值接收的传输及输出位置；借用项须保持有效直至协程完成。
     * @return 场景步骤结束或记录失败后完成。
     */
    auto RunHttpAuth(HttpAuthRequest Request)
        -> Net::awaitable<void>
    {
        const std::string Wire = "CONNECT example.com:443 HTTP/1.1\r\n"
                                  "Host: example.com:443\r\n"
                                  "Proxy-Authorization: Basic dXNlcjpiYWQ=\r\n"
                                  "\r\n";
        std::error_code Error;
        const auto Write = co_await Request.Client->WriteExact(Prism::AsBytes(Wire));
        Error = Prism::Fault::ToNative(Write.Failure);
        if (Error)
        {
            ADD_FAILURE() << Error.message();
            co_return;
        }
        auto Accepted = co_await Request.Accept->Accept(
            Prism::Testing::MakeAdapterAcceptInput(Request.Inbound));
        auto Code = Fault::Code::Success;
        if (!Accepted)
        {
            Code = Accepted.error().Code;
        }
        *Request.Code = Code;
        if (Accepted)
        {
            *Request.Context = std::move(*Accepted);
            Request.Inbound = Request.Context->Transport();
        }
        *Request.Response = co_await ReadHttpResponse(Request.Client);
        if (Request.Response->empty())
        {
            ADD_FAILURE() << "HTTP proxy rejection response was empty";
        }
    }

    /**
     * @brief 驱动协议凭据接入所需的工厂、输入和结果位置。
     * @tparam Handler 提供 Accept 的协议工厂类型。
     */
    template <typename Handler>
    struct CredentialAdmissionRequest final
    {
        /** @brief 借用的工厂，须保持有效直至协程完成。 */
        Handler *HandlerValue;
        /** @brief 写入请求的客户端传输。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 移交给工厂的入站输入。 */
        Prism::Contract::StreamAcceptInput Input;
        /** @brief 拥有的请求字节。 */
        std::vector<std::byte> Wire;
        /** @brief 接入结果位置，须保持有效直至协程完成。 */
        Prism::Contract::AcceptOutcome *Result;
    };

    /**
     * @brief 将协议 builder 的 uint8_t wire 复制为请求拥有的 byte 缓冲。
     * @param Wire builder 产生的只读 wire。
     * @return 独立拥有的 byte wire。
     */
    auto CopyWireBytes(std::span<const std::uint8_t> Wire)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result;
        Result.reserve(Wire.size());
        for (const auto Byte : Wire)
        {
            Result.push_back(static_cast<std::byte>(Byte));
        }
        return Result;
    }

    /**
     * @brief 写入凭据请求并调用协议接入工厂。
     * @tparam Handler 提供 Accept 的协议工厂类型。
     * @param Request 按值接收的输入及输出位置；借用项须保持有效直至协程完成。
     * @return 写入失败或接入结束后完成；写入失败时不更新结果位置。
     */
    template <typename Handler>
    auto RunCredentialAdmission(CredentialAdmissionRequest<Handler> Request)
        -> Net::awaitable<void>
    {
        std::error_code Error;
        const auto Write = co_await Request.Client->WriteSome(std::span<const std::byte>(Request.Wire));
        Error = Prism::Fault::ToNative(Write.Failure);
        if (Error)
        {
            ADD_FAILURE() << Error.message();
            co_return;
        }
        *Request.Result = co_await Request.HandlerValue->Accept(std::move(Request.Input));
    }

    /** @brief 接入结果向测试数据面转移所需的工厂和输出位置。 */
    struct ContextTransferRequest final
    {
        /** @brief 待调用的接入工厂。 */
        std::shared_ptr<Prism::Contract::StrmFact> Accept;
        /** @brief 传输输出位置，须保持有效直至协程完成。 */
        SharedIoCarrier *Transport;
        /** @brief 数据面输出位置，须保持有效直至协程完成。 */
        Prism::Contract::ProtocolDataPlane *Context;
    };

    /**
     * @brief 接受连接并在成功时转移数据面和传输。
     * @param Request 按值接收的工厂及输出位置；借用项须保持有效直至协程完成。
     * @return 接入尝试结束并记录断言后完成。
     */
    auto RunContextTransfer(ContextTransferRequest Request)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await Request.Accept->Accept(
            Prism::Testing::MakeAdapterAcceptInput(*Request.Transport));
        auto Code = Fault::Code::Success;
        if (!Accepted)
        {
            Code = Accepted.error().Code;
        }
        if (Accepted)
        {
            *Request.Context = std::move(*Accepted);
            *Request.Transport = Request.Context->Transport();
        }
        EXPECT_EQ(Code, Fault::Code::Success);
    }

    auto RunSessionRejectsSuccessWithoutTransport(Net::io_context &IoContext)
        -> Net::awaitable<void>
    {
        auto [Client, Inbound] = MakePairShared(IoContext);
        Prism::Contract::ProtocolDataPlane Plane;
        auto Accept = MakeStubAccept(std::move(Plane));
        Runtime::SessionOptions Options;
        Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Options.Services->AcceptProtocol = Accept;
        Runtime::Session Session(std::move(Options));
        const auto Code = (co_await Session.Run(Inbound)).Code;
        EXPECT_EQ(Code, Fault::Code::IoError);
        (void)Client;
    }

    auto BuildVmessWire(const std::array<std::uint8_t, 16> &Uuid)
        -> std::vector<std::uint8_t>
    {
        Prism::Vmess::RequestHeader Header;
        Header.Cmd = Prism::Vmess::CmdTcp;
        Header.Target = Prism::Vmess::Address{
            Prism::Vmess::AddressType::Domain, "account.example", 443};
        std::array<std::uint8_t, 16> Nonce{};
        std::array<std::uint8_t, 16> Key{};
        Nonce.fill(0x31);
        Key.fill(0x42);
        auto Wire = Prism::Testing::VmessWire::Build(Uuid, Header, {Nonce, Key, 0, 0});
        EXPECT_FALSE(Wire.empty());
        std::error_code ErrorCode;
        Prism::Vmess::Parser Parser(Uuid);
        Parser.Put(Net::const_buffer(Wire.data(), Wire.size()), ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_TRUE(Parser.IsDone());
        return Wire;
    }

    auto BuildSs2022Wire(const std::array<std::uint8_t, 16> &Psk)
        -> std::vector<std::byte>
    {
        const auto Wire = Prism::Testing::Ss2022Wire::Make(Psk);
        std::error_code ErrorCode;
        Prism::Shadowsocks2022::Parser Parser(Psk);
        Parser.Put(Net::const_buffer(Wire.data(), Wire.size()), ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_TRUE(Parser.IsDone());
        return Wire;
    }
}

TEST(AdapterSeam, FillContext)
{
    Net::io_context IoContext;
    RunCoro(IoContext, RunFillContext(IoContext));
}

TEST(AdapterSeam, HttpConnectReplyWaitsForDialAndKeepsTunnelPrefix)
{
    Net::io_context Io;
    auto [Client, Server] = MakePairShared(Io);
    auto HttpOwner = Prism::Testing::MakeAdapterHttpBinding(
        Prism::Testing::ProviderAccountInput{
            Prism::AccountId{1}, Prism::Account::Credential::Password("unused"),
            "user", "user", {}},
        false, Io.get_executor());
    auto Binding = Prism::Composition::Recognition::CandFact::MakeHttp(
        Prism::Composition::Recognition::CandidateOptions{1, "http", 0, 0, false},
        std::move(HttpOwner));
    Prism::Contract::ProtocolDataPlane Context;
    std::string Response;
    std::string Prefix;
    RunCoro(Io, RunHttpConnect(HttpConnectRequest{
        Client, Server, Binding.Accept, &Context, &Response, &Prefix}));
    EXPECT_EQ(Response, "HTTP/1.1 200 Connection Established\r\n\r\n");
    EXPECT_EQ(Prefix, "tunnel-prefix");
}

TEST(AdapterSeam, HttpAbsoluteFormForwardsOriginFormWithoutProxyResponse)
{
    Net::io_context Io;
    auto [Client, Server] = MakePairShared(Io);
    auto HttpOwner = Prism::Testing::MakeAdapterHttpBinding(
        Prism::Testing::ProviderAccountInput{
            Prism::AccountId{1}, Prism::Account::Credential::Password("unused"),
            "user", "user", {}},
        false, Io.get_executor());
    auto Binding = Prism::Composition::Recognition::CandFact::MakeHttp(
        Prism::Composition::Recognition::CandidateOptions{1, "http", 0, 0, false},
        std::move(HttpOwner));
    Prism::Contract::ProtocolDataPlane Context;
    std::string Forwarded;
    RunCoro(Io, RunHttpForward(HttpForwardRequest{
        Client, Server, Binding.Accept, &Context, &Forwarded}));
    EXPECT_EQ(Forwarded,
              "POST /upload HTTP/1.1\r\n"
              "Host: example.com\r\n"
              "Content-Length: 7\r\n"
              "\r\n"
              "payload");
}

TEST(AdapterSeam, HttpRejectsBadProxyCredentialsWith407)
{
    Net::io_context Io;
    auto [Client, Server] = MakePairShared(Io);
    auto HttpOwner = Prism::Testing::MakeAdapterHttpBinding(
        Prism::Testing::ProviderAccountInput{
            Prism::AccountId{1U}, Prism::Account::Credential::Password("pass"),
            "user", "user", {}},
        true, Io.get_executor());
    auto Binding = Prism::Composition::Recognition::CandFact::MakeHttp(
        Prism::Composition::Recognition::CandidateOptions{17, "http-auth", 0, 0, false},
        std::move(HttpOwner));
    Prism::Contract::ProtocolDataPlane Context;
    std::string Response;
    Fault::Code Code = Fault::Code::Success;
    RunCoro(Io, RunHttpAuth(HttpAuthRequest{
        Client, Server, Binding.Accept, &Context, &Response, &Code}));
    EXPECT_EQ(Code, Fault::Code::AuthFailed);
    EXPECT_TRUE(Response.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));
}

TEST(AdapterSeam, VlessStaticCredentialMapsSyntheticAccountLease)
{
    Net::io_context Io;
    auto [Client, Server] = MakePairShared(Io);
    const auto OriginalTransport = Server;
    const std::array<std::uint8_t, Prism::Vless::UuidLen> Uuid{
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    Prism::Account::UuidBytes CredentialBytes{};
    for (std::size_t Index = 0; Index < CredentialBytes.size(); ++Index)
    {
        CredentialBytes[Index] = static_cast<std::byte>(Uuid[Index]);
    }
    auto Directory = Prism::Testing::ProviderAccount(
        Prism::Account::Credential::Uuid(CredentialBytes), Prism::AccountId{1U}, {});
    Prism::Vless::ServerConfig Config;
    Config.AuthenticatorOwner = Directory->Authenticator;
    auto Handler = Prism::Testing::MakeAdapterVlessIngress(
        Config, Directory, Io.get_executor());
    Prism::Contract::AcceptOutcome Result{std::unexpected(Prism::Contract::FailureFromProtocolError(Error::NotOpen))};
    Prism::Vless::RequestHeader Request;
    Request.Uuid = Uuid;
    Request.Cmd = Prism::Vless::Command::Tcp;
    Request.Target = Prism::Vless::Address{
        Prism::Vless::AddressType::Domain, "example.com", 443};
    const auto Wire = Prism::Vless::BuildRequest(Request);
    RunCoro(Io, RunCredentialAdmission(
        CredentialAdmissionRequest<Prism::Vless::Ingress>{
            Handler.get(), Client,
            Prism::Testing::MakeAdapterAcceptInput(Server, Handler->GenerationUseState()),
            CopyWireBytes(std::span<const std::uint8_t>(Wire)), &Result}));

        ASSERT_TRUE(Result);
        EXPECT_TRUE(Result->ProtocolAuthenticated);
        ASSERT_TRUE(Result->AccountLease);
        EXPECT_EQ(Result->AccountId, Prism::AccountId{1});
        const auto AccountBinding = Result->AccountLease.Binding();
        ASSERT_NE(AccountBinding, nullptr);
        EXPECT_EQ(AccountBinding->AccountId(), Result->AccountId);
        EXPECT_EQ(AccountBinding->Runtime()->ActiveConnections(), 1U);
        ASSERT_TRUE(Result->HasTransport());
        const auto TypedTransport = Result->Transport();
        ASSERT_TRUE(TypedTransport);
        EXPECT_EQ(TypedTransport->NextLayer(), OriginalTransport.get());
        (void)TypedTransport->Close();
        Result->AccountLease.Release();
        EXPECT_FALSE(Result->AccountLease);
        EXPECT_EQ(AccountBinding->Runtime()->ActiveConnections(), 0U);
}

TEST(AdapterSeam, TrojanStaticCredentialMapsSyntheticAccountLease)
{
    Net::io_context Io;
    auto [Client, Server] = MakePairShared(Io);
    const auto OriginalTransport = Server;
    const auto Credential = Prism::Trojan::Credential("static-secret");
    auto Directory = Prism::Testing::ProviderAccount(
        Prism::Account::Credential::Token(Credential), Prism::AccountId{1U}, {});
    Prism::Trojan::ServerConfig Config;
    Config.Password = "different-config-password";
    Config.AuthenticatorOwner = Directory->Authenticator;
    auto Handler = Prism::Testing::MakeAdapterTrojanIngress(
        Config, Directory, Io.get_executor());
    Prism::Contract::AcceptOutcome Result{std::unexpected(Prism::Contract::FailureFromProtocolError(Error::NotOpen))};
    const auto Wire = Prism::Trojan::BuildRequest(
        Credential,
        Prism::Trojan::Command::Connect,
        Prism::Trojan::Address{
            Prism::Trojan::AddressType::Domain, "example.com", 443});
    RunCoro(Io, RunCredentialAdmission(
        CredentialAdmissionRequest<Prism::Trojan::IngressFac>{
            Handler.get(), Client,
            Prism::Testing::MakeAdapterAcceptInput(Server, Handler->GenerationUseState()),
            CopyWireBytes(std::span<const std::uint8_t>(Wire)), &Result}));

        ASSERT_TRUE(Result);
        EXPECT_TRUE(Result->ProtocolAuthenticated);
        ASSERT_TRUE(Result->AccountLease);
        EXPECT_EQ(Result->AccountId, Prism::AccountId{1});
        const auto AccountBinding = Result->AccountLease.Binding();
        ASSERT_NE(AccountBinding, nullptr);
        EXPECT_EQ(AccountBinding->AccountId(), Result->AccountId);
        EXPECT_EQ(AccountBinding->Runtime()->ActiveConnections(), 1U);
        ASSERT_TRUE(Result->HasTransport());
        const auto TypedTransport = Result->Transport();
        ASSERT_TRUE(TypedTransport);
        EXPECT_EQ(TypedTransport->NextLayer(), OriginalTransport.get());
        (void)TypedTransport->Close();
        Result->AccountLease.Release();
        EXPECT_FALSE(Result->AccountLease);
        EXPECT_EQ(AccountBinding->Runtime()->ActiveConnections(), 0U);
}

TEST(AdapterSeam, VmessDirectoryCredentialMapsAccountLease)
    {
        Net::io_context Io;
        auto [Client, Server] = MakePairShared(Io);
        const std::array<std::uint8_t, 16> Uuid{
            0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
            0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F};
        std::array<std::byte, 16> CredentialBytes{};
        for (std::size_t Index = 0; Index < CredentialBytes.size(); ++Index)
        {
            CredentialBytes[Index] = static_cast<std::byte>(Uuid[Index]);
        }
        auto Directory = Prism::Testing::ProviderAccount(
            Prism::Account::Credential::Uuid(CredentialBytes), Prism::AccountId{7101},
            {.MaxConnections = 1});
        const auto Record = Directory->Store->FindById(Prism::AccountId{7101});
        ASSERT_TRUE(Record);
        auto ProbeAuthenticator = Directory->Authenticator;
        auto ProbeResult = ProbeAuthenticator->Authenticate(Prism::AuthenticationRequest{
            .AccountId = {},
            .Identity = {},
            .Credential = Prism::Account::CredentialView{
                Prism::Account::CredentialKind::Uuid,
                std::as_bytes(std::span<const std::uint8_t>(Uuid))},
            .Rate = {}});
        ASSERT_TRUE(ProbeResult);
        ProbeResult->Release();
        Prism::Vmess::ServerConfig Config;
        auto Handler = Prism::Testing::MakeAdapterVmessIngress(
            Config, Directory, Io.get_executor());
        Prism::Contract::AcceptOutcome Result{std::unexpected(Prism::Contract::FailureFromProtocolError(Error::NotOpen))};
        const auto Wire = BuildVmessWire(Uuid);
        ASSERT_FALSE(Wire.empty());
        RunCoro(Io, RunCredentialAdmission(
            CredentialAdmissionRequest<Prism::Vmess::IngressFac>{
                Handler.get(), Client,
                Prism::Testing::MakeAdapterAcceptInput(Server, Handler->GenerationUseState()),
                CopyWireBytes(std::span<const std::uint8_t>(Wire)), &Result}));

        ASSERT_TRUE(Result);
        EXPECT_EQ(Result->AccountId, Prism::AccountId{7101});
        ASSERT_TRUE(Result->AccountLease);
        EXPECT_TRUE(static_cast<bool>(Result->AccountLease));
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 1U);
        Result->AccountLease.Release();
        EXPECT_FALSE(static_cast<bool>(Result->AccountLease));
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
        const auto Transport = Result->Transport();
        ASSERT_TRUE(Transport);
        Io.restart();
        RunCoro(Io, [Transport, &Result]() -> Net::awaitable<void>
        {
            const auto Receipt = co_await Prism::Testing::CloseFixture(Transport);
            Prism::Testing::ExpectFixtureCloseReceipt(Receipt);
            EXPECT_FALSE(Transport->IsOpen());
            EXPECT_FALSE(Result->Transport()->IsOpen());
        }());
    }

TEST(AdapterSeam, Ss2022DirectoryCredentialMapsAccountLease)
    {
        Net::io_context Io;
        auto [Client, Server] = MakePairShared(Io);
        const std::array<std::uint8_t, 16> Psk{
            0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
            0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70};
        const std::string PskBytes(reinterpret_cast<const char *>(Psk.data()), Psk.size());
        auto Directory = Prism::Testing::ProviderAccount(
            Prism::Account::Credential::Psk(PskBytes), Prism::AccountId{7102},
            {.MaxConnections = 1});
        const auto Record = Directory->Store->FindById(Prism::AccountId{7102});
        ASSERT_TRUE(Record);
        auto ProbeAuthenticator = Directory->Authenticator;
        auto ProbeResult = ProbeAuthenticator->Authenticate(Prism::AuthenticationRequest{
            .AccountId = {},
            .Identity = {},
            .Credential = Prism::Account::CredentialView::Psk(PskBytes),
            .Rate = {}});
        ASSERT_TRUE(ProbeResult);
        ProbeResult->Release();
        Prism::Shadowsocks2022::ServerConfig Config;
        auto Handler = Prism::Testing::MakeSs2022Binding(Config, Directory);
        Prism::Contract::AcceptOutcome Result{std::unexpected(Prism::Contract::FailureFromProtocolError(Error::NotOpen))};
        auto Wire = BuildSs2022Wire(Psk);
        ASSERT_FALSE(Wire.empty());
        RunCoro(Io, RunCredentialAdmission(
            CredentialAdmissionRequest<Prism::Shadowsocks2022::Binding>{
                Handler.get(), Client,
                Prism::Testing::MakeAdapterAcceptInput(Server), std::move(Wire), &Result}));

        ASSERT_TRUE(Result);
        EXPECT_EQ(Result->AccountId, Prism::AccountId{7102});
        ASSERT_TRUE(Result->AccountLease);
        EXPECT_TRUE(static_cast<bool>(Result->AccountLease));
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 1U);
        Result->AccountLease.Release();
        EXPECT_FALSE(static_cast<bool>(Result->AccountLease));
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
        const auto Transport = Result->Transport();
        ASSERT_TRUE(Transport);
        Io.restart();
        RunCoro(Io, [Transport, &Result]() -> Net::awaitable<void>
        {
            const auto Receipt = co_await Prism::Testing::CloseFixture(Transport);
            Prism::Testing::ExpectFixtureCloseReceipt(Receipt);
            EXPECT_FALSE(Transport->IsOpen());
            EXPECT_FALSE(Result->Transport()->IsOpen());
        }());
    }

TEST(AdapterSeam, TransfersTypedStreamAccountLeaseToContext)
    {
        Net::io_context Io;
        auto Directory = Prism::Testing::ProviderAccount(
            Prism::Account::Credential::Password("credential"), Prism::AccountId{7004},
            {.MaxConnections = 1});
        const auto Record = Directory->Store->FindById(Prism::AccountId{7004});
        ASSERT_TRUE(Record);
        auto Authenticator = Directory->Authenticator;
        auto AuthResult = Authenticator->Authenticate(Prism::AuthenticationRequest{
            .AccountId = {},
            .Identity = {},
            .Credential = Prism::Account::CredentialView::Password("credential"),
            .Rate = {}});
        ASSERT_TRUE(AuthResult);
        ASSERT_TRUE(*AuthResult);
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 1U);

        Prism::Contract::ProtocolDataPlane Result;
        Result.ProtocolAuthenticated = true;
        Result.AccountId = AuthResult->AccountId();
        Result.AccountLease = std::move(*AuthResult);
        auto [Client, Inbound] = MakePairShared(Io);
        Result.Root = Prism::Contract::StreamDataPlane{Client};
        ASSERT_TRUE(Result.HasTransport());
        auto Accept = MakeStubAccept(std::move(Result));

        Prism::Contract::ProtocolDataPlane Context;
        SharedIoCarrier Transport = Inbound;
        RunCoro(Io, RunContextTransfer(ContextTransferRequest{
            Accept, &Transport, &Context}));

        EXPECT_TRUE(Context.ProtocolAuthenticated);
        EXPECT_EQ(Context.AccountId, Prism::AccountId{7004});
        EXPECT_TRUE(Context.AccountLease);
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 1U);
        Context.AccountLease.Release();
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
    }

TEST(AdapterSeam, SessionRejectsSuccessWithoutTransport)
{
    Net::io_context IoContext;
    RunCoro(IoContext, RunSessionRejectsSuccessWithoutTransport(IoContext));
}

TEST(AdapterSeam, AdmissionRetirementPreservesNativeFailureAfterDrain)
{
    Net::io_context Io;
    auto [Client, Server] = MakePairShared(Io);
    auto State = std::make_shared<AdmissionRetireRun>();
    State->Client = std::move(Client);
    State->Server = std::move(Server);
    State->Cause = Fault::Failure{
        Fault::Code::AuthFailed, std::make_error_code(std::errc::permission_denied)};

    RunCoro(Io, RunAdmissionRetirement(State));

    ASSERT_TRUE(State->Prepared);
    EXPECT_EQ(State->Result.Code, Fault::Code::AuthFailed);
    EXPECT_EQ(State->Result.Native, std::make_error_code(std::errc::permission_denied));
    EXPECT_TRUE(State->Drained);
}
