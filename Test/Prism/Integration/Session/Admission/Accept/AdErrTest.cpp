/**
 * @file AdErrTest.cpp
 * @brief adapter 错误映射与 Session 拒绝路径行为契约。
 */

#include "AdaptHelp.hpp"

namespace
{
    /**
     * @brief 检查协议失败经 adapter 映射后的错误码。
     * @param IoContext 创建测试连接的事件循环，须活到等待结束。
     * @param ErrorValue 输入的协议错误。
     * @param Expected 预期的错误码。
     * @return 等待接入尝试和断言结束。
     */
    auto RunErrorMappingCase(Net::io_context& IoContext, const Prism::Error ErrorValue,
        const Fault::Code Expected)
        -> Net::awaitable<void>
    {
        auto [Client, Inbound] = MakePairShared(IoContext);
        auto Accept = MakeStubAccept(std::unexpected(Prism::Contract::FailureFromProtocolError(ErrorValue)));
        const auto Accepted =
            co_await Accept->Accept(Prism::Testing::MakeAdapterAcceptInput(std::move(Inbound)));
        if (Accepted)
        {
            ADD_FAILURE() << "protocol failure unexpectedly produced a data plane";
            co_return;
        }
        EXPECT_EQ(Accepted.error().Code, Expected);
        EXPECT_FALSE(Accepted.error().Native);
        (void)Client;
    }

    /**
     * @brief 查询测试期望的协议错误映射。
     * @param ErrorValue 待映射的协议错误。
     * @return 对应的错误码；未列出的值返回 GenericError。
     */
    [[nodiscard]] auto ExpectedFaultCode(const Prism::Error ErrorValue)
        -> Fault::Code
    {
        switch (ErrorValue)
        {
        case Prism::Error::None:
            return Fault::Code::Success;
        case Prism::Error::NeedMore:
            return Fault::Code::WouldBlock;
        case Prism::Error::UnexpectedEof:
            return Fault::Code::Eof;
        case Prism::Error::BadLength:
        case Prism::Error::BadMagic:
        case Prism::Error::BadMessage:
            return Fault::Code::BadMessage;
        case Prism::Error::BadAuth:
            return Fault::Code::AuthFailed;
        case Prism::Error::Unsupported:
            return Fault::Code::NotSupported;
        case Prism::Error::BadAddress:
            return Fault::Code::UnsupportedAddress;
        case Prism::Error::NotOpen:
        case Prism::Error::BrokenPipe:
        case Prism::Error::IoError:
            return Fault::Code::IoError;
        case Prism::Error::Canceled:
            return Fault::Code::Canceled;
        case Prism::Error::Timeout:
            return Fault::Code::Timeout;
        case Prism::Error::ProtocolError:
            return Fault::Code::ProtocolError;
        case Prism::Error::KdfError:
            return Fault::Code::GenericError;
        default:
            return Fault::Code::GenericError;
        }
    }

    /**
     * @brief 运行缺少 UDP 服务的数据报接入场景。
     * @param IoContext 创建测试连接的事件循环，须活到等待结束。
     * @param[out] Observed 接收会话运行错误码；写入 greeting 失败时不改写。
     * @return 等待写入与会话运行；写入失败时提前结束。
     */
    auto RunDgramReject(Net::io_context& IoContext, Fault::Code& Observed)
        -> Net::awaitable<void>
    {
        auto [Client, Inbound] = MakePairShared(IoContext);
        auto [Data, Peer] = MakePairShared(IoContext);
        (void)Peer;
        Runtime::SessionOptions Options;
        Options.Services->Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::DatagramDataPlane{std::move(Data), {}};
        Options.Services->AcceptProtocol = MakeStubAccept(std::move(Plane));
        Runtime::Session Session(std::move(Options));

        std::error_code ErrorCode;
        const auto Greeting = Socks5Greeting();
        const auto Write = co_await Inbound->WriteSome(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Greeting.data()), Greeting.size()));
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        if (ErrorCode)
        {
            ADD_FAILURE() << ErrorCode.message();
            co_return;
        }
        Observed = (co_await Session.Run(Client)).Code;
    }
} // namespace

TEST(AdapterSeam, ErrorMapping)
{
    const std::pair<Prism::Error, Fault::Code> Cases[] = {
        {Prism::Error::BadAuth, Fault::Code::AuthFailed},
        {Prism::Error::Unsupported, Fault::Code::NotSupported},
        {Prism::Error::IoError, Fault::Code::IoError},
        {Prism::Error::UnexpectedEof, Fault::Code::Eof},
        {static_cast<Prism::Error>(999), Fault::Code::GenericError},
    };
    for (const auto& [ErrorValue, Expected] : Cases)
    {
        Net::io_context IoContext;
        RunCoro(IoContext, RunErrorMappingCase(IoContext, ErrorValue, Expected));
    }
}

TEST(AdapterSeam, ErrorMappingMirrorsFaultToCode)
{
    for (int Value = 0; Value <= static_cast<int>(Prism::Error::CryptoError); ++Value)
    {
        const auto ErrorValue = static_cast<Prism::Error>(Value);
        EXPECT_EQ(ExpectedFaultCode(ErrorValue), Prism::Fault::ToCode(Prism::make_error_code(ErrorValue)))
            << "mismatch at Prism::Error value " << Value;
    }
    const auto Bogus = static_cast<Prism::Error>(999);
    EXPECT_EQ(Fault::Code::GenericError, Prism::Fault::ToCode(Prism::make_error_code(Bogus)));
}

TEST(AdapterSeam, SessionRejectsDgramWithoutUdpService)
{
    Net::io_context IoContext;
    Fault::Code Observed = Fault::Code::Success;
    RunCoro(IoContext, RunDgramReject(IoContext, Observed));
    EXPECT_EQ(Observed, Fault::Code::NotSupported);
}
