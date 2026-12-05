/**
 * @file DgramKit.hpp
 * @brief TrustTunnel datagram 测试的认证、精确 I/O 和接入观察辅助。
 */
#pragma once

#include "TlsHelp.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <array>
#include <chrono>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Account/Account.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Protocols/Trusttunnel/Http2/Protocol.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/H2Carrier.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/ClientDrv.hpp>
#include <Prism/Protocols/Trusttunnel/IngressFac.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/Http2Accept.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/Client.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
#include <gtest/gtest.h>

namespace
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief Prism TrustTunnel 命名空间别名。 */
    namespace Trusttunnel = Prism::Trusttunnel;
    /** @brief 引入协程竞争等待运算符。 */
    using Net::experimental::awaitable_operators::operator||;

    /**
     * @brief 在指定上下文中启动协程并运行至结束。
     * @tparam Awaitable 可交给 co_spawn 执行的协程返回类型。
     * @param IoContext 要重启并运行至完成的上下文。
     * @param Operation 交由 co_spawn 启动并移走的协程。
     */
    template <typename Awaitable>
    auto RunCoro(Net::io_context& IoContext, Awaitable Operation)
        -> void
    {
        IoContext.restart();
        std::exception_ptr Failure;
        auto Completion = [&](std::exception_ptr ErrorValue) -> void
        {
            Failure = std::move(ErrorValue);
            IoContext.stop();
        };
        Net::co_spawn(IoContext, std::move(Operation), std::move(Completion));
        IoContext.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /** @brief Boost.Asio TLS 命名空间别名。 */
    namespace Ssl = Net::ssl;
    /** @brief TCP socket 和 acceptor 类型别名。 */
    using Tcp = Net::ip::tcp;
    /** @brief 委托认证并统计 Authenticate 调用次数的测试认证器。 */
    class CountingAuthenticator final : public Prism::AuthPort
    {
    public:
        /**
         * @brief 包装凭证索引视图并初始化认证计数。
         * @param View 被委托使用的共享凭证索引视图。
         */
        explicit CountingAuthenticator(Prism::Account::CredentialIndexView View) : Delegate_(std::move(View))
        {
        }

        /**
         * @brief 查询凭证是否可被被委托认证器识别。
         * @param Credential 要检查的凭证视图。
         * @return 被委托认证器返回的检查结果。
         */
        [[nodiscard]] auto InspectCredential(const Prism::Account::CredentialView& Credential) const noexcept
            -> std::expected<bool, Prism::Fault::Failure> override
        {
            return Delegate_.InspectCredential(Credential);
        }

        /**
         * @brief 统计调用后委托认证请求。
         * @param Request 要交给被委托认证器的请求。
         * @return 被委托认证器返回的认证结果。
         */
        [[nodiscard]] auto Authenticate(const Prism::AuthenticationRequest& Request) const noexcept
            -> Prism::AuthenticationResult override
        {
            ++AuthenticateCalls_;
            return Delegate_.Authenticate(Request);
        }

        /**
         * @brief 取得累计 Authenticate 调用次数。
         * @return 本探针已统计的认证调用次数。
         */
        [[nodiscard]] auto Calls() const noexcept
            -> int
        {
            return AuthenticateCalls_;
        }

    private:
        /** @brief 实际执行凭证检查和认证的委托对象。 */
        Prism::DirectoryAuthenticator Delegate_;
        /** @brief 已观察到的 Authenticate 调用次数。 */
        mutable int AuthenticateCalls_{0};
    };
    /** @brief 持有账户目录、计数认证器及绑定记录。 */
    struct AuthFixture final
    {
        /** @brief 测试账户使用的共享目录。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Directory;
        /** @brief 委托实际认证并统计调用的共享认证器。 */
        std::shared_ptr<CountingAuthenticator> Authenticator;
        /** @brief 账户目录中的只读账户绑定记录。 */
        std::shared_ptr<const Prism::Account::AcctBind> Record;
    };

    /**
     * @brief 创建指定账户和 wire 凭据的认证夹具。
     * @param AccountId 要加入测试目录的账户标识。
     * @param Credential 要转换并匹配的完整 wire 凭据。
     * @return 成功时返回目录、计数认证器和账户记录；空凭据或记录缺失时为空。
     */
    [[nodiscard]] auto MakeAuthFixture(Prism::AccountId AccountId, std::string Credential)
        -> AuthFixture
    {
        if (Credential.empty())
        {
            return {};
        }
        // TrustTunnel 的 wire 凭据是完整的 "username:password"，与配置用户名分开匹配。
        auto Directory = Prism::Testing::ProviderAccount(
            Prism::Testing::ProviderAccountInput{AccountId,
                                                 Prism::Account::Credential::Password(std::move(Credential)),
                                                 {},
                                                 "Provider Fixture",
                                                 {.MaxConnections = 1}});
        auto Record = Directory->Store->FindById(AccountId);
        if (!Record)
        {
            return {};
        }
        return {Directory, std::make_shared<CountingAuthenticator>(Directory->Credentials),
                std::move(Record)};
    }

    /**
     * @brief 从共享载体精确读取指定字节数。
     * @param Transport 要读取的共享载体。
     * @param Data 接收读取数据的输出缓冲。
     * @return 等待精确读取；完整读取成功值为 true，零进度或越界为 false，读取故障返回对应错误。
     */
    [[nodiscard]] auto ReadExact(const Prism::SharedIoCarrier& Transport, std::span<std::byte> Data)
        -> Net::awaitable<std::expected<bool, Prism::Fault::Failure>>
    {
        std::size_t Offset = 0;
        while (Offset < Data.size())
        {
            const auto Part = co_await Transport->ReadSome(Data.subspan(Offset));
            if (Part.Bytes > Data.size() - Offset)
            {
                co_return false;
            }
            Offset += Part.Bytes;
            if (Part.Failure.Failed())
            {
                co_return std::unexpected(Part.Failure);
            }
            if (Part.Bytes == 0)
                co_return false;
        }
        co_return true;
    }

    /**
     * @brief 向共享载体写入全部指定字节。
     * @param Transport 要写入的共享载体。
     * @param Data 要写入的只读字节。
     * @return 等待完整写入；成功值为 true，零进度或越界为 false，写入故障返回对应错误。
     */
    [[nodiscard]] auto WriteAll(const Prism::SharedIoCarrier& Transport, std::span<const std::byte> Data)
        -> Net::awaitable<std::expected<bool, Prism::Fault::Failure>>
    {
        std::size_t Offset = 0;
        while (Offset < Data.size())
        {
            const auto Part = co_await Transport->WriteSome(Data.subspan(Offset));
            if (Part.Bytes > Data.size() - Offset)
            {
                co_return false;
            }
            Offset += Part.Bytes;
            if (Part.Failure.Failed())
            {
                co_return std::unexpected(Part.Failure);
            }
            if (Part.Bytes == 0)
                co_return false;
        }
        co_return true;
    }

    /**
     * @brief 等待认证传输驱动关闭并释放其状态。
     * @param Proof 要检查生命周期的认证传输；为空时直接返回 false。
     * @return 已观察到驱动完成且状态弱引用失效时返回 true，否则返回 false。
     */
    [[nodiscard]] auto WaitForDriverClosed(const std::shared_ptr<Trusttunnel::AuthenticatedTransport>& Proof)
        -> Net::awaitable<bool>
    {
        std::shared_ptr<Trusttunnel::Detail::CarrierLifecycle> Lifecycle;
        if (Proof)
        {
            Lifecycle = Trusttunnel::Detail::Http2Accept::GetLifecycleForTest(*Proof);
        }
        if (!Lifecycle || !Lifecycle->Closed)
        {
            co_return false;
        }
        const auto Driver = co_await Lifecycle->WaitDriver();
        co_return Driver && Lifecycle->DriverCompleted.load(std::memory_order_acquire) &&
            Lifecycle->DriverState.expired();
    }
    /** @brief 记录承载排空、退休状态和失败原因。 */
    struct CarrierRetirementObservation final
    {
        /** @brief 活动排空操作是否成功。 */
        bool DrainSucceeded{false};
        /** @brief 排空后活动是否已退休。 */
        bool Retired{false};
        /** @brief 排空失败时保留的首个故障。 */
        Prism::Fault::Failure Failure{};
    };

    /**
     * @brief 排空认证传输活动并记录退休状态。
     * @param Proof 要排空的认证传输；为空时返回默认观察值。
     * @return 等待活动排空后交付排空、退休和失败结果。
     */
    [[nodiscard]] auto
    DrainAuthenticatedCarrier(const std::shared_ptr<Trusttunnel::AuthenticatedTransport>& Proof)
        -> Net::awaitable<CarrierRetirementObservation>
    {
        if (!Proof)
            co_return CarrierRetirementObservation{};
        const auto Drained = co_await Proof->Activity()->Drain();
        auto Failure = Prism::Fault::Failure{};
        if (!Drained)
            Failure = Drained.error();
        co_return CarrierRetirementObservation{static_cast<bool>(Drained), Proof->Activity()->IsRetired(),
                                               Failure};
    }
    /** @brief 汇总同账户、跨账户与错误凭据的握手及接入观察。 */
    struct WireAdmissionObservation final
    {
        /** @brief 同账户握手结果。 */
        Prism::Fault::Failure SameHandshake{Prism::Fault::Code::IoError};
        /** @brief 同账户接入结果。 */
        Prism::Fault::Failure SameAdmission{Prism::Fault::Code::IoError};
        /** @brief 跨账户握手结果。 */
        Prism::Fault::Failure CrossHandshake{Prism::Fault::Code::IoError};
        /** @brief 跨账户接入结果。 */
        Prism::Fault::Failure CrossAdmission{Prism::Fault::Code::IoError};
        /** @brief 错误基本凭据握手结果。 */
        Prism::Fault::Failure WrongHandshake;
        /** @brief 同账户客户端最终结果。 */
        Prism::Fault::Failure ClientSame{Prism::Fault::Code::IoError};
        /** @brief 跨账户客户端最终结果。 */
        Prism::Fault::Failure ClientCross{Prism::Fault::Code::IoError};
        /** @brief 错误凭据客户端最终结果。 */
        Prism::Fault::Failure ClientWrong;
        /** @brief 同账户握手恢复的目标地址。 */
        std::string SameTarget;
        /** @brief 同账户接入得到的账户标识。 */
        Prism::AccountId SameAccountId{};
        /** @brief 同账户数据面是否被接入工厂接受。 */
        bool SameAccepted{false};
        /** @brief 同账户数据面是否报告流形态。 */
        bool SameStream{false};
        /** @brief 同账户数据面是否报告协议认证完成。 */
        bool SameAuthenticated{false};
        /** @brief 服务端是否完整读取请求载荷。 */
        bool ServerPayloadRead{false};
        /** @brief 服务端读取载荷是否与预期一致。 */
        bool ServerPayloadEqual{false};
        /** @brief 客户端是否完整写入请求载荷。 */
        bool ClientPayloadWritten{false};
        /** @brief 服务端是否完整写入响应载荷。 */
        bool ServerResponseWritten{false};
        /** @brief 服务端数据面首个失败。 */
        Prism::Fault::Failure ServerDataFailure;
        /** @brief 客户端数据面首个失败。 */
        Prism::Fault::Failure ClientDataFailure;
        /** @brief 客户端是否完整读取响应载荷。 */
        bool ClientResponseRead{false};
        /** @brief 客户端响应是否与预期一致。 */
        bool ClientResponseEqual{false};
        /** @brief 客户端是否观察到 HTTP/2 结束流。 */
        bool ClientResponseEndStream{false};
        /** @brief 客户端是否完成写半关闭。 */
        bool ClientHalfClose{false};
        /** @brief 客户端是否完成 TLS close-notify。 */
        bool ClientTlsCloseNotify{false};
        /** @brief 服务端是否完成写半关闭。 */
        bool ServerHalfClose{false};
        /** @brief 同账户驱动是否已完成关闭。 */
        bool DriverClosed{false};
        /** @brief 驱动状态弱引用是否已失效。 */
        bool DriverStateExpired{false};
        /** @brief 同账户活动排空是否成功。 */
        bool SameDrainSucceeded{false};
        /** @brief 同账户活动是否已退休。 */
        bool SameRetired{false};
        /** @brief 跨账户驱动是否已完成关闭。 */
        bool CrossDriverClosed{false};
        /** @brief 跨账户活动排空是否成功。 */
        bool CrossDrainSucceeded{false};
        /** @brief 跨账户活动是否已退休。 */
        bool CrossRetired{false};
        /** @brief 错误凭据场景是否观察到传输载体。 */
        bool WrongTransport{false};
        /** @brief 服务端 accept 失败次数。 */
        int ServerAcceptErrors{0};
        /** @brief 客户端连接失败次数。 */
        int ClientConnectErrors{0};
        /** @brief 同账户连接处理期间的活跃连接数。 */
        std::size_t SameActiveDuring{0};
        /** @brief 同账户连接处理后的活跃连接数。 */
        std::size_t SameActiveAfter{0};
        /** @brief 跨账户连接处理后的活跃连接数。 */
        std::size_t CrossActiveAfter{0};
        /** @brief 五秒 watchdog 是否先于完成信号到期。 */
        bool TimedOut{false};
    };

    /** @brief 客户端发送并由服务端校验的测试载荷。 */
    inline constexpr std::string_view WirePayload{"trusttunnel-wire-proof-payload"};
    /** @brief 服务端回写并由客户端校验的测试响应。 */
    inline constexpr std::string_view WireResponse{"trusttunnel-wire-proof-response"};
} // namespace
