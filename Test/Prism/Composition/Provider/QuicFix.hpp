/** @file QuicFix.hpp @brief 实际 Native 工厂测试的拥有材料与单用途网络测试服务。 */
#pragma once
#include <Prism/Net/Datagram/AssocFact.hpp>
#include <Prism/Net/DomainName.hpp>
#include <Prism/Net/Host.hpp>

#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <string>
#include <system_error>
#include <TestSupport/Prism/QuicFact.hpp>
#include <utility>
#include <variant>

#include "CatFix.hpp"

namespace ProviderTesting
{
    /** @brief 始终拒绝出站连接的测试服务。 */
    class StreamPort final : public Prism::Contract::StreamEgress
    {
    public:
        /**
         * @brief 拒绝测试中的出站连接。
         * @param 1 忽略的目标地址。
         * @return 等待完成并返回 NotSupported。
         */
        auto Connect(Prism::Network::Target)
            -> boost::asio::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>> override
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
    };

    /** @brief 请求关闭两端并记录首个关闭错误的测试中继。 */
    class RelayPort final : public Prism::Contract::StreamRelay
    {
    public:
        /**
         * @brief 依次请求关闭存在的入站和出站载体。
         * @param Request 按值接收的中继输入。
         * @return 等待关闭请求结束；全部成功返回空结果，否则返回首个错误。
         * @details 不等待载体排空。
         */
        auto Run(Prism::Contract::StreamRelayRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            std::expected<void, Prism::Fault::Failure> Result;
            if (Request.Inbound)
                Result = Request.Inbound->Close();
            if (Request.Outbound)
            {
                auto Closed = Request.Outbound->Close();
                if (!Closed && Result)
                    Result = Closed;
            }
            co_return Result;
        }
    };
    /** @brief 提供 QUIC 测试中使用的数据报关联工厂。 */
    class AssociationPort final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        /** @brief 构造用于创建关联的测试工厂。 */
        AssociationPort() : Factory_(nullptr)
        {
        }

        /**
         * @brief 在指定执行域创建测试数据报关联。
         * @param Executor 关联使用的执行器。
         * @param Limits 关联的资源限制。
         * @return 成功返回独占关联；执行器、限制或创建失败时返回错误。
         */
        auto Open(boost::asio::any_io_executor Executor, Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>,
                             Prism::Fault::Failure> override
        {
            return Factory_.Open(std::move(Executor), Limits);
        }

        /**
         * @brief 解析测试目标并选择第一个 UDP 端点。
         * @param Target 按值接收的目标地址与端口。
         * @return 等待解析结束；成功返回端点，无效目标或解析失败返回错误。
         */
        auto Resolve(Prism::Network::Target Target)
            -> boost::asio::awaitable<
            std::expected<boost::asio::ip::udp::endpoint, Prism::Fault::Failure>> override
        {
            if (Target.Port == 0 || Target.Host.Empty())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            if (const auto Literal = Prism::Network::IpAddress(Target.Host))
                co_return boost::asio::ip::udp::endpoint(*Literal, Target.Port);
            const auto* Domain = std::get_if<Prism::Network::DomainName>(&Target.Host.Get());
            if (!Domain)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::UnsupportedAddress});
            boost::asio::ip::udp::resolver Resolver(co_await boost::asio::this_coro::executor);
            boost::system::error_code Error;
            const auto Results = co_await Resolver.async_resolve(
                std::string(Domain->View()), std::to_string(Target.Port),
                boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            if (Error)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            if (Results.empty())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
            co_return Results.begin()->endpoint();
        }

    private:
        /** @brief 用于创建关联的工厂，不持有 DNS 解析器。 */
        Prism::Network::AssocFact Factory_;
    };

    /** @brief 持有 QUIC provider 装配测试的运行时和材料。 */
    class QuicFix final
    {
    public:
        /** @brief 测试监听和协议服务的执行上下文。 */
        boost::asio::io_context Io;
        /** @brief 夹具使用的配置代次。 */
        Prism::Foundation::GenerationPin Pin = Prism::Testing::ProviderPin();
        /** @brief 测试代次的活动使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState =
            std::make_shared<Prism::Foundation::GenerationUseState>();
        /** @brief 准备阶段使用的测试账户材料。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Accounts =
            Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("quic-test-token"));
        /** @brief 绑定回环临时端口的测试 UDP socket。 */
        std::shared_ptr<boost::asio::ip::udp::socket> Socket = std::make_shared<boost::asio::ip::udp::socket>(
            Io, boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        /** @brief 测试 QUIC 服务使用的 TLS 上下文。 */
        std::shared_ptr<boost::asio::ssl::context> Tls =
            std::make_shared<boost::asio::ssl::context>(boost::asio::ssl::context::tls_server);
        /** @brief 使用测试 socket 的数据报发送端口。 */
        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender =
            Prism::Testing::Quic::MakeSender(Socket);

        /**
         * @brief 构造指定协议的 provider 准备输入。
         * @param Family 协议名称及内建项名称。
         * @return 使用本夹具代次和认证材料的准备输入。
         */
        auto Input(std::string Family)
            -> P::Preparation
        {
            Prism::Contract::ProtConfig Protocol{"quic-instance", Family, Family, {}, {}};
            Protocol.Quic.emplace();
            Protocol.Quic->Uuid = "00112233-4455-6677-8899-aabbccddeeff";
            return {Pin,
                    UseState,
                    {{Protocol, false, false, {Pin, Accounts->Credentials, Accounts->Authenticator}}},
                    {}};
        }

        /**
         * @brief 构造引用本夹具执行器和 QUIC 材料的服务集合。
         * @return 包含测试中继、关联和 HTTP/3 工厂的服务集合。
         * @note 调用方须保活本夹具的执行上下文至使用和收尾完成。
         */
        auto Services()
            -> P::BindingServices
        {
            auto Result = P::BindingServices{Io.get_executor(), {}, {}, {}};
            Result.Quic.Listener.Executor = Io.get_executor();
            Result.Quic.Listener.ProtocolExecutor = Io.get_executor();
            Result.Quic.Listener.Socket = Socket;
            Result.Quic.Listener.Tls = Tls;
            Result.Quic.Listener.Sender = Sender;
            Result.Quic.Streams = std::make_shared<StreamPort>();
            Result.Quic.Relay = std::make_shared<RelayPort>();
            Result.Http3 = std::make_shared<Prism::Http3::ServerFactory>();
            Result.Quic.Associations = std::make_shared<AssociationPort>();
            return Result;
        }
    };
} // namespace ProviderTesting
