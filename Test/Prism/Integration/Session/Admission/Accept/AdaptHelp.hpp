/**
 * @file AdaptHelp.hpp
 * @brief AdapterTest.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Http/V1/Binding.hpp>
#include <Prism/Protocols/Proxy/Trojan/Admission.hpp>
#include <Prism/Protocols/Proxy/Trojan/Binding.hpp>
#include <Prism/Protocols/Proxy/Vless/Admission.hpp>
#include <Prism/Protocols/Proxy/Vless/Binding.hpp>
#include <Prism/Protocols/Proxy/Vmess/Admission.hpp>
#include <Prism/Protocols/Proxy/Vmess/Binding.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <memory>
#include <stdexcept>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <utility>

namespace Prism::Testing
{
    /**
     * @brief 为接入测试构造持有传输和字节池的输入。
     * @param Inbound 接管的入站传输。
     * @param GenerationUseState 可选代次使用状态。
     * @return 持有传输、字节池和代次状态的接入输入。
     */
    inline auto MakeAdapterAcceptInput(Prism::SharedIoTransport Inbound,
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState = {})
        -> Prism::Contract::StreamAcceptInput
    {
        return Prism::Contract::StreamAcceptInput{std::move(Inbound), {},
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8}),
            std::move(GenerationUseState)};
    }

    /**
     * @brief 为接入测试准备 HTTP 绑定并设置认证策略。
     * @param Account 按值接收的测试账户输入。
     * @param RequireAuth 是否要求客户端认证。
     * @param Executor 绑定活动使用的执行器。
     * @return 按准备材料创建的共享绑定。
     * @throws std::logic_error 绑定准备失败。
     */
    inline auto MakeAdapterHttpBinding(Prism::Testing::ProviderAccountInput Account, const bool RequireAuth,
        boost::asio::any_io_executor Executor)
        -> std::shared_ptr<Prism::Http11::Binding>
    {
        auto Accounts = Prism::Testing::ProviderAccount(std::move(Account));
        auto Prepared = Prism::Http11::PrepareProviderBinding("adapter-http",
            Prism::Contract::AuthServices{Accounts->Generation, Accounts->Credentials,
                Accounts->Authenticator},
            std::move(Executor));
        if (!Prepared)
        {
            throw std::logic_error("adapter HTTP binding preparation failed");
        }
        Prepared->RequireAuth = RequireAuth;
        return Prism::Http11::BindProvider(std::move(*Prepared));
    }

    /**
     * @brief 使用账户夹具准备 VLESS 接入工厂。
     * @param Configuration 启用选项及可选认证器。
     * @param Accounts 非空账户夹具；认证器未指定时使用夹具中的认证器。
     * @param Executor 接入工厂使用的执行器。
     * @return 准备并绑定后的共享接入工厂。
     * @throws std::logic_error 准备或绑定失败。
     */
    inline auto MakeAdapterVlessIngress(Prism::Vless::ServerConfig Configuration,
        const std::shared_ptr<Prism::Testing::ProvAcct>& Accounts, boost::asio::any_io_executor Executor)
        -> std::shared_ptr<Prism::Vless::Ingress>
    {
        auto Authenticator = Configuration.AuthenticatorOwner;
        if (!Authenticator)
        {
            Authenticator = Accounts->Authenticator;
        }
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Prepared =
            Prism::Vless::PrepareProviderBinding(Prism::Vless::ProviderRequest{.Instance = "adapter-vless",
                .Authentication = {Accounts->Generation, Accounts->Credentials, Authenticator},
                .Datagrams = {},
                .GenerationUseState = UseState,
                .Executor = std::move(Executor),
                .EnableUdp = Configuration.EnableUdp});
        if (!Prepared)
        {
            throw std::logic_error("adapter VLESS binding preparation failed");
        }
        auto Binding = Prism::Vless::BindProvider(std::move(*Prepared));
        auto Ingress = Binding->WithIngress({});
        if (!Ingress)
            throw std::logic_error("adapter VLESS ingress binding failed");
        return Ingress;
    }

    /**
     * @brief 使用账户夹具准备 Trojan 接入工厂。
     * @param Configuration 认证材料、启用选项及可选认证器。
     * @param Accounts 非空账户夹具；认证器未指定时使用夹具中的认证器。
     * @param Executor 接入工厂使用的执行器。
     * @return 准备并绑定后的共享接入工厂。
     * @throws std::logic_error 准备或绑定失败。
     */
    inline auto MakeAdapterTrojanIngress(Prism::Trojan::ServerConfig Configuration,
        const std::shared_ptr<Prism::Testing::ProvAcct>& Accounts, boost::asio::any_io_executor Executor)
        -> std::shared_ptr<Prism::Trojan::IngressFac>
    {
        auto Authenticator = Configuration.AuthenticatorOwner;
        if (!Authenticator)
        {
            Authenticator = Accounts->Authenticator;
        }
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Prepared =
            Prism::Trojan::PrepareProviderBinding(Prism::Trojan::ProviderRequest{.Instance = "adapter-trojan",
                .Authentication = {Accounts->Generation, Accounts->Credentials, Authenticator},
                .Datagrams = {},
                .GenerationUseState = UseState,
                .Executor = std::move(Executor),
                .EnableTcp = Configuration.EnableTcp,
                .EnableUdp = Configuration.EnableUdp,
                .EnableMux = Configuration.EnableMux});
        if (!Prepared)
        {
            throw std::logic_error("adapter Trojan binding preparation failed");
        }
        Prepared->Configuration.Password = std::move(Configuration.Password);
        auto Binding = Prism::Trojan::BindProvider(std::move(*Prepared));
        auto Ingress = Binding->WithIngress({});
        if (!Ingress)
            throw std::logic_error("adapter Trojan ingress binding failed");
        return Ingress;
    }

    /**
     * @brief 使用账户夹具准备 VMess 接入工厂。
     * @param Configuration 启用选项及可选认证器。
     * @param Accounts 非空账户夹具；认证器未指定时使用夹具中的认证器。
     * @param Executor 接入工厂使用的执行器。
     * @return 准备并绑定后的共享接入工厂。
     * @throws std::logic_error 准备或绑定失败。
     */
    inline auto MakeAdapterVmessIngress(Prism::Vmess::ServerConfig Configuration,
        const std::shared_ptr<Prism::Testing::ProvAcct>& Accounts, boost::asio::any_io_executor Executor)
        -> std::shared_ptr<Prism::Vmess::IngressFac>
    {
        auto Authenticator = Configuration.AuthenticatorOwner;
        if (!Authenticator)
        {
            Authenticator = Accounts->Authenticator;
        }
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Prepared =
            Prism::Vmess::PrepareProviderBinding(Prism::Vmess::ProviderRequest{.Instance = "adapter-vmess",
                .Authentication = {Accounts->Generation, Accounts->Credentials, Authenticator},
                .Datagrams = {},
                .GenerationUseState = UseState,
                .Executor = std::move(Executor),
                .EnableUdp = Configuration.EnableUdp,
                .EnableMux = Configuration.EnableMux});
        if (!Prepared)
        {
            throw std::logic_error("adapter VMess binding preparation failed");
        }
        auto Binding = Prism::Vmess::BindProvider(std::move(*Prepared));
        auto Ingress = Binding->WithIngress({});
        if (!Ingress)
            throw std::logic_error("adapter VMess ingress binding failed");
        return Ingress;
    }
} // namespace Prism::Testing

// 以下辅助设施供拆分后的接入测试使用。

#include <Prism/Account/Account.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Application/Composition/Recognition/CandidateFactory.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Admission.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>
#include <Prism/Runtime/Session.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Runtime/RecogWire.hpp>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>

namespace
{

    namespace Net = boost::asio;
    using Prism::Error;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using Prism::SharedIoTransport;
    namespace Fault = Prism::Fault;
    namespace Runtime = Prism::Runtime;

    using Prism::Testing::RunCoro; // 公共样板（见 <TestSupport/Fixtures/RunHelp.hpp>）

    /**
     * @brief 构造可识别的 SOCKS5 无认证方法协商报文。
     * @return 拥有三个报文字节的字符串。
     */
    auto Socks5Greeting()
        -> std::string
    {
        return std::string("\x05\x01\x00", 3);
    }

    /**
     * @brief 创建以共享指针持有的内存流对。
     * @param Ioc 提供执行器的事件循环。
     * @return 可相互读写的两个流端点。
     */
    auto MakePairShared(Net::io_context& Ioc)
        -> std::pair<std::shared_ptr<MemStream>, std::shared_ptr<MemStream>>
    {
        auto [A, B] = MakeMemoryPair(Ioc.get_executor());
        return {std::make_shared<MemStream>(std::move(A)), std::make_shared<MemStream>(std::move(B))};
    }

    /** @brief 按移动方式交付预设结果的接入工厂桩。 */
    class StubHandler final : public Prism::Contract::StreamFactory
    {
    public:
        /**
         * @brief 保存待交付的接入结果。
         * @param Result 按值移交的预设结果。
         */
        explicit StubHandler(Prism::Contract::AcceptOutcome Result) : Result_(std::move(Result))
        {
        }

        /**
         * @brief 移交保存的接入结果。
         * @param Input 接入输入，本桩不使用。
         * @return 等待结束后交付按移动方式取出的结果。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<Prism::Contract::AcceptOutcome> override
        {
            (void)Input;
            co_return std::move(Result_);
        }

        /** @brief 查询工厂名称。 @return 固定名称 stub。 */
        [[nodiscard]] auto Name() const
            -> std::string_view override
        {
            return "stub";
        }

    private:
        /** @brief 等待接入调用移交的结果。 */
        Prism::Contract::AcceptOutcome Result_;
    };

    /**
     * @brief 创建按预设结果应答的接入工厂桩。
     * @param Result 按值移交的预设结果。
     * @return 新建工厂的共享指针。
     */
    auto MakeStubAccept(Prism::Contract::AcceptOutcome Result)
        -> std::shared_ptr<Prism::Contract::StreamFactory>
    {
        return std::make_shared<StubHandler>(std::move(Result));
    }

    /**
     * @brief 构造带有固定目标和已认证标记的数据报接入结果。
     * @param Transmission 按值移交给数据面的内存流。
     * @return 携带目标、身份和数据报传输的成功结果。
     */
    auto SuccessResult(std::shared_ptr<MemStream> Transmission)
        -> Prism::Contract::AcceptOutcome
    {
        Prism::Contract::ProtocolDataPlane r;
        r.Target.Host = *Prism::Network::ParseHost("example.com");
        r.Target.Port = 443;
        r.Identity = "alice";
        r.ProtocolAuthenticated = true;
        r.Root = Prism::Contract::DatagramDataPlane{std::move(Transmission), {}};
        return r;
    }

} // namespace
