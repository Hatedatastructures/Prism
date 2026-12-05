/**
 * @file Ingress.hpp
 * @brief TCP 协议测试按正式 Prepared/Binding 边界构造工厂。
 */
#pragma once

#include <Prism/Protocols/Trojan/Binding.hpp>
#include <Prism/Protocols/Vless/Binding.hpp>
#include <Prism/Protocols/Vmess/Binding.hpp>
#include <Prism/Account/Account.hpp>
#include <Prism/Composition/Recognition/CandFact.hpp>
#include <TestSupport/Prism/ProvBind.hpp>

#include <boost/asio/system_executor.hpp>
#include <boost/asio/any_io_executor.hpp>

#include <array>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace Prism::Testing
{
    /** @brief 为协议入口 fixture 提供固定的代次标识。 */
    class ProtocolIngressGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        /**
         * @brief 创建固定代次标识。
         * @param Value 代次返回的固定标识。
         */
        explicit ProtocolIngressGeneration(Prism::GenerationId Value) : Value_(Value)
        {
        }

        /**
         * @brief 读取固定代次标识。
         * @return 构造时保存的代次标识。
         */
        auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Value_;
        }

    private:
        /** @brief 代次生命周期返回的固定标识。 */
        Prism::GenerationId Value_;
    };

    /** @brief 转发认证调用，并保活账户存储和代次发布对象。 */
    class ProtocolIngressAuthenticator final : public Prism::AuthPort
    {
    public:
        /**
         * @brief 保存账户、认证器和发布对象的共享所有权。
         * @param Store 转发认证期间保持存活的账户存储。
         * @param Delegate 接收全部认证调用的非空共享认证器。
         * @param Publication 认证器存续期间保持存活的代次发布对象。
         */
        ProtocolIngressAuthenticator(std::shared_ptr<Prism::Account::AccountStore> Store,
                                     Prism::SharedAuthenticator Delegate,
                                     std::shared_ptr<Prism::Runtime::GenPublish> Publication)
            : Store_(std::move(Store)), Delegate_(std::move(Delegate)), Publication_(std::move(Publication))
        {
        }

        /**
         * @brief 把凭据检查原样转发给被包装认证器。
         * @param Credential 调用期间借用的待检查凭据。
         * @return 匹配时为 true，不匹配时为 false；检查失败时返回原因。
         */
        [[nodiscard]] auto InspectCredential(const Prism::Account::CredentialView& Credential) const noexcept
            -> std::expected<bool, Prism::Fault::Failure> override
        {
            return Delegate_->InspectCredential(Credential);
        }

        /**
         * @brief 把认证请求原样转发给被包装认证器。
         * @param Request 同步调用期间借用的认证请求。
         * @return 成功时返回账户租约，认证或准入失败时返回原因。
         */
        [[nodiscard]] auto Authenticate(const Prism::AuthenticationRequest& Request) const noexcept
            -> Prism::AuthenticationResult override
        {
            return Delegate_->Authenticate(Request);
        }

    private:
        /** @brief 转发认证期间保持存活的账户存储。 */
        std::shared_ptr<Prism::Account::AccountStore> Store_;
        /** @brief 实际执行凭据检查和认证的共享端口。 */
        Prism::SharedAuthenticator Delegate_;
        /** @brief 认证器存续期间保持存活的代次发布对象。 */
        std::shared_ptr<Prism::Runtime::GenPublish> Publication_;
    };

    /** @brief 协议入口测试共享的账户、认证和代次资源。 */
    struct ProtocolIngressAccounts final
    {
        /** @brief 测试账户使用的共享存储。 */
        std::shared_ptr<Prism::Account::AccountStore> Store;
        /** @brief 测试账户的凭据索引视图。 */
        Prism::Account::CredentialIndexView Credentials;
        /** @brief 复用账户资源时使用的认证器。 */
        Prism::SharedAuthenticator Authenticator;
        /** @brief 测试账户持有的固定代次 pin。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 账户代次关联的发布对象。 */
        std::shared_ptr<Prism::Runtime::GenPublish> Publication;
        /** @brief 测试入口共享的 generation 使用计数。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
    };

    /** @brief 创建协议入口测试账户所需的凭据与代次。 */
    struct ProtocolIngressAccountInput final
    {
        /** @brief 按值传给测试账户提供器的凭据。 */
        Prism::Account::Credential CredentialValue;
        /** @brief 测试账户使用的账户标识。 */
        Prism::AccountId Id;
        /** @brief 固定代次标识；默认值为一。 */
        Prism::GenerationId GenerationId{1};
        /** @brief 可选复用状态；为空时创建新状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
    };

    /** @brief 选择已有账户资源或创建新账户所需的输入。 */
    struct ProtocolIngressAccountSelection final
    {
        /** @brief 非空时直接复用的账户资源。 */
        std::shared_ptr<ProtocolIngressAccounts> Accounts;
        /** @brief 可选 generation 状态；复用时须与账户一致。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 创建新账户时按值接管的凭据。 */
        Prism::Account::Credential CredentialValue;
        /** @brief 创建新账户时使用的账户标识。 */
        Prism::AccountId Id;
    };

    /** @brief VLESS 和 Trojan 测试入口使用的数据报、代次和账户资源。 */
    struct ProtocolIngressResources final
    {
        /** @brief 按值转入 provider request 的数据报服务。 */
        Prism::Contract::DatagramServices Datagrams;
        /** @brief 测试入口共享的 generation 使用计数。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 按值转入 provider binding 的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 可选择复用的账户资源。 */
        std::shared_ptr<ProtocolIngressAccounts> Accounts;
    };

    /** @brief VMess 测试入口使用的认证、数据报和代次资源。 */
    struct VmessIngressResources final
    {
        /** @brief 可选的 VMess 认证端口。 */
        Prism::SharedAuthenticator Authenticator;
        /** @brief 可选的 VMess 凭据索引视图。 */
        Prism::Account::CredentialIndexView Credentials;
        /** @brief 按值转入 provider request 的数据报服务。 */
        Prism::Contract::DatagramServices Datagrams;
        /** @brief 测试入口共享的 generation 使用计数。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 按值转入 provider binding 的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 可选择复用的账户资源。 */
        std::shared_ptr<ProtocolIngressAccounts> Accounts;
    };

    /**
     * @brief 创建协议入口测试的代次使用状态。
     * @return 新建的共享状态。
     */
    [[nodiscard]] inline auto MakeProtocolIngressUseState()
        -> std::shared_ptr<Prism::Foundation::GenerationUseState>
    {
        return std::make_shared<Prism::Foundation::GenerationUseState>();
    }

    /**
     * @brief 创建单账户入口测试资源及其认证器。
     * @param Input 按值接收的凭据、账户和代次配置；没有使用状态时新建。
     * @return 共享的账户和代次资源。
     */
    [[nodiscard]] inline auto MakeProtocolIngressAccounts(ProtocolIngressAccountInput Input)
        -> std::shared_ptr<ProtocolIngressAccounts>
    {
        auto Accounts = std::make_shared<ProtocolIngressAccounts>();
        Accounts->Generation = std::make_shared<ProtocolIngressGeneration>(Input.GenerationId);
        if (Input.GenerationUseState)
        {
            Accounts->GenerationUseState = std::move(Input.GenerationUseState);
        }
        else
        {
            Accounts->GenerationUseState = MakeProtocolIngressUseState();
        }
        auto Provider = ProviderAccount(ProviderAccountInput{Input.Id,
                                                             std::move(Input.CredentialValue),
                                                             "protocol-ingress-fixture",
                                                             "protocol-ingress-fixture",
                                                             {}},
                                        Accounts->Generation);
        Accounts->Store = Provider->Store;
        Accounts->Credentials = Provider->Credentials;
        Accounts->Publication = Provider->Publication;
        Accounts->Authenticator = std::make_shared<ProtocolIngressAuthenticator>(
            Accounts->Store, Provider->Authenticator, Accounts->Publication);
        return Accounts;
    }

    /**
     * @brief 复用已有账户资源，或根据输入创建账户。
     * @param Input 账户资源、可选使用状态及新建账户所需的凭据。
     * @return 既有或新建共享资源；代次、发布或使用状态缺失及状态冲突时抛出异常。
     */
    [[nodiscard]] inline auto ResolveProtocolIngressAccounts(ProtocolIngressAccountSelection Input)
        -> std::shared_ptr<ProtocolIngressAccounts>
    {
        if (Input.Accounts)
        {
            if (!Input.Accounts->Generation || !Input.Accounts->Publication ||
                !Input.Accounts->GenerationUseState)
            {
                throw std::runtime_error("protocol ingress account owner is incomplete");
            }
            if (Input.UseState && Input.UseState != Input.Accounts->GenerationUseState)
            {
                throw std::runtime_error("protocol ingress generation use state differs from account owner");
            }
            return Input.Accounts;
        }
        return MakeProtocolIngressAccounts(ProtocolIngressAccountInput{
            std::move(Input.CredentialValue), Input.Id, Prism::GenerationId{1}, std::move(Input.UseState)});
    }

    /**
     * @brief 将测试 UUID 的十六个字节复制为账户凭据。
     * @param Uuid UUID 字节。
     * @return 对应的拥有型 UUID 凭据。
     */
    [[nodiscard]] inline auto MakeProtocolIngressUuidCredential(const std::array<std::uint8_t, 16>& Uuid)
        -> Prism::Account::Credential
    {
        Prism::Account::UuidBytes Bytes{};
        for (std::size_t Index = 0; Index < Bytes.size(); ++Index)
        {
            Bytes[Index] = static_cast<std::byte>(Uuid[Index]);
        }
        return Prism::Account::Credential::Uuid(Bytes);
    }

    /**
     * @brief 准备并绑定 VLESS 测试 provider。
     * @param Configuration 按值接管的 VLESS 服务端配置。
     * @param Resources 按值接管账户、数据报和执行器资源。
     * @return 持有测试账户和 provider 状态的只读绑定。
     * @details 账户解析或准备失败时抛出。
     */
    [[nodiscard]] inline auto MakeVlessProviderBinding(Prism::Vless::ServerConfig Configuration,
                                                       ProtocolIngressResources Resources)
        -> std::shared_ptr<const Prism::Vless::Binding>
    {
        auto Accounts = ResolveProtocolIngressAccounts(ProtocolIngressAccountSelection{
            Resources.Accounts, Resources.UseState, MakeProtocolIngressUuidCredential(Configuration.uuid),
            Prism::AccountId{1}});
        auto Authenticator = Configuration.AuthenticatorOwner;
        if (Authenticator)
        {
            Authenticator = std::make_shared<ProtocolIngressAuthenticator>(
                Accounts->Store, std::move(Authenticator), Accounts->Publication);
        }
        else
            Authenticator = Accounts->Authenticator;
        auto Prepared = Prism::Vless::PrepareProviderBinding(Prism::Vless::ProviderRequest{
            .Instance = "test-vless",
            .Authentication = {Accounts->Generation, Accounts->Credentials, Authenticator},
            .Datagrams = std::move(Resources.Datagrams),
            .GenerationUseState = Accounts->GenerationUseState,
            .Executor = std::move(Resources.Executor),
            .EnableUdp = Configuration.EnableUdp});
        if (!Prepared)
            throw std::runtime_error("VLESS provider binding prepare failed");
        return Prism::Vless::BindProvider(std::move(*Prepared));
    }

    /**
     * @brief 从 VLESS 测试资源和路由创建入口。
     * @param Configuration 按值接管的 VLESS 服务端配置。
     * @param Resources 按值接管账户、数据报和执行器资源。
     * @param Route 按值移入入口的路由配置。
     * @return 创建成功的 VLESS 入口共享句柄。
     * @details 准备或入口绑定失败时抛异常。
     */
    [[nodiscard]] inline auto MakeVlessIngress(Prism::Vless::ServerConfig Configuration,
                                               ProtocolIngressResources Resources,
                                               Prism::Vless::IngressRoute Route)
        -> std::shared_ptr<Prism::Vless::Ingress>
    {
        auto Binding = MakeVlessProviderBinding(std::move(Configuration), std::move(Resources));
        auto Ingress = Binding->WithIngress(std::move(Route));
        if (!Ingress)
            throw std::runtime_error("VLESS provider ingress bind failed");
        return Ingress;
    }

    /**
     * @brief 准备并绑定 Trojan 测试 provider。
     * @param Configuration 按值接管的 Trojan 服务端配置。
     * @param Resources 按值接管账户、数据报和执行器资源。
     * @return 持有测试账户和 provider 状态的只读绑定。
     * @details 账户解析或准备失败时抛出。
     */
    [[nodiscard]] inline auto MakeTrojanProviderBinding(Prism::Trojan::ServerConfig Configuration,
                                                        ProtocolIngressResources Resources)
        -> std::shared_ptr<const Prism::Trojan::Binding>
    {
        auto Accounts = ResolveProtocolIngressAccounts(ProtocolIngressAccountSelection{
            Resources.Accounts, Resources.UseState,
            Prism::Trojan::PrepareAccountCredential(Configuration.Password), Prism::AccountId{1}});
        auto Authenticator = Configuration.AuthenticatorOwner;
        if (Authenticator)
        {
            Authenticator = std::make_shared<ProtocolIngressAuthenticator>(
                Accounts->Store, std::move(Authenticator), Accounts->Publication);
        }
        else
            Authenticator = Accounts->Authenticator;
        auto Prepared = Prism::Trojan::PrepareProviderBinding(Prism::Trojan::ProviderRequest{
            .Instance = "test-trojan",
            .Authentication = {Accounts->Generation, Accounts->Credentials, Authenticator},
            .Datagrams = std::move(Resources.Datagrams),
            .GenerationUseState = Accounts->GenerationUseState,
            .Executor = std::move(Resources.Executor),
            .EnableTcp = Configuration.EnableTcp,
            .EnableUdp = Configuration.EnableUdp,
            .EnableMux = Configuration.EnableMux});
        if (!Prepared)
            throw std::runtime_error("Trojan provider binding prepare failed");
        return Prism::Trojan::BindProvider(std::move(*Prepared));
    }

    /**
     * @brief 从 Trojan 测试资源和路由创建入口。
     * @param Configuration 按值接管的 Trojan 服务端配置。
     * @param Resources 按值接管账户、数据报和执行器资源。
     * @param Route 按值移入入口的路由配置。
     * @return 创建成功的 Trojan 入口共享句柄。
     * @details 准备或入口绑定失败时抛异常。
     */
    [[nodiscard]] inline auto MakeTrojanIngress(Prism::Trojan::ServerConfig Configuration,
                                                ProtocolIngressResources Resources,
                                                Prism::Trojan::IngressRoute Route)
        -> std::shared_ptr<Prism::Trojan::IngressFac>
    {
        auto Binding = MakeTrojanProviderBinding(std::move(Configuration), std::move(Resources));
        auto Ingress = Binding->WithIngress(std::move(Route));
        if (!Ingress)
            throw std::runtime_error("Trojan provider ingress bind failed");
        return Ingress;
    }

    /**
     * @brief 准备并绑定 VMess 测试 provider。
     * @param Configuration 按值接管的 VMess 服务端配置。
     * @param Resources 按值接管认证、数据报和执行器资源。
     * @return 持有测试账户和 provider 状态的只读绑定。
     * @details 缺失认证字段时回退账户资源。
     */
    [[nodiscard]] inline auto MakeVmessProviderBinding(Prism::Vmess::ServerConfig Configuration,
                                                       VmessIngressResources Resources)
        -> std::shared_ptr<const Prism::Vmess::Binding>
    {
        auto Accounts = ResolveProtocolIngressAccounts(ProtocolIngressAccountSelection{
            Resources.Accounts, Resources.UseState, MakeProtocolIngressUuidCredential(Configuration.uuid),
            Prism::AccountId{1}});
        if (!Resources.Credentials)
            Resources.Credentials = Accounts->Credentials;
        if (!Resources.Authenticator)
            Resources.Authenticator = Configuration.AuthenticatorOwner;
        if (Resources.Authenticator)
        {
            Resources.Authenticator = std::make_shared<ProtocolIngressAuthenticator>(
                Accounts->Store, std::move(Resources.Authenticator), Accounts->Publication);
        }
        else
            Resources.Authenticator = Accounts->Authenticator;
        auto Prepared = Prism::Vmess::PrepareProviderBinding(Prism::Vmess::ProviderRequest{
            .Instance = "test-vmess",
            .Authentication = {Accounts->Generation, Resources.Credentials, Resources.Authenticator},
            .Datagrams = std::move(Resources.Datagrams),
            .GenerationUseState = Accounts->GenerationUseState,
            .Executor = std::move(Resources.Executor),
            .EnableUdp = Configuration.EnableUdp,
            .EnableMux = Configuration.EnableMux});
        if (!Prepared)
            throw std::runtime_error("VMess provider binding prepare failed");
        return Prism::Vmess::BindProvider(std::move(*Prepared));
    }

    /**
     * @brief 从 VMess 测试资源和路由创建入口。
     * @param Configuration 按值接管的 VMess 服务端配置。
     * @param Resources 按值接管认证、数据报和执行器资源。
     * @param Route 按值移入入口的路由配置。
     * @return 创建成功的 VMess 入口共享句柄。
     * @details 准备或入口绑定失败时抛异常。
     */
    [[nodiscard]] inline auto MakeVmessIngress(Prism::Vmess::ServerConfig Configuration,
                                               VmessIngressResources Resources,
                                               Prism::Vmess::IngressRoute Route)
        -> std::shared_ptr<Prism::Vmess::IngressFac>
    {
        auto Binding = MakeVmessProviderBinding(std::move(Configuration), std::move(Resources));
        auto Ingress = Binding->WithIngress(std::move(Route));
        if (!Ingress)
            throw std::runtime_error("VMess provider ingress bind failed");
        return Ingress;
    }

    /**
     * @brief 用指定 generation 状态创建 VLESS 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 VLESS 服务端配置。
     * @param UseState 测试账户和 provider 共享的 generation 状态。
     * @return 已绑定的 VLESS 识别候选。
     */
    [[nodiscard]] inline auto
    MakeVlessCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                       Prism::Vless::ServerConfig Configuration,
                       std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        -> Prism::Composition::Recognition::CandidateBinding;

    /**
     * @brief 用指定 generation 状态创建 Trojan 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 Trojan 服务端配置。
     * @param UseState 测试账户和 provider 共享的 generation 状态。
     * @return 已绑定的 Trojan 识别候选。
     */
    [[nodiscard]] inline auto
    MakeTrojanCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                        Prism::Trojan::ServerConfig Configuration,
                        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        -> Prism::Composition::Recognition::CandidateBinding;

    /**
     * @brief 用指定 generation 状态创建 VMess 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 VMess 服务端配置。
     * @param UseState 测试账户和 provider 共享的 generation 状态。
     * @return 已绑定的 VMess 识别候选。
     */
    [[nodiscard]] inline auto
    MakeVmessCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                       Prism::Vmess::ServerConfig Configuration,
                       std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        -> Prism::Composition::Recognition::CandidateBinding;

    /**
     * @brief 使用新 generation 状态创建 VLESS 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 VLESS 服务端配置。
     * @return 已绑定的 VLESS 识别候选。
     * @details 委托三参数重载，失败时抛异常。
     */
    [[nodiscard]] inline auto MakeVlessCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                                                 Prism::Vless::ServerConfig Configuration)
        -> Prism::Composition::Recognition::CandidateBinding
    {
        return MakeVlessCandidate(std::move(Options), std::move(Configuration),
                                  MakeProtocolIngressUseState());
    }

    /**
     * @brief 用指定 generation 状态创建 VLESS 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 VLESS 服务端配置。
     * @param UseState 测试账户和 provider 共享的 generation 状态。
     * @return 已绑定的 VLESS 识别候选。
     * @details provider 或候选创建失败时抛异常。
     */
    [[nodiscard]] inline auto
    MakeVlessCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                       Prism::Vless::ServerConfig Configuration,
                       std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        -> Prism::Composition::Recognition::CandidateBinding
    {
        auto Binding = MakeVlessProviderBinding(
            std::move(Configuration), ProtocolIngressResources{{}, UseState, boost::asio::system_executor()});
        auto Candidate = Prism::Composition::Recognition::CandFact::MakeVless(
            std::move(Options), std::move(Binding), std::nullopt);
        if (!Candidate)
            throw std::runtime_error("VLESS recognition owner is closed");
        return std::move(*Candidate);
    }

    /**
     * @brief 使用新 generation 状态创建 Trojan 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 Trojan 服务端配置。
     * @return 已绑定的 Trojan 识别候选。
     * @details 委托三参数重载，失败时抛异常。
     */
    [[nodiscard]] inline auto MakeTrojanCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                                                  Prism::Trojan::ServerConfig Configuration)
        -> Prism::Composition::Recognition::CandidateBinding
    {
        return MakeTrojanCandidate(std::move(Options), std::move(Configuration),
                                   MakeProtocolIngressUseState());
    }

    /**
     * @brief 用指定 generation 状态创建 Trojan 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 Trojan 服务端配置。
     * @param UseState 测试账户和 provider 共享的 generation 状态。
     * @return 已绑定的 Trojan 识别候选。
     * @details provider 或候选创建失败时抛异常。
     */
    [[nodiscard]] inline auto
    MakeTrojanCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                        Prism::Trojan::ServerConfig Configuration,
                        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        -> Prism::Composition::Recognition::CandidateBinding
    {
        auto Binding = MakeTrojanProviderBinding(
            std::move(Configuration), ProtocolIngressResources{{}, UseState, boost::asio::system_executor()});
        auto Candidate = Prism::Composition::Recognition::CandFact::MakeTrojan(
            std::move(Options), std::move(Binding), std::nullopt);
        if (!Candidate)
            throw std::runtime_error("Trojan recognition owner is closed");
        return std::move(*Candidate);
    }

    /**
     * @brief 使用新 generation 状态创建 VMess 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 VMess 服务端配置。
     * @return 已绑定的 VMess 识别候选。
     * @details 委托三参数重载，失败时抛异常。
     */
    [[nodiscard]] inline auto MakeVmessCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                                                 Prism::Vmess::ServerConfig Configuration)
        -> Prism::Composition::Recognition::CandidateBinding
    {
        return MakeVmessCandidate(std::move(Options), std::move(Configuration),
                                  MakeProtocolIngressUseState());
    }

    /**
     * @brief 用指定 generation 状态创建 VMess 识别候选。
     * @param Options 按值移入候选的识别选项。
     * @param Configuration 按值接管的 VMess 服务端配置。
     * @param UseState 测试账户和 provider 共享的 generation 状态。
     * @return 已绑定的 VMess 识别候选。
     * @details provider 或候选创建失败时抛异常。
     */
    [[nodiscard]] inline auto
    MakeVmessCandidate(Prism::Composition::Recognition::CandidateOptions Options,
                       Prism::Vmess::ServerConfig Configuration,
                       std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        -> Prism::Composition::Recognition::CandidateBinding
    {
        auto Binding = MakeVmessProviderBinding(
            std::move(Configuration),
            VmessIngressResources{{}, {}, {}, UseState, boost::asio::system_executor()});
        auto Candidate = Prism::Composition::Recognition::CandFact::MakeVmess(
            std::move(Options), std::move(Binding), std::nullopt);
        if (!Candidate)
            throw std::runtime_error("VMess recognition owner is closed");
        return std::move(*Candidate);
    }
}
