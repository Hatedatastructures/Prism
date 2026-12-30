/**
 * @file Binding.hpp
 * @brief Trojan 冷认证、generation 与连接退休 owner。
 */
#pragma once

#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/Owner.hpp>
#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>
#include <Prism/Protocols/Multiplex/RootBind.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <string>
#include <string_view>

namespace Prism::Trojan
{
    class IngressFac;

    /** @brief 保存 Trojan 入站接入可用的多路复用根。 */
    struct IngressRoute final
    {
        /** @brief 可选的多路复用根绑定。 */
        std::shared_ptr<Prism::Mux::RootBind> Mux;
    };

    /**
     * @brief 派生 Trojan 凭据并封装为账户 token。
     * @param Value 调用期间借用的协议密码。
     * @return 包含派生凭据的账户凭据。
     */
    [[nodiscard]] auto PrepareAccountCredential(std::string_view Value)
        -> Prism::Account::Credential;

    /** @brief 保存准备 Trojan 提供者所需的实例配置和服务。 */
    struct ProviderRequest final
    {
        /** @brief 协议实例名称。 */
        std::string Instance;
        /** @brief 同代认证器与凭据索引。 */
        Prism::Contract::AuthServices Authentication;
        /** @brief 包服务。 */
        Prism::Contract::DatagramServices Datagrams;
        /** @brief 配置代次的使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief 驱动接入和生命周期活动的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 是否允许 TCP 接入。 */
        bool EnableTcp;
        /** @brief 是否允许 UDP 接入。 */
        bool EnableUdp;
        /** @brief 是否允许多路复用接入。 */
        bool EnableMux;
    };

    /** @brief 持有 Trojan 协议绑定已准备的配置和依赖。 */
    struct PreparedBinding final
    {
        /** @brief 协议实例名称。 */
        std::string Instance;
        /** @brief 已校验的服务端配置。 */
        ServerConfig Configuration;
        /** @brief 包服务。 */
        Prism::Contract::DatagramServices Datagrams;
        /** @brief 保活的配置代次。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 配置代次的使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief 驱动接入和生命周期活动的执行器。 */
        boost::asio::any_io_executor Executor;
    };

    /** @brief 持有 Trojan 协议绑定的接入材料和生命周期。 */
    class Binding final : public std::enable_shared_from_this<Binding>
    {
        /** @brief 持有 Trojan 材料并管理准入退休的生命周期类型。 */
        using Lifetime = Prism::Protocols::ProviderLife<PreparedBinding>;

    public:
        /** @brief 持有一次接入预约和退休资源的结果类型。 */
        using AcceptAttempt = Lifetime::AcceptAttempt;

        /** @brief 请求关闭绑定；实际退休仍由排空确认。 */
        ~Binding();

        /**
         * @brief 禁止复制协议绑定。
         * @param 1 被禁止复制的绑定。
         */
        Binding(const Binding&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的绑定。
         * @return 此操作已禁用。
         */
        auto operator=(const Binding&) -> Binding& = delete;

        /**
         * @brief 派生共享材料和生命周期的入站工厂。
         * @param Route 按值传入的可选 mux 路由。
         * @return 成功返回工厂；材料已释放或 mux 注册失败时为空。
         */
        [[nodiscard]] auto WithIngress(IngressRoute Route) const
            -> std::shared_ptr<IngressFac>;

        /**
         * @brief 为入站载体预约接入和退休资源。
         * @param Inbound 按值传入的载体共享句柄。
         * @return 成功返回接入尝试；关闭、预约或材料获取失败时返回错误。
         */
        [[nodiscard]] auto Begin(Prism::SharedIoTransport Inbound) const
            -> std::expected<AcceptAttempt, Prism::Fault::Failure>;

        /**
         * @brief 获取当前绑定材料。
         * @return 材料的共享句柄；材料释放后为空。
         */
        [[nodiscard]] auto Material() const noexcept
            -> std::shared_ptr<const PreparedBinding>
        {
            return Lifetime_->Material();
        }

        /**
         * @brief 获取当前代次使用状态。
         * @return 状态的共享句柄；状态释放后为空。
         */
        [[nodiscard]] auto GenerationUseState() const noexcept
            -> std::shared_ptr<Prism::Foundation::GenerationUseState>
        {
            return Lifetime_->UseState();
        }

        /** @brief 封止新接入并请求关闭已登记资源。 */
        auto Close() const noexcept
            -> void;

        /**
         * @brief 排空接入、会话和 mux 根绑定。
         * @return 等待本轮排空尝试结束；成功无值，失败返回错误。
         * @note 实际退休状态通过 IsRetired 查询。
         */
        [[nodiscard]] auto Drain() const
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询绑定资源是否已退休。
         * @return 全部退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return Lifetime_->IsRetired();
        }

        /**
         * @brief 获取已记录的持久关闭错误。
         * @return 已记录的错误；尚无错误时为成功值。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return Lifetime_->DrainFailure();
        }

    private:
        /**
         * @brief 创建共享 Trojan provider 绑定。
         * @param Prepared 按值移交的准备材料。
         * @return 新建的只读绑定。
         */
        friend auto BindProvider(PreparedBinding Prepared)
            -> std::shared_ptr<const Binding>;
        friend class IngressFac;

        /**
         * @brief 接管已准备的协议材料。
         * @param Value 按值移交的绑定材料。
         */
        explicit Binding(PreparedBinding Value);

        /**
         * @brief 以不可变材料创建共享生命周期 owner。
         * @param Value 按值移交的绑定材料。
         * @return 新建的共享生命周期 owner。
         */
        [[nodiscard]] static auto MakeLifetime(PreparedBinding Value)
            -> std::shared_ptr<Lifetime>;

        /** @brief 绑定持有的材料及接入退休生命周期。 */
        std::shared_ptr<Lifetime> Lifetime_;
    };

    /**
     * @brief 为已校验材料创建共享绑定。
     * @param Prepared 按值移交的绑定材料。
     * @return 新建绑定的共享句柄。
     */
    [[nodiscard]] auto BindProvider(PreparedBinding Prepared)
        -> std::shared_ptr<const Binding>;

    /**
     * @brief 校验认证和代次服务并构造绑定材料。
     * @param Request 按值传入的协议配置和服务。
     * @return 成功返回准备后的材料；服务缺失或代次状态无效时返回错误。
     */
    [[nodiscard]] auto PrepareProviderBinding(ProviderRequest Request)
        -> std::expected<PreparedBinding, Prism::Contract::ProviderFailure>;
} // namespace Prism::Trojan
