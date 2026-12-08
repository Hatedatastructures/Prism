/**
 * @file Binding.hpp
 * @brief Hysteria2 配置准备结果与 QUIC provider 绑定接口。
 */
#pragma once

#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>
#include <Prism/Protocols/Common/QuicState.hpp>
#include <Prism/Protocols/Http/V3/Server.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <stop_token>
#include <utility>

namespace Prism::Hysteria2
{

    /** @brief Hysteria2 provider 绑定所需的 owning 服务。 */
    struct BindingServices final
    {
        /** @brief QUIC 网络与监听服务。 */
        Prism::Contract::QuicBindingServices Network;
        /** @brief 认证材料服务。 */
        Prism::Contract::AuthServices Authentication;
        /** @brief HTTP/3 服务端会话工厂。 */
        std::shared_ptr<Prism::Http3::ServerFactory> Http3;
    };

    /** @brief 已校验的 Hysteria2 配置、凭据和服务材料。 */
    struct Prepared final
    {
        /** @brief 已校验的 QUIC 配置与代际材料。 */
        Prism::Protocols::QuicInput Input;
        /** @brief 已校验的网络、认证及 HTTP/3 服务。 */
        BindingServices Services;
        /** @brief 持有绑定的已选凭据材料。 */
        Prism::Protocols::CredentialPin Credential;

        /**
         * @brief 保存准备完成的配置、服务和凭据。
         * @param Value QUIC 配置与代际材料。
         * @param Ports 网络、认证及 HTTP/3 服务。
         * @param Record 已选凭据材料。
         */
        Prepared(Prism::Protocols::QuicInput Value, BindingServices Ports,
            Prism::Protocols::CredentialPin Record)
            : Input(std::move(Value)), Services(std::move(Ports)), Credential(std::move(Record))
        {
        }

        /**
         * @brief 移交已准备的配置、服务和凭据。
         * @param 1 移出材料的对象。
         */
        Prepared(Prepared&&) = default;

        /**
         * @brief 禁止复制已准备的绑定材料。
         * @param 1 不可复制的材料。
         */
        Prepared(const Prepared&) = delete;

        /**
         * @brief 移动赋值已准备的绑定材料。
         * @param 1 移出材料的对象。
         * @return 赋值后的当前对象。
         */
        auto operator=(Prepared&&) -> Prepared& = default;

        /**
         * @brief 禁止复制赋值已准备的绑定材料。
         * @param 1 不可复制的材料。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const Prepared&) -> Prepared& = delete;
    };

    /**
     * @brief 校验 QUIC 服务、HTTP/3 工厂与认证材料。
     * @param Input QUIC 配置与代际材料。
     * @param Services 绑定所需的服务。
     * @return 成功返回准备结果；校验失败返回对应的 provider 错误。
     * @note 此操作不启动监听。
     */
    [[nodiscard]] auto Prepare(Prism::Protocols::QuicInput Input, BindingServices Services)
        -> std::expected<Prepared, Prism::Contract::ProviderFailure>;

    /** @brief 持有 generation 材料并创建 Hysteria2 QUIC connection lease。 */
    class Binding final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        /**
         * @brief 创建持有准备材料的绑定。
         * @param Value 已准备的配置、服务和凭据。
         */
        explicit Binding(Prepared Value);

        /** @brief 请求关闭，并尝试保留仍有活动的资源。 */
        ~Binding() override;

        /**
         * @brief 为接收请求创建受绑定管理的 QUIC 连接。
         * @param Request 接收请求、代际租约与连接元数据。
         * @return 成功返回连接租约；不可接收或请求无效时返回 provider 错误。
         */
        [[nodiscard]] auto Create(Prism::Contract::QuicAcceptRequest Request)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure> override;

        /** @brief 请求关闭绑定及其管理的连接，不等待排空。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 返回该 Hysteria2 绑定的 ALPN/SNI 路由提示。
         * @return 路由提示副本；已关闭时返回空提示。
         */
        [[nodiscard]] auto RouteHints() const
            -> Prism::Contract::QuicRouteHints override;

        /**
         * @brief 查询连接及准备材料是否已经退休。
         * @return 两者均已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 请求关闭并等待绑定管理的资源排空。
         * @return 等待排空结束；成功返回空结果，失败返回排空错误。
         * @note 调用方须使本对象存活至协程结束。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 排空前保留的配置、服务和凭据。 */
        std::atomic<std::shared_ptr<const Prepared>> Prepared_;
        /** @brief 管理连接关闭和退休的共享状态。 */
        std::shared_ptr<Prism::Protocols::QuicState> Lifetime_;
    };

    /**
     * @brief 再次校验准备材料并创建 QUIC provider 绑定。
     * @param Value 准备好的配置、服务和凭据。
     * @param Stop 请求取消绑定的令牌。
     * @return 成功返回绑定；取消或校验失败时返回 provider 错误。
     */
    [[nodiscard]] auto Bind(Prepared Value, std::stop_token Stop)
        -> std::expected<std::shared_ptr<Binding>, Prism::Contract::ProviderFailure>;

} // namespace Prism::Hysteria2
