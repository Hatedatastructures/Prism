/**
 * @file Binding.hpp
 * @brief TUIC 配置准备结果与 QUIC provider 绑定接口。
 */
#pragma once

#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>
#include <Prism/Protocols/Common/QuicState.hpp>
#include <Prism/Protocols/Proxy/Tuic/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>
#include <stop_token>
#include <utility>

namespace Prism::Tuic
{

    /** @brief TUIC provider 绑定所需的 owning 服务。 */
    struct BindingServices final
    {
        /** @brief QUIC 监听和转发所需的服务。 */
        Prism::Contract::QuicBindingServices Network;
        /** @brief TUIC 认证所需的服务。 */
        Prism::Contract::AuthServices Authentication;
    };

    /** @brief 已校验的 TUIC 配置、凭据与认证 UUID。 */
    struct Prepared final
    {
        /** @brief 按值持有的实例配置和 generation。 */
        Prism::Protocols::QuicInput Input;
        /** @brief 按值持有的服务句柄。 */
        BindingServices Services;
        /** @brief 校验后的账户认证材料。 */
        Prism::Protocols::CredentialPin Credential;
        /** @brief 从配置解析的认证 UUID 字节。 */
        std::array<std::uint8_t, UuidLen> Uuid{};

        /**
         * @brief 接管配置、服务与认证材料。
         * @param Value 实例配置和 generation。
         * @param Ports 协议绑定所需的服务。
         * @param Record 已校验的认证材料。
         */
        Prepared(Prism::Protocols::QuicInput Value, BindingServices Ports,
            Prism::Protocols::CredentialPin Record)
            : Input(std::move(Value)), Services(std::move(Ports)), Credential(std::move(Record))
        {
        }

        /** @brief 移交准备结果。
         * @param 1 将成员移入当前对象的源准备结果。
         */
        Prepared(Prepared&&) = default;

        /** @brief 准备结果不可复制。
         * @param 1 被禁止复制的准备结果。
         */
        Prepared(const Prepared&) = delete;

        /** @brief 移交并替换准备结果。
         * @param 1 将成员移入当前对象的源准备结果。
         * @return 当前准备结果的引用。
         */
        auto operator=(Prepared&&) -> Prepared& = default;

        /** @brief 准备结果不可复制赋值。
         * @param 1 被禁止复制的准备结果。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const Prepared&) -> Prepared& = delete;
    };

    /**
     * @brief 校验 QUIC 配置、TLS 版本上限、UUID 和认证材料。
     * @param Input 按值传入的实例配置和 generation。
     * @param Services 按值传入的网络和认证服务。
     * @return 成功返回准备结果；校验失败返回 provider 错误。
     */
    [[nodiscard]] auto Prepare(Prism::Protocols::QuicInput Input, BindingServices Services)
        -> std::expected<Prepared, Prism::Contract::ProviderFailure>;

    /** @brief 持有 generation 材料并创建 TUIC QUIC connection lease。 */
    class Binding final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        /**
         * @brief 接管已准备的实例材料。
         * @param Value 已准备的配置、服务和凭据。
         */
        explicit Binding(Prepared Value);

        /** @brief 请求关闭并保留尚未退休的连接状态。 */
        ~Binding() override;

        /**
         * @brief 为匹配当前实例和 generation 的请求创建连接租约。
         * @param Request 按值传入的 QUIC 接受请求。
         * @return 成功返回连接租约；准入或绑定失败时返回 provider 错误。
         */
        [[nodiscard]] auto Create(Prism::Contract::QuicAcceptRequest Request)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure> override;

        /** @brief 封止接入并请求关闭连接；不等待连接排空。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 返回该 TUIC 绑定的 ALPN/SNI 路由提示。
         * @return 路由提示副本；已关闭时返回空提示。
         */
        [[nodiscard]] auto RouteHints() const
            -> Prism::Contract::QuicRouteHints override;

        /**
         * @brief 查询连接集合和准备材料是否已退休。
         * @return 全部连接退休且准备材料已释放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 请求关闭并等待连接集合排空。
         * @return 等待结束；成功无值，调度或关闭失败时返回错误。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 创建连接时共享的只读准备材料。 */
        std::atomic<std::shared_ptr<const Prepared>> Prepared_;
        /** @brief 连接集合的关闭与排空状态。 */
        std::shared_ptr<Prism::Protocols::QuicState> Lifetime_;
    };

    /**
     * @brief 重新校验材料并创建 QUIC 连接工厂。
     * @param Value 按值传入的实例配置与服务。
     * @param Stop 在创建前后检查的停止令牌。
     * @return 成功返回共享工厂；已停止或校验失败时返回 provider 错误。
     */
    [[nodiscard]] auto Bind(Prepared Value, std::stop_token Stop)
        -> std::expected<std::shared_ptr<Binding>, Prism::Contract::ProviderFailure>;

} // namespace Prism::Tuic
