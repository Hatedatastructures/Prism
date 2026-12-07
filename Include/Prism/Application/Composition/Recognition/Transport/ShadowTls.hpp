/**
 * @file ShadowTls.hpp
 * @brief 从配置和拨号能力构造 ShadowTLS 传输。
 */
#pragma once

#include <Prism/Application/Composition/Recognition/Transport/TlsFactory.hpp>
#include <Prism/Network/Dialer/Stream.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/ShadowTls.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Composition::Recognition
{

    /** @brief 构造 ShadowTLS 服务端载体接入回调时的配置错误。 */
    enum class ShadowtlsCarrierBuildError : std::uint8_t
    {
        /** @brief 未提供 ShadowTLS 密码。 */
        MissingPassword,
        /** @brief 未提供握手目标拨号回调。 */
        MissingDial,
        /** @brief 握手目标的主机或端口无效。 */
        InvalidDestination,
    };

    /** @brief 配置 ShadowTLS 握手目标、密码和拨号函数。 */
    struct ShadowtlsCarrierOptions final
    {
        /** @brief 握手目标，须包含主机和端口。 */
        std::string HandshakeDest;
        /** @brief 接入配置使用的 ShadowTLS 密码。 */
        std::string Password;
        /** @brief 连接握手目标的委托拨号回调。 */
        Prism::Network::DialStreamFn Dial;
    };

    namespace detail
    {

        /** @brief 保存 ShadowTLS 握手目标的主机与端口。 */
        struct ShadowtlsHostPort final
        {
            /** @brief 解析得到的拥有型主机文本。 */
            std::string Host;
            /** @brief 解析得到的目标端口。 */
            std::uint16_t Port{0};
        };

        /** @brief 持有 ShadowTLS 握手目标及其拨号函数。 */
        struct ShadowtlsDialTarget final
        {
            /** @brief 用于连接目标的委托拨号回调。 */
            Prism::Network::DialStreamFn Dial;
            /** @brief 拨号时借用至完成的拥有型目标。 */
            Prism::Network::Target Target;

            /** @brief 按值保存 ShadowTLS 目标拨号请求。 */
            struct Request final
            {
                /** @brief 本次请求持有的委托拨号回调。 */
                Prism::Network::DialStreamFn Dial;
                /** @brief 本次请求持有的目标，拨号完成前保持有效。 */
                Prism::Network::Target Target;
            };

            /**
             * @brief 委托拨号并将结果适配为 ShadowTLS 载体。
             * @param Value 按值持有非空拨号回调和目标，覆盖异步拨号期间。
             * @return 等待拨号结束；成功交付载体，拨号失败或空载体返回对应故障。
             * @note 委托拨号抛出的异常不在此转换。
             */
            [[nodiscard]] static auto Run(Request Value)
                -> boost::asio::awaitable<Prism::Shadowtls::Result<Prism::SharedIoTransport>>;

            /**
             * @brief 复制目标和回调并生成委托拨号任务。
             * @param 1 调用方提供的握手字节视图；此适配器不读取或保留。
             * @return 等待拨号结束；成功交付载体，否则返回故障。
             */
            [[nodiscard]] auto operator()(std::span<const std::uint8_t>) const
                -> boost::asio::awaitable<Prism::Shadowtls::Result<Prism::SharedIoTransport>>;
        };

        /**
         * @brief 解析十进制端口号。
         * @param Value 调用期间借用的端口文本。
         * @return 1 至 65535 的端口；空值、格式错误或越界时返回空值。
         */
        [[nodiscard]] auto ParseShadowtlsPort(std::string_view Value)
            -> std::optional<std::uint16_t>;

        /**
         * @brief 按 host:port 或 [host]:port 拆分握手目标。
         * @param Value 调用期间借用的目标文本。
         * @return 拥有型主机与端口；格式或端口无效时返回空值。
         * @note 此步骤不验证主机能否解析或连接。
         */
        [[nodiscard]] auto ParseShadowtlsHostPort(std::string_view Value)
            -> std::optional<ShadowtlsHostPort>;

    } // namespace detail

    /**
     * @brief 构造连接真实 ShadowTLS ServerSession 的接入回调。
     * @param Options 按值接收的目标、密码和拨号能力；回调持有运行所需状态。
     * @return 成功返回接入回调；密码、拨号能力或目标无效时返回对应错误。
     * @note 回调持有会话和配置，实际握手及运行期失败委托给 ShadowTLS 服务端会话。
     * @note 返回等待体后可释放回调副本；等待体按值持有会话和配置。
     */
    [[nodiscard]] auto MakeConfiguredShadowtlsServerAccept(ShadowtlsCarrierOptions Options)
        -> std::expected<CarrierAcceptFn, ShadowtlsCarrierBuildError>;

} // namespace Prism::Composition::Recognition
