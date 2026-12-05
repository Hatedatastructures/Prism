/**
 * @file TlsHelpers.hpp
 * @brief 构造具体 TLS carrier 的服务端接入回调。
 */

#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <cstdint>
#include <memory>
#include <utility>

#include <Prism/Composition/Recognition/TlsModel.hpp>
#include <Prism/Protocols/Gun/Gun.hpp>
#include <Prism/Protocols/Reality/Prepared.hpp>
#include <Prism/Protocols/Shadowtls/Shadowtls.hpp>
#include <Prism/Protocols/Ws/WsStream.hpp>
#include <Prism/Protocols/Xhttp/Xhttp.hpp>

namespace Prism::Composition::Recognition
{

    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    /** @brief 已通过 Application 配置校验的 Gun 服务模式。 */
    enum class GunServerMode : std::uint8_t
    {
        /** @brief 使用 GunLite 服务端接入。 */
        GunLite,
        /** @brief 使用 gRPC 流式传输接入。 */
        Grpc,
    };

    /**
     * @struct GunServerAcceptOptions
     * @brief 按值持有已解析模式和配置的 Gun carrier 冷装配材料。
     */
    struct GunServerAcceptOptions final
    {
        /**
         * @brief 按值保存 Gun 服务端接入材料。
         * @param TlsContextValue 共享 TLS 上下文；可为空，接入时会失败。
         * @param ConfigValue 按值接收的 Gun 配置。
         * @param ModeValue 选择 GunLite 或 gRPC 接入模式。
         */
        GunServerAcceptOptions(std::shared_ptr<Net::ssl::context> TlsContextValue,
                               Prism::Gun::Config ConfigValue, const GunServerMode ModeValue)
            : TlsContext(std::move(TlsContextValue)), Config(std::move(ConfigValue)), Mode(ModeValue)
        {
        }

        /** @brief 接入时使用的共享 TLS 上下文；可为空。 */
        std::shared_ptr<Net::ssl::context> TlsContext;
        /** @brief 按值保存的 Gun 路径和服务配置。 */
        Prism::Gun::Config Config;
        /** @brief 接入回调选择的服务模式。 */
        GunServerMode Mode;
    };

    /**
     * @brief 创建 ShadowTLS v3 服务端 carrier 接入回调。
     * @param Options 按值接收的 relay 目标拨号选项。
     * @param Config 按值接收的 ShadowTLS 认证配置。
     * @return 持有 session 和配置的回调；调用时委托服务端会话并将失败写入载体结果。
     * @details 取消、半关闭和最终关闭由协议 owner 负责。
     */
    [[nodiscard]] auto MakeShadowtlsServerAccept(Prism::Shadowtls::ServerOptions Options,
                                                 Prism::Shadowtls::ServerConfig Config)
        -> CarrierAcceptFn;

    /**
     * @brief 创建 WebSocket 服务端 carrier 接入回调。
     * @param TlsContext 按值复制的 TLS context shared owner；可为空表示明文 WS。
     * @param Config WebSocket path/Host 约束，按值进入 callback frame。
     * @return 在入站执行器执行 HTTP Upgrade 的回调；同一 Bytes owner 交给 TLS 和 WS 连接。
     * @details ConnClose 负责半关闭和最终关闭。
     * @note 取消只影响在途操作；Session 在自身生命周期内持有 BytePool owner。
     */
    [[nodiscard]] auto MakeWebsocketServerAccept(std::shared_ptr<Net::ssl::context> TlsContext,
                                                 Prism::Ws::ServerOptions Config)
        -> CarrierAcceptFn;

    /**
     * @brief 创建 XHTTP 服务端 carrier 接入回调。
     * @param TlsContext 按值复制的服务端 TLS context shared owner；空值时接入失败并尝试退休输入。
     * @param Config XHTTP path/authority/mode 约束，按值进入 callback frame。
     * @return 在 carrier commit 阶段执行 TLS 和 HTTP/2 握手的回调，不借用 Application 配置。
     * @details 取消、半关闭和最终关闭由协议 owner 负责。
     */
    [[nodiscard]] auto MakeXhttpServerAccept(std::shared_ptr<Net::ssl::context> TlsContext,
                                             Prism::Xhttp::Config Config)
        -> CarrierAcceptFn;

    /**
     * @brief 创建 Gun 服务端 carrier 接入回调。
     * @param Options 已完成校验并按值拥有的 TLS/Gun/mode 材料。
     * @return 持有材料的接入回调；成功交付载体，握手失败返回相应故障。
     * @note 缺少 TLS 上下文或模式无效时返回 NotSupported，并尝试退休输入。
     */
    [[nodiscard]] auto MakeGunServerAccept(GunServerAcceptOptions Options)
        -> CarrierAcceptFn;

    /**
     * @brief 创建使用已准备 ClientHello 的 Reality 接入回调。
     * @param Config 按值接收并由回调持有的 Reality 配置。
     * @return 接入回调；输入或预处理特征无效时返回故障并尝试退休入站载体。
     * @note 非空 PreparedState 须指向 ClientHelloFeatures；后续握手委托 Reality owner。
     * @note 调用所得协程完成前，须保持被调用的回调对象有效。
     */
    [[nodiscard]] auto MakeRealityServerAccept(Prism::Reality::PreparedConfig Config)
        -> CarrierAcceptPreparedFn;

    /**
     * @brief 构造唯一 Native TLS 服务端 carrier callback。
     * @param TlsContext 按值接管的 shared SSL context；空值仍返回 typed callback，
     *        接入时报告失败并尝试退休输入。
     * @return 持有 context 的回调；在入站执行器执行，须完成 TLS 握手，不允许明文直通。
     * @details 可选 TLS 前缀探测由 Transport 负责。
     */
    [[nodiscard]] auto MakeNativeTlsServerAccept(std::shared_ptr<Net::ssl::context> TlsContext)
        -> CarrierAcceptFn;

} // namespace Prism::Composition::Recognition
