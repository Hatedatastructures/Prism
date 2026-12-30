/**
 * @file TransportRunner.hpp
 * @brief TLS 传输 owner 的私有执行入口声明。
 */
#pragma once

#include <Prism/Application/Composition/Recognition/Transport/TlsAdmission.hpp>

#include <memory>

namespace Prism::Composition::Recognition
{

    /**
     * @brief 等待 ShadowTLS 服务端接入。
     * @param Session 按值持有的非空服务端会话。
     * @param Config 按值接收的会话配置。
     * @param Input 按值接收的入站信息；本函数移交其中的载体。
     * @return 等待会话接入后返回载体，或映射后的领域与原生错误。
     */
    [[nodiscard]] auto RunShadowtlsServerAccept(std::shared_ptr<Prism::Shadowtls::ServerSession> Session,
        Prism::Shadowtls::ServerConfig Config, Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>;

    /**
     * @brief 等待可选 TLS 握手和 WebSocket 接入。
     * @param TlsContext 按值持有的 TLS 上下文；为空时使用明文载体。
     * @param Config 按值接收的 WebSocket 配置。
     * @param Input 按值接收的入站载体和字节池。
     * @return 等待接入后返回载体，或 TLS/协议错误。
     */
    [[nodiscard]] auto RunWebsocketServerAccept(std::shared_ptr<Net::ssl::context> TlsContext,
        Prism::Ws::ServerOptions Config, Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>;

    /**
     * @brief 等待 TLS 和 XHTTP 服务端接入。
     * @param TlsContext 按值持有的 TLS 上下文；为空时尝试退休输入并返回失败。
     * @param Config 按值接收的 XHTTP 配置。
     * @param Input 按值接收的入站载体和字节池。
     * @return 等待接入或拒绝处理后返回载体或错误。
     */
    [[nodiscard]] auto RunXhttpServerAccept(std::shared_ptr<Net::ssl::context> TlsContext,
        Prism::Xhttp::Config Config, Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>;

    /**
     * @brief 等待 TLS 和选定 Gun 服务端模式的接入。
     * @param Options 按值持有的 TLS、模式和服务配置。
     * @param Input 按值接收的入站载体和字节池。
     * @return 等待接入或拒绝处理后返回载体或错误。
     * @note 缺少 TLS 上下文或模式无效时尝试退休输入；退休尝试不保证物理关闭。
     */
    [[nodiscard]] auto RunGunServerAccept(GunServerAcceptOptions Options, Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>;

    /**
     * @brief 拒绝 Reality 输入并尝试退休载体。
     * @param Inbound 按值持有的入站载体，可为空。
     * @param Cause 按值接收的拒绝原因。
     * @return 等待退休尝试后返回接入失败结果；准备失败不证明物理关闭。
     */
    [[nodiscard]] auto RejectRealityAccept(Prism::SharedIoTransport Inbound, Prism::Fault::Failure Cause)
        -> Net::awaitable<Core::TransportAcceptResult>;

    /**
     * @brief 校验已准备的 ClientHello 并等待 Reality 接入，失败时按需透传至伪装目标。
     * @param Config 按值接收的 Reality 配置。
     * @param Fallback 可选伪装目标回落配置。
     * @param Input 按值接收的入站载体和预备状态；非空状态须为 ClientHelloFeatures。
     * @return 等待接入或拒绝处理后返回载体或错误；进入接入后失败不保证交回输入。
     */
    [[nodiscard]] auto RunRealityServerAccept(Prism::Reality::PreparedConfig Config,
        std::optional<RealityFallbackOptions> Fallback, Core::CarrierAcceptPreparedInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>;

    /**
     * @brief 执行 strict Native TLS 服务端传输 接入。
     * @param TlsContext 按值持有的服务端 SSL context。
     * @param Input 按值接管的入站传输与 Process 共享 BytePool 句柄。
     * @return 等待严格 TLS 握手后返回载体或保留 NativeError 的故障；缺少上下文时尝试退休输入。
     * @note 退休准备失败不证明底层关闭；成功后的最终关闭由 session owner 负责。
     * @details executor 与取消随传输传播。
     */
    [[nodiscard]] auto RunNativeTlsServerAccept(std::shared_ptr<Net::ssl::context> TlsContext,
        Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>;

} // namespace Prism::Composition::Recognition
