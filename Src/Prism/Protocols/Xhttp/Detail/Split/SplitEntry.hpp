/**
 * @file SplitEntry.hpp
 * @brief XHTTP Split 服务端 TLS 与请求流接纳工厂。
 */
#pragma once

#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Protocols/Xhttp/Detail/Split/Server.hpp>
#include <Prism/Protocols/Xhttp/Detail/Split/WireWriter.hpp>
#include <Prism/Protocols/Xhttp/Detail/AcceptLink.hpp>
#include <Prism/Protocols/Xhttp/Detail/RetireCtrl.hpp>
#include <Prism/Transport/Encrypted.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Xhttp::Detail
{

    /** @brief 保存 Split 服务端状态与初始化配置。 */
    struct SplitServerInitialization final
    {
        /** @brief 按值持有的非空服务端状态及其加密传输。 */
        std::shared_ptr<SplitSrv> State;
        /** @brief 移入服务端状态的 XHTTP 配置。 */
        Config Configuration;
    };

    /**
     * @brief 初始化服务端 HTTP/2 会话、通道及帧回调。
     * @param Request 按值接收的状态和配置；状态与加密传输不能为空。
     */
    auto InitializeSplitServerState(SplitServerInitialization Request)
        -> void;

    /**
     * @brief 处理驱动异常并尝试通知驱动完成。
     * @param State 同步借用的非空服务端状态。
     * @param Exception 驱动协程异常，可为空。
     */
    auto CompleteSplitServerDriver(const std::shared_ptr<SplitSrv>& State,
                                   std::exception_ptr Exception)
        -> void;

    /**
     * @brief 在加密传输执行器上启动服务端驱动。
     * @param State 同步借用的非空服务端状态；协程和回调另行持有。
     */
    auto StartSplitServerDriver(const std::shared_ptr<SplitSrv>& State)
        -> void;

    /** @brief XHTTP Split 服务端接入输入，借用 TLS 上下文。 */
    struct XhttpSplitAcceptRequest final
    {
        /** @brief 按值持有的原始底层传输。 */
        SharedIoCarrier Raw;
        /** @brief 借用的 TLS 上下文，须有效至接入结束。 */
        Net::ssl::context& SslContext;
        /** @brief 按值接收的 XHTTP 配置。 */
        Config Configuration;
    };

    /** @brief XHTTP Split 服务端 TLS、h2 和上传/下载流匹配编排。 */
    class SplitEntry final : public std::enable_shared_from_this<SplitEntry>
    {
    public:
        /**
         * @brief 接收服务端接入输入。
         * @param Request 按值接收的输入；TLS 上下文须保持有效至接入结束。
         */
        explicit SplitEntry(XhttpSplitAcceptRequest Request);

        /**
         * @brief 执行服务端 TLS 和 Split 请求接入。
         * @param Admission 接入 owner，须保持有效至协程结束。
         * @return 等待接入结束，交付已接收连接或错误。
         * @details 调用方须保持本对象有效至协程结束。
         */
        [[nodiscard]] auto Run(Prism::Contract::InboundAdm& Admission)
            -> Net::awaitable<ServerAcceptResult>;

    private:
        /**
         * @brief 执行 TLS 握手并等待 Split 服务端接入。
         * @param Admission 接入 owner，须有效至协程结束。
         * @return 等待接入结束；成功返回接入结果，失败返回错误。
         * @details 调用方须保持本对象有效至协程结束。
         */
        [[nodiscard]] auto RunCore(Prism::Contract::InboundAdm& Admission)
            -> Net::awaitable<ServerAcceptResult>;

        /**
         * @brief 尝试退休入站资源及已创建的服务端状态。
         * @param Admission 接入 owner，须有效至协程结束。
         * @param Cause 原始失败原因。
         * @return 等待退休尝试结束后返回处理后的失败值。
         * @details 调用方须保持本对象有效至协程结束。
         */
        [[nodiscard]] auto RetireFactoryFailure(Prism::Contract::InboundAdm& Admission,
                                                Prism::Fault::Failure Cause)
            -> Net::awaitable<Prism::Fault::Failure>;

    private:
        /** @brief 尚未移交 TLS 握手的底层传输。 */
        SharedIoCarrier Raw_;
        /** @brief 接入期间借用的 TLS 上下文。 */
        Net::ssl::context& SslCtx_;
        /** @brief 此次接入使用的 XHTTP 配置。 */
        Config Cfg_;
        /** @brief 服务端状态的退休控制器。 */
        std::shared_ptr<RetireCtrl<SplitSrv>> Retirement_;
    };

} // namespace Prism::Xhttp::Detail
