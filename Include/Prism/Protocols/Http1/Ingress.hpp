/**
 * @file Ingress.hpp
 * @brief HTTP/1.1 入站代理协议的唯一 typed Accept owner。
 */

#pragma once

#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Http1/ServerConn.hpp>
#include <Prism/Foundation/Utility/Http/RspFraming.hpp>
#include <Prism/Protocols/Http1/Forward/Response/Transport.hpp>

#include <boost/asio/awaitable.hpp>

#include <memory>
#include <string>
#include <string_view>

namespace Prism::Http11
{

    namespace Net = boost::asio;

    /**
     * @brief HTTP/1.1 入站认证的 typed 配置。
     */
    struct IngressOptions final
    {
        /** @brief 是否要求代理 Basic 认证。 */
        bool RequireAuth{false};
        /** @brief 工厂共享持有的认证器。 */
        Prism::SharedAuthenticator Authenticator{};
    };

    /**
     * @brief HTTP/1.1 CONNECT 和普通正向代理的唯一接入工厂。
     * @details 认证成功的账户租约随数据面移交。
     */
    class Ingress final : public Prism::Contract::StrmFact
    {
    public:
        /**
         * @brief 保存 HTTP 入站认证选项。
         * @param Options 按值接收的认证配置。
         */
        explicit Ingress(IngressOptions Options);

        /**
         * @brief 读取并认证一个 HTTP/1.1 入站请求。
         * @param Input 按值接收的入站传输、字节池和请求元数据。
         * @return 等待接入结束；成功返回数据面，失败返回错误且不发布可转发数据面。
         * @details 成功后数据面负责传输的关闭交接。
         * @note 调用者须保持工厂存活，直到协程结束。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<Prism::Contract::AcceptOutcome> override;

        /**
         * @brief 获取 HTTP 入站协议名称。
         * @return 指向静态字符串 http 的视图。
         */
        [[nodiscard]] auto Name() const
            -> std::string_view override
        {
            return "http";
        }

    private:
        /**
         * @brief 保存拒绝入站请求所需的响应和错误。
         * @note 借用的服务端、接纳状态及响应文本须保持有效至拒绝协程结束。
         */
        struct Http1Rejection final
        {
            /** @brief 借用的 HTTP 服务端连接。 */
            Prism::Http11::ServerConn& Server;
            /** @brief 借用的入站接纳与拒绝状态。 */
            Prism::Contract::InboundAdm& Admission;
            /** @brief 借用至拒绝处理完成的响应文本。 */
            std::string_view Response;
            /** @brief 发送响应前保存的拒绝原因。 */
            Prism::Fault::Failure Failure;
        };

        /**
         * @brief 尝试发送拒绝响应，然后拒绝入站接入。
         * @param Request 包含借用连接、接纳状态和响应的请求。
         * @return 等待响应和拒绝处理；返回接入失败结果。
         */
        [[nodiscard]] static auto RejectWithResponse(Http1Rejection Request)
            -> Net::awaitable<Prism::Contract::AcceptOutcome>;

        /** @brief 记录响应封装所需的隧道、HEAD 和升级标记。 */
        struct ResponsePlan final
        {
            /** @brief 是否按 CONNECT 隧道处理响应。 */
            bool Tunnel{false};
            /** @brief 原请求是否使用 HEAD 方法。 */
            bool Head{false};
            /** @brief 是否允许响应升级协议。 */
            bool Upgrade{false};
        };

        /**
         * @brief 装配单个拨号后响应和普通请求出站 framing callback；消费次数由 Runtime DataPlane contract 约束。
         * @param[in,out] Plane 接收回调的数据面。
         * @param Plan 隧道、HEAD 和升级响应标记。
         * @note factory 内不重复调度回调。
         */
        static auto ConfigureResponse(Prism::Contract::ProtocolDataPlane &Plane,
                                      const ResponsePlan Plan)
            -> void;

        /**
         * @brief 按拨号结果发送隧道成功或网关失败响应。
         * @param Client 按值持有的客户端载体。
         * @param IsTunnel 是否为 CONNECT 隧道。
         * @param Failure 拨号结果。
         * @return 等待所需响应发送；无需回复时返回成功，否则返回发送结果。
         */
        [[nodiscard]] static auto SendDeferredReply(
            Prism::SharedIoCarrier Client,
            const bool IsTunnel,
            Prism::Fault::Failure Failure)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 为普通代理出站连接装配响应 framing。
         * @param Outbound 按值持有的出站载体。
         * @param Plan 请求方法和升级标记。
         * @return 包装后的共享载体。
         */
        [[nodiscard]] static auto DecorateResponse(
            Prism::SharedIoCarrier Outbound,
            const ResponsePlan Plan)
            -> Prism::SharedIoCarrier;

        /** @brief 工厂持有的入站认证配置。 */
        IngressOptions Options_;
    };

} // namespace Prism::Http11
