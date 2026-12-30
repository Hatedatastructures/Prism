/**
 * @file Admission.hpp
 * @brief VLESS 唯一 bound owner 接入与 session 退休入口。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Transport/MuxRootTicket.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Packet/Binding.hpp>
#include <Prism/Protocols/Proxy/Vless/Binding.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <string_view>
#include <utility>

namespace Prism::Vless
{
    /**
     * @brief 构造 VLESS UDP 会话。
     * @param Carrier 共享持有的协议载体。
     * @param Target UDP 目标地址。
     * @param Binding 包服务与观测信息。
     * @return 新建的包会话。
     */
    [[nodiscard]] auto MakeDatagramSession(std::shared_ptr<Conn<>> Carrier, Address Target,
        Prism::Protocols::DatagramBinding Binding)
        -> std::shared_ptr<Prism::Contract::DatagramSession>;

    /** @brief 通过共享 VLESS binding 接入流并管理会话退休。 */
    class Ingress final : public Prism::Contract::StreamFactory
    {
    public:
        /** @brief 释放工厂持有的绑定引用。 */
        ~Ingress() override;

        /**
         * @brief 认证入站连接并发布协议数据面。
         * @param Input 按值接收的入站载体、元数据和字节池。
         * @return 等待接入完成；成功返回数据面，失败返回相应错误。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<Prism::Contract::AcceptOutcome> override;

        /**
         * @brief 获取协议名称。
         * @return 指向静态字符串的 vless 名称。
         */
        [[nodiscard]] auto Name() const
            -> std::string_view override;

        /** @brief 请求关闭共享 binding 及其已登记会话。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 关闭并排空共享 binding。
         * @return 等待排空完成后返回结果；失败时返回相应错误。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询共享 binding 的物理退休状态。
         * @return 已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 获取共享 binding 的 generation 使用状态。
         * @return 共享状态；绑定清理完成后为空。
         */
        [[nodiscard]] auto GenerationUseState() const noexcept
            -> std::shared_ptr<Prism::Foundation::GenerationUseState>;

    private:
        friend class Binding;

        /**
         * @brief 保存共享绑定与路由配置。
         * @param Owner 共享持有的绑定。
         * @param Route 入站路由选项。
         */
        Ingress(std::shared_ptr<const Binding> Owner, IngressRoute Route);

        /**
         * @brief 执行服务端握手并转换异常。
         * @param Inbound 借用的入站载体句柄，须保持有效至协程结束。
         * @param Configuration 借用的服务端配置，须保持有效至协程结束。
         * @return 等待握手结束；成功返回连接和请求，失败返回错误。
         */
        [[nodiscard]] static auto AcceptConnection(const Prism::SharedIoTransport& Inbound,
            const ServerConfig& Configuration)
            -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;

        /**
         * @brief 将连接登记到接入退休票据和入站准入。
         * @param Admission 本次入站准入。
         * @param Attempt 本次协议接入预约。
         * @param Connection 要登记的共享连接。
         * @return 登记成功时无值，失败时返回登记错误。
         */
        [[nodiscard]] static auto Track(Prism::Contract::InboundAdmission& Admission,
            Binding::AcceptAttempt& Attempt, const Prism::SharedIoTransport& Connection)
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 同步构造数据面所需的握手结果与路由材料。 */
        struct PlaneBuildRequest final
        {
            /** @brief 已完成握手的请求和连接。 */
            AcceptedConnection Accepted;
            /** @brief 入站请求元数据。 */
            Prism::Contract::RequestMetadata Metadata;
            /** @brief 借用的入站路由。 */
            const IngressRoute& Route;
            /** @brief 借用的包服务。 */
            const Prism::Contract::DatagramServices& Datagrams;
            /** @brief 共享持有的代次使用状态。 */
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
            /** @brief 创建 MUX 根时使用的共享退休 owner。 */
            std::shared_ptr<Prism::Contract::MuxRootCreateOwner> RootOwner;
        };

        /**
         * @brief 根据握手命令构造流、包或多路复用数据面。
         * @param Input 按值接收握手结果并借用路由和包服务。
         * @return 成功返回数据面，连接、目标或根创建失败时返回错误。
         */
        [[nodiscard]] auto BuildPlane(PlaneBuildRequest Input) const
            -> std::expected<Prism::Contract::ProtocolDataPlane, Prism::Fault::Failure>;

        /** @brief 共享持有的协议绑定。 */
        std::shared_ptr<const Binding> Binding_;
        /** @brief 当前工厂使用的路由配置。 */
        IngressRoute Route_;
    };

} // namespace Prism::Vless
