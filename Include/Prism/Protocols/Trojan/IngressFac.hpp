/** @file IngressFac.hpp @brief Trojan 唯一 bound owner 接入与 session 退休入口。 */
#pragma once

#include <Prism/Protocols/Trojan/Binding.hpp>
#include <Prism/Contract/Ingress/MuxRootReq.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <string_view>
#include <utility>

namespace Prism::Trojan
{
    /** @brief 使用绑定的 Trojan 配置接入连接并装配数据面。 */
    class IngressFac final : public Prism::Contract::StrmFact
    {
    public:
        /** @brief 释放工厂对共享绑定的引用。 */
        ~IngressFac() override;

        /**
         * @brief 接入并认证连接，构造请求对应的数据面。
         * @param Input 按值接收的连接、元数据和资源。
         * @return 等待接入结束，交付数据面或接入错误。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<Prism::Contract::AcceptOutcome> override;

        /**
         * @brief 查询协议名称。
         * @return 指向静态名称的视图。
         */
        [[nodiscard]] auto Name() const
            -> std::string_view override;

        /** @brief 请求关闭共享绑定。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 等待共享绑定排空。
         * @return 等待排空结束，失败时返回对应错误。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询共享绑定是否退休。
         * @return 已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 获取绑定所属的代次使用状态。
         * @return 共享状态；绑定释放后为空。
         */
        [[nodiscard]] auto GenerationUseState() const noexcept
            -> std::shared_ptr<Prism::Foundation::GenerationUseState>;

    private:
        friend class Binding;

        /**
         * @brief 创建共享绑定材料的入站工厂。
         * @param Owner 按值接收的共享协议绑定。
         * @param Route 按值接收的可选多路复用路由。
         */
        IngressFac(std::shared_ptr<const Binding> Owner, IngressRoute Route);

        /**
         * @brief 在入站载体上执行 Trojan 接入和认证。
         * @param Inbound 借用的共享载体，须保持有效至协程结束。
         * @param Configuration 借用的服务端配置，须保持有效至协程结束。
         * @return 等待接入结束；成功返回连接，失败或异常返回对应错误。
         */
        [[nodiscard]] static auto AcceptConnection(const Prism::SharedIoCarrier& Inbound,
                                                   const ServerConfig& Configuration)
            -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;

        /**
         * @brief 将新连接登记给接入尝试和退休票据。
         * @param Admission 接收连接登记的入站退休票据。
         * @param Attempt 接收连接登记的协议接入尝试。
         * @param Connection 调用期间借用的共享连接。
         * @return 登记成功时无值，失败时返回对应错误。
         */
        [[nodiscard]] static auto Track(Prism::Contract::InboundAdm& Admission,
                                        Binding::AcceptAttempt& Attempt,
                                        const Prism::SharedIoCarrier& Connection)
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 持有构建 Trojan 数据面所需的接入结果和请求元数据。 */
        struct PlaneBuildRequest final
        {
            /** @brief 已接入并认证的连接。 */
            AcceptedConnection Accepted;
            /** @brief 按值持有的入站请求元数据。 */
            Prism::Contract::ReqMeta Metadata;
            /** @brief 同步构建期间借用的路由。 */
            const IngressRoute& Route;
            /** @brief 同步构建期间借用的数据报服务。 */
            const Prism::Contract::DatagramServices& Datagrams;
            /** @brief 多路复用根创建使用的共享 owner。 */
            std::shared_ptr<Prism::Contract::MuxRootCreateOwner> RootOwner;
            /** @brief 配置代次使用状态。 */
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        };

        /**
         * @brief 根据已接入连接和路由构造 Trojan 数据面。
         * @param Input 按值接收的连接、元数据和路由依赖。
         * @return 成功返回数据面，目标或路由准备失败时返回错误。
         */
        [[nodiscard]] auto BuildPlane(PlaneBuildRequest Input) const
            -> std::expected<Prism::Contract::ProtocolDataPlane, Prism::Fault::Failure>;

        /** @brief 保活协议材料和接入生命周期的共享绑定。 */
        std::shared_ptr<const Binding> Binding_;
        /** @brief 本工厂使用的多路复用路由。 */
        IngressRoute Route_;
    };

}
