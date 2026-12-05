/** @file IngressFac.hpp @brief VMess 唯一 bound owner 接入与 session 退休入口。 */
#pragma once

#include <Prism/Protocols/Vmess/Binding.hpp>
#include <Prism/Contract/Ingress/MuxRootReq.hpp>
#include <Prism/Transport/ReplayIo.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <string_view>
#include <utility>

namespace Prism::Vmess
{
    namespace Net = boost::asio;

    /** @brief 通过共享 VMess binding 接入流并管理会话退休。 */
    class IngressFac final : public Prism::Contract::StrmFact
    {
    public:
        /** @brief 释放工厂持有的绑定引用。 */
        ~IngressFac() override;

        /**
         * @brief 认证入站连接并发布协议数据面。
         * @param Input 按值接收的入站载体、元数据和字节池。
         * @return 等待接入完成；成功返回数据面，失败返回相应错误。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<Prism::Contract::AcceptOutcome> override;

        /**
         * @brief 获取协议名称。
         * @return 指向静态字符串的 vmess 名称。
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
         * @brief 保存接入使用的共享绑定和路由。
         * @param Owner 按值持有的协议绑定。
         * @param Route 按值持有的入站路由。
         */
        IngressFac(std::shared_ptr<const Binding> Owner, IngressRoute Route);

        /**
         * @brief 为入站载体创建候选认证用的可回放包装。
         * @param Inbound 被共享持有的入站载体。
         * @param Bytes 按值传入的字节池。
         * @return 成功返回包装，创建失败返回错误。
         */
        [[nodiscard]] static auto CreateReplay(const Prism::SharedIoCarrier& Inbound,
                                               std::shared_ptr<Prism::Memory::BytePool> Bytes)
            -> std::expected<std::shared_ptr<Prism::Transport::ReplayIo>, Prism::Fault::Failure>;

        /**
         * @brief 向绑定和入站接入过程登记载体。
         * @param[in,out] Admission 管理本次入站资源的接入状态。
         * @param[in,out] Attempt 持有绑定侧登记入口的接入尝试。
         * @param Transport 要登记的共享载体。
         * @return 两侧登记成功返回空结果，否则返回错误。
         */
        [[nodiscard]] static auto Track(Prism::Contract::InboundAdm& Admission,
                                        Binding::AcceptAttempt& Attempt,
                                        const Prism::SharedIoCarrier& Transport)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 依次使用凭据尝试 VMess 握手并在可重试认证失败时回放。
         * @param Replay 可回放入站载体；借用至协程完成。
         * @param Configuration 借用至协程完成的服务端配置。
         * @param CredentialScope 借用至协程完成的凭据范围。
         * @return 等待认证结束；成功返回会话，失败返回错误。
         */
        [[nodiscard]] static auto AcceptCandidate(const std::shared_ptr<Prism::Transport::ReplayIo>& Replay,
                                                  const ServerConfig& Configuration,
                                                  const Prism::Account::CredentialIndexView& CredentialScope)
            -> Net::awaitable<std::expected<AcceptedSession, Prism::Fault::Failure>>;

        /** @brief 持有构建 VMess 数据面所需的接入结果和请求元数据。 */
        struct PlaneBuildRequest final
        {
            /** @brief 按值持有的握手结果。 */
            AcceptedSession Accepted;
            /** @brief 待传入数据面会话的请求元数据。 */
            Prism::Contract::ReqMeta Metadata;
            /** @brief 构造期间借用的入站路由。 */
            const IngressRoute& Route;
            /** @brief 构造期间借用的数据报服务。 */
            const Prism::Contract::DatagramServices& Datagrams;
            /** @brief 多路复用根创建过程的共享所有者。 */
            std::shared_ptr<Prism::Contract::MuxRootCreateOwner> RootOwner;
            /** @brief 多路复用根使用的代次状态。 */
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        };

        /** @brief 从唯一握手结果取出真实连接，并保留 UDP 包连接 owner。 */
        struct AcceptedConnectionTake final
        {
            /** @brief 接收数据报连接所有者的借用输出位置。 */
            SharedDgram& Datagram;

            /**
             * @brief 移出流握手结果中的连接。
             * @param[in,out] Session 可移出连接的流会话结果。
             * @return 移出的共享流连接。
             */
            [[nodiscard]] auto operator()(AcceptedConnection& Session) const
                -> SharedConn
            {
                return std::move(Session.Connection);
            }

            /**
             * @brief 保存数据报连接并取得其底层会话连接。
             * @param[in,out] Session 可移出连接的数据报会话结果。
             * @return 会话连接；数据报连接为空时返回空指针。
             */
            [[nodiscard]] auto operator()(AcceptedDatagram& Session) const
                -> SharedConn
            {
                Datagram = std::move(Session.Connection);
                if (!Datagram)
                {
                    return {};
                }
                return Datagram->SessionConnection();
            }
        };

        /**
         * @brief 根据握手命令构建流、数据报或多路复用数据面。
         * @param Input 按值接收的握手结果、元数据及借用服务。
         * @return 成功返回协议数据面，构造失败返回错误。
         */
        [[nodiscard]] auto BuildPlane(PlaneBuildRequest Input) const
            -> std::expected<Prism::Contract::ProtocolDataPlane, Prism::Fault::Failure>;

        /** @brief 工厂共享持有的协议绑定。 */
        std::shared_ptr<const Binding> Binding_;
        /** @brief 工厂持有的入站路由。 */
        IngressRoute Route_;
    };

}
