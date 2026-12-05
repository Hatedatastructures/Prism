/**
 * @file IngressFac.hpp
 * @brief TrustTunnel 认证载体与协议准入工厂。
 */

#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Protocols/Trusttunnel/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Trusttunnel
{

    namespace Net = boost::asio;

    class AuthenticatedTransport;

    namespace Detail
    {
        class Http2Accept;
        class CarrOwner;
    }

    struct WireAuth;

    /**
     * @brief 将服务端配置和认证器封装为共享 wire 认证绑定。
     * @param Configuration 按值接收的服务端配置。
     * @param Authenticator 按值接收的共享认证器。
     * @return 新建的只读认证绑定；分配失败时可能抛出异常。
     */
    [[nodiscard]] auto MakeWireAuthBinding(ServerConfig Configuration,
                                           Prism::SharedAuthenticator Authenticator)
        -> std::shared_ptr<const WireAuth>;

    using SharedWireAuthBinding = std::shared_ptr<const WireAuth>;

    /**
     * @class AuthenticatedTransport
     * @brief 持有已完成 wire 认证的 HTTP/2 载体及目标。
     * @details 认证绑定由载体 owner 持有至退休。
     */
    class AuthenticatedTransport final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 获取认证载体的执行器。
         * @return 创建载体时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 获取载体及其前门的活动状态。
         * @return 共享持有的活动对象。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        /**
         * @brief 查询关闭是否由外部回执确认。
         * @return 此载体始终返回 true。
         */
        [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
            -> bool override
        {
            return true;
        }

        /**
         * @brief 部分读取；结果与借用沿正式前门交付一次。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数和错误的完成处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 部分写入；保留 carrier 侧短写语义。
         * @param Buffer 待写数据，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数和错误的完成处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 真实写半关闭：只提交 END_STREAM，保留反向读取能力。
         * @param Handler 接收写半关闭结果的完成处理器。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 稳态 relay 直通借用：转发到底层 HTTP/2 stream 传输；carrier 退休后拒绝。
         * @return 成功返回底层 relay 流；载体退休、缺失或借用失败时为空。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

        /**
         * @brief 交付 carrier 关闭；实际退出由 carrier driver 生命周期另行等待。
         * @return 关闭请求的受理结果，失败时携带错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 可重复取消 carrier 挂起操作；成功只表示命令已接管。
         * @return 取消请求的受理结果，失败时携带错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 向仍存在的下层载体设置超时。
         * @param Timeout 传给下层载体的超时。
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void override;

        /**
         * @brief 查询载体是否仍可用。
         * @return owner 未退休且下层载体打开时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override;

        /**
         * @brief 借用当前下层载体。
         * @return 下层载体指针；退休释放后可能为空，使用期间须由 owner 保持有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override;

        /**
         * @brief 借用只读的当前下层载体。
         * @return 下层载体指针；退休释放后可能为空，使用期间须由 owner 保持有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override;

        /**
         * @brief 借用握手中的目标 authority。
         * @return 目标视图，随当前对象销毁而失效。
         */
        [[nodiscard]] auto Authority() const noexcept
            -> std::string_view
        {
            return Authority_;
        }

    private:
        friend class Detail::Http2Accept;
        friend class IngressFac;

        /**
         * @brief 保存认证载体 owner 和目标 authority。
         * @param Owner 按值持有的非空载体所有者。
         * @param Authority 按值持有的目标地址文本。
         */
        AuthenticatedTransport(std::shared_ptr<Detail::CarrOwner> Owner, std::string Authority);

        /**
         * @brief 在握手阶段创建认证载体。
         * @param Owner 按值持有的载体所有者。
         * @param Authority 按值持有的目标地址文本。
         * @return 必需的 owner、载体、目标和绑定均存在时返回载体，否则为空。
         */
        [[nodiscard]] static auto CreateForHandshake(std::shared_ptr<Detail::CarrOwner> Owner,
                                                     std::string Authority)
            -> std::shared_ptr<AuthenticatedTransport>;

        /**
         * @brief 借用当前 owner 的认证绑定。
         * @return 绑定引用；物理退休后可能为空，引用有效期不超过 owner。
         */
        [[nodiscard]] auto Binding() const noexcept
            -> const SharedWireAuthBinding&;

        /** @brief 认证载体创建时保存的执行器。 */
        ExecutorType Executor_;
        /** @brief 共享持有的 HTTP/2 载体所有者。 */
        std::shared_ptr<Detail::CarrOwner> Owner_;
        /** @brief 握手中确认的目标 authority。 */
        std::string Authority_;
        /** @brief 前门和下层载体组合的活动状态。 */
        std::shared_ptr<Prism::Contract::CarrAct> Activity_;
    };

    /**
     * @struct IngressOptions
     * @brief TrustTunnel 准入使用的 wire 配置与账户认证绑定。
     */
    struct IngressOptions final
    {
        /** @brief 用于核对载体身份的共享认证绑定。 */
        SharedWireAuthBinding Binding{};
    };

    /**
     * @class IngressFac
     * @brief 认证 TrustTunnel 载体并创建入站协议数据面。
     * @details 只接受绑定一致的认证载体。
     */
    class IngressFac final : public Prism::Contract::StrmFact
    {
        using Failure = Prism::Fault::Failure;

    public:
        /**
         * @brief 保存准入使用的认证绑定。
         * @param Options 按值移交的准入选项。
         */
        explicit IngressFac(IngressOptions Options) : Options_(std::move(Options))
        {
        }

        /**
         * @brief 核验认证载体和绑定，并构造入站数据面。
         * @param Input 按值接收的载体、字节池及请求信息。
         * @return 等待认证及接入处理；成功返回数据面，失败返回错误。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<
            std::expected<Prism::Contract::ProtocolDataPlane, Prism::Fault::Failure>> override;

        /**
         * @brief 获取 TrustTunnel 协议名称。
         * @return 指向静态字符串 trusttunnel 的视图。
         */
        [[nodiscard]] auto Name() const
            -> std::string_view override
        {
            return "trusttunnel";
        }

    private:
        /**
         * @brief 在 TrustTunnel wire 错误边界映射正式 typed Failure 分类。
         * @param Error 待映射的协议错误。
         * @return 对应的类型化失败。
         */
        [[nodiscard]] static auto ToAdmissionFailure(const Prism::Error Error) noexcept
            -> Failure;

        /** @brief 保存目标主机和端口。 */
        struct Authority final
        {
            /** @brief 目标主机文本。 */
            std::string Host;
            /** @brief 目标端口。 */
            std::uint16_t Port{0};
        };

        /**
         * @brief 解析包含端口的目标 authority。
         * @param Value 调用期间借用的主机和端口文本。
         * @return 格式和端口有效时返回目标，否则为空。
         */
        [[nodiscard]] static auto ParseAuthority(const std::string_view Value)
            -> std::optional<Authority>;

        /** @brief 工厂持有的认证绑定配置。 */
        IngressOptions Options_;
    };

} // namespace Prism::Trusttunnel
