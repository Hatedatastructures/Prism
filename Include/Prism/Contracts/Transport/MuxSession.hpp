/**
 * @file MuxSession.hpp
 * @brief 唯一多路复用根的协议执行和最终关闭契约。
 */
#pragma once
#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Contracts/Plane/RequestMetadata.hpp>
#include <Prism/Contracts/Plane/StreamCatalog.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>

namespace Prism::Contract
{
    /** @brief 正式 Run 接管根账户租约和同代状态；metadata 只观察，Request 不 Acquire。 */
    struct MuxRootRequest final
    {
        /** @brief Run 按值消费的根账户租约。 */
        Prism::Account::AccountLease Lease;
        /** @brief 只供观察的入站请求元数据。 */
        RequestMetadata Metadata;
        /** @brief 会话管理查询 owner；只登记真实 live child，不拥有 stream 资源。 */
        std::shared_ptr<Ingress::StreamCatalog> StreamCatalogOwner;
        /** @brief 所属配置代次；须与 RootOpts 同指针，由 Run admission 取得租约。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
    };

    /**
     * @brief 协议根拥有 frame、writer、child、DNS/relay 与终止任务，Runtime 只调用本契约。
     * @details 最终关闭归协议 owner。
     * @note 根无全局半关闭，可靠 child 按各 wire 实现 Shutdown，不影响兄弟。
     */
    class MuxSession
    {
    public:
        /** @brief 销毁多路复用会话。 */
        virtual ~MuxSession() = default;

        /**
         * @brief 提供根 frame、writer、child 和 FIN 的真实退栈能力。
         * @return 共享的活动 owner；根租约和最终关闭仍归协议 owner。
         */
        [[nodiscard]] virtual auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> = 0;

        /**
         * @brief 在根传输 executor 运行会话并一次消费根账户租约。
         * @param Request 按值交接的根租约、元数据和同代状态。
         * @return 等待结束后，成功表示任务及 child/loop scope 已退栈、根租约已释放；
         *         失败保留首个领域码和可用 Native。
         * @note 调用者保活请求至 await 完成；协议 owner 持有执行器和异步状态直到 drain。
         */
        [[nodiscard]] virtual auto Run(MuxRootRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;

        /**
         * @brief 独立查询真实物理退休状态。
         * @return 已退休为 true，否则为 false；不能从历史 Run/Drain Failure 推导状态。
         */
        [[nodiscard]] virtual auto IsRetired() const noexcept
            -> bool = 0;

        /** @brief 显式取消根并发布取消结果，同时停止本根活动；可重复调用。 */
        virtual auto Cancel() noexcept
            -> void = 0;

        /** @brief 正常停止并排空本根，不把关闭本身记成显式取消；可重复调用。 */
        virtual auto Close() noexcept
            -> void = 0;
    };
} // namespace Prism::Contract
