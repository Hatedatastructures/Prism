/** @file RootBind.hpp @brief Mux root 的正式注册 binding 与 nested-child factory。 */
#pragma once
#include <Prism/Contracts/Transport/MuxRootTicket.hpp>
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Protocols/Transport/Mux/Root/Options.hpp>
#include <Prism/Protocols/Transport/Mux/Root/Registry.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Mux
{
    namespace Net = boost::asio;

    /** @brief Binding 接受后交给调用方的正式 root session 与入站 data plane。 */
    struct RootCreateResult final
    {
        /** @brief 创建成功的根会话共享句柄。 */
        std::shared_ptr<Prism::Contract::MuxSession> Session;
        /** @brief 与根会话一起移交的数据面。 */
        Prism::Contract::ProtocolDataPlane Plane;
    };

    /**
     * @brief 创建由唯一 AnyTLS 父 stream ticket 拥有的嵌套 root。
     * @details 嵌套根不登记到全局目录。
     */
    class NestedRootFactory final
    {
    public:
        /**
         * @brief 保存嵌套根会话配置。
         * @param Options 按值持有的配置。
         */
        explicit NestedRootFactory(RootOpts Options) : Options_(std::move(Options))
        {
        }

        /**
         * @brief 从已预约的请求创建嵌套根会话。
         * @param[in,out] Request 保存传输、租约和同代状态的创建请求。
         * @return 成功时返回根会话；配置、代际或创建失败时返回错误。
         */
        [[nodiscard]] auto Create(Prism::Contract::MuxRootTicket& Request)
            -> std::expected<std::shared_ptr<Prism::Contract::MuxSession>, Prism::Fault::Failure>;

    private:
        /** @brief 创建嵌套根时使用的配置。 */
        RootOpts Options_;
    };

    /**
     * @brief 冷路径 typed mux factory 与全局 RootSession 生命周期目录。
     * @details 目录保留根会话至资源退休。
     */
    class RootBind final
    {
    public:
        /**
         * @brief 创建根会话绑定并保存配置快照。
         * @param Options 按值持有的根会话配置。
         */
        explicit RootBind(RootOpts Options) : Options_(std::make_shared<const RootOpts>(std::move(Options)))
        {
        }

        /**
         * @brief 消费唯一已预约 root 请求并发布正式 root session。
         * @param Request 已持完整 Plane/account lease 与同代 GenerationUseLease 的 move-only 请求。
         * @return 成功时返回正式 session facade 与保留 account lease 的 data plane。
         */
        [[nodiscard]] auto Create(Prism::Contract::MuxRootTicket Request)
            -> std::expected<RootCreateResult, Prism::Fault::Failure>;

        /** @brief 关闭 registry；活动 root 保留取消结果，不清除 owner 或 options。 */
        auto Close() noexcept
            -> void
        {
            Roots_.Close();
        }

        /** @brief 正常关闭并封止注册；供 catalog shutdown 在 Drain 前请求。 */
        auto CloseForDrain() noexcept
            -> void
        {
            Roots_.CloseForDrain();
        }

        /**
         * @brief 封止登记并尝试排空已登记的根会话。
         * @return 成功表示目录已退休；登记未完成、尚未退休或排空失败时返回错误。
         * @note 调用方须保活绑定至等待结束；目录退休后即使返回错误也释放配置。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 获取配置快照中的代次使用状态。
         * @return 共享状态；配置已释放或未提供状态时为空。
         */
        [[nodiscard]] auto GenerationUseState() const noexcept
            -> std::shared_ptr<Prism::Foundation::GenerationUseState>
        {
            const auto Options = Options_.load(std::memory_order_acquire);
            if (Options)
            {
                return Options->GenerationUseState;
            }
            return nullptr;
        }

        /**
         * @brief 查询绑定是否已退休。
         * @return 根目录已退休且配置已释放时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return Roots_.IsRetired() && !Options_.load(std::memory_order_acquire);
        }

        /**
         * @brief 获取根目录中记录的持久终态首因。
         * @return 首个持久失败；无失败时返回成功值，不包含本轮取消。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return Roots_.DrainFailure();
        }

    private:
        /** @brief 根会话配置快照，目录退休后释放。 */
        std::atomic<std::shared_ptr<const RootOpts>> Options_;
        /** @brief 保留已登记根会话的生命周期目录。 */
        Detail::RootReg Roots_;
    };
} // namespace Prism::Mux
