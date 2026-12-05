/**
 * @file TransRet.hpp
 * @brief AnyTLS 传输链退休 owner 的类型和状态声明。
 */
#pragma once

#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/RetireExec.hpp>
#include <Prism/Account/Lease.hpp>
#include <Prism/Contract/Ingress/MuxRootReq.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace Prism::Anytls::Detail
{
    namespace Net = boost::asio;

    /**
     * @brief AnyTLS 传输链与 child quota 的预构造最终关闭 owner。
     * @details 关闭及真实排空成功后归还租约。
     * @note 持物后分配或调度失败时由关闭存储保留资源，可重试。
     */
    class TransRet final : public Prism::Executor::ClosingResource,
                                      public Prism::Contract::MuxRootCreateOwner,
                                      public std::enable_shared_from_this<TransRet>
    {
        /** @brief 跟踪一次退休操作是否启动和完成。 */
        struct OperationTicket;

        /** @brief 投递退休重试并记录未调用的情况。 */
        struct Delivery;

        /** @brief 交付退休重试结果并记录未调用的情况。 */
        struct Completion;

    public:
        /**
         * @brief 在 admission/握手前预留真实退休 owner。
         * @return 可接管 transport/lease 的 owner；失败返回资源错误。
         */
        [[nodiscard]] static auto Prepare() noexcept
            -> std::expected<std::shared_ptr<TransRet>, Prism::Fault::Failure>;

        /**
         * @brief 接管传输和子流租约。
         * @param Transport 待接管的非空传输。
         * @param ChildLease 随传输退休后归还的子流租约。
         * @return 成功完成接管；空传输、重复接管时返回 InvalidArgument。
         * @details 失败时不移动调用方资源。
         */
        [[nodiscard]] auto Attach(
            SharedIoCarrier &&Transport,
            Prism::Account::StreamLease &&ChildLease) noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 原子领取本层唯一的 Mux root 创建权。
         * @return 尚未退休、无 root plane 且首次领取时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ClaimMuxRootCreate() noexcept
            -> bool override;

        /**
         * @brief 查询是否仍可接管根父流租约。
         * @return 未退休、未领取 root、无 root plane 且未接管时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanAttachMuxRootParentStreamLease() const noexcept
            -> bool override;

        /**
         * @brief 接管根协议数据面并记录其传输。
         * @param Plane 待接管的根数据面；已有根数据面时不移动。
         */
        auto AttachMuxRootPlane(Prism::Contract::ProtocolDataPlane &&Plane) noexcept
            -> void override;

        /**
         * @brief 接管根 generation 使用租约。
         * @param Lease 待移交的 generation 租约。
         */
        auto AttachMuxRootGenerationLease(
            Prism::Foundation::GenerationUseLease &&Lease) noexcept
            -> void override;

        /**
         * @brief 查询根 plane 或直接接管的共享传输。
         * @return 持有根 plane 时返回其传输，否则返回直接接管的传输；未接管时为空。
         */
        [[nodiscard]] auto MuxRootTransport() const noexcept
            -> Prism::SharedIoCarrier override;

        /**
         * @brief 将 Mux 会话挂接到已接管的根 plane。
         * @param Session 按值移交的根 Mux 会话；没有根 Mux plane 时忽略。
         */
        auto AttachMuxRootSession(std::shared_ptr<Prism::Contract::MuxSession> Session) noexcept
            -> void override;

        /**
         * @brief 取出并清空已接管的根协议数据面。
         * @return 已接管的数据面；未接管时返回空数据面。
         */
        [[nodiscard]] auto TakeMuxRootPlane() noexcept
            -> Prism::Contract::ProtocolDataPlane override;

        /**
         * @brief 取出并清空根 generation 使用租约。
         * @return 已接管的租约；未接管时返回空租约。
         */
        [[nodiscard]] auto TakeMuxRootGenerationLease() noexcept
            -> Prism::Foundation::GenerationUseLease override;

        /** @brief 根资源移交后结束票据责任并标记退出。 */
        auto TransferMuxRoot() noexcept
            -> void override;

        /** @brief 保留根资源并请求在传输执行域退休。 */
        auto RetainMuxRoot() noexcept
            -> void override;

        /** @brief 根 Mux 已退休时释放 generation 租约。 */
        auto OnMuxRootRetired() noexcept
            -> void override;

        /** @brief 已持 transport 时在协程帧前登记重试。 */
        auto RetainForRetry() noexcept
            -> void;

        /**
         * @brief 在传输执行域尝试关闭并排空传输链。
         * @return 等待本轮结束；成功表示物理退休，失败保留资源。
         * @details 等待期间禁用调用方取消。
         */
        [[nodiscard]] auto RetireAndDrain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 非阻塞请求在本传输链原 executor 重试。 */
        auto RequestRetirement()
            -> void override;

        /**
         * @brief 查询本退休 owner 是否已退出。
         * @return 完成排空或移交根资源后返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 查询回收执行器是否不可投递。
         * @return 回收器存在且不可投递时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

        /**
         * @brief 查询当前是否允许依赖性重试。
         * @return 已允许重试时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SupportsDependentRetry() const noexcept
            -> bool override;

    private:
        /** @brief 创建使用进程级关闭存储的退休 owner。 */
        TransRet();

        /**
         * @brief 同步请求方和回收 owner 共用一次串行关闭与排空。
         * @param Ticket 保活 owner 并记录本次尝试进度。
         * @return 等待关闭和排空结束；失败返回原因。
         */
        [[nodiscard]] auto RetireOnExecutor(std::shared_ptr<OperationTicket> Ticket)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 在回收执行器启动一次异步退休重试。
         * @param Ticket 本次尝试的进度和保活回执。
         */
        auto StartRetry(std::shared_ptr<OperationTicket> Ticket)
            -> void;

        /**
         * @brief 依据真实完成回执释放或保留全部资源。
         * @param Ticket 本次尝试的进度和保活回执。
         * @param Result 本次关闭与排空结果。
         */
        auto FinishAttempt(
            const std::shared_ptr<OperationTicket> &Ticket,
            const std::expected<void, Prism::Fault::Failure> &Result) noexcept
            -> void;

        /**
         * @brief 保留首个失败并登记到关闭存储。
         * @param Failure 要记录的首因。
         */
        auto Record(const Prism::Fault::Failure Failure) noexcept
            -> void;

        /** @brief 随传输退休后归还的子流租约。 */
        Prism::Account::StreamLease ChildLease_;
        /** @brief 直接接管的 AnyTLS 传输链。 */
        SharedIoCarrier Transport_;
        /** @brief 接管的根协议数据面。 */
        std::optional<Prism::Contract::ProtocolDataPlane> RootPlane_;
        /** @brief 根数据面使用的 generation 租约。 */
        Prism::Foundation::GenerationUseLease RootGenerationLease_;
        /** @brief 预构造的进程级关闭存储槽位。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 在本传输链原 executor 调度重试的回收器。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer_;
        /** @brief 粘滞保留的首个失败。 */
        Prism::Fault::FailState Failure_;
        /** @brief 首次取消请求是否被底层接管。 */
        bool CancelAccepted_{false};
        /** @brief 是否已尝试提交取消请求。 */
        bool CancelAttempted_{false};
        /** @brief 是否已尝试提交底层关闭请求。 */
        bool CloseAttempted_{false};
        /** @brief 是否已尝试取消根 Mux 会话。 */
        bool MuxCancelAttempted_{false};
        /** @brief 是否已尝试关闭根 Mux 会话。 */
        bool MuxCloseAttempted_{false};
        /** @brief 最近一次尝试是否已确认物理完成。 */
        bool AttemptPhysicallyComplete_{false};
        /** @brief 是否已接管直接传输或根 plane。 */
        bool Attached_{false};
        /** @brief 根创建权是否已被领取。 */
        std::atomic<bool> MuxRootClaimed_{false};
        /** @brief 直接退休尝试是否已启动。 */
        std::atomic<bool> DirectAttemptStarted_{false};
        /** @brief 是否允许通过 RetireAndDrain 重试。 */
        std::atomic<bool> RetryArmed_{true};
        /** @brief 是否有回收调度在途。 */
        std::atomic<bool> Scheduled_{false};
        /** @brief 是否完成排空或移交根资源。 */
        std::atomic<bool> Retired_{false};
    };
} // namespace Prism::Anytls::Detail
