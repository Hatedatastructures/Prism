/**
 * @file AdmitState.hpp
 * @brief 入站预约票据的私有退休状态所有者。
 */
#pragma once

#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Contract/Ingress/MuxRootReq.hpp>
#include <Prism/Contract/Ingress/Admission/Transport/Retirement.hpp>
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <boost/asio/awaitable.hpp>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>

namespace Prism::Contract
{
    /**
     * @brief 持有接入资源退休所需的上下文、关闭存储和执行器回收器。
     */
    struct AdmitEnv final
    {
        /** @brief 从入站 executor 找到并保活的执行上下文所有者。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context;

        /** @brief 保存尚未完成退休状态的关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage;

        /** @brief 在独立 strand 上投递和运行退休重试的执行器回收器。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer;
    };

    /**
     * @brief 持有接入资源并协调数据面及多路复用根的退休。
     */
    class AdmitState final : public Prism::Executor::ClosingResource,
                                           public MuxRootCreateOwner,
                                           public std::enable_shared_from_this<AdmitState>
    {
        friend class InboundAdm;

        /**
         * @brief 记录传输载体及其取消、关闭尝试状态。
         */
        struct TrackedResource final
        {
            /** @brief 握手期间登记、等待真实退休的传输载体。 */
            Prism::SharedIoCarrier Transport;

            /** @brief 本资源是否已在某次退休尝试中请求取消。 */
            bool CancelAttempted{false};

            /** @brief 本资源是否已在某次退休尝试中请求关闭。 */
            bool CloseAttempted{false};
        };

    public:
        /**
         * @brief 创建持有原始入站载体和退休执行环境的状态。
         * @param Inbound 按值移交的初始入站载体。
         * @param Environment 按值移交的上下文、关闭存储和重试执行器。
         */
        AdmitState(Prism::SharedIoCarrier Inbound, AdmitEnv Environment);

    private:
        /**
         * @brief 在尚未持有数据面时接收拒绝路径的数据面。
         * @param Plane 按值移入的数据面；已有数据面时随参数立即释放。
         */
        auto Attach(ProtocolDataPlane Plane) noexcept
            -> void;

        /**
         * @brief 一次性领取多路复用根创建权。
         * @return 状态未退休、无数据面且首次领取成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ClaimMuxRootCreate() noexcept
            -> bool override;

        /**
         * @brief 查询当前状态能否接管祖先流租约。
         * @return 未退休、根创建权未领取且未持有数据面时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanAttachMuxRootParentStreamLease() const noexcept
            -> bool override;

        /**
         * @brief 在尚未持有数据面时接收多路复用根数据面。
         * @param Plane 通过右值引用移交的数据面；仅在状态为空时移入。
         */
        auto AttachMuxRootPlane(ProtocolDataPlane&& Plane) noexcept
            -> void override;

        /**
         * @brief 通过移动赋值接收根代次使用租约。
         * @param Lease 通过右值引用移交的租约；其资源替换原有租约。
         */
        auto AttachMuxRootGenerationLease(Prism::Foundation::GenerationUseLease&& Lease) noexcept
            -> void override;

        /**
         * @brief 读取当前根数据面的传输共享引用。
         * @return 持有数据面时返回其传输引用，否则返回空载体。
         */
        [[nodiscard]] auto MuxRootTransport() const noexcept
            -> Prism::SharedIoCarrier override;

        /**
         * @brief 将根会话写入当前多路复用数据面。
         * @param Session 按值移交的根会话；无多路复用数据面时不接管。
         */
        auto AttachMuxRootSession(std::shared_ptr<MuxSession> Session) noexcept
            -> void override;

        /**
         * @brief 从状态移出根数据面并清空槽位。
         * @return 移出的数据面；槽位为空时返回默认数据面。
         */
        [[nodiscard]] auto TakeMuxRootPlane() noexcept
            -> ProtocolDataPlane override;

        /**
         * @brief 从状态移出根代次使用租约。
         * @return 移出的租约；移出后的内部槽位为空租约。
         */
        [[nodiscard]] auto TakeMuxRootGenerationLease() noexcept
            -> Prism::Foundation::GenerationUseLease override;

        /**
         * @brief 根资源已移交给正式会话后释放本状态的其余持有并标记退休。
         * @details 不关闭或等待排空。
         */
        auto TransferMuxRoot() noexcept
            -> void override;

        /**
         * @brief 由关闭存储保活本状态并请求一次异步退休尝试。
         * @details 调用方不等待尝试完成。
         */
        auto RetainMuxRoot() noexcept
            -> void override;

        /**
         * @brief 根已物理退休时释放本状态持有的代次使用租约。
         * @details 不改变其他受管资源。
         */
        auto OnMuxRootRetired() noexcept
            -> void override;

        /**
         * @brief 将握手期间新增的传输登记到固定容量保活表。
         * @param Transport 借用的共享载体；成功时状态保存一份共享引用。
         * @return 空载体返回 InvalidArgument；与入站载体相同或已登记时返回成功；
         *         槽位耗尽返回 ResourceUnavailable。
         */
        [[nodiscard]] auto Track(const Prism::SharedIoCarrier& Transport)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 成功移交后丢弃状态引用并标记退休。
         * @details 不 Cancel、Close 或等待排空。
         */
        auto Transfer() noexcept
            -> void;

        /**
         * @brief 执行一次同步等待的入站退休尝试。
         * @param Primary 调用方提交的首因；已有错误不会被后续错误覆盖。
         * @return 等待本轮尝试，返回首因；无首因时返回本轮错误或并发时的 Blocked。
         * @details 未完成时保留状态并请求重试。
         */
        [[nodiscard]] auto Retire(Prism::Fault::Failure Primary)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 非阻塞请求退休；已有尝试时只合并一次后续重试请求。
         * @details 不等待退休尝试完成。
         */
        auto RequestRetirement()
            -> void override;

        /**
         * @brief 查询本状态是否已完成退休或成功移交资源。
         * @return 不再由本状态负责受管资源时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 查询重试执行器是否无法接收退休命令。
         * @return 回收器缺失或其执行器不可投递时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

        /** @brief 表示已投递一次退休重试命令的调度位。 */
        static constexpr std::uint8_t RetryScheduledFlag{1U};

        /** @brief 表示当前尝试结束后还需再次调度退休的请求位。 */
        static constexpr std::uint8_t RetryRequestedFlag{2U};

        /**
         * @brief 向回收执行器投递一次重试命令；投递失败时保留状态。
         * @details 投递成功后异步执行。
         */
        auto PostRetryCommand() noexcept
            -> void;

        /**
         * @brief 完成重试时交接并发请求；单次失败不自行形成无界重试。
         * @details 仅按请求位重投一次。
         */
        auto FinishScheduledRetry() noexcept
            -> void;

        /**
         * @brief 保活退休 owner 并执行一次重试命令。
         */
        struct RetryCommand final
        {
            /** @brief 命令执行期间保持存活的退休状态所有者。 */
            std::shared_ptr<AdmitState> Owner;

            /**
             * @brief 启动一次已调度的退休重试。
             * @details 不等待退休完成。
             */
            auto operator()() noexcept
                -> void;
        };

        /**
         * @brief 接收退休重试的协程完成结果并保活 owner。
         */
        struct RetryCompletion final
        {
            /** @brief 完成回调执行期间保持存活的退休状态所有者。 */
            std::shared_ptr<AdmitState> Owner;

            /**
             * @brief 接收重试协程的异常或结果并结束调度周期。
             * @param Exception 协程交付的异常；存在时重新保留 owner。
             * @param Result 协程返回的退休结果；失败时重新保留 owner。
             */
            auto operator()(std::exception_ptr Exception,
                            std::expected<void, Prism::Fault::Failure> Result) noexcept
                -> void;
        };

        /**
         * @brief 在重试执行器上退休根、已登记传输和入站载体。
         * @param Owner 退休尝试期间按值保活的状态所有者。
         * @return Complete 仅在全部资源物理退休时为 true；Error 保留首个错误。
         * @details 根优先，登记流逆序，入站最后。
         */
        [[nodiscard]] static auto RetireResources(std::shared_ptr<AdmitState> Owner)
            -> Net::awaitable<AdmissionRetirementResult>;

        /**
         * @brief 按当前根数据面的协议种类退休根会话与传输。
         * @param Owner 持有根数据面的状态所有者。
         * @return 根会话、根传输及可选根载体的累计退休结果。
         */
        [[nodiscard]] static auto RetireRoot(std::shared_ptr<AdmitState> Owner)
            -> Net::awaitable<AdmissionRetirementResult>;

        /**
         * @brief 退休数据报根会话并等待其控制活动真实退栈。
         * @param Owner 借用的退休状态共享引用，须保持有效至本次等待结束。
         * @param Session 借用的数据报会话共享引用，须保持有效至本次等待结束。
         * @return 活动已物理退休时为 Complete；Cancel、Close 或 Drain 错误保留首因。
         */
        [[nodiscard]] static auto RetireDatagram(const std::shared_ptr<AdmitState>& Owner,
                                                 const std::shared_ptr<DgramSess>& Session)
            -> Net::awaitable<AdmissionRetirementResult>;

        /**
         * @brief 退休多路复用根会话并等待其控制活动真实退栈。
         * @param Owner 借用的退休状态共享引用，须保持有效至本次等待结束。
         * @param Session 借用的根会话共享引用，须保持有效至本次等待结束。
         * @return 活动和会话都已物理退休时为 Complete；操作错误保留首因。
         */
        [[nodiscard]] static auto RetireMux(const std::shared_ptr<AdmitState>& Owner,
                                            const std::shared_ptr<MuxSession>& Session)
            -> Net::awaitable<AdmissionRetirementResult>;

        /**
         * @brief 清除根、入站和各受管载体跨重试保存的 Cancel/Close 尝试标记。
         * @details 仅用于终态清理。
         */
        auto ResetAttempts() noexcept
            -> void;

        /**
         * @brief 完成退休后释放根资源、入站引用、保活槽和上下文，并发布退休状态。
         * @details 由已完成物理退休的路径调用。
         */
        auto Complete() noexcept
            -> void;

        /**
         * @brief 在回收执行器上启动一次重试协程；启动失败时保留状态。
         * @details 不等待重试完成。
         */
        auto StartRetry() noexcept
            -> void;

        /**
         * @brief 在回收执行器上执行一次退休重试。
         * @param Owner 重试期间保活的状态所有者。
         * @return 等待本轮尝试；有错误时返回错误，否则返回成功，退休状态需另行查询。
         */
        [[nodiscard]] static auto RetryOnExecutor(std::shared_ptr<AdmitState> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 原始入站载体；移交或完整退休时释放。 */
        Prism::SharedIoCarrier Inbound_;

        /** @brief 保存至多 8 条握手期间新增载体及其尝试状态的固定表。 */
        std::array<TrackedResource, 8> Tracked_{};

        /** @brief Tracked_ 前缀中实际登记的资源数量。 */
        std::size_t TrackedCount_{0};

        /** @brief 保活入站执行上下文的共享所有者。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context_;

        /** @brief 未完成退休时再次保留本状态的关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;

        /** @brief 投递重试和执行退休协程的 strand 回收器。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer_;

        /** @brief 尚未移交或退休的协议根数据面。 */
        std::optional<ProtocolDataPlane> Plane_;

        /** @brief 根生命周期使用的代次使用租约。 */
        Prism::Foundation::GenerationUseLease RootGenerationLease_;

        /** @brief 以原子比较交换保证同一时刻只有一次退休尝试。 */
        std::atomic<bool> Running_{false};

        /** @brief RetryScheduledFlag 与 RetryRequestedFlag 组成的重试调度状态。 */
        std::atomic<std::uint8_t> RetrySchedule_{0U};

        /** @brief 本状态完成退休或成功移交资源后发布的状态。 */
        std::atomic<bool> Retired_{false};

        /** @brief 多路复用根创建权是否已被首次领取。 */
        std::atomic<bool> MuxRootClaimed_{false};

        /** @brief 是否已在先前尝试中请求取消原始入站载体。 */
        bool InboundCancelAttempted_{false};

        /** @brief 是否已在先前尝试中请求关闭原始入站载体。 */
        bool InboundCloseAttempted_{false};

        /** @brief 是否已请求取消数据报或多路复用根会话。 */
        bool RootCancelAttempted_{false};

        /** @brief 是否已请求关闭数据报或多路复用根会话。 */
        bool RootCloseAttempted_{false};

        /** @brief 根传输是否已请求取消；跨重试保留，避免重复请求。 */
        bool RootTransportCancelAttempted_{false};

        /** @brief 根传输是否已请求关闭；跨重试保留，避免重复请求。 */
        bool RootTransportCloseAttempted_{false};
    };
}
