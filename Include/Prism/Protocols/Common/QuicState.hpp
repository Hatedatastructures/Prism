/**
 * @file QuicState.hpp
 * @brief 实际 QUIC 连接集合、原 executor 回收与 typed 排空失败。
 */
#pragma once
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <vector>

namespace Prism::Protocols
{
    /** @brief 管理 QUIC 连接集合、关闭请求和退休屏障。 */
    class QuicState final : public Prism::Executor::ClosingResource,
                            public std::enable_shared_from_this<QuicState>
    {
    public:
        /**
         * @brief 创建连接集合的关闭状态。
         * @param Executor 连接登记及回收使用的执行器。
         */
        explicit QuicState(boost::asio::any_io_executor Executor);

        /**
         * @brief 在执行器上登记一个连接并预约退休屏障。
         * @param Owner 非空的连接所有者。
         * @return 登记成功返回 true；已封止或不能接纳时返回 false。
         */
        [[nodiscard]] auto Track(std::shared_ptr<Prism::Contract::QuicConnectionOwner> Owner)
            -> bool;

        /**
         * @brief 在执行器上移除已结束连接并归还屏障预约。
         * @param Owner 已登记连接的地址；未找到时不改变状态。
         */
        auto Finished(const Prism::Contract::QuicConnectionOwner* Owner) noexcept
            -> void;

        /**
         * @brief 查询是否已经封止接入。
         * @return 已封止返回 true，否则返回 false。
         */
        [[nodiscard]] auto Closed() const noexcept
            -> bool
        {
            return Closed_.load();
        }

        /**
         * @brief 获取尚未清除的关闭请求失败。
         * @return 有记录时返回失败信息，否则返回空值。
         */
        [[nodiscard]] auto PendingCloseFailure() const noexcept
            -> std::optional<Prism::Fault::Failure>;

        /**
         * @brief 查询关闭工作是否可投递到执行器。
         * @return 回收器及存在的上下文均允许调度时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanDispatch() const noexcept
            -> bool;

        /**
         * @brief 查询执行器和关闭存储是否允许接纳新连接。
         * @return 可调度且现存关闭存储未封止时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanAdmit() const noexcept
            -> bool;

        /** @brief 封止接入并请求投递连接退休工作。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 记录失败并封止接入和退休屏障。
         * @param Reason 失败原因；成功值按 Blocked 处理。
         */
        auto Failed(Prism::Fault::Failure Reason = {Prism::Fault::Code::Blocked}) noexcept
            -> void;

        /** @brief 存在活动连接时，尝试由关闭存储保留本状态。 */
        auto HoldPending() noexcept
            -> void;

        /**
         * @brief 记录连接关闭请求被拒的原因并尝试保留活动状态。
         * @param Reason 关闭请求失败；WouldBlock 表示提交仍在进行，不记录为失败。
         */
        auto RetainRejectedCloseRequest(Prism::Fault::Failure Reason) noexcept
            -> void;

        /** @brief 请求在回收执行器上向连接提交关闭。 */
        auto RequestRetirement() noexcept
            -> void override;

        /**
         * @brief 查询状态是否已封止且所有连接预约已归还。
         * @return 已封止且活动连接和屏障计数均为零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Closed_.load(std::memory_order_acquire) && Active_.load(std::memory_order_acquire) == 0 &&
                Barrier_.Active() == 0;
        }

        /**
         * @brief 查询是否记录了调度不可用状态。
         * @return 已记录返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return DispatchFailed_.load();
        }

        /**
         * @brief 请求关闭并等待连接及退休屏障排空。
         * @return 排空成功返回空结果；调度、关闭或排空失败时返回错误，可能尚未退休。
         * @note 调用方须使本对象存活至协程结束。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 在回收执行器上向已登记连接提交关闭请求。
         * @return 请求提交成功或正在提交时返回空结果；拒收时返回首个失败。
         */
        [[nodiscard]] auto CloseOnExecutor()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 保存首个关闭请求失败。
         * @param Failure 待保存的原因；WouldBlock 不作为失败记录。
         */
        auto SaveCloseFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 获取已记录的关闭请求失败。
         * @return 有记录时返回失败信息，否则返回空值。
         */
        [[nodiscard]] auto LoadCloseFailure() const noexcept
            -> std::optional<Prism::Fault::Failure>;

        /** @brief 清除已记录的关闭请求失败。 */
        auto ClearCloseFailure() noexcept
            -> void;

        /** @brief 与执行器关联的上下文所有者。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 用于保留未退休状态的关闭存储弱引用。 */
        std::weak_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 向原执行器提交关闭工作的回收器。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 跟踪已登记连接的退休屏障。 */
        Prism::Lifecycle::DrainFence Barrier_;
        /** @brief 持有尚未报告结束的连接。 */
        std::vector<std::shared_ptr<Prism::Contract::QuicConnectionOwner>> Connections_;
        /** @brief 尚未报告结束的连接数量。 */
        std::atomic<std::size_t> Active_{0};
        /** @brief 是否已封止接入。 */
        std::atomic<bool> Closed_{false};
        /** @brief 是否记录调度不可用状态。 */
        std::atomic<bool> DispatchFailed_{false};
        /** @brief 屏障阻塞时保留的失败原因。 */
        Prism::Fault::FailState Failure_;
        /** @brief 尚未清除的关闭请求失败。 */
        std::atomic<std::shared_ptr<const Prism::Fault::Failure>> CloseFailure_{};
    };
} // namespace Prism::Protocols
