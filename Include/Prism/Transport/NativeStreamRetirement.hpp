/** @file NativeStreamRetirement.hpp @brief 原生 TCP 字节流的可重试最终关闭 owner。 */
#pragma once

#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Fault/FailureState.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <atomic>
#include <expected>
#include <memory>

namespace Prism::Executor
{
    class ContextOwner;
    class ExecutorReclaimer;
} // namespace Prism::Executor

namespace Prism::Transport
{
    /** @brief 首个失败及底层 socket 是否已确认最终关闭。 */
    struct NativeStreamRetirementResult final
    {
        Prism::Fault::Failure Failure{};
        bool Retired{false};
    };

    /**
     * @brief 为单个原生 TCP 字节流保留唯一最终关闭者。
     * @details Create 在 socket 对应的 worker executor 上调用，创建并登记 owner；失败不接管 socket。
     *          支持 io_context executor 及其 io_context/any_io_executor strand 包装，其他类型返回无效参数。
     *          StreamRetirement 只交付一次共享句柄，调用方将其移动到唯一 TcpStreamInput.Retirement，
     *          socket 与流必须使用 Create 指定的同一 executor。调用方不得直接对该句柄调用 Close，
     *          也不得在流之外继续保留其共享副本。流析构时把 socket 移交给此处保活的退休句柄。
     *
     *          取消由调用方的 ConnectionLifetime 负责；本对象不发送取消，也不执行半关闭。
     *          调用方必须先停止新的 I/O，等待取消后的真实 I/O 和双向泵退出，并在原 worker 析构流，
     *          然后调用 Arm 和 co_await Retire。即使 relay 尚未启动或准备失败，也须先析构已创建的流。
     *          Arm 是调用方对上述前提的确认，不自行证明 drain；Blocked 绝不表示已退休。
     *          Retire 保留首次 Failure，即使稍后关闭成功也不抹除；Retired 单独表示实际关闭。
     *
     *          失败时 worker ClosingStorage 保留 owner 和待关闭 socket，Retry 或 RequestRetirement
     *          只向原 executor 投递重试。自定义 worker storage 由进程存储中的独立锚点保活，owner
     *          对两个存储及锚点只持弱引用。成功时收集两个存储；若与其他遍历竞争，已退休槽由下一次
     *          Collect 或 Retry 清除。外部 executor 的 context 必须由调用方保活至退休。
     */
    class NativeStreamRetirement final : public Prism::Executor::ClosingResource,
                                         public std::enable_shared_from_this<NativeStreamRetirement>
    {
    public:
        /** @brief 在原 worker 创建并登记关闭 owner；分配或 executor 错误返回 Failure。 */
        [[nodiscard]] static auto Create(Net::any_io_executor Executor)
            -> std::expected<std::shared_ptr<NativeStreamRetirement>, Prism::Fault::Failure>;

        /** @brief 原 worker 一次性取得要移动进 TcpStreamInput 的共享退休句柄；重复调用返回空。 */
        [[nodiscard]] auto StreamRetirement() noexcept -> std::shared_ptr<TcpStreamRetirement>;

        /**
         * @brief 放弃从未绑定过任何 TcpStream 的空退休句柄，并移除存储登记。
         * @details 仅原 worker 调用；调用方必须确认该句柄从未被任何流使用，并先释放取得的全部副本。
         *          尚未移交的 socket 仍归调用方，本操作不关闭它。未满足条件返回 Retired=false。
         */
        [[nodiscard]] auto AbandonUnbound() noexcept -> NativeStreamRetirementResult;

        /** @brief 原 worker 确认真实 drain 且流已析构，之后允许重试；错误执行域返回 false。 */
        [[nodiscard]] auto Arm() noexcept -> bool;

        /**
         * @brief 在原 worker 尝试最终关闭；须先成功 Arm，等待本操作时不响应协程取消。
         * @return 首次 Failure 与实际退休状态；协程帧分配失败会记录首因并向调用方抛出。
         */
        [[nodiscard]] auto Retire() -> Net::awaitable<NativeStreamRetirementResult>;

        /** @brief 从任意线程请求原 worker 重试；未 Arm 时不关闭也不派发。 */
        auto RequestRetirement() -> void override;
        [[nodiscard]] auto IsRetired() const noexcept -> bool override;
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override;
        /** @brief 跨线程读取首因；成功值不表示 socket 已关闭。 */
        [[nodiscard]] auto Failure() const noexcept -> Prism::Fault::Failure
        {
            return Failure_.Load();
        }

    private:
        struct RetryDelivery;
        struct StorageAnchor;

        NativeStreamRetirement(std::shared_ptr<Prism::Executor::ContextOwner> Context,
            std::weak_ptr<Prism::Executor::ClosingStorage> Storage,
            std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer) noexcept;
        [[nodiscard]] static auto Attempt(std::weak_ptr<NativeStreamRetirement> Owner)
            -> Net::awaitable<NativeStreamRetirementResult>;
        [[nodiscard]] auto RetireOnWorker() noexcept -> NativeStreamRetirementResult;
        [[nodiscard]] auto RunClaimed() noexcept -> NativeStreamRetirementResult;
        [[nodiscard]] auto Reject(Prism::Fault::Failure Failure) noexcept -> NativeStreamRetirementResult;
        auto FailedDelivery(Prism::Fault::Failure Failure) noexcept -> void;
        auto Record(Prism::Fault::Failure Failure) noexcept -> void;
        auto Collect() noexcept -> void;
        [[nodiscard]] auto OnWorker() const noexcept -> bool;

        std::shared_ptr<Prism::Executor::ContextOwner> Context_;
        std::weak_ptr<Prism::Executor::ClosingStorage> Storage_;
        std::weak_ptr<Prism::Executor::ClosingStorage> ProcessStorage_;
        std::weak_ptr<Prism::Executor::ClosingResource> Anchor_;
        std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer_;
        std::shared_ptr<TcpStreamRetirement> Retirement_;
        Prism::Fault::FailureState Failure_;
        std::atomic<bool> Armed_{false};
        std::atomic<bool> Running_{false};
        std::atomic<bool> Retired_{false};
        bool Issued_{false};
    };
} // namespace Prism::Transport
