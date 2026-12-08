/** @file IoActivity.hpp @brief 按需创建操作通知，完成退栈后在原域释放真实 owner。 */
#pragma once
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>

#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>

namespace Prism::Transport::Detail
{
    /**
     * @brief 管理载体操作的预约、完成和退休。
     * @details 不创建 strand，调用方负责所需串行化。
     */
    class IoActivity final : public Prism::Contract::TransportAction
    {
    public:
        /** @brief 关闭 owner 需真实回执；操作型仍等待已明确受理的关闭交付。 */
        enum class RetirementPolicy : std::uint8_t
        {
            /** @brief 最终退休要求关闭已实际交付。 */
            CloseReceiptRequired,
            /** @brief 无关闭请求时可在操作排空后退休。 */
            OperationsDrained,
        };

    private:
        /** @brief 数据操作槽位数量。 */
        static constexpr std::size_t Capacity = 64;
        /** @brief 普通控制操作槽位数量。 */
        static constexpr std::size_t ControlCapacity = 65;
        /** @brief 最终关闭操作使用的独立槽位索引。 */
        static constexpr std::size_t CloseIndex = Capacity + ControlCapacity;
        /** @brief 活动状态变化使用的并发通知通道。 */
        using Signal = boost::asio::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 槽位的载体、子对象和完成状态；定义位于实现侧。 */
        struct SlotData;
        /** @brief 连续存放的常用热槽块（2 个数据槽 + 2 个控制槽 + 1 个关闭槽），提升缓存局部性。 */
        struct HotBlock;

        /** @brief 由活动预约和退休任务共享的状态。 */
        struct State final : Prism::Executor::ClosingResource, std::enable_shared_from_this<State>
        {
            /**
             * @brief 创建绑定原执行域的共享状态。
             * @param Executor 退休和通知使用的执行器。
             * @param Policy 决定退休是否要求关闭回执。
             */
            explicit State(boost::asio::any_io_executor Executor, RetirementPolicy Policy);

            /** @brief 释放按需建立的槽位集合。 */
            ~State() override;

            /** @brief 保存按需分配的非常用槽位。 */
            struct ColdSlots final
            {
                /** @brief 按槽位索引保存的详情。 */
                std::array<std::unique_ptr<SlotData>, CloseIndex + 1> Values;
            };

            /** @brief 最终退休是否要求关闭已交付。 */
            const bool RequiresCloseReceipt;
            /** @brief 原执行域上下文 owner；外部上下文可能为空。 */
            std::shared_ptr<Prism::Executor::IoContextOwner> Context;
            /** @brief 保留尚无法安全退休状态的存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 在原执行域安排槽位回收的对象。 */
            std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
            /** @brief 可选的底层未跟踪 io_context 执行器，用于零分配构造临时工作守卫。 */
            std::optional<boost::asio::io_context::executor_type> IoExecutor;
            /** @brief 记录准入封止和活动预约的屏障。 */
            Prism::Lifecycle::DrainFence Barrier;
            /** @brief 唤醒等待活动状态变化的协程。 */
            Signal DrainChanges;
            /** @brief 原执行域的排空通知是否可用。 */
            std::shared_ptr<const std::atomic<bool>> DrainNotificationAvailable;
            /** @brief 64 个数据槽的原子位图（1 位/槽，O(1) countr_one 预约与单指令释放）。 */
            std::atomic<std::uint64_t> DataMask{0};
            /** @brief 控制与关闭槽的占用标志。 */
            std::array<std::atomic<bool>, ControlCapacity + 1> ControlUsed{};
            /** @brief 连续分配的常用热槽块（slots 0, 1, Capacity, Capacity+1, CloseIndex）。 */
            std::unique_ptr<HotBlock> Hot;
            /** @brief 按需发布的非常用槽位集合，析构时释放。 */
            std::atomic<ColdSlots*> AdditionalSlots{nullptr};
            /** @brief 原域回收使用的字节分配器，不借用用户回调的内部分配器。 */
            std::allocator<std::byte> CleanupMemory;
            /** @brief 是否曾因活动或控制失败而阻断准入。 */
            std::atomic<bool> Blocked{false};
            /** @brief 是否发生不能恢复的活动失败。 */
            std::atomic<bool> Unrecoverable{false};
            /** @brief 移交阶段：初始、封止、提交或被关闭请求抢占。 */
            std::atomic<std::uint8_t> TransferState{0};
            /** @brief 是否已尝试预约最终关闭。 */
            std::atomic<bool> CloseRequested{false};
            /** @brief 尚未解决的已知控制命令失败数。 */
            std::atomic<std::size_t> KnownControlFailures{0};
            /** @brief 尚未解决的关闭命令失败数。 */
            std::atomic<std::size_t> KnownCloseControlFailures{0};
            /** @brief 正在等待回执的控制命令重试数。 */
            std::atomic<std::size_t> ControlRetriesInFlight{0};
            /** @brief 是否已受理关闭命令。 */
            std::atomic<bool> CloseAccepted{false};
            /** @brief 关闭动作是否已成功交付。 */
            std::atomic<bool> CloseDelivered{false};
            /** @brief 当前等待排空状态变化的协程数。 */
            std::atomic<std::size_t> DrainWaiters{0};
            /** @brief 完成回调已返回但槽位尚未回收的操作数。 */
            std::atomic<std::size_t> ReturnedOperations{0};
            /** @brief 首个已记录的失败事实。 */
            Prism::Fault::FailState Failure;

            /**
             * @brief 查询已受理关闭是否尚未交付。
             * @return 已受理但未交付时为 true，否则为 false。
             */
            [[nodiscard]] auto ClosePending() const noexcept
                -> bool;

            /**
             * @brief 查询当前是否应向排空调用方报告控制失败。
             * @return 存在未解决控制失败，且无待交付关闭或存在关闭失败时为 true，否则为 false。
             */
            [[nodiscard]] auto HasReportableControlFailure() const noexcept
                -> bool;

            /** @brief 在有等待者且通知可用时尝试发送状态变化。 */
            auto NotifyDrainState() noexcept
                -> void;

            /**
             * @brief 记录不可恢复失败、阻断活动并保留本状态。
             * @param Error 要保存的失败原因。
             */
            auto Fail(Prism::Fault::Failure Error = {Prism::Fault::Code::Blocked}) noexcept
                -> void;

            /**
             * @brief 记录控制命令失败并保留本状态。
             * @param Error 要保存的失败原因。
             * @param NewForCommand 为 true 时登记该命令的首次失败。
             * @param IsClose 为 true 时同时登记关闭命令失败。
             */
            auto RecordControlFailure(Prism::Fault::Failure Error, bool NewForCommand, bool IsClose) noexcept
                -> void;

            /**
             * @brief 解除已成功重试的控制命令失败预约。
             * @param IsClose 为 true 时同时解除关闭命令失败预约。
             */
            auto ResolveControlFailure(bool IsClose) noexcept
                -> void;

            /** @brief 实际关闭处理器已成功；Drain 仍等待所有槽位和用户 completion 退栈。 */
            auto RecordCloseDelivered() noexcept
                -> void;

            /** @brief 记录关闭已受理；操作型活动也须等待命令在原域交付。 */
            auto RecordCloseAccepted() noexcept
                -> void;

            /** @brief 登记同一控制命令的重试飞行，Drain 等待其真实 handler 回执。 */
            auto BeginControlRetry() noexcept
                -> void;

            /** @brief 消费重试 handler 回执并唤醒等待 Drain 的协程。 */
            auto EndControlRetry() noexcept
                -> void;

            /** @brief 此状态的退休请求不主动执行操作。 */
            auto RequestRetirement()
                -> void override;

            /**
             * @brief 检查关闭回执、活动和失败条件是否满足退休。
             * @return 内部条件满足时为 true，否则为 false；封止由外层检查。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override;

            /**
             * @brief 查询不可恢复失败或受阻状态下的投递能力。
             * @return 不可恢复或阻断且无法投递时为 true，否则为 false。
             */
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept
                -> bool override;

            /**
             * @brief 检查所有活动槽是否均已归还。
             * @return 没有已占用槽时为 true，否则为 false。
             */
            [[nodiscard]] auto HasNoUsedSlots() const noexcept
                -> bool;

            /**
             * @brief 查找常用槽位的详情位置。
             * @param Index 槽位索引。
             * @return 常用槽的指针；其余索引返回空指针。指针不超过本状态的寿命。
             */
            [[nodiscard]] auto HotSlot(std::size_t Index) noexcept
                -> SlotData*;

            /**
             * @brief 在原执行域同步归还数据槽并释放载体/子对象引用。
             * @param Index 已预约的有效槽位索引。
             */
            auto RetireSlotNow(std::size_t Index) noexcept
                -> void;

            /**
             * @brief 释放指定槽位占用标志。
             * @param Index 槽位索引。
             */
            auto ReleaseSlotBit(std::size_t Index) noexcept
                -> void;

            /**
             * @brief 在持有槽预约时按需建立详情。
             * @param Index 已预约的有效槽位索引。
             * @return 槽位详情引用，须在本状态存活且持有预约期间使用；创建失败时异常由调用方处理。
             */
            [[nodiscard]] auto EnsureSlot(std::size_t Index)
                -> SlotData&;

            /**
             * @brief 读取已预约并初始化的槽位详情。
             * @param Index 已预约并初始化的有效槽位索引。
             * @return 槽位详情引用；须在本状态存活且调用方持有预约期间使用。
             * @note 此查询不分配或更换详情。
             */
            [[nodiscard]] auto Slot(std::size_t Index) noexcept
                -> SlotData&;
        };

        /** @brief 在原 executor 回收槽；投递被丢弃时保留 owner 并阻止退休。 */
        struct Retirement final
        {
            /** @brief 保活待回收槽位的共享状态。 */
            std::shared_ptr<State> Owner;
            /** @brief 待回收槽位索引。 */
            std::size_t Index;
            /** @brief 退休处理器是否已执行。 */
            bool Executed{false};

            /**
             * @brief 接收待退休状态和槽位。
             * @param Value 共享持有的活动状态。
             * @param SlotIndex 待回收槽位索引。
             */
            Retirement(std::shared_ptr<State> Value, std::size_t SlotIndex);

            /**
             * @brief 移交退休任务。
             * @param Other 移交状态的任务。
             */
            Retirement(Retirement&& Other) noexcept;

            /** @brief 未执行时记录阻断，避免提前释放 owner。 */
            ~Retirement();

            /**
             * @brief 处理原域槽位回收通知。
             * @param Error 通知错误；失败时保留 owner 并阻断退休。
             */
            auto operator()(boost::system::error_code Error)
                -> void;
        };

    public:
        /** @brief 持有一次活动槽预约，真实完成后在原执行域归还。 */
        class Operation final
        {
        public:
            /**
             * @brief 禁止复制活动预约。
             * @param 1 不可复制的预约。
             */
            Operation(const Operation&) = delete;

            /**
             * @brief 禁止复制赋值活动预约。
             * @param 1 不可复制的预约。
             * @return 此操作已禁用，不会返回。
             */
            auto operator=(const Operation&) -> Operation& = delete;

            /**
             * @brief 移交活动预约及其返回状态。
             * @param Other 移交预约的对象。
             */
            Operation(Operation&& Other) noexcept;

            /** @brief 已返回时安排槽位回收；未返回时阻断退休并保留 owner。 */
            ~Operation();

            /** @brief 标记真实用户完成处理已退出；实际预约归还由析构时安排。 */
            auto Returned() noexcept
                -> void;

            /**
             * @brief 请求将数据槽回收任务投递至原执行域；控制槽使用通知通道。
             * @note 串行执行域可使当前完成回调退出后再回收。
             */
            auto DeferRetirement() noexcept
                -> void;

            /**
             * @brief 将被丢弃的处理器保存在预建槽中，避免其持有的资源先于失败标记析构。
             * @param Handler 按值移交的处理器。
             */
            auto RetainHandler(IoCallback Handler) noexcept
                -> void;

            /**
             * @brief 在本预约的槽位保活子对象。
             * @param Child 按值持有的子对象；为空时不执行操作。
             * @note 槽位回收时释放引用，不等待子活动自身退休。
             */
            auto AttachChildPin(std::shared_ptr<void> Child) noexcept
                -> void;

        private:
            friend class IoActivity;

            /**
             * @brief 接收已取得的槽位预约。
             * @param Owner 共享持有的活动状态。
             * @param Index 已预约槽位的索引。
             */
            Operation(std::shared_ptr<State> Owner, std::size_t Index);

            /** @brief 预约所属的共享状态。 */
            std::shared_ptr<State> Owner_;
            /** @brief 已预约槽位的索引。 */
            std::size_t Index_;
            /** @brief 完成处理是否已返回。 */
            bool Returned_{false};
            /** @brief 数据槽是否要求推迟到后续 turn 回收。 */
            bool Deferred_{false};
        };

        /**
         * @brief 创建绑定原执行器的活动状态。
         * @param Executor 通知及退休使用的执行器，调用方须保持其上下文存活。
         * @param Policy 决定最终退休是否要求关闭回执。
         */
        explicit IoActivity(boost::asio::any_io_executor Executor,
            RetirementPolicy Policy = RetirementPolicy::CloseReceiptRequired);

        /**
         * @brief 为一次数据操作预约活动槽，最多同时持有 64 个。
         * @param Carrier 共享持有至操作真实退休的载体所有者，不能为空。
         * @return 成功返回预约；输入无效、准入封止、阻断或资源不足时返回错误。
         */
        [[nodiscard]] auto TryAcquire(std::shared_ptr<void> Carrier)
            -> std::expected<Operation, Prism::Fault::Failure>;

        /**
         * @brief 为普通控制操作预约独立活动槽，最多同时持有 65 个。
         * @param Carrier 共享持有至操作真实退休的载体所有者，不能为空。
         * @return 成功返回预约；输入无效、准入封止、阻断或资源不足时返回错误。
         */
        [[nodiscard]] auto TryAcquireControl(std::shared_ptr<void> Carrier)
            -> std::expected<Operation, Prism::Fault::Failure>;

        /**
         * @brief 为最终关闭请求预约独立活动槽。
         * @param Carrier 共享持有至操作真实退休的载体所有者，不能为空。
         * @return 成功返回预约；输入无效、准入封止、阻断或资源不足时返回错误。
         * @details 失败时关闭请求标记仍已记录。
         */
        [[nodiscard]] auto TryAcquireCloseControl(std::shared_ptr<void> Carrier)
            -> std::expected<Operation, Prism::Fault::Failure>;

        /**
         * @brief 记录无法恢复的阻断并保留退休所有者。
         * @param Failure 要保存的失败原因。
         */
        auto Block(Prism::Fault::Failure Failure = {Prism::Fault::Code::Blocked}) noexcept
            -> void;

        /**
         * @brief 记录控制处理器的失败并保留活动状态。
         * @param Failure 要保存的失败原因。
         * @param NewForCommand 为 true 时登记该命令的首次失败。
         * @param IsClose 为 true 时同时登记关闭命令失败。
         */
        auto RecordControlFailure(Prism::Fault::Failure Failure, bool NewForCommand, bool IsClose) noexcept
            -> void;

        /**
         * @brief 解除已成功重试的同一控制命令失败预约。
         * @param IsClose 为 true 时同时解除关闭命令失败预约。
         */
        auto ResolveControlFailure(bool IsClose) noexcept
            -> void;

        /** @brief 登记同一控制 owner 正在重试。 */
        auto BeginControlRetry() noexcept
            -> void;

        /** @brief 重试 handler 退栈后发布完成通知。 */
        auto EndControlRetry() noexcept
            -> void;

        /** @brief 确认关闭已在原 executor 成功交付；资源仍须等实际 I/O 与 completion 全部退栈。 */
        auto RecordCloseDelivered() noexcept
            -> void;

        /** @brief 记录关闭已受理，使排空等待其在原执行域交付。 */
        auto RecordCloseAccepted() noexcept
            -> void;

        /**
         * @brief 查询当前活动槽是否空闲且未阻断。
         * @return 满足条件时返回 true，否则返回 false。
         * @details 不阻止并发发起新操作。
         */
        [[nodiscard]] auto IsIdle() const noexcept
            -> bool;

        /**
         * @brief 等待已返回的操作预约实际归还。
         * @return 未取消且未阻断时，活动计数归零为 true；未返回操作或无法等待时为 false。
         * @note 只在全部在途操作均已返回时等待回收，不等待尚未返回的操作。
         */
        [[nodiscard]] auto WaitReturned()
            -> boost::asio::awaitable<bool>;

        /**
         * @brief 查询原域是否仍有可回收的已返回预约。
         * @return 存在已返回预约、状态可恢复且回收器可投递时为 true，否则为 false。
         */
        [[nodiscard]] auto CanReclaimReturned() const noexcept
            -> bool;

        /**
         * @brief 查询活动状态是否满足退休条件。
         * @return 已封止且预约、关闭及失败状态满足退休条件时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /** @brief 封止新的活动预约，已有操作仍须真实退休。 */
        auto Seal() noexcept
            -> void override;

        /**
         * @brief 为移交停止普通准入，仍允许最终关闭预约。
         * @return 成功封止时为 true；已进入移交或关闭请求抢先时为 false。
         */
        [[nodiscard]] auto SealForTransfer() noexcept
            -> bool;

        /**
         * @brief 提交已封止的移交，与最终关闭请求竞争。
         * @return 从封止状态提交成功时为 true，否则为 false。
         */
        [[nodiscard]] auto CommitTransfer() noexcept
            -> bool;

        /**
         * @brief 查询移交状态是否已离开初始值。
         * @return 已封止、已提交或被关闭请求抢占时为 true，否则为 false。
         */
        [[nodiscard]] auto IsTransferSealed() const noexcept
            -> bool;

        /**
         * @brief 等待移交前已接纳的操作退栈。
         * @return 等待结束后成功表示活动已排空；阻断或等待失败时返回错误。
         * @details 此操作不封止新的预约。
         * @note 等待对象持有活动状态；执行器上下文须保持存活。
         */
        [[nodiscard]] auto DrainForTransfer()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 获取活动回收使用的执行器。
         * @return 原执行域执行器的副本。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override;

        /**
         * @brief 封止预约并等待已接纳的操作及已受理关闭交付。
         * @return 成功表示相关活动已排空；阻断或等待失败时返回错误。
         * @details 最终退休条件仍须通过 IsRetired 查询。
         * @note 等待对象持有活动状态；执行器上下文须保持存活。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    private:
        /**
         * @brief 等待共享状态中的预约和已受理关闭交付。
         * @param Owner 由协程按值持有的活动状态。
         * @return 等待结束后返回结果；阻断或等待失败时返回错误。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 等待已返回预约在共享状态中归还。
         * @param Owner 由协程按值持有的活动状态。
         * @return 未取消且未阻断时活动数归零为 true；不能继续等待时为 false。
         */
        [[nodiscard]] static auto WaitReturnedState(std::shared_ptr<State> Owner)
            -> boost::asio::awaitable<bool>;

        /** @brief 活动槽位的半开索引范围。 */
        struct Range final
        {
            /** @brief 起始槽位索引，包含在范围内。 */
            std::size_t Begin;
            /** @brief 结束槽位索引，不包含在范围内。 */
            std::size_t End;
        };

        /**
         * @brief 从指定范围预约活动槽并保活载体。
         * @param Carrier 要保活的载体所有者。
         * @param Slots 可使用的槽位范围。
         * @param AllowKnownControlFailure 是否允许关闭预约越过移交封止及可恢复的已知控制失败。
         * @return 成功返回活动预约，准入或资源不可用时返回错误。
         */
        [[nodiscard]] auto Acquire(std::shared_ptr<void> Carrier, Range Slots,
            bool AllowKnownControlFailure = false)
            -> std::expected<Operation, Prism::Fault::Failure>;

        /** @brief 由本对象和活动预约共享的状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Transport::Detail
