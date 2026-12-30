/**
 * @file WriteState.hpp
 * @brief Writer 的请求槽位、回执和共享状态。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/FatalState.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/Activity/WritePort.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/Relay/Writer.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <utility>

namespace Prism::Transport
{
    /** @brief 一个写入或半关闭请求的槽位。 */
    struct Writer::Slot final
    {
        /** @brief 创建请求归还通道。
         * @param Executor 归还通知所用的执行器。 */
        explicit Slot(Net::any_io_executor Executor) : Returned(std::move(Executor), 1)
        {
        }

        /** @brief 请求是否已准备好供写入循环消费。 */
        std::atomic<bool> Ready{false};
        /** @brief 是否已安排该请求的完成交付。 */
        std::atomic<bool> Completed{false};
        /** @brief 底层写入或半关闭操作是否仍在活动。 */
        std::atomic<bool> NativeActive{false};
        /** @brief 本次槽位使用的顺序票号。 */
        std::atomic<std::uint64_t> Ticket{0};
        /** @brief 调用方在写入期间保活的输入视图。 */
        std::span<const std::byte> Input;
        /** @brief 驱动已报告的累计写入字节数。 */
        std::size_t Total{0};
        /** @brief 接收最终结果的处理器。 */
        Completion Handler;
        /** @brief 等待完成处理器返回后归还槽位的通道。 */
        ReturnSignal Returned;
        /** @brief 传递给当前底层操作的取消信号。 */
        Net::cancellation_signal Cancel;
        /** @brief 此请求是否已收到取消。 */
        bool Canceled{false};
        /** @brief 此请求是否持有排空屏障预约。 */
        bool Entered{false};
    };

    /** @brief 持有关闭协程的完成回执，并在处理器返回后发送归还通知。 */
    struct Writer::CloseCompletion final
    {
        /** @brief 完成处理器使用的执行器类型。 */
        using executor_type = Net::any_io_executor;
        /** @brief 完成处理器使用的分配器类型。 */
        using allocator_type = std::allocator<std::byte>;
        /** @brief 等待期间保活的写入状态。 */
        std::shared_ptr<State> Owner;
        /** @brief 完成处理器是否已执行。 */
        bool Returned{false};
        /** @brief 创建关闭协程完成处理器。
         * @param Value 按值持有的写入状态。 */
        explicit CloseCompletion(std::shared_ptr<State> Value);

        /** @brief 移交状态和处理器执行标记。
         * @param Other 移出的完成处理器。 */
        CloseCompletion(CloseCompletion&& Other) noexcept;

        /** @brief 已执行时通知归还；未执行或通知失败时记录阻断。 */
        ~CloseCompletion();

        /** @brief 获取完成处理器的执行器。
         * @return 写入状态回收器的执行器。 */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type;

        /** @brief 获取关闭处理器的分配器。
         * @return 独立的标准分配器。 */
        [[nodiscard]] auto get_allocator() const noexcept
            -> allocator_type;

        /** @brief 接收关闭协程的完成结果。
         * @param Fatal 协程抛出的异常。
         * @param Result 关闭活动的排空结果。 */
        auto operator()(std::exception_ptr Fatal, ControlResult Result)
            -> void;
    };

    /** @brief 接收关闭回执归还通知并确认底层退休。 */
    struct Writer::CloseRetirement final
    {
        /** @brief 等待期间保活的写入状态。 */
        std::shared_ptr<State> Owner;
        /** @brief 通知处理器是否已执行。 */
        bool Returned{false};
        /** @brief 创建关闭回执归还处理器。
         * @param Value 按值持有的写入状态。 */
        explicit CloseRetirement(std::shared_ptr<State> Value);

        /** @brief 移交状态和通知执行标记。
         * @param Other 移出的归还处理器。 */
        CloseRetirement(CloseRetirement&& Other) noexcept;

        /** @brief 有状态但通知未执行时记录阻断。 */
        ~CloseRetirement();

        /** @brief 处理关闭回执的归还通知。
         * @param Error 通知通道交付的错误。 */
        auto operator()(boost::system::error_code Error)
            -> void;
    };

    /** @brief 完成处理器返回后归还写入槽位。 */
    struct Writer::Release final
    {
        /** @brief 等待期间保活的写入状态。 */
        std::shared_ptr<State> Owner;
        /** @brief 待归还的槽位下标。 */
        std::size_t Index;
        /** @brief 归还处理器是否已执行。 */
        bool Returned{false};
        /** @brief 创建请求槽位归还处理器。
         * @param Value 按值持有的写入状态。
         * @param SlotIndex 待归还的槽位下标。 */
        Release(std::shared_ptr<State> Value, std::size_t SlotIndex);

        /** @brief 移交写入状态和待归还槽位。
         * @param Other 移出的归还处理器。 */
        Release(Release&& Other) noexcept;

        /** @brief 有状态但归还处理未执行时记录阻断。 */
        ~Release();

        /** @brief 根据归还通知释放请求槽位。
         * @param Error 通知通道交付的错误。 */
        auto operator()(boost::system::error_code Error)
            -> void;
    };

    /** @brief 交付用户完成结果并在处理器返回后通知槽位归还。 */
    class Writer::CompletionDelivery final : public Detail::AssociatedCompletion<Completion>
    {
    public:
        /** @brief 接管用户完成处理器及槽位归还上下文。
         * @param Owner 按值持有的写入状态。
         * @param Index 对应的请求槽位。
         * @param Handler 按值接管的用户完成处理器。 */
        CompletionDelivery(std::shared_ptr<State> Owner, std::size_t Index, Completion Handler);

        /** @brief 移交处理器、写入状态和返回标记。
         * @param Other 移出的完成交付对象。 */
        CompletionDelivery(CompletionDelivery&& Other) noexcept;

        /** @brief 用户处理器已返回时通知归还，否则保留处理器并记录阻断。 */
        ~CompletionDelivery();

        /** @brief 向用户完成处理器交付结果。
         * @param Result 写入字节数和失败原因。 */
        auto operator()(IoResult Result)
            -> void;

    private:
        /** @brief 交付期间保活的写入状态。 */
        std::shared_ptr<State> Owner_;
        /** @brief 对应的请求槽位。 */
        std::size_t Index_;
        /** @brief 用户完成处理器是否已返回。 */
        bool Returned_{false};
    };

    /** @brief 向串行执行域投递的写入器工作种类。 */
    enum class Writer::WakeKind
    {
        /** @brief 推进写入队列。 */
        Pump,
        /** @brief 为关闭请求停止底层操作。 */
        StopClose,
        /** @brief 为取消请求停止底层操作。 */
        StopCancel
    };

    /** @brief 投递至写入器串行执行域的推进或停止任务。 */
    struct Writer::Wake final
    {
        /** @brief 任务期间保活的写入状态。 */
        std::shared_ptr<State> Owner;
        /** @brief 任务处理器是否已成功返回。 */
        bool Returned{false};
        /** @brief 本次任务的工作种类。 */
        WakeKind Kind{WakeKind::Pump};
        /** @brief 创建写入队列推进或停止任务。
         * @param Value 按值持有的写入状态。
         * @param Action 要执行的工作种类。 */
        explicit Wake(std::shared_ptr<State> Value, WakeKind Action = WakeKind::Pump);

        /** @brief 移交任务状态和工作种类。
         * @param Other 移出的任务。 */
        Wake(Wake&& Other) noexcept;

        /** @brief 已执行时归还任务预约；未执行或停止失败时记录阻断。 */
        ~Wake();

        /** @brief 在串行域推进队列或停止底层操作。 */
        auto operator()()
            -> void;
    };

    /** @brief 将调用方取消请求转交写入器执行域。 */
    struct Writer::CancelRequest final
    {
        /** @brief 写入状态的弱引用。 */
        std::weak_ptr<State> Owner;
        /** @brief 待取消的请求槽位。 */
        std::size_t Index;
        /** @brief 用于区分槽位复用的请求票号。 */
        std::uint64_t Ticket;
        /** @brief 转交非空取消请求。
         * @param Type 调用方请求的取消类型。 */
        auto operator()(Net::cancellation_type Type) const
            -> void;
    };

    /** @brief 在写入器执行域内处理单个请求的取消。 */
    struct Writer::CancelAction final
    {
        /** @brief 任务期间保活的写入状态。 */
        std::shared_ptr<State> Owner;
        /** @brief 待取消的请求槽位。 */
        std::size_t Index;
        /** @brief 用于区分槽位复用的请求票号。 */
        std::uint64_t Ticket;
        /** @brief 取消处理器是否已执行。 */
        bool Returned{false};
        /** @brief 创建指定槽位的取消任务。
         * @param Value 按值持有的写入状态。
         * @param Slot 待取消的槽位下标。
         * @param Number 用于区分槽位复用的票号。 */
        CancelAction(std::shared_ptr<State> Value, std::size_t Slot, std::uint64_t Number);

        /** @brief 移交写入状态、槽位和票号。
         * @param Other 移出的取消任务。 */
        CancelAction(CancelAction&& Other) noexcept;

        /** @brief 已执行时归还任务预约；未执行时记录阻断。 */
        ~CancelAction();

        /** @brief 在串行域按槽位和票号处理取消。 */
        auto operator()()
            -> void;
    };

    /** @brief 接收底层部分写入或半关闭的完成结果。 */
    class Writer::PartialCompletion final
    {
    public:
        /** @brief 底层完成处理器使用的执行器类型。 */
        using executor_type = Net::any_io_executor;
        /** @brief driver 的 native 操作状态可晚于用户 completion 退休；不用用户 erased 代理。 */
        using allocator_type = std::allocator<std::byte>;
        /** @brief 底层完成处理器使用的取消槽类型。 */
        using cancellation_slot_type = Net::cancellation_slot;
        /** @brief 创建底层操作完成处理器。
         * @param Owner 按值持有的写入状态。
         * @param Index 对应的请求槽位。 */
        PartialCompletion(std::shared_ptr<State> Owner, std::size_t Index);

        /** @brief 移交写入状态、槽位和执行标记。
         * @param Other 移出的底层完成处理器。 */
        PartialCompletion(PartialCompletion&& Other) noexcept;

        /** @brief 清除底层活动标记；未交付完成时记录阻断。 */
        ~PartialCompletion();

        /** @brief 获取底层完成处理器的执行器。
         * @return 写入状态回收器的执行器。 */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type;

        /** @brief 获取底层完成处理器的分配器。
         * @return 写入状态持有的独立标准分配器。 */
        [[nodiscard]] auto get_allocator() const noexcept
            -> allocator_type;

        /** @brief 获取当前底层操作的取消槽。
         * @return 对应请求槽位取消信号的槽，依赖写入状态存活。 */
        [[nodiscard]] auto get_cancellation_slot() const noexcept
            -> cancellation_slot_type;

        /** @brief 交付底层部分操作的完成结果。
         * @param Result 底层报告的字节数和失败原因。 */
        auto operator()(IoResult Result)
            -> void;

    private:
        /** @brief 底层操作期间保活的写入状态。 */
        std::shared_ptr<State> Owner_;
        /** @brief 对应的请求槽位。 */
        std::size_t Index_;
        /** @brief 底层完成处理器是否已执行。 */
        bool Returned_{false};
    };

    /** @brief 持有写入队列、底层驱动及异步退休状态。 */
    struct Writer::State final : Prism::Executor::ClosingResource,
                                 Prism::Contract::TransportAction,
                                 std::enable_shared_from_this<State>
    {
        /** @brief 创建写入共享状态。
         * @param Port 底层写入驱动。 */
        explicit State(std::shared_ptr<WritePort> Port);

        /** @brief 销毁已分配的请求槽位。 */
        ~State() override;

        /** @brief 执行底层写入和关闭的驱动。 */
        std::shared_ptr<WritePort> Driver;
        /** @brief 驱动执行上下文的共享持有者。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context;
        /** @brief 保留未能安全退休的关闭资源。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage;
        /** @brief 执行上下文的致命异常状态。 */
        std::shared_ptr<Prism::Executor::FatalState> Fatal;
        /** @brief 串行投递控制和归还工作的回收器。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
        /** @brief 跟踪写入和关闭预约的排空屏障。 */
        Lifecycle::DrainFence Barrier;
        /** @brief 跟踪已投递控制任务的排空屏障。 */
        Lifecycle::DrainFence Tasks;
        /** @brief 等待关闭完成处理器返回的通知通道。 */
        ReturnSignal CloseReturned;
        /** @brief 返回通知晚于用户完成，只使用State拥有的独立标准分配材料。 */
        std::allocator<std::byte> CleanupMemory;
        /** @brief 使用权保护延迟创建；详情发布后保留至 State 析构。 */
        std::array<std::atomic<bool>, Capacity + 1> SlotUsed{};
        /** @brief 已分配槽位的指针，存活至共享状态析构。 */
        std::array<std::atomic<Slot*>, Capacity + 1> Slots{};
        /** @brief 下一个请求的顺序票号。 */
        std::atomic<std::uint64_t> NextTicket{1};
        /** @brief 是否已封止新的普通写入。 */
        std::atomic<bool> Sealed{false};
        /** @brief 是否已请求关闭底层驱动。 */
        std::atomic<bool> Closing{false};
        /** @brief 是否因操作或退休失败进入阻断状态。 */
        std::atomic<bool> Blocked{false};
        /** @brief 当前底层操作使用的槽位。 */
        std::optional<std::size_t> Active;
        /** @brief 当前保存的终止原因。 */
        Fault::Failure Terminal;
        /** @brief 关闭操作是否持有排空屏障预约。 */
        std::atomic<bool> CloseEntered{false};
        /** @brief Stop 已在 writer strand 完成 Terminal/Cancel；Pump 只能在此后关闭 driver。 */
        bool StopHandled{false};
        /** @brief 是否已向驱动发出关闭请求。 */
        std::atomic<bool> CloseIssued{false};
        /** @brief 是否已确认底层关闭退休。 */
        std::atomic<bool> CloseConfirmed{false};
        /** @brief 排空阻断时保留的失败原因。 */
        Fault::FailState RetainedFailure;
        /** @brief 查询已分配的请求槽位。
         * @param Index 槽位下标。
         * @return 槽位指针；尚未分配时为空。 */
        [[nodiscard]] auto FindSlot(std::size_t Index) const noexcept
            -> Slot*;

        /** @brief 获取或延迟创建请求槽位。
         * @param Index 槽位下标。
         * @return 槽位指针；分配失败时为空。 */
        [[nodiscard]] auto EnsureSlot(std::size_t Index) noexcept
            -> Slot*;

        /** @brief 记录阻断原因并保留共享状态。
         * @param Error 待保留的失败原因。 */
        auto Fail(Fault::Failure Error = {Fault::Code::Blocked}) noexcept
            -> void;

        /** @brief 向串行执行域提交写入或停止工作。
         * @param Kind 要执行的工作类型。
         * @return 投递成功时无值，否则返回失败原因。 */
        [[nodiscard]] auto PostWake(WakeKind Kind)
            -> ControlResult;

        /** @brief 通知串行执行域继续处理写入队列。 */
        auto Notify()
            -> void;

        /** @brief 预约槽位并提交写入或半关闭请求。
         * @param Input 写入期间借用的输入；半关闭时为空。
         * @param Handler 接收写入结果的完成处理器。
         * @param Kind 请求的操作种类。 */
        auto Submit(std::span<const std::byte> Input, Completion Handler, SubmissionKind Kind)
            -> void;

        /** @brief 按票号选择已准备的请求并驱动底层操作。 */
        auto Pump()
            -> void;

        /** @brief Close受理后持有关闭预约，等待真实driver活动；归还通知不借用户allocator。 */
        auto BeginCloseDrain()
            -> void;

        /** @brief 等待底层活动排空并确认退休。
         * @param Activity 按值持有的底层活动。
         * @return 等待结束后返回成功或失败原因。 */
        [[nodiscard]] static auto AwaitClose(std::shared_ptr<Contract::TransportAction> Activity)
            -> Net::awaitable<ControlResult>;

        /** @brief 处理一次底层部分写入或半关闭回执。
         * @param Index 对应的请求槽位。
         * @param Result 驱动交付的字节数和失败原因。 */
        auto Partial(std::size_t Index, IoResult Result)
            -> void;

        /** @brief 安排请求结果的一次完成交付。
         * @param Index 对应的请求槽位。
         * @param Result 待交付的结果。 */
        auto Complete(std::size_t Index, IoResult Result)
            -> void;

        /** @brief 按槽位和票号取消仍有效的请求。
         * @param Index 请求槽位。
         * @param Ticket 提交时分配的票号。 */
        auto CancelSlot(std::size_t Index, std::uint64_t Ticket)
            -> void;

        /** @brief 封止写入并请求取消。
         * @return 请求受理时无值，否则返回失败原因。 */
        [[nodiscard]] auto RequestCancel()
            -> ControlResult;

        /** @brief 封止写入并请求底层关闭。
         * @return 请求受理时无值，否则返回失败原因。 */
        [[nodiscard]] auto RequestClose()
            -> ControlResult;

        /** @brief 请求或重试推进底层关闭退休。 */
        auto RequestRetirement()
            -> void override;

        /** @brief 封止写入及排空屏障准入。 */
        auto Seal() noexcept
            -> void override;

        /** @brief 获取处理写入器控制工作的执行器。
         * @return 回收器的执行器句柄。 */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /** @brief 封止准入并等待写入和控制任务排空。
         * @return 等待后返回成功或阻断原因。 */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<ControlResult> override;

        /** @brief 持有共享状态并等待其两个屏障排空。
         * @param Owner 等待期间保活的写入状态。
         * @return 等待后返回成功或阻断原因。 */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Owner)
            -> Net::awaitable<ControlResult>;

        /** @brief 取消当前操作及底层驱动，并通知写入循环。
         * @return 取消请求成功时返回 true，否则返回 false。 */
        auto Stop()
            -> bool;

        /** @brief 查询关闭及全部活动是否已退休。
         * @return 关闭已确认、屏障归零且未阻断时返回 true。 */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /** @brief 查询是否处于无法继续投递的阻断状态。
         * @return 无法继续投递时返回 true，否则返回 false。 */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

        /** @brief 写入状态由自身写入/关闭完成回调推进，不依赖 CloseStore 关联重试。 */
        [[nodiscard]] auto SupportsDependentRetry() const noexcept
            -> bool override
        {
            return false;
        }
    };

} // namespace Prism::Transport
