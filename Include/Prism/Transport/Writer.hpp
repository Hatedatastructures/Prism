/** @file Writer.hpp @brief 64请求串行 writer；支持复制小写入或显式借用调用方缓冲。 */
#pragma once
#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Foundation/Executor/FatalState.hpp>
#include <Prism/Foundation/Fault/FailureState.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Lifecycle/DrainBarrier.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <Prism/Transport/WriteDriver.hpp>

#include <boost/asio/bind_executor.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/strand.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <expected>
#include <limits>
#include <memory>
#include <optional>
#include <span>
namespace Prism::Transport
{
    /** @brief 按 ticket 串行交付最多64个数据请求，并独立序列化一个写半关闭请求。
     * @details 不超过64KiB的小输入在提交时复制到紧凑 OwnedBytes；大输入不复制，按不超过64KiB的 span
     * 直接交给 WriteDriver。大输入源由调用方拥有，必须至少保持有效到关联用户 completion 开始调用；active
     * 取消仍等待 driver completion handler 返回后才交付用户 completion，排队取消不读取输入。WriteDriver
     * 对每个 span 的借用仅持续到该次 native handler 返回。每槽的小输入池租约由槽拥有；槽及租约在用户
     * handler 返回、native completion 已退栈后归还。
     * 输出与错误：结果只有 IoResult{Bytes, Failure}，Bytes 是已真实交付的累计字节；
     * 封止后新请求与准入拒绝为 Canceled，64 数据槽耗尽为 ResourceUnavailable，关闭槽被
     * 占用为 WouldBlock，零进度为 WouldBlock，小输入池租约失败原样保留其 Failure，driver 的原生
     * 错误保留首个 Terminal 及其 Native。取消、EOF、本地封止与底层错误四类不合并。
     * 取消：Cancel() 先封止整个写序列，再投递一次取消动作；它只 emit 当前 active 槽的
     * cancellation_signal，pending 槽随后各自完成一次 Canceled。Cancel 不关闭 driver，
     * 也不承诺墙钟时限；已部分写入的序列不会静默恢复。
     * 半关闭：WriteShutdown 作为第 65 控制槽排在全部先前 ticket 之后，成功只表示半关闭
     * 已下发；它不销毁读取方向，读取能力与最终关闭由 driver 及其底层决定。
     * 最终关闭者：Close() 只在没有任何 native 写回调在途时才向 driver 下发 Close，随后
     * co_spawn 的关闭协程等待 driver Activity()->Drain() 并保留晚到的 Failure；裸描述符的
     * 实际关闭者仍是底层 Transmission 载体，Writer 只负责按序交付并证明退栈。
     * executor：Writer 自身状态（ticket、槽顺序、关闭序列）固定在
     * make_strand(Driver->Executor()) 上，用户 completion 仍投递回其关联 executor，
     * Drain/Activity 报出的也是该 strand。
     * @note 未定义：Write() 直接调用 Submit 改写槽内非原子字段，而 Pump/Partial/Release 在
     * Writer 自有 strand 上执行，两个 strand 对象不同；多线程 io_context 下二者的并发排他性
     * 既无编译期也无运行期证明，留待 M13 与主会话构建验收决定。
     */
    class Writer final
    {
    public:
        using Completion = Prism::Transmission::Completion;
        using ControlResult = std::expected<void, Fault::Failure>;

    private:
        static constexpr std::size_t Capacity = 64, ChunkSize = 64U * 1024U;
        enum class SubmissionKind
        {
            Copied,
            Borrowed,
            Shutdown,
        };
        using ReturnSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        struct Slot final
        {
            explicit Slot(Net::any_io_executor Executor) : Returned(std::move(Executor), 1)
            {
            }
            std::atomic<bool> Ready{false}, Completed{false}, NativeActive{false};
            std::atomic<std::uint64_t> Ticket{0};
            std::span<const std::byte> Input;
            std::optional<Memory::OwnedBytes> Chunk;
            std::size_t Total{0}, Offset{0};
            Completion Handler;
            ReturnSignal Returned;
            Net::cancellation_signal Cancel;
            bool Canceled{false}, Entered{false};
        };
        struct State;
        /** @brief co_spawn真实关闭帧的完成owner；fatal原样发布，成功只发送预建原域归还通知。 */
        struct CloseCompletion final
        {
            using executor_type = Net::any_io_executor;
            using allocator_type = std::allocator<std::byte>;
            std::shared_ptr<State> Owner;
            bool Returned{false};
            explicit CloseCompletion(std::shared_ptr<State> Value);
            CloseCompletion(CloseCompletion&& Other) noexcept;
            ~CloseCompletion();
            [[nodiscard]] auto get_executor() const noexcept -> executor_type;
            [[nodiscard]] auto get_allocator() const noexcept -> allocator_type;
            auto operator()(std::exception_ptr Fatal, ControlResult Result) -> void;
        };
        struct CloseRetirement final
        {
            std::shared_ptr<State> Owner;
            bool Returned{false};
            explicit CloseRetirement(std::shared_ptr<State> Value);
            CloseRetirement(CloseRetirement&& Other) noexcept;
            ~CloseRetirement();
            auto operator()(boost::system::error_code Error) -> void;
        };
        struct Release final
        {
            std::shared_ptr<State> Owner;
            std::size_t Index;
            bool Returned{false};
            Release(std::shared_ptr<State> Value, std::size_t SlotIndex);
            Release(Release&& Other) noexcept;
            ~Release();
            auto operator()(boost::system::error_code Error) -> void;
        };
        class CompletionDelivery final : public Detail::AssociatedCompletion<Completion>
        {
        public:
            CompletionDelivery(std::shared_ptr<State> Owner, std::size_t Index, Completion Handler);
            CompletionDelivery(CompletionDelivery&& Other) noexcept;
            ~CompletionDelivery();
            auto operator()(IoResult Result) -> void;

        private:
            std::shared_ptr<State> Owner_;
            std::size_t Index_;
            bool Returned_{false};
        };
        enum class WakeKind
        {
            Pump,
            StopClose,
            StopCancel
        };
        struct Wake final
        {
            std::shared_ptr<State> Owner;
            bool Returned{false};
            WakeKind Kind{WakeKind::Pump};
            explicit Wake(std::shared_ptr<State> Value, WakeKind Action = WakeKind::Pump);
            Wake(Wake&& Other) noexcept;
            ~Wake();
            auto operator()() -> void;
        };
        struct CancelRequest final
        {
            std::weak_ptr<State> Owner;
            std::size_t Index;
            std::uint64_t Ticket;
            auto operator()(Net::cancellation_type Type) const -> void;
        };
        struct CancelAction final
        {
            std::shared_ptr<State> Owner;
            std::size_t Index;
            std::uint64_t Ticket;
            bool Returned{false};
            CancelAction(std::shared_ptr<State> Value, std::size_t Slot, std::uint64_t Number);
            CancelAction(CancelAction&& Other) noexcept;
            ~CancelAction();
            auto operator()() -> void;
        };
        class PartialCompletion final
        {
        public:
            using executor_type = Net::any_io_executor;
            /** @brief driver 的 native 操作状态可晚于用户 completion 退休；不用用户 erased 代理。 */
            using allocator_type = std::allocator<std::byte>;
            using cancellation_slot_type = Net::cancellation_slot;
            PartialCompletion(std::shared_ptr<State> Owner, std::size_t Index);
            PartialCompletion(PartialCompletion&& Other) noexcept;
            ~PartialCompletion();
            [[nodiscard]] auto get_executor() const noexcept -> executor_type;
            [[nodiscard]] auto get_allocator() const noexcept -> allocator_type;
            [[nodiscard]] auto get_cancellation_slot() const noexcept -> cancellation_slot_type;
            auto operator()(IoResult Result) -> void;

        private:
            std::shared_ptr<State> Owner_;
            std::size_t Index_;
            bool Returned_{false};
        };
        struct State final : Prism::Executor::ClosingResource,
                             Prism::Contract::CarrierActivity,
                             std::enable_shared_from_this<State>
        {
            State(std::shared_ptr<Memory::BytePool> Bytes, std::shared_ptr<WriteDriver> Port);
            ~State() override;
            std::shared_ptr<Memory::BytePool> Bytes;
            std::shared_ptr<WriteDriver> Driver;
            std::shared_ptr<Prism::Executor::ContextOwner> Context;
            std::shared_ptr<Prism::Executor::ClosingStorage> Storage;
            std::shared_ptr<Prism::Executor::FatalState> Fatal;
            std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer;
            Lifecycle::DrainBarrier Barrier;
            Lifecycle::DrainBarrier Tasks;
            ReturnSignal CloseReturned;
            /** @brief 返回通知晚于用户完成，只使用State拥有的独立标准分配材料。 */
            std::allocator<std::byte> CleanupMemory;
            /** @brief 使用权保护延迟创建；详情发布后保留至 State 析构。 */
            std::array<std::atomic<bool>, Capacity + 1> SlotUsed{};
            std::array<std::atomic<Slot*>, Capacity + 1> Slots{};
            std::atomic<std::uint64_t> NextTicket{1};
            std::atomic<bool> Sealed{false}, Closing{false}, Blocked{false};
            std::optional<std::size_t> Active;
            Fault::Failure Terminal;
            std::atomic<bool> CloseEntered{false};
            /** @brief Stop 已在 writer strand 完成 Terminal/Cancel；Pump 只能在此后关闭 driver。 */
            bool StopHandled{false};
            std::atomic<bool> CloseIssued{false}, CloseConfirmed{false};
            Fault::FailureState RetainedFailure;
            [[nodiscard]] auto FindSlot(std::size_t Index) const noexcept -> Slot*;
            [[nodiscard]] auto EnsureSlot(std::size_t Index) noexcept -> Slot*;
            auto Fail(Fault::Failure Error = {Fault::Code::Blocked}) noexcept -> void;
            [[nodiscard]] auto PostWake(WakeKind Kind) -> ControlResult;
            auto Notify() -> void;
            auto Submit(std::span<const std::byte> Input, Completion Handler, SubmissionKind Kind) -> void;
            auto Pump() -> void;
            /** @brief Close受理后持有关闭预约，等待真实driver活动；归还通知不借用户allocator。 */
            auto BeginCloseDrain() -> void;
            [[nodiscard]] static auto AwaitClose(std::shared_ptr<Contract::CarrierActivity> Activity)
                -> Net::awaitable<ControlResult>;
            auto Partial(std::size_t Index, IoResult Result) -> void;
            auto Complete(std::size_t Index, IoResult Result) -> void;
            auto CancelSlot(std::size_t Index, std::uint64_t Ticket) -> void;
            [[nodiscard]] auto RequestCancel() -> ControlResult;
            [[nodiscard]] auto RequestClose() -> ControlResult;
            auto RequestRetirement() -> void override;
            auto Seal() noexcept -> void override;
            [[nodiscard]] auto Executor() const -> Net::any_io_executor override;
            [[nodiscard]] auto Drain() -> Net::awaitable<ControlResult> override;
            [[nodiscard]] static auto DrainState(std::shared_ptr<State> Owner)
                -> Net::awaitable<ControlResult>;
            auto Stop() -> bool;
            [[nodiscard]] auto IsRetired() const noexcept -> bool override;
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override;
        };

    public:
        /** @brief 注入小写入的紧凑暂存池；普通写入槽按需构造，关闭槽始终预留。 */
        Writer(std::shared_ptr<Memory::BytePool> Bytes, std::shared_ptr<WriteDriver> Driver);
        /**
         * @brief 串行提交一个字节写入；小输入复制到池租约，大输入按64KiB上限借用源缓冲直接写入。
         * @details 大输入源必须保持有效直到关联 completion 被调用，包括取消路径；active 取消的 completion
         *          仅在 WriteDriver 的 native handler 返回后交付，调用方可在用户 handler 中释放源缓冲。
         *          排队取消不访问源缓冲；返回的 Bytes 始终是实际交付的累计数。
         */
        auto Write(std::span<const std::byte> Input, Completion Handler) -> void;
        /**
         * @brief 串行提交一个借用源缓冲的写入，不复制或取得池租约。
         * @details Input 必须保持不变且有效，直到关联 completion 开始调用；active 取消或部分写也遵守该期限。
         *          其他顺序、取消、背压和槽上限语义与 Write() 相同。
         */
        auto WriteBorrowed(std::span<const std::byte> Input, Completion Handler) -> void;
        auto WriteShutdown(Completion Handler) -> void;
        /** @brief 封止并请求取消真实driver；active回调退出前不归还池租约或槽。 */
        [[nodiscard]] auto Close() -> ControlResult;
        [[nodiscard]] auto Cancel() -> ControlResult;
        [[nodiscard]] auto Drain() -> Net::awaitable<ControlResult>;
        /** @brief 外层发起者已封止并退栈后，停止写准入并等待在途任务；保留最终关闭。 */
        [[nodiscard]] auto DrainForTransfer() -> Net::awaitable<ControlResult>;
        [[nodiscard]] auto Activity() const -> std::shared_ptr<Prism::Contract::CarrierActivity>;
        /** @brief 原域排他冷移交使用真实预约计数，不能据此推断并发发起安全。 */
        [[nodiscard]] auto IsIdle() const noexcept -> bool;

    private:
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Transport
