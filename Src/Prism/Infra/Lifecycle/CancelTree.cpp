/**
 * @file CancelTree.cpp
 * @brief 取消树状态与 executor 通知实现。
 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Lifecycle/CancelTree.hpp>

#include <atomic>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Lifecycle
{
    /** @brief 持有取消域树、通知信号和取消投递状态。 */
    struct CancelTree::State final : std::enable_shared_from_this<State>
    {
        /**
         * @brief 接收取消通知所属的交付 owner。
         * @param Value 按值接收的非空交付 owner。
         */
        explicit State(std::shared_ptr<Prism::Executor::ExecutorReaper> Value) : Reclaimer(std::move(Value))
        {
        }

        /** @brief 共享持有的原执行域交付 owner。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
        /** @brief 指向父取消状态的弱引用，不延长父节点寿命。 */
        std::weak_ptr<State> Parent;
        /** @brief 本节点持有的第一个子节点。 */
        std::shared_ptr<State> First;
        /** @brief 父节点子链中的前一个兄弟节点（仅在绑定执行域读写）。 */
        State* Prev{nullptr};
        /** @brief 父节点子链中的下一个兄弟节点。 */
        std::shared_ptr<State> Next;
        /** @brief 是否已挂接到父节点子链（仅在绑定执行域读写）。 */
        bool Linked{false};
        /** @brief 在绑定执行域发出的取消信号。 */
        Net::cancellation_signal Signal;
        /** @brief 取消观察者的原子弱引用，不保活观察者。 */
        std::atomic<std::weak_ptr<CancellationObserver>> Observer;
        /** @brief 是否已记录本节点的取消请求。 */
        std::atomic<bool> Requested{false};
        /** @brief 是否已开始发出本节点的取消。 */
        std::atomic<bool> Cancelled{false};
        /** @brief 投递或观察者通知是否报告阻断。 */
        std::atomic<bool> Blocked{false};
        /** @brief 是否标记为脱离父节点，等待后续修剪。 */
        std::atomic<bool> Detached{false};

        /**
         * @brief 在绑定执行域连接未脱离的子节点并继承父节点取消状态。
         * @param Child 调用期间借用的非空子节点；连接后由父节点共享持有。
         * @note 已记录的请求和已开始的取消分别传播给子节点。
         */
        auto Attach(const std::shared_ptr<State>& Child)
            -> void
        {
            PruneHeadBounded();
            if (Child->Detached.load(std::memory_order_acquire))
                return;
            Child->Prev = nullptr;
            Child->Next = std::move(First);
            if (Child->Next)
                Child->Next->Prev = Child.get();
            Child->Linked = true;
            First = Child;
            if (Requested.load(std::memory_order_acquire))
                Child->Requested.store(true, std::memory_order_release);
            if (Cancelled.load(std::memory_order_acquire))
                Child->Emit();
        }

        /** @brief 在绑定执行域 O(1) 摘除指定子节点。 */
        auto UnlinkChild(State* Child) noexcept
            -> void
        {
            if (!Child || !Child->Linked)
                return;
            Child->Linked = false;
            auto NextOwned = std::move(Child->Next);
            if (NextOwned)
                NextOwned->Prev = Child->Prev;
            if (Child->Prev)
                Child->Prev->Next = std::move(NextOwned);
            else if (First.get() == Child)
                First = std::move(NextOwned);
            Child->Prev = nullptr;
        }

        /** @brief 在绑定执行域最多清理队首若干已脱离节点，保持 O(1) 摊还开销。 */
        auto PruneHeadBounded() noexcept
            -> void
        {
            std::size_t Budget = 4U;
            while (First && Budget != 0U && First->Detached.load(std::memory_order_acquire))
            {
                auto Dead = std::move(First);
                Dead->Linked = false;
                Dead->Prev = nullptr;
                First = std::move(Dead->Next);
                if (First)
                    First->Prev = nullptr;
                --Budget;
            }
        }

        /** @brief 在绑定执行域从子链移除已标记脱离的节点。 */
        auto Prune()
            -> void
        {
            auto* Link = &First;
            State* Previous = nullptr;
            while (*Link)
            {
                if ((*Link)->Detached.load(std::memory_order_acquire))
                {
                    auto Dead = std::move(*Link);
                    Dead->Linked = false;
                    Dead->Prev = nullptr;
                    *Link = std::move(Dead->Next);
                    if (*Link)
                        (*Link)->Prev = Previous;
                    continue;
                }
                (*Link)->Prev = Previous;
                Previous = Link->get();
                Link = &(*Link)->Next;
            }
        }

        /**
         * @brief 在绑定执行域最多开始一次本节点取消，并通知观察者、信号和子节点。
         * @note 观察者异常记录阻断；信号回调异常可能中断后续传播。取消开始不代表资源已退休。
         */
        auto Emit()
            -> void
        {
            Prune();
            if (Cancelled.exchange(true))
                return;
            Requested.store(true);
            if (auto Value = Observer.load().lock())
            {
                try
                {
                    Value->OnCancellation();
                }
                catch (...)
                {
                    Blocked.store(true, std::memory_order_release);
                }
            }
            Signal.emit(Net::cancellation_type::all);
            std::vector<std::shared_ptr<State>> Children;
            for (auto Child = First; Child; Child = Child->Next)
            {
                Children.push_back(Child);
            }
            for (const auto& Child : Children)
            {
                Child->Emit();
            }
        }
    };

    CancelTree::CancelTree(std::shared_ptr<State> Value) : State_(std::move(Value))
    {
    }

    CancelTree::CancelTree(Net::any_io_executor Executor,
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer)
    {
        if (!Reclaimer)
            Reclaimer = Prism::Executor::ExecutorReaper::Create(std::move(Executor));
        State_ = std::make_shared<State>(std::move(Reclaimer));
    }

    CancelTree::~CancelTree()
    {
        Detach();
    }

    auto CancelTree::CreateChild()
        -> std::shared_ptr<CancelTree>
    {
        auto ChildState = std::make_shared<State>(State_->Reclaimer);
        ChildState->Parent = State_;
        auto Child = std::shared_ptr<CancelTree>(new CancelTree(ChildState));
        if (!State_->Reclaimer->Post([Parent = State_, ChildState] { Parent->Attach(ChildState); }))
            ChildState->Blocked.store(true);
        return Child;
    }

    auto CancelTree::Detach() noexcept
        -> void
    {
        State_->Detached.store(true, std::memory_order_release);
        if (State_->Reclaimer && Prism::Executor::RunningInThisThread(State_->Reclaimer->Executor()))
        {
            if (const auto Parent = State_->Parent.lock())
            {
                Parent->UnlinkChild(State_.get());
            }
        }
    }

    auto CancelTree::Cancel()
        -> bool
    {
        if (State_->Requested.exchange(true) && State_->Cancelled.load())
            return false;
        if (!State_->Reclaimer->Post([Value = State_] { Value->Emit(); }))
            State_->Blocked.store(true);
        return true;
    }

    auto CancelTree::Observe(std::weak_ptr<CancellationObserver> Observer) noexcept
        -> void
    {
        State_->Observer.store(std::move(Observer));
    }

    auto CancelTree::RequestCancellation() noexcept
        -> void
    {
        State_->Requested.store(true);
    }

    auto CancelTree::IsCancelled() const noexcept
        -> bool
    {
        return State_->Cancelled.load();
    }

    auto CancelTree::IsCancellationRequested() const noexcept
        -> bool
    {
        for (auto Value = State_; Value; Value = Value->Parent.lock())
            if (Value->Requested.load())
                return true;
        return false;
    }

    auto CancelTree::IsDispatchBlocked() const noexcept
        -> bool
    {
        return State_->Blocked.load() || !State_->Reclaimer->CanDispatch();
    }

    auto CancelTree::Slot() noexcept
        -> Net::cancellation_slot
    {
        return State_->Signal.slot();
    }

    auto CancelTree::Executor() const
        -> Net::any_io_executor
    {
        return State_->Reclaimer->Executor();
    }

    auto CancelTree::Reclaimer() const
        -> const std::shared_ptr<Prism::Executor::ExecutorReaper>&
    {
        return State_->Reclaimer;
    }
} // namespace Prism::Lifecycle
