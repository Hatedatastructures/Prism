/**
 * @file Owner.cpp
 * @brief 活动组合与关闭转交回执的私有实现。
 */
#include <Prism/Network/Transport/Activity/Owner.hpp>

#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Transport::Detail
{
    /** @brief 组合父活动与子活动的排空状态。 */
    class ActivityGroup final : public Contract::TransportAction
    {
        /** @brief 共享持有活动组的父活动和子活动。 */
        struct State final
        {
            /** @brief 必须先退休的父活动。 */
            std::shared_ptr<Contract::TransportAction> Parent;
            /** @brief 父活动退休后依次排空的子活动。 */
            std::vector<std::shared_ptr<Contract::TransportAction>> Children;
        };

    public:
        /**
         * @brief 组合父活动与子活动。
         * @param Parent 按值持有的非空父活动。
         * @param Children 按值持有的子活动，所有元素均不能为空。
         */
        ActivityGroup(std::shared_ptr<Contract::TransportAction> Parent,
            std::vector<std::shared_ptr<Contract::TransportAction>> Children)
            : State_(std::make_shared<State>(State{std::move(Parent), std::move(Children)}))
        {
        }

        /** @brief 封止父活动，子活动在父活动退休后封止。 */
        auto Seal() noexcept
            -> void override
        {
            State_->Parent->Seal();
        }

        /**
         * @brief 查询父子活动是否全部退休。
         * @return 父活动和每个子活动非空且均已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return IsStateRetired(*State_);
        }

        /**
         * @brief 获取父活动使用的执行器。
         * @return 父活动的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return State_->Parent->Executor();
        }

        /**
         * @brief 先等待父活动退休，再封止并逐个排空子活动。
         * @return 等待结束后成功无值；父未退休或其他失败时返回原因。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return DrainState(State_);
        }

    private:
        /**
         * @brief 持有活动组状态，执行父子活动的顺序排空。
         * @param Owner 按值持有的活动组状态。
         * @return 等待后返回首个失败；全部成功但未退休时返回 Blocked。
         * @note 父活动尚未退休时不封止或排空子活动。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await boost::asio::this_coro::throw_if_cancelled(false);
            auto Result = co_await Owner->Parent->Drain();
            if (!Owner->Parent->IsRetired())
            {
                if (Result)
                {
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
                co_return Result;
            }
            for (const auto& Child : Owner->Children)
            {
                Child->Seal();
                const auto ChildResult = co_await Child->Drain();
                if (!ChildResult && Result)
                {
                    Result = std::unexpected(ChildResult.error());
                }
            }
            if (Result && !IsStateRetired(*Owner))
            {
                Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return Result;
        }

        /**
         * @brief 检查活动组的父活动和全部子活动。
         * @param Owner 待检查的活动组状态。
         * @return 各活动非空且均已退休时为 true，否则为 false。
         */
        [[nodiscard]] static auto IsStateRetired(const State& Owner) noexcept
            -> bool
        {
            if (!Owner.Parent || !Owner.Parent->IsRetired())
                return false;
            for (const auto& Child : Owner.Children)
            {
                if (!Child || !Child->IsRetired())
                    return false;
            }
            return true;
        }

        /** @brief 由排空协程共享持有的活动组状态。 */
        std::shared_ptr<State> State_;
    };

    /** @brief 按关闭转交状态协调父子活动的排空。 */
    class ForwardActivity final : public Contract::TransportAction
    {
        /** @brief 保存父子活动及子活动关闭是否已转交。 */
        struct State final
        {
            /**
             * @brief 保存父子活动。
             * @param Own 按值持有的非空父活动。
             * @param Inner 按值持有的非空子活动。
             */
            State(std::shared_ptr<Contract::TransportAction> Own,
                std::shared_ptr<Contract::TransportAction> Inner)
                : Parent(std::move(Own)), Child(std::move(Inner))
            {
            }

            /** @brief 本层的父活动。 */
            std::shared_ptr<Contract::TransportAction> Parent;
            /** @brief 可能被转交关闭责任的子活动。 */
            std::shared_ptr<Contract::TransportAction> Child;
            /** @brief 是否已转交关闭责任并要求排空子活动。 */
            std::atomic<bool> CloseForwarded{false};
        };

    public:
        /**
         * @brief 保存父子活动及关闭转交状态。
         * @param Parent 按值持有的非空父活动。
         * @param Child 按值持有的非空子活动。
         */
        ForwardActivity(std::shared_ptr<Contract::TransportAction> Parent,
            std::shared_ptr<Contract::TransportAction> Child)
            : State_(std::make_shared<State>(std::move(Parent), std::move(Child)))
        {
        }

        /** @brief 标记后续退休还需等待子活动。 */
        auto RequireChildDrain() noexcept
            -> void
        {
            State_->CloseForwarded.store(true, std::memory_order_release);
        }

        /** @brief 封止父活动的后续准入。 */
        auto Seal() noexcept
            -> void override
        {
            State_->Parent->Seal();
        }

        /**
         * @brief 查询父活动及已转交关闭的子活动是否退休。
         * @return 所需活动均已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            if (!State_->Parent || !State_->Parent->IsRetired())
                return false;
            if (!State_->CloseForwarded.load(std::memory_order_acquire))
                return true;
            return State_->Child && State_->Child->IsRetired();
        }

        /**
         * @brief 获取父活动使用的执行器。
         * @return 父活动的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return State_->Parent->Executor();
        }

        /**
         * @brief 排空父活动，并在关闭已转交时排空子活动。
         * @return 等待结束后成功无值；失败时返回第一个错误。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Fault::Failure>> override
        {
            return DrainState(State_);
        }

    private:
        /**
         * @brief 持有状态并等待所需的父子活动排空。
         * @param Owner 按值持有的活动及转交状态。
         * @return 等待后成功无值；失败时优先返回父活动错误。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Owner)
            -> boost::asio::awaitable<std::expected<void, Fault::Failure>>
        {
            co_await boost::asio::this_coro::throw_if_cancelled(false);
            auto Result = co_await Owner->Parent->Drain();
            if (Owner->CloseForwarded.load(std::memory_order_acquire))
            {
                const auto ChildResult = co_await Owner->Child->Drain();
                if (!ChildResult && Result)
                {
                    Result = std::unexpected(ChildResult.error());
                }
            }
            co_return Result;
        }

        /** @brief 由排空协程共享持有的父子活动和转交状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Transport::Detail

namespace Prism::Transport
{
    auto MakeActivityGroup(std::shared_ptr<Contract::TransportAction> Parent,
        std::vector<std::shared_ptr<Contract::TransportAction>> Children)
        -> std::shared_ptr<Contract::TransportAction>
    {
        return std::make_shared<Detail::ActivityGroup>(std::move(Parent), std::move(Children));
    }

    ActivityOwner::ActivityOwner(std::shared_ptr<Contract::TransportAction> Parent,
        std::shared_ptr<Contract::TransportAction> Child)
        : State_(std::make_shared<Detail::ForwardActivity>(std::move(Parent), std::move(Child)))
    {
    }

    auto ActivityOwner::Activity() const noexcept
        -> std::shared_ptr<Contract::TransportAction>
    {
        return State_;
    }

    auto ActivityOwner::RequireChildDrain() noexcept
        -> void
    {
        State_->RequireChildDrain();
    }
} // namespace Prism::Transport
