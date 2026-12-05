/**
 * @file ProtoAct.cpp
 * @brief 协议 Run 准入预约与 drain 实现。
 */

#include <Prism/Protocols/Common/ProtoAct.hpp>

#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <Prism/Lifecycle/DrainFence.hpp>

#include <memory>
#include <stdexcept>
#include <utility>

namespace Prism::Protocols
{
    /** @brief 持有协议活动的执行器、关闭和排空状态。 */
    struct ProtoAct::State final
    {
        /**
         * @brief 创建协议活动执行域与排空屏障。
         * @param Value 非空执行器，按值接收。
         */
        explicit State(Net::any_io_executor Value)
            : Executor(RequireExecutor(std::move(Value))),
              Reclaimer(Prism::Executor::ExecReaper::Create(Executor)),
              Barrier(Reclaimer)
        {
        }

        /**
         * @brief 检查并接收协议活动执行器。
         * @param Value 待检查的执行器。
         * @return 原执行器；为空时抛出 invalid_argument。
         */
        [[nodiscard]] static auto RequireExecutor(Net::any_io_executor Value)
            -> Net::any_io_executor
        {
            if (!Value)
            {
                throw std::invalid_argument("ProtocolActivity requires an executor");
            }
            return Value;
        }

        /** @brief 协议活动使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 屏障依赖的执行域回收器。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer;
        /** @brief 跟踪活动预约及封止状态的排空屏障。 */
        Prism::Lifecycle::DrainFence Barrier;
        /** @brief 保存首个活动失败的状态。 */
        Prism::Fault::FailState Failure;
    };

    ProtoAct::Reservation::Reservation(Reservation&& Other) noexcept
        : State_(std::move(Other.State_))
    {
    }

    auto ProtoAct::Reservation::operator=(Reservation&& Other) noexcept
        -> Reservation&
    {
        if (this == &Other)
        {
            return *this;
        }
        Abandon();
        State_ = std::move(Other.State_);
        return *this;
    }

    ProtoAct::Reservation::~Reservation()
    {
        Abandon();
    }

    auto ProtoAct::Reservation::Complete() noexcept
        -> void
    {
        if (!State_)
        {
            return;
        }
        State_->Barrier.Leave();
        State_.reset();
    }

    ProtoAct::Reservation::Reservation(std::shared_ptr<State> Value)
        : State_(std::move(Value))
    {
    }

    auto ProtoAct::Reservation::Abandon() noexcept
        -> void
    {
        // Reservation 只记录活动事实；协议资源仍由当前 Run/caller 的
        // 原有 owner 持有，不把它伪装成这里的关闭 owner。
        if (!State_)
        {
            return;
        }
        State_->Failure.Record({Prism::Fault::Code::Blocked});
        State_->Barrier.Block();
        State_->Barrier.Leave();
        State_.reset();
    }

    ProtoAct::ProtoAct(Net::any_io_executor Executor)
        : State_(std::make_shared<State>(std::move(Executor)))
    {
    }

    [[nodiscard]] auto ProtoAct::TryBegin()
        -> std::expected<Reservation, Prism::Fault::Failure>
    {
        if (State_->Failure.Load().Failed())
            return std::unexpected(State_->Failure.Load());
        if (!State_->Barrier.Enter())
        {
            if (State_->Failure.Load().Failed())
                return std::unexpected(State_->Failure.Load());
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        return Reservation(State_);
    }

    auto ProtoAct::Seal() noexcept
        -> void
    {
        State_->Barrier.Seal();
    }

    [[nodiscard]] auto ProtoAct::Executor() const
        -> Net::any_io_executor
    {
        return State_->Executor;
    }

    [[nodiscard]] auto ProtoAct::IsRetired() const noexcept
        -> bool
    {
        return State_->Barrier.IsSealed() && State_->Barrier.Active() == 0 &&
               !State_->Barrier.IsBlocked();
    }

    [[nodiscard]] auto ProtoAct::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        State_->Barrier.Seal();
        auto Result = co_await State_->Barrier.Drain();
        if (!Result)
        {
            co_return std::unexpected(Result.error());
        }
        const auto Failure = State_->Failure.Load();
        if (Failure.Failed())
        {
            co_return std::unexpected(Failure);
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ProtoAct::Block() noexcept
        -> void
    {
        State_->Failure.Record({Prism::Fault::Code::Blocked});
        State_->Barrier.Block();
    }
} // namespace Prism::Protocols
