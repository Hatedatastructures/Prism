/** @file CloseFault.cpp @brief 将关闭失败通知交给 Application 控制 executor。 */

#include <Prism/Application/Shutdown/Detail/CloseFault.hpp>
#include <Prism/Application/Shutdown/Detail/Shutdown.hpp>

#include <memory>

namespace Prism::Application
{

    CloseFault::CloseFault(const std::shared_ptr<App::AppState>& State)
        : State_(State), Reclaimer_(Prism::Executor::ExecReaper::Create(State->Io.get_executor()))
    {
    }

    auto CloseFault::OnDispatchUnavailable() noexcept
        -> void
    {
        if (auto State = State_.lock())
        {
            State->ProtocolDrainFailed.store(true);
            State->Phase.store(RuntimePhase::Failed);
        }
        const auto Weak = State_;
        (void)Reclaimer_->Post(
            [Weak]
            {
                if (auto State = Weak.lock())
                {
                    Shutdown::MarkShutdownFailed(State);
                    State->StopRequested.store(true);
                    Shutdown::ScheduleShutdown(State);
                }
            });
    }

    auto ObserveClosingFailures(const std::shared_ptr<App::AppState>& State)
        -> void
    {
        State->ClosingObserver = std::make_shared<CloseFault>(State);
        State->ClosingResources->Observe(State->ClosingObserver);
    }

} // namespace Prism::Application
