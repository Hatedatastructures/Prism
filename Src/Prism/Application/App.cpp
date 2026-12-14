/** @file App.cpp @brief Prism 应用控制线程的启动、运行与停机实现。 */

#include <Prism/Application/App.hpp>
#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Application/Startup/Plan/WorkerFail.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Infra/Executor/FatalState.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Memory/Container.hpp>

#include <boost/system/system_error.hpp>

#include <exception>
#include <iostream>
#include <new>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace Prism::Application
{
    namespace
    {
        /**
         * @brief 取得进程控制执行域使用的内存资源。
         * @param Process 可选的进程 owner。
         * @return 进程内存资源；进程为空时返回空指针。
         */
        [[nodiscard]] auto ProcessMemoryResource(Prism::Runtime::Process* Process) noexcept
            -> Prism::Memory::ResourcePointer
        {
            if (Process)
            {
                return Process->Resources().MemoryResource;
            }
            return nullptr;
        }

        /** @brief 在 Windows 进程运行期间申请 1ms 系统时钟精度，退出时自动恢复。 */
        class HighResolutionClockScope final
        {
        public:
            HighResolutionClockScope() noexcept
            {
#if defined(_WIN32)
                Module_ = ::LoadLibraryW(L"winmm.dll");
                if (!Module_)
                {
                    return;
                }
                using TimePeriodFn = UINT(WINAPI*)(UINT);
                const auto BeginFn = reinterpret_cast<TimePeriodFn>(
                    reinterpret_cast<void*>(::GetProcAddress(Module_, "timeBeginPeriod")));
                EndFn_ = reinterpret_cast<TimePeriodFn>(
                    reinterpret_cast<void*>(::GetProcAddress(Module_, "timeEndPeriod")));
                if (BeginFn && EndFn_ && BeginFn(1U) == 0U)
                {
                    Active_ = true;
                }
#endif
            }

            ~HighResolutionClockScope() noexcept
            {
#if defined(_WIN32)
                if (Active_ && EndFn_)
                {
                    (void)EndFn_(1U);
                }
                if (Module_)
                {
                    (void)::FreeLibrary(Module_);
                }
#endif
            }

            HighResolutionClockScope(const HighResolutionClockScope&) = delete;
            auto operator=(const HighResolutionClockScope&) -> HighResolutionClockScope& = delete;

        private:
#if defined(_WIN32)
            using TimePeriodFn = UINT(WINAPI*)(UINT);
            HMODULE Module_{nullptr};
            TimePeriodFn EndFn_{nullptr};
            bool Active_{false};
#endif
        };
    } // namespace

    namespace Startup::Detail
    {
        /** @brief 从仍由进程持有的 worker 中取得首个真实致命异常。 */
        [[nodiscard]] auto FindWorkerFailure(const std::shared_ptr<App::AppState>& State) noexcept
            -> std::exception_ptr
        {
            if (!State || !State->Process)
                return {};
            auto& Workers = State->Process->Workers();
            for (std::size_t Index = 0; Index < Workers.Size(); ++Index)
            {
                const auto* Worker = Workers.Find(Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)});
                if (!Worker || !Worker->Resources().Execution)
                    continue;
                const auto Error = Worker->Resources().Execution->Fatal->Error();
                if (Error)
                    return Error;
            }
            return {};
        }

        /** @brief 只输出异常类别，避免将异常文本中的地址或凭据写入日志。 */
        [[nodiscard]] auto FailureKind(const std::exception_ptr& Error) noexcept
            -> std::string_view
        {
            if (!Error)
                return "none";
            try
            {
                std::rethrow_exception(Error);
            }
            catch (const boost::system::system_error&)
            {
                return "boost_system_error";
            }
            catch (const std::system_error&)
            {
                return "system_error";
            }
            catch (const std::bad_alloc&)
            {
                return "bad_alloc";
            }
            catch (const std::out_of_range&)
            {
                return "out_of_range";
            }
            catch (const std::length_error&)
            {
                return "length_error";
            }
            catch (const std::invalid_argument&)
            {
                return "invalid_argument";
            }
            catch (const std::logic_error&)
            {
                return "logic_error";
            }
            catch (const std::runtime_error&)
            {
                return "runtime_error";
            }
            catch (const std::exception&)
            {
                return "std_exception";
            }
            catch (...)
            {
                return "unknown";
            }
        }

        /** @brief 记录 worker 原异常的类别和数值错误码，不记录异常文本。 */
        auto ReportWorkerFailure(std::ostream& Output, const std::exception_ptr& Error) noexcept
            -> void
        {
            if (!Error)
                return;
            try
            {
                const auto Cause = Shutdown::ShutdownOperation::FailureFromException(Error);
                Output << "Prism worker fatal kind=" << FailureKind(Error)
                       << " code=" << static_cast<unsigned int>(Cause.Code);
                if (Cause.Native)
                    Output << " native=" << Cause.Native.category().name() << ':' << Cause.Native.value();
                Output << '\n';
            }
            catch (...)
            {
            }
        }
    } // namespace Startup::Detail

    App::App(Options OptionsValue) : Options_(std::move(OptionsValue))
    {
    }

    App::App(std::filesystem::path ConfigurationPath) : App(Options{std::move(ConfigurationPath), nullptr})
    {
    }

    App::~App() noexcept
    {
        const bool HasControlFailure =
            State_ && State_->ControlContext && State_->ControlContext->Fatal &&
            State_->ControlContext->Fatal->HasFailure();
        if (HasControlFailure || (State_ && State_->WorkerFatal.load(std::memory_order_acquire)))
        {
            return;
        }
        try
        {
            Stop();
            if (State_ && !State_->Running.load(std::memory_order_acquire) &&
                !State_->StopCompleted.load(std::memory_order_acquire))
            {
                State_->Io.restart();
                Prism::Memory::ResourceScope Scope(ProcessMemoryResource(State_->Process.get()));
                std::size_t EmptySpins = 0U;
                while (!State_->StopCompleted.load(std::memory_order_acquire))
                {
                    if (State_->Io.run_one() == 0U)
                    {
                        ++EmptySpins;
                        if (EmptySpins >= 8U)
                        {
                            break;
                        }
                        State_->Io.restart();
                    }
                    else
                    {
                        EmptySpins = 0U;
                    }
                }
            }
            if (State_)
            {
                (void)Shutdown::CheckPublishedShutdownOutcome(State_);
                Shutdown::FinalizeRuntimeResources(State_);
            }
        }
        catch (...)
        {
            if (State_)
            {
                State_->FinalizeFailedShutdown();
            }
        }
    }

    auto App::Run()
        -> int
    {
        if (!State_ || State_->Phase.load(std::memory_order_acquire) == RuntimePhase::Ready)
        {
            const auto Started = Start();
            if (!Started)
            {
                std::cerr << "PrismStartupFailed Code=" << static_cast<unsigned int>(Started.error().Code);
                if (!Started.error().Path.empty())
                {
                    std::cerr << " Path=" << Started.error().Path;
                }
                std::cerr << " Message=" << Started.error().Message << '\n';
                return 1;
            }
        }
        if (!State_ || IsStopped())
        {
            if (State_)
            {
                return State_->ExitCode;
            }
            return 0;
        }

        HighResolutionClockScope HighResClock;
        State_->Running.store(true, std::memory_order_release);
        std::exception_ptr Fatal;
        {
            Prism::Memory::ResourceScope Scope(ProcessMemoryResource(State_->Process.get()));
            Fatal = Prism::Executor::RunContext(State_->Io);
        }
        State_->Running.store(false, std::memory_order_release);
        if (State_->WorkerFatal.load(std::memory_order_acquire))
        {
            const auto WorkerError = Startup::Detail::FindWorkerFailure(State_);
            Startup::Detail::ReportWorkerFailure(std::cerr, WorkerError);
            if (!Fatal)
                Fatal = WorkerError;
        }
        if (!Fatal)
        {
            const auto Pending = Prism::Executor::FatalState::ProcessPending();
            if (Pending)
                Fatal = Pending->Error();
        }
        if (Fatal || State_->WorkerFatal.load() || Prism::Executor::FatalState::ProcessPending())
        {
            if (Fatal)
            {
                (void)State_->RecordShutdownFailure(Shutdown::ShutdownOperation::FailureFromException(Fatal));
            }
            else
            {
                (void)State_->RecordShutdownFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            State_->StopForFatal();
        }
        else if (!State_->StopCompleted.load(std::memory_order_acquire))
        {
            Stop();
            State_->Io.restart();
            std::exception_ptr CleanupFatal;
            {
                Prism::Memory::ResourceScope Scope(ProcessMemoryResource(State_->Process.get()));
                CleanupFatal = Prism::Executor::RunContext(State_->Io);
            }
            if (CleanupFatal)
            {
                (void)State_->RecordShutdownFailure(
                    Shutdown::ShutdownOperation::FailureFromException(CleanupFatal));
                State_->StopForFatal();
            }
        }
        const auto ShutdownOutcome = Shutdown::CheckPublishedShutdownOutcome(State_);
        if (!ShutdownOutcome)
        {
            const auto& Failure = ShutdownOutcome.error();
            std::cerr << "PrismShutdownFailed Code=" << static_cast<unsigned int>(Failure.Code);
            if (Failure.Native)
            {
                std::cerr << " Native=" << Failure.Native.category().name() << ':' << Failure.Native.value();
            }
            std::cerr << '\n';
            (void)State_->RecordShutdownFailure(ShutdownOutcome.error());
        }
        Shutdown::FinalizeRuntimeResources(State_);
        return State_->ExitCode;
    }

    auto App::Stop() noexcept
        -> void
    {
        if (!State_ || State_->StopRequested.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        if (State_->Phase.load(std::memory_order_acquire) != RuntimePhase::Failed)
        {
            State_->Phase.store(RuntimePhase::Stopping, std::memory_order_release);
        }
        Shutdown::ScheduleShutdown(State_);
    }

    auto App::IsReady() const noexcept
        -> bool
    {
        return State_ && State_->Phase.load(std::memory_order_acquire) == RuntimePhase::Ready;
    }

    auto App::IsStopping() const noexcept
        -> bool
    {
        if (!State_)
        {
            return false;
        }
        return State_->Phase.load(std::memory_order_acquire) == RuntimePhase::Stopping;
    }

    auto App::IsStopped() const noexcept
        -> bool
    {
        return State_ && State_->ResourcesFinalized.load(std::memory_order_acquire);
    }

    auto App::LastError() const noexcept
        -> const std::optional<StartupError>&
    {
        return LastError_;
    }

} // namespace Prism::Application
