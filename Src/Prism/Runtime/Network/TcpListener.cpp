/**
 * @file TcpListener.cpp
 * @brief TCP listener 接受循环、启停与关闭状态机实现。
 */
#include <Prism/Runtime/Network/TcpListener.hpp>

#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Runtime/Detail/TcpData.hpp>
#include <Prism/Runtime/Network/TcpListenState.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstdlib>
#include <exception>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <mstcpip.h>
#endif

namespace Prism::Runtime
{
    namespace
    {
#ifdef _WIN32
        /**
         * @brief 查询是否禁用 Windows 回环快速路径。
         * @return 进程首次读取到环境变量存在时为 true，否则为 false。
         */
        [[nodiscard]] auto IsLoopbackFastPathDisabled() noexcept
            -> bool
        {
            static const bool Disabled = std::getenv("PRISM_DISABLE_LOOPBACK_FAST_PATH") != nullptr;
            return Disabled;
        }
#endif

        /**
         * @brief 在 Windows 上按环境配置尝试启用回环快速路径。
         * @tparam SocketLike 提供原生 socket 句柄的套接字类型。
         * @param Socket 同步借用的套接字；非 Windows 平台不使用。
         * @note 环境变量存在时跳过；系统调用失败被忽略。
         */
        template <class SocketLike>
        auto ConfigureLoopbackFastPath(SocketLike& Socket) noexcept
            -> void
        {
#ifdef _WIN32
            if (IsLoopbackFastPathDisabled())
            {
                return;
            }
            BOOL Enabled = TRUE;
            DWORD Returned = 0;
            (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_LOOPBACK_FAST_PATH, &Enabled,
                sizeof(Enabled), nullptr, 0, &Returned, nullptr, nullptr);
#else
            (void)Socket;
#endif
        }

        /**
         * @brief 获取监听队列上限。
         * @return Windows 返回突发连接提示值，其他平台返回系统默认上限。
         */
        [[nodiscard]] constexpr auto ListenBacklog() noexcept
            -> int
        {
#if defined(_WIN32)
            // 等价于 Windows SDK 的 SOMAXCONN_HINT(4096)，MinGW 头未提供该宏。
            return -4096;
#else
            return Net::socket_base::max_listen_connections;
#endif
        }

        /**
         * @brief 返回单个 TCP 监听器并发投递的 AcceptLoop 数量。
         * @return Windows IOCP 并发投递 16 路 AcceptEx 兼顾高并发短连接突发吸收与负载均衡，其他平台保持 1 路。
         */
        [[nodiscard]] constexpr auto AcceptConcurrency() noexcept
            -> std::size_t
        {
#if defined(_WIN32)
            return 16U;
#else
            return 1U;
#endif
        }
    } // namespace

    namespace Detail
    {
        auto ListenDone::Reset(const std::size_t Count) noexcept
            -> void
        {
            ActiveCount.store(Count, std::memory_order_release);
        }

        auto ListenDone::Complete() noexcept
            -> void
        {
            auto Current = ActiveCount.load(std::memory_order_acquire);
            while (Current != 0U)
            {
                if (ActiveCount.compare_exchange_weak(Current, Current - 1U, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                {
                    if (Current == 1U)
                    {
                        (void)Signal.try_send(boost::system::error_code{});
                    }
                    return;
                }
            }
        }

        auto ListenDone::IsComplete() const noexcept
            -> bool
        {
            return ActiveCount.load(std::memory_order_acquire) == 0U;
        }

        auto ListenDone::Wait()
            -> Net::awaitable<void>
        {
            if (IsComplete())
            {
                co_return;
            }
            boost::system::error_code Error;
            co_await Signal.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        }

        /**
         * @brief 判定 accept 错误是否属于本地资源耗尽。
         * @param Error accept 返回的原生错误。
         * @return 句柄或缓冲耗尽时返回 true，其他错误返回 false。
         * @details 重试前须退避，避免忙等。
         */
        [[nodiscard]] auto IsAcceptResourceExhaustion(const boost::system::error_code Error) noexcept
            -> bool
        {
            using boost::system::errc::no_buffer_space;
            using boost::system::errc::too_many_files_open;
            using boost::system::errc::too_many_files_open_in_system;

#if defined(_WIN32)
            if (Error.value() == WSAEMFILE || Error.value() == WSAENOBUFS)
            {
                return true;
            }
#endif
            return Error == too_many_files_open || Error == too_many_files_open_in_system ||
                Error == no_buffer_space;
        }

        /**
         * @brief 判定 accept 错误是否可重试。
         * @param Error accept 返回的原生错误。
         * @return 连接中断、对端复位或本地资源耗尽时返回 true，其他错误返回 false。
         */
        [[nodiscard]] auto IsRecoverableAcceptError(const boost::system::error_code Error) noexcept
            -> bool
        {
#if defined(_WIN32)
            if (Error.value() == WSAECONNRESET || Error.value() == WSAECONNABORTED ||
                Error.value() == WSAEINTR)
            {
                return true;
            }
#endif
            if (Error == Net::error::connection_aborted || Error == Net::error::connection_reset ||
                Error == Net::error::interrupted || Error == boost::system::errc::connection_aborted ||
                Error == boost::system::errc::connection_reset ||
                Error == boost::system::errc::interrupted ||
                Error == boost::system::errc::protocol_error ||
                Error == boost::system::errc::permission_denied)
            {
                return true;
            }
            return IsAcceptResourceExhaustion(Error);
        }

        /**
         * @brief 计算资源耗尽后的指数退避，封顶 1 秒。
         * @param ConsecutiveFailures 连续失败次数。
         * @return 本次重试前的等待时间。
         * @note 退避避免资源耗尽时持续占满执行线程。
         */
        [[nodiscard]] auto AcceptBackoffDelay(const std::size_t ConsecutiveFailures) noexcept
            -> std::chrono::milliseconds
        {
            constexpr std::size_t MaxExponentialFailures = 8U;
            if (ConsecutiveFailures > MaxExponentialFailures)
            {
                return std::chrono::seconds(1);
            }
            return std::chrono::milliseconds(2) * (std::size_t{1} << ConsecutiveFailures);
        }
    } // namespace Detail

    auto TcpListen::NotifyFailure(const std::shared_ptr<TcpListen::Lifetime>& State,
        const Prism::Fault::Code Code) noexcept
        -> void
    {
        if (!State->OnFailure)
            return;
        try
        {
            State->OnFailure(Code);
        }
        catch (...)
        {
        }
    }

    auto TcpListen::MakeLifetime(Options OptionsValue)
        -> std::shared_ptr<Lifetime>
    {
        auto Resources = std::move(OptionsValue.Resources);
        const bool OwnsResources = !Resources;
        if (!Resources)
        {
            Resources = std::make_shared<TcpRes>(OptionsValue.Executor, OptionsValue.MaxConnections);
        }
        const auto ResourceState = Resources->State_;
        if (&OptionsValue.Executor.context() != &ResourceState->Executor.context())
        {
            throw std::invalid_argument("TcpListener and TcpRes must use the same execution context");
        }
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> StandaloneTasks;
        if (!OptionsValue.Workers)
        {
            std::lock_guard Lock(ResourceState->StandaloneCreationMutex);
            StandaloneTasks = ResourceState->StandaloneTasks.load(std::memory_order_acquire);
            if (!StandaloneTasks)
            {
                StandaloneTasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(ResourceState->Executor);
                ResourceState->StandaloneTasks.store(StandaloneTasks, std::memory_order_release);
            }
        }
        return std::make_shared<Lifetime>(Lifetime::Options{std::move(OptionsValue), std::move(Resources),
            ResourceState->ConnectionQuota, std::move(StandaloneTasks), OwnsResources});
    }

    TcpListen::AcceptCompletionToken::AcceptCompletionToken(
        std::shared_ptr<TcpListen::Lifetime> Value) noexcept
        : State(std::move(Value))
    {
    }

    TcpListen::AcceptCompletionToken::AcceptCompletionToken(AcceptCompletionToken&& Other) noexcept
        : State(std::move(Other.State)), Invoked(Other.Invoked), Failed(Other.Failed)
    {
        Other.Invoked = true;
    }

    TcpListen::AcceptCompletionToken::~AcceptCompletionToken() noexcept
    {
        if (!State)
            return;
        if (!Invoked || Failed)
        {
            State->Ready.store(false);
            State->Failed.store(true);
            TcpListen::NotifyFailure(State, Prism::Fault::Code::IoError);
        }
        State->AcceptCompletion->Complete();
    }

    auto TcpListen::AcceptCompletionToken::operator()(std::exception_ptr Error) noexcept
        -> void
    {
        Invoked = true;
        Failed = static_cast<bool>(Error);
    }

    TcpListen::TcpListen(Options OptionsValue) : State_(MakeLifetime(std::move(OptionsValue)))
    {
    }

    TcpListen::~TcpListen() noexcept
    {
        const auto State = State_;
        StopOwned(State);
        if (State->OwnsResources)
            State->Resources->BeginShutdown();
    }

    auto TcpListen::Start(const Net::ip::tcp::endpoint& BindEp)
        -> Net::awaitable<Prism::Fault::Code>
    {
        // 普通包装函数先按值捕获 Lifetime；不能依赖 awaitable 的延迟首帧读取 this。
        return StartOwned(State_, BindEp);
    }

    auto TcpListen::StartOwned(std::shared_ptr<TcpListen::Lifetime> State, Net::ip::tcp::endpoint BindEp)
        -> Net::awaitable<Prism::Fault::Code>
    {
        if (!State)
            co_return Prism::Fault::Code::InvalidArgument;
        if (State->Stopped.load(std::memory_order_acquire) ||
            State->Started.exchange(true, std::memory_order_acq_rel))
            co_return Prism::Fault::Code::InvalidArgument;
        boost::system::error_code Error;
        State->Acceptor.open(BindEp.protocol(), Error);
        if (!Error)
            ConfigureLoopbackFastPath(State->Acceptor);
#if !defined(_WIN32)
        if (!Error)
            State->Acceptor.set_option(Net::ip::tcp::acceptor::reuse_address(true), Error);
#endif
        if (!Error)
            State->Acceptor.bind(BindEp, Error);
        if (!Error)
            State->Acceptor.listen(ListenBacklog(), Error);
        if (Error)
        {
            boost::system::error_code CloseError;
            State->Acceptor.close(CloseError);
            State->Failed.store(true, std::memory_order_release);
            co_return Prism::Fault::Code::IoError;
        }
        constexpr auto Concurrency = AcceptConcurrency();
        State->AcceptCompletion->Reset(Concurrency);
        State->AcceptLoopStarted.store(true, std::memory_order_release);
        std::size_t RemainingUnspawned = Concurrency;
        try
        {
            for (std::size_t Index = 0U; Index < Concurrency; ++Index)
            {
                AcceptCompletionToken Token(State);
                --RemainingUnspawned;
                Net::co_spawn(State->Ex, AcceptLoop(State), std::move(Token));
            }
        }
        catch (...)
        {
            for (std::size_t Index = 0U; Index < RemainingUnspawned; ++Index)
            {
                State->AcceptCompletion->Complete();
            }
            if (RemainingUnspawned == Concurrency)
            {
                State->AcceptLoopStarted.store(false, std::memory_order_release);
            }
            State->Failed.store(true, std::memory_order_release);
            boost::system::error_code CloseError;
            State->Acceptor.close(CloseError);
            co_return Prism::Fault::Code::IoError;
        }
        if (!State->Failed.load(std::memory_order_acquire))
            State->Ready.store(true, std::memory_order_release);
        co_return Prism::Fault::Code::Success;
    }

    auto TcpListen::Stop() noexcept
        -> void
    {
        StopOwned(State_);
    }

    auto TcpListen::StopOwned(const std::shared_ptr<TcpListen::Lifetime>& State) noexcept
        -> void
    {
        if (!State)
            return;
        State->Ready.store(false, std::memory_order_release);
        if (State->Stopped.exchange(true, std::memory_order_acq_rel))
            return;
        std::vector<std::shared_ptr<Worker::DispatchSignal>> Signals;
        {
            std::lock_guard Lock(State->PendingDispatchMutex);
            Signals.swap(State->PendingDispatchSignals);
        }
        for (const auto& Signal : Signals)
        {
            if (!Signal)
                continue;
            try
            {
                (void)Signal->try_send(boost::system::error_code{});
            }
            catch (...)
            {
            }
        }
        if (Prism::Executor::ExecutorReaper::CanDispatch(State->Ex))
        {
            try
            {
                Net::post(State->Ex,
                    [State]() noexcept
                    {
                        boost::system::error_code Error;
                        State->Acceptor.cancel(Error);
                        State->Acceptor.close(Error);
                    });
                return;
            }
            catch (...)
            {
            }
        }
        boost::system::error_code Error;
        State->Acceptor.cancel(Error);
        State->Acceptor.close(Error);
    }

    auto TcpListen::IsReady() const noexcept
        -> bool
    {
        return State_->Ready.load(std::memory_order_acquire) &&
            !State_->Stopped.load(std::memory_order_acquire) &&
            !State_->Failed.load(std::memory_order_acquire);
    }

    auto TcpListen::Registry() noexcept
        -> SessionRegistry&
    {
        return State_->Resources->Registry();
    }

    auto TcpListen::Shutdown()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        // 调用即接管 Lifetime，使未立即 await 的 Shutdown 不受 Listener 析构影响。
        return ShutdownOwned(State_);
    }

    auto TcpListen::ShutdownOwned(std::shared_ptr<TcpListen::Lifetime> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (State->ShutdownComplete.load(std::memory_order_acquire))
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        if (State->ShutdownRunning.exchange(true, std::memory_order_acq_rel))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }

        /** @brief 在监听器停机尝试结束时释放运行标记。 */
        struct Attempt final
        {
            /** @brief 保活停机尝试使用的监听器状态。 */
            std::shared_ptr<Lifetime> Owner;

            /** @brief 尝试退出时清除监听器的停机运行标志。 */
            ~Attempt() noexcept
            {
                Owner->ShutdownRunning.store(false, std::memory_order_release);
            }
        } Running{State};

        StopOwned(State);
        if (Prism::Executor::ExecutorReaper::CanDispatch(State->Ex))
        {
            co_await Net::co_spawn(
                State->Ex,
                [State]() -> Net::awaitable<void>
                {
                    boost::system::error_code Error;
                    State->Acceptor.cancel(Error);
                    State->Acceptor.close(Error);
                    co_return;
                },
                Net::use_awaitable);
        }
        if (State->AcceptLoopStarted.load(std::memory_order_acquire) ||
            !State->AcceptCompletion->IsComplete())
            co_await State->AcceptCompletion->Wait();
        if (State->OwnsResources)
        {
            const auto Drain = co_await State->Resources->Shutdown();
            if (!Drain)
                co_return std::unexpected(Drain.error());
        }
        State->ShutdownComplete.store(true, std::memory_order_release);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto TcpListen::LocalEndpoint() const
        -> Net::ip::tcp::endpoint
    {
        return State_->Acceptor.local_endpoint();
    }

    auto TcpListen::MaxConnections() const noexcept
        -> std::size_t
    {
        return State_->Resources->MaxConnections();
    }

    auto TcpListen::Lifetime::CheckAcceptedPeerIngress(const TcpListen::Lifetime& State,
        Net::ip::tcp::socket& Socket)
        -> IngressPeerResult
    {
        IngressPeerResult Output;
        if (!State.Ingress || !State.Ingress->IsEnabled())
            return Output;
        boost::system::error_code PeerError;
        const auto Remote = Socket.remote_endpoint(PeerError);
        if (PeerError)
        {
            boost::system::error_code CloseError;
            Socket.close(CloseError);
            Output.Allowed = false;
            return Output;
        }
        Output.PeerAddress = Remote.address();
        auto Admitted = State.Ingress->TryAdmit(*Output.PeerAddress);
        if (!Admitted)
        {
            boost::system::error_code CloseError;
            Socket.close(CloseError);
            Output.Allowed = false;
            return Output;
        }
        Output.IpLease = std::move(*Admitted);
        return Output;
    }

    auto TcpListen::Lifetime::DispatchAcceptedDirect(AcceptedSocketPacket Item,
        const Net::any_io_executor& TargetExecutor)
        -> Net::awaitable<bool>
    {
        auto State = Item.State;
        if (State->Workers && Item.Worker && TargetExecutor == State->Ex)
        {
            if (auto Request = PrepareAndMakeRequest(Item, true))
                TcpListen::StartSession(Request);
            co_return !State->Stopped.load(std::memory_order_acquire);
        }
        if (State->Workers && Item.Worker)
        {
            if (State->Publication)
                Item.GenerationPin = State->Publication->Current();
            if (!Item.GenerationPin || !Item.GenerationPin->Id())
            {
                boost::system::error_code CloseError;
                Item.Socket.close(CloseError);
                co_return true;
            }
            const auto WorkerId = Item.Worker;
            std::shared_ptr<PendingWorkerAccept> Pending;
            try
            {
                Pending = std::make_shared<PendingWorkerAccept>(std::move(Item));
            }
            catch (...)
            {
                co_return true;
            }
            const auto Result =
                co_await DispatchWorkerAcceptWithBackpressure(State, WorkerId, Pending);
            co_return Result == WorkerDispatchResult::Accepted ||
                !State->Stopped.load(std::memory_order_acquire);
        }
        auto Request = PrepareAndMakeRequest(Item, false);
        if (!Request)
            co_return !State->Stopped.load(std::memory_order_acquire);
        if (!State->Workers)
        {
            TcpListen::StartSession(Request);
            co_return true;
        }
        Request->TraceTiming.DispatchMonotonic = Item.AcceptedMonotonic;
        Request->TraceTiming.DispatchWall = Item.AcceptedWall;
        auto Result = WorkerDispatchResult::WorkerUnavailable;
        try
        {
            Result = State->Workers->Dispatch(Request->Worker, Request->Generation(),
                [Request] { TcpListen::StartSession(Request); });
            if (Result == WorkerDispatchResult::Full)
                Result = co_await TcpListen::DispatchWithBackpressure(Request);
        }
        catch (...)
        {
            Result = WorkerDispatchResult::WorkerUnavailable;
        }
        if (Result != WorkerDispatchResult::Accepted)
        {
            Request->Reject();
            co_return !State->Stopped.load(std::memory_order_acquire);
        }
        co_return true;
    }

    auto TcpListen::AcceptLoop(std::shared_ptr<TcpListen::Lifetime> State)
        -> Net::awaitable<void>
    {
        std::size_t ConsecutiveFailures = 0;
        while (true)
        {
            Worker* Selected = nullptr;
            Net::any_io_executor TargetExecutor = State->Ex;
            if (State->Workers)
            {
                Selected = State->Cursor.Select();
                if (Selected)
                    TargetExecutor = Selected->Executor();
            }
            Net::ip::tcp::socket Socket(TargetExecutor);
            boost::system::error_code Error;
            co_await State->Acceptor.async_accept(Socket, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                if (State->Stopped.load(std::memory_order_acquire))
                    co_return;
                if (Detail::IsRecoverableAcceptError(Error))
                {
                    ++ConsecutiveFailures;
                    if (Detail::IsAcceptResourceExhaustion(Error))
                    {
                        auto Backoff =
                            Net::steady_timer(State->Ex, Detail::AcceptBackoffDelay(ConsecutiveFailures));
                        boost::system::error_code TimerError;
                        co_await Backoff.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
                    }
                    if (State->Stopped.load(std::memory_order_acquire))
                        co_return;
                    continue;
                }
                if (!State->Failed.exchange(true, std::memory_order_acq_rel))
                {
                    State->Ready.store(false, std::memory_order_release);
                    NotifyFailure(State, Prism::Fault::Code::IoError);
                }
                co_return;
            }
            ConsecutiveFailures = 0;
            const auto AcceptedMonotonic = std::chrono::steady_clock::now();
            const auto AcceptedWall = std::chrono::system_clock::now();
            if (State->Stopped.load(std::memory_order_acquire) || !State->Factory)
            {
                boost::system::error_code CloseError;
                Socket.close(CloseError);
                if (State->Stopped.load(std::memory_order_acquire))
                    co_return;
                continue;
            }
            auto PeerIngress = TcpListen::Lifetime::CheckAcceptedPeerIngress(*State, Socket);
            if (!PeerIngress.Allowed)
                continue;
            Prism::WorkerId TargetWorkerId{};
            if (State->Workers)
            {
                if (!Selected || !Selected->IsAccepting())
                {
                    Selected = State->Cursor.Select();
                    if (!Selected)
                    {
                        boost::system::error_code CloseError;
                        Socket.close(CloseError);
                        continue;
                    }
                    TargetExecutor = Selected->Executor();
                }
                TargetWorkerId = Selected->Id();
            }
            TcpListen::Lifetime::AcceptedSocketPacket Item{std::move(Socket), State, TargetWorkerId, {},
                AcceptedMonotonic, AcceptedWall, std::move(PeerIngress.IpLease),
                std::move(PeerIngress.PeerAddress)};
            if (!co_await TcpListen::Lifetime::DispatchAcceptedDirect(std::move(Item), TargetExecutor))
                co_return;
        }
    }
} // namespace Prism::Runtime
