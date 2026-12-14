/**
 * @file TcpListener.cpp
 * @brief TCP listener 接受、准入与关闭状态机。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Executor/PrepareAction.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Control/AdmissionOwner.hpp>
#include <Prism/Runtime/Control/ConnectionDrain.hpp>
#include <Prism/Runtime/Control/ConnectionGate.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/Detail/ListenDone.hpp>
#include <Prism/Runtime/Detail/TcpData.hpp>
#include <Prism/Runtime/Detail/TraceTiming.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>
#include <Prism/Runtime/PostCode.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>
#include <Prism/Runtime/Session/Trace/Ring.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <mstcpip.h>
#endif

namespace Prism::Runtime
{
    namespace
    {
        /**
         * @brief 无 worker 时移交独立会话任务根。
         * @param Workers 可选的 worker 组。
         * @param Tasks 无 worker 时移交的任务根。
         * @return 无 worker 时返回任务根，否则返回空值。
         */
        [[nodiscard]] auto TakeStandaloneTasks(WorkGroup* Workers,
            std::shared_ptr<Prism::Lifecycle::TaskRegistry>& Tasks)
            -> std::shared_ptr<Prism::Lifecycle::TaskRegistry>
        {
            if (Workers)
            {
                return {};
            }
            return std::move(Tasks);
        }

        /**
         * @brief 格式化会话准入时的来源地址。
         * @param Peer listener 保存的来源地址。
         * @return 未知来源返回 Unknown，其余地址按原值返回。
         */
        [[nodiscard]] auto FormatAdmissionPeer(const std::string& Peer)
            -> std::string
        {
            if (Peer == "unknown")
            {
                return "Unknown";
            }
            return Peer;
        }

        /**
         * @brief 无 worker 时获取共享的独立会话任务根。
         * @param Workers 可选的 worker 组。
         * @param Tasks 独立会话任务根。
         * @return 无 worker 时返回任务根的共享引用，否则返回空值。
         */
        [[nodiscard]] auto CopyStandaloneTasks(WorkGroup* Workers,
            const std::shared_ptr<Prism::Lifecycle::TaskRegistry>& Tasks)
            -> std::shared_ptr<Prism::Lifecycle::TaskRegistry>
        {
            if (Workers)
            {
                return {};
            }
            return Tasks;
        }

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
            using boost::system::errc::make_error_code;
            using boost::system::errc::no_buffer_space;
            using boost::system::errc::too_many_files_open;
            using boost::system::errc::too_many_files_open_in_system;

            return Error == make_error_code(too_many_files_open) ||
                Error == make_error_code(too_many_files_open_in_system) ||
                Error == make_error_code(no_buffer_space);
        }

        /**
         * @brief 判定 accept 错误是否可重试。
         * @param Error accept 返回的原生错误。
         * @return 连接中断或本地资源耗尽时返回 true，其他错误返回 false。
         */
        [[nodiscard]] auto IsRecoverableAcceptError(const boost::system::error_code Error) noexcept
            -> bool
        {
            if (Error == Net::error::connection_aborted || Error == Net::error::interrupted)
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

        /** @brief 持有运行单个会话及排空连接所需的资源。 */
        struct ListenerSessionRunRequest final
        {
            /** @brief 运行中的共享会话 owner。 */
            std::shared_ptr<Session> SessionOwner;
            /** @brief 会话使用的共享入站载体。 */
            Prism::SharedIoTransport Transport;
            /** @brief 可选的连接排空协调对象。 */
            std::shared_ptr<ConnectionDrain> Drain;
        };

        /**
         * @brief 投递会话错误并等待控制对象的交付回执。
         * @param Control 非空控制对象的共享句柄引用；须保持有效直至协程结束。
         * @param Failure 待报告的失败。
         * @return 等待交付结束；成功无值，交付失败或异常映射为错误。
         * @note 等待期间禁用协程取消。
         */
        [[nodiscard]] auto ReportListenerFailure(const std::shared_ptr<SessionControl>& Control,
            const Prism::Fault::Failure Failure)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            try
            {
                co_await Net::this_coro::throw_if_cancelled(false);
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                Control->ReportError(Control->CurrentIdentity(), Failure);
                co_return co_await Control->AwaitDelivery();
            }
            catch (...)
            {
                co_return std::unexpected(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
        }

        /**
         * @brief 运行会话并按结果处理控制交付与流量退休。
         * @param Input 按值持有会话、载体及可选连接排空对象；会话和其控制对象须非空。
         * @return 等待本轮运行及适用的交付和退休尝试，返回结果或相应失败。
         * @note 遇到可重试排空时先标记排空对象并提前返回成功，由其继续处理。
         */
        [[nodiscard]] auto RunListenerSession(ListenerSessionRunRequest Input)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            const auto Control = Input.SessionOwner->Control();
            Prism::Fault::Failure ExceptionFailure;
            bool CaughtException = false;
            try
            {
                co_await Net::this_coro::throw_if_cancelled(false);
                if (Input.Drain)
                {
                    Input.Drain->RetainSession(Input.SessionOwner);
                    Input.Drain->MarkSessionStarted();
                }
                const auto Result = co_await Input.SessionOwner->Run(Input.Transport);
                if (Input.Drain && !Input.SessionOwner->IsDrained() &&
                    Input.SessionOwner->HasRetryableDrain())
                {
                    Input.Drain->MarkSessionRetryableFailure(Result);
                    co_return Prism::Fault::Failure{};
                }
                std::expected<void, Prism::Fault::Failure> Delivered;
                if (Result.Failed())
                {
                    Delivered = co_await ReportListenerFailure(Control, Result);
                }
                else
                {
                    co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                    Delivered = co_await Control->AwaitDelivery();
                }
                if (!Delivered)
                {
                    if (Input.Drain)
                        Input.Drain->MarkSessionTerminalFailure(Delivered.error());
                    co_return Delivered.error();
                }
                if (!Input.SessionOwner->IsDrained())
                {
                    auto Failure = Result;
                    if (!Failure.Failed())
                    {
                        Failure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
                        const auto FailureDelivery = co_await ReportListenerFailure(Control, Failure);
                        if (!FailureDelivery)
                            Failure = FailureDelivery.error();
                    }
                    if (Input.Drain)
                        Input.Drain->MarkSessionTerminalFailure(Failure);
                    co_return Failure;
                }
                if (Input.Drain)
                    Input.Drain->MarkSessionDrained();
                const auto Identity = Control->CurrentIdentity();
                const auto Services = Input.SessionOwner->Services();
                Input.SessionOwner.reset();
                if (Services && Services->Traffic && Identity.SessionId.Value() != 0U)
                {
                    const auto TrafficRetirement = co_await Prism::Foundation::RetireTraffic(
                        Services->Traffic,
                        Prism::Foundation::TrafficRetirement{
                            Prism::Foundation::SessionTrafficOwner{Identity.WorkerId, Identity.SessionId}});
                    if (!TrafficRetirement)
                    {
                        const auto FailureDelivery =
                            co_await ReportListenerFailure(Control, TrafficRetirement.error());
                        if (!FailureDelivery)
                            co_return FailureDelivery.error();
                        if (Result.Failed())
                            co_return Result;
                        co_return TrafficRetirement.error();
                    }
                }
                co_return Result;
            }
            catch (const std::system_error& Error)
            {
                ExceptionFailure = Prism::Fault::FromNative(Error.code());
                CaughtException = true;
            }
            catch (...)
            {
                ExceptionFailure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                CaughtException = true;
            }
            if (!CaughtException)
                co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            if (Input.Drain)
                Input.Drain->MarkSessionTerminalFailure(ExceptionFailure);
            std::expected<void, Prism::Fault::Failure> FailureDelivery;
            try
            {
                FailureDelivery = co_await ReportListenerFailure(Control, ExceptionFailure);
            }
            catch (...)
            {
                FailureDelivery = std::unexpected(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
            if (!FailureDelivery)
            {
                if (Input.Drain)
                    Input.Drain->MarkSessionTerminalFailure(FailureDelivery.error());
                co_return FailureDelivery.error();
            }
            co_return ExceptionFailure;
        }
    } // namespace Detail

    /** @brief 持有监听器运行和停机期间共享的状态。 */
    struct TcpListen::Lifetime final
    {
        /** @brief 提供创建监听器共享状态所需的选项和资源。 */
        struct Options final
        {
            /** @brief 监听器的执行器、工厂和准入配置。 */
            TcpListen::Options Listener;
            /** @brief 共享持有的监听资源 owner。 */
            std::shared_ptr<TcpRes> Resources;
            /** @brief 共享连接配额。 */
            std::shared_ptr<Detail::ConnectionGate::Quota> ConnectionQuota;
            /** @brief 无 worker 时使用的共享任务根。 */
            std::shared_ptr<Prism::Lifecycle::TaskRegistry> StandaloneTasks;
            /** @brief 监听器是否负责统一排空这些资源。 */
            bool OwnsResources{false};
        };

        /**
         * @brief 接管监听配置及共享资源，并创建接受器和完成通知。
         * @param Input 按值接收的配置和资源。
         */
        explicit Lifetime(Options Input)
            : Ex(std::move(Input.Listener.Executor)), Factory(std::move(Input.Listener.Factory)),
              OnFailure(std::move(Input.Listener.OnFailure)), Workers(Input.Listener.Workers),
              StandaloneTasks(TakeStandaloneTasks(Workers, Input.StandaloneTasks)),
              Resources(std::move(Input.Resources)), OwnsResources(Input.OwnsResources),
              Publication(std::move(Input.Listener.Publication)),
              AcquireGenerationUse(std::move(Input.Listener.AcquireGenerationUse)),
              Ingress(std::move(Input.Listener.Ingress)),
              Cursor(Workers), ConnectionQuota(std::move(Input.ConnectionQuota)),
              Acceptor(Ex), AcceptCompletion(std::make_shared<Detail::ListenDone>(Ex))
        {
        }

        /** @brief 监听器使用的执行器。 */
        Net::any_io_executor Ex;
        /** @brief 创建会话的工厂。 */
        TcpListen::SessionFactory Factory;
        /** @brief 不可恢复失败的可选观察回调。 */
        TcpListen::FailureHandler OnFailure;
        /** @brief 借用的工作线程组；无 worker 时为空。 */
        WorkGroup* Workers{nullptr};
        /** @brief 无 Worker listener 共用资源 owner 的 session runner root。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> StandaloneTasks;
        /** @brief 共享持有的监听资源。 */
        std::shared_ptr<TcpRes> Resources;
        /** @brief 本监听器是否负责排空资源。 */
        bool OwnsResources{false};
        /** @brief 共享的配置代次发布器。 */
        std::shared_ptr<GenPublish> Publication;
        /** @brief 按代次获取使用预约的回调。 */
        TcpListen::GenerationUseAcquirer AcquireGenerationUse;
        /** @brief 可选的按源 IP 准入守卫。 */
        std::shared_ptr<Prism::Foundation::IngressGuard> Ingress;
        /** @brief 当前监听器的独立轮转序列，起点由共享工作线程组分配。 */
        WorkGroup::ListenerCursor Cursor;
        /** @brief 共享的连接配额。 */
        std::shared_ptr<Detail::ConnectionGate::Quota> ConnectionQuota;
        /** @brief 接受 TCP 连接的套接字接受器。 */
        Net::ip::tcp::acceptor Acceptor;
        /** @brief 接受循环完成通知和标志。 */
        std::shared_ptr<Detail::ListenDone> AcceptCompletion;
        /** @brief 等待 worker 邮箱容量时登记的唤醒通道列表（仅背压慢路径使用）。 */
        std::mutex PendingDispatchMutex;
        std::vector<std::shared_ptr<Worker::DispatchSignal>> PendingDispatchSignals;
        /** @brief 是否已经开始过启动尝试。 */
        std::atomic<bool> Started{false};
        /** @brief 接受循环的启动标志；启动失败或异常完成时清除。 */
        std::atomic<bool> AcceptLoopStarted{false};
        /** @brief 监听器记录的就绪标志。 */
        std::atomic<bool> Ready{false};
        /** @brief 是否记录了不可恢复的监听器失败。 */
        std::atomic<bool> Failed{false};
        /** @brief 是否已请求停止监听。 */
        std::atomic<bool> Stopped{false}; ///< Stop/析构后禁止新会话进入工厂
        /** @brief 是否已有监听器停机尝试运行。 */
        std::atomic<bool> ShutdownRunning{false};
        /** @brief 本监听器的停机尝试是否已成功结束。 */
        std::atomic<bool> ShutdownComplete{false};

        struct AcceptedSocketPacket final
        {
            Net::ip::tcp::socket Socket;
            std::shared_ptr<TcpListen::Lifetime> State;
            Prism::WorkerId Worker{};
            Prism::Foundation::GenerationPin GenerationPin;
            std::chrono::steady_clock::time_point AcceptedMonotonic{};
            std::chrono::system_clock::time_point AcceptedWall{};
            Prism::Foundation::IngressLease IpLease;
            std::optional<Net::ip::address> PeerAddress;
        };

        struct PendingWorkerAccept final
        {
            explicit PendingWorkerAccept(AcceptedSocketPacket PacketValue) noexcept
                : Packet(std::move(PacketValue))
            {
            }

            AcceptedSocketPacket Packet;
            bool Consumed{false};

            ~PendingWorkerAccept() noexcept
            {
                if (!Consumed && Packet.Socket.is_open())
                {
                    boost::system::error_code CloseError;
                    Packet.Socket.close(CloseError);
                }
            }
        };

        struct IngressPeerResult final
        {
            bool Allowed{true};
            Prism::Foundation::IngressLease IpLease;
            std::optional<Net::ip::address> PeerAddress;
        };

        [[nodiscard]] static auto PrepareAndMakeRequest(AcceptedSocketPacket& Item,
            bool RecordDispatchTiming) -> std::shared_ptr<TcpListen::AdmissionRequest>;
        static auto CompleteAcceptedOnWorker(const std::shared_ptr<PendingWorkerAccept>& Pending) -> void;
        [[nodiscard]] static auto DispatchWorkerAcceptWithBackpressure(
            const std::shared_ptr<TcpListen::Lifetime>& State, Prism::WorkerId TargetWorkerId,
            const std::shared_ptr<PendingWorkerAccept>& Pending)
            -> Net::awaitable<WorkerDispatchResult>;
        [[nodiscard]] static auto CheckAcceptedPeerIngress(const TcpListen::Lifetime& State,
            Net::ip::tcp::socket& Socket) -> IngressPeerResult;
        [[nodiscard]] static auto DispatchAcceptedDirect(AcceptedSocketPacket Item,
            const Net::any_io_executor& TargetExecutor) -> Net::awaitable<bool>;
    };

    /** @brief 持有一次监听器连接准入所需的资源和状态。 */
    struct TcpListen::AdmissionRequest final
    {
        /** @brief admission 的 owning 输入；factory 与 State 覆盖请求执行期。 */
        struct Options final
        {
            /** @brief 接收到的共享入站载体。 */
            Prism::SharedIoTransport Transport;
            /** @brief 关联的连接配额预约。 */
            std::shared_ptr<Detail::ConnectionGate::Reservation> ConnectionSlot;
            /** @brief 拒绝准入时负责排空的对象。 */
            std::shared_ptr<Detail::ConnectionDrain> RejectionDrain;
            /** @brief 非空的共享监听器状态。 */
            std::shared_ptr<TcpListen::Lifetime> State;
            /** @brief 待登记的会话信息。 */
            SessionInfo Info;
            /** @brief 为本次准入选择的工作线程标识。 */
            Prism::WorkerId Worker{};
            /** @brief 准入使用的配置代次。 */
            Prism::Foundation::GenerationPin GenerationPin;
            /** @brief 接受及投递时记录的时钟。 */
            Detail::ListenerSessionTraceTiming TraceTiming{};
            /** @brief 已解析的入站对端 IP 地址。 */
            std::optional<Net::ip::address> SourceAddress{};
        };

        /**
         * @brief 接管一次准入的资源和配置。
         * @param Input 按值接收的准入输入；其中 State 须非空。
         */
        explicit AdmissionRequest(Options Input);

        /** @brief 析构时拒绝尚未移交的准入。 */
        ~AdmissionRequest() noexcept;

        /**
         * @brief 禁止复制准入请求。
         * @param 1 被禁止复制的请求。
         */
        AdmissionRequest(const AdmissionRequest&) = delete;

        /**
         * @brief 禁止复制赋值准入请求。
         * @param 1 被禁止复制的请求。
         * @return 此操作已禁用。
         */
        auto operator=(const AdmissionRequest&) -> AdmissionRequest& = delete;

        /** @brief 仅首次拒绝尚未移交的准入并启动适用的清理。 */
        auto Reject() noexcept
            -> void;

        /** @brief 处理尚未移交的载体及其退休责任。 */
        auto RejectUntransferred() noexcept
            -> void;

        /**
         * @brief 接管被拒绝的载体并启动适用的清理。
         * @param RejectedTransport 按值接收的共享载体；可为空。
         */
        auto RejectTransferred(Prism::SharedIoTransport RejectedTransport) noexcept
            -> void;

        /**
         * @brief 标记准入已移交并移出载体。
         * @return 移出的共享载体；请求中无载体时为空。
         */
        [[nodiscard]] auto TakeTransport() noexcept
            -> Prism::SharedIoTransport;

        /** @brief 按已有排空对象或连接预约转交载体退休责任。 */
        auto RejectOwnedTransport() noexcept
            -> void;

        /**
         * @brief 查询准入持有的配置代次。
         * @return 有代次时返回其标识，否则返回空标识。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId;

        /**
         * @brief 创建准入请求，失败时尝试安排已有资源退休。
         * @param Input 按值接收的准入输入；其中 State 须非空。
         * @return 创建成功返回共享请求；捕获到异常时返回空。
         */
        [[nodiscard]] static auto Make(Options Input) noexcept
            -> std::shared_ptr<AdmissionRequest>;

        /** @brief 尚未移交或被拒绝的共享载体。 */
        Prism::SharedIoTransport Transport;
        /** @brief 本次连接的配额预约。 */
        std::shared_ptr<Detail::ConnectionGate::Reservation> ConnectionSlot;
        /** @brief 拒绝准入时使用的连接排空对象。 */
        std::shared_ptr<Detail::ConnectionDrain> RejectionDrain;
        /** @brief 尚未移交且尚未执行首次拒绝的标志。 */
        std::atomic<bool> Pending{true};
        /** @brief 创建会话时使用的工厂副本。 */
        TcpListen::SessionFactory Factory;
        /** @brief 保活的监听器状态。 */
        std::shared_ptr<TcpListen::Lifetime> State;
        /** @brief 待登记的会话信息。 */
        SessionInfo Info;
        /** @brief 选中的工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 本次准入保留的配置代次。 */
        Prism::Foundation::GenerationPin GenerationPin;
        /** @brief 接受及投递时记录的时钟。 */
        Detail::ListenerSessionTraceTiming TraceTiming{};
        /** @brief 已解析的入站对端 IP 地址。 */
        std::optional<Net::ip::address> SourceAddress{};
    };

    /** @brief 接收监听器接受连接协程的完成结果。 */
    struct TcpListen::AcceptCompletionToken final
    {
        /**
         * @brief 保存接受循环完成时要通知的监听器状态。
         * @param Value 按值保活的监听器状态。
         */
        explicit AcceptCompletionToken(std::shared_ptr<TcpListen::Lifetime> Value) noexcept;

        /**
         * @brief 移交完成回调的状态。
         * @param Other 待移交的完成回调。
         */
        AcceptCompletionToken(AcceptCompletionToken&& Other) noexcept;

        /** @brief 按回调结果报告失败并通知接受循环完成。 */
        ~AcceptCompletionToken() noexcept;

        /**
         * @brief 记录接受循环完成回调的异常。
         * @param Error 协程异常；正常完成时为空。
         */
        auto operator()(std::exception_ptr Error) noexcept
            -> void;

        /** @brief 共享持有的监听器状态。 */
        std::shared_ptr<TcpListen::Lifetime> State;
        /** @brief 完成回调是否已被调用。 */
        bool Invoked{false};
        /** @brief 完成回调是否收到异常。 */
        bool Failed{false};
    };

    TcpListen::AdmissionRequest::AdmissionRequest(Options Input)
        : Transport(std::move(Input.Transport)), ConnectionSlot(std::move(Input.ConnectionSlot)),
          RejectionDrain(std::move(Input.RejectionDrain)), Factory(Input.State->Factory),
          State(std::move(Input.State)), Info(std::move(Input.Info)), Worker(Input.Worker),
          GenerationPin(std::move(Input.GenerationPin)), TraceTiming(Input.TraceTiming),
          SourceAddress(std::move(Input.SourceAddress))
    {
    }

    TcpListen::AdmissionRequest::~AdmissionRequest() noexcept
    {
        Reject();
    }

    auto TcpListen::AdmissionRequest::Reject() noexcept
        -> void
    {
        if (Pending.exchange(false, std::memory_order_acq_rel))
            RejectUntransferred();
    }

    auto TcpListen::AdmissionRequest::RejectUntransferred() noexcept
        -> void
    {
        RejectOwnedTransport();
    }

    auto TcpListen::AdmissionRequest::RejectTransferred(Prism::SharedIoTransport RejectedTransport) noexcept
        -> void
    {
        Transport = std::move(RejectedTransport);
        RejectOwnedTransport();
    }

    auto TcpListen::AdmissionRequest::TakeTransport() noexcept
        -> Prism::SharedIoTransport
    {
        Pending.store(false, std::memory_order_release);
        return std::move(Transport);
    }

    auto TcpListen::AdmissionRequest::RejectOwnedTransport() noexcept
        -> void
    {
        if (RejectionDrain)
        {
            if (ConnectionSlot)
                ConnectionSlot->ReleaseTransport();
            RejectionDrain->Start();
            Transport.reset();
            return;
        }
        if (ConnectionSlot)
        {
            ConnectionSlot->AdoptTransport(std::move(Transport));
            ConnectionSlot->RequestRetirement();
        }
    }

    auto TcpListen::AdmissionRequest::Generation() const noexcept
        -> Prism::GenerationId
    {
        if (GenerationPin)
        {
            return GenerationPin->Id();
        }
        return {};
    }

    auto TcpListen::AdmissionRequest::Make(Options Input) noexcept
        -> std::shared_ptr<AdmissionRequest>
    {
        const auto StableSlot = Input.ConnectionSlot;
        const auto StableDrain = Input.RejectionDrain;
        try
        {
            return std::make_shared<AdmissionRequest>(std::move(Input));
        }
        catch (...)
        {
            if (StableDrain)
            {
                if (StableSlot)
                    StableSlot->ReleaseTransport();
                StableDrain->Start();
            }
            else if (StableSlot)
            {
                StableSlot->RequestRetirement();
            }
            return {};
        }
    }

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
            State->AcceptLoopStarted.store(false);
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

    auto TcpListen::IsFailed() const noexcept
        -> bool
    {
        return State_->Failed.load(std::memory_order_acquire);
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
        if (State->AcceptLoopStarted.load(std::memory_order_acquire))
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

    auto TcpListen::RejectAdmission(const std::shared_ptr<AdmissionRequest>& Request,
        const std::shared_ptr<Session>& SessionOwner) noexcept
        -> void
    {
        if (SessionOwner)
            SessionOwner->SetDeferredCleanup({});
        if (Request)
            Request->RejectTransferred({});
    }

    [[nodiscard]] auto MakeTransportCloseAction(const Prism::SharedIoTransport& Transport)
        -> std::shared_ptr<Prism::Executor::PrepAction>
    {
        return std::make_shared<Prism::Executor::PrepAction>(
            Prism::Executor::ExecutorReaper::Create(Transport->Executor()),
            [Transport]() -> std::expected<void, Prism::Fault::Failure>
            {
                const auto Canceled = Transport->Cancel();
                const auto Closed = Transport->Close();
                if (!Canceled)
                    return Canceled;
                if (!Closed)
                    return Closed;
                return {};
            });
    }

    namespace
    {
        [[nodiscard]] auto ListenerSlot(const Session& Owner) noexcept
            -> std::uint64_t
        {
            if (const auto& Services = Owner.Services())
            {
                return Services->IngressSlot;
            }
            return 0U;
        }
    } // namespace

    auto TcpListen::StartSession(const std::shared_ptr<AdmissionRequest>& Request)
        -> void
    {
        if (!Request || !Request->State)
            return;
        Worker* WorkerValue = nullptr;
        if (Request->State->Workers)
        {
            WorkerValue = Request->State->Workers->Find(Request->Worker);
        }
        auto Trace = Detail::MakeListenerSessionTraceWriter(*Request, WorkerValue);
        if (Trace)
            Trace->Record(SessionTraceStage::SessionAdmissionStarted);
        if (Request->State->Workers && (!WorkerValue || !WorkerValue->IsAccepting()))
            return;
        if (!Request->GenerationPin || Request->GenerationPin->Id() != Request->Info.Generation)
        {
            RejectAdmission(Request, {});
            NotifyFailure(Request->State, Prism::Fault::Code::Blocked);
            return;
        }
        const auto SessionId = Request->Info.Id;
        auto Transport = Request->TakeTransport();
        auto Drain = Request->RejectionDrain;
        std::shared_ptr<Session> SessionOwner;
        try
        {
            SessionAdmissionResult SessionValue{};
            if (Request->Factory)
            {
                SessionValue = Request->Factory(SessionAdmission{Transport, Request->Worker,
                    FormatAdmissionPeer(Request->Info.peer), Request->GenerationPin,
                    Request->ConnectionSlot && Request->ConnectionSlot->HasGenerationUse(),
                    Request->SourceAddress});
            }
            if (!SessionValue)
            {
                RejectAdmission(Request, {});
                if (SessionValue.error().Code != Prism::Fault::Code::ResourceUnavailable)
                    NotifyFailure(Request->State, SessionValue.error().Code);
                return;
            }
            SessionOwner = std::move(*SessionValue);
            if (!SessionOwner)
            {
                RejectAdmission(Request, {});
                NotifyFailure(Request->State, Prism::Fault::Code::Blocked);
                return;
            }
            SessionOwner->SetTraceWriter(Trace);
            SessionOwner->SetIngressGuard(Request->State->Ingress);
            auto InitialState = std::make_shared<Detail::SessionAdmissionState>();
            auto Control = SessionOwner->Control();
            if (!Control)
            {
                RejectAdmission(Request, SessionOwner);
                return;
            }
            auto StandaloneRoot =
                CopyStandaloneTasks(Request->State->Workers, Request->State->StandaloneTasks);
            auto* SessionRoot = StandaloneRoot.get();
            if (WorkerValue)
            {
                SessionRoot = &WorkerValue->TaskRegistry();
            }
            bool Bound = false;
            if (WorkerValue)
            {
                Bound = Control->Bind(WorkerValue->Executor(), *SessionRoot);
            }
            else if (SessionRoot)
            {
                Bound = Control->Bind(Request->State->Ex, *SessionRoot);
            }
            if (!Bound)
            {
                RejectAdmission(Request, SessionOwner);
                return;
            }
            Request->Info.IngressSlot = ListenerSlot(*SessionOwner);
            auto Registration =
                Request->State->Resources->Registry().Register(std::move(Request->Info), Control);
            if (!Registration)
            {
                RejectAdmission(Request, SessionOwner);
                return;
            }
            SessionOwner->SetRegistration(std::move(Registration));
            Prism::Lifecycle::TaskRequest TaskRequest;
            TaskRequest.Context.SessionId = Prism::SessionId{SessionId};
            TaskRequest.Context.WorkerId = Request->Worker;
            TaskRequest.Context.Generation = Request->Generation();
            if (!Drain)
            {
                RejectAdmission(Request, SessionOwner);
                return;
            }
            Drain->ConfigureSession({}, InitialState);
            SessionOwner->SetDeferredCleanup(Drain);
            if (Request->ConnectionSlot)
                Request->ConnectionSlot->ReleaseTransport();
            TaskRequest.Cancel = [Drain, Owner = SessionOwner]
            {
                (void)Owner;
                Drain->Start();
            };
            const auto Started = Control->StartSession(*SessionRoot, std::move(TaskRequest),
                Detail::RunListenerSession(
                    Detail::ListenerSessionRunRequest{SessionOwner, Transport, Drain}));
            if (!Started)
                RejectAdmission(Request, SessionOwner);
        }
        catch (...)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            RejectAdmission(Request, SessionOwner);
            NotifyFailure(Request->State, Failure.Code);
        }
    }

    auto TcpListen::DispatchWithBackpressure(std::shared_ptr<AdmissionRequest> Request)
        -> Net::awaitable<WorkerDispatchResult>
    {
        const auto State = Request->State;
        while (!State->Stopped.load(std::memory_order_acquire))
        {
            std::shared_ptr<Worker::DispatchSignal> Signal;
            try
            {
                Signal = std::make_shared<Worker::DispatchSignal>(State->Ex, 1U);
            }
            catch (...)
            {
                co_return WorkerDispatchResult::WorkerUnavailable;
            }
            {
                std::lock_guard Lock(State->PendingDispatchMutex);
                State->PendingDispatchSignals.push_back(Signal);
            }
            auto EraseSignal = [&]
            {
                std::lock_guard Lock(State->PendingDispatchMutex);
                std::erase(State->PendingDispatchSignals, Signal);
            };
            if (State->Stopped.load(std::memory_order_acquire))
                (void)Signal->try_send(boost::system::error_code{});
            {
                auto* WorkerValue = State->Workers->Find(Request->Worker);
                if (!WorkerValue || !WorkerValue->NotifyWhenDispatchAvailable(Signal))
                {
                    EraseSignal();
                    co_return WorkerDispatchResult::WorkerUnavailable;
                }
            }
            boost::system::error_code Error;
            co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            EraseSignal();
            if (Error || State->Stopped.load(std::memory_order_acquire))
                co_return WorkerDispatchResult::WorkerUnavailable;
            Request->TraceTiming.DispatchMonotonic = std::chrono::steady_clock::now();
            Request->TraceTiming.DispatchWall = std::chrono::system_clock::now();
            const auto Result = State->Workers->Dispatch(Request->Worker, Request->Generation(),
                [Request] { StartSession(Request); });
            if (Result != WorkerDispatchResult::Full)
                co_return Result;
        }
        co_return WorkerDispatchResult::WorkerUnavailable;
    }

    auto TcpListen::Lifetime::PrepareAndMakeRequest(AcceptedSocketPacket& Item,
        const bool RecordDispatchTiming)
        -> std::shared_ptr<TcpListen::AdmissionRequest>
    {
        auto& ListenerState = Item.State;
        auto Prepared = Detail::AdmitOwner::Prepare(std::move(Item.Socket),
            {ListenerState->Ex, ListenerState->ConnectionQuota, ListenerState->Workers,
                ListenerState->Publication, &ListenerState->AcquireGenerationUse, Item.Worker,
                Item.PeerAddress});
        if (!Prepared)
            return {};
        Prepared->ConnectionSlot->AdoptIngressLease(std::move(Item.IpLease));
        auto [Transport, ConnectionSlot, RejectionDrain, Peer, WorkerValue, Pin, ResolvedPeer] =
            std::move(*Prepared);
        if (!ListenerState->Factory || ListenerState->Stopped.load(std::memory_order_acquire))
        {
            ConnectionSlot->ReleaseTransport();
            RejectionDrain->Start();
            return {};
        }
        const auto SessionId = Prism::Foundation::Identifier::ReserveSessionId();
        if (!SessionId)
        {
            ConnectionSlot->ReleaseTransport();
            RejectionDrain->Start();
            return {};
        }
        SessionInfo Info;
        Info.Id = SessionId.Value();
        Info.peer = std::move(Peer);
        Info.Worker = WorkerValue;
        Info.Generation = Pin->Id();
        Info.StartedAt = static_cast<std::uint64_t>(Item.AcceptedMonotonic.time_since_epoch().count());
        const auto StartedAt = std::chrono::duration_cast<std::chrono::milliseconds>(
            Item.AcceptedWall.time_since_epoch())
                                   .count();
        if (StartedAt > 0)
            Info.StartedAtUnixMilliseconds = static_cast<std::uint64_t>(StartedAt);
        Detail::ListenerSessionTraceTiming Timing{Item.AcceptedWall, Item.AcceptedMonotonic};
        if (RecordDispatchTiming)
        {
            Timing.DispatchWall = Item.AcceptedWall;
            Timing.DispatchMonotonic = Item.AcceptedMonotonic;
        }
        return TcpListen::AdmissionRequest::Make(TcpListen::AdmissionRequest::Options{std::move(Transport),
            std::move(ConnectionSlot), std::move(RejectionDrain), ListenerState, std::move(Info),
            WorkerValue, std::move(Pin), Timing, std::move(ResolvedPeer)});
    }

    auto TcpListen::Lifetime::CompleteAcceptedOnWorker(const std::shared_ptr<PendingWorkerAccept>& Pending)
        -> void
    {
        if (!Pending || !Pending->Packet.State)
            return;
        const auto& ListenerState = Pending->Packet.State;
        if (ListenerState->Stopped.load(std::memory_order_acquire) || !ListenerState->Factory)
            return;
        Pending->Consumed = true;
        if (auto Request = PrepareAndMakeRequest(Pending->Packet, true))
            TcpListen::StartSession(Request);
    }

    auto TcpListen::Lifetime::DispatchWorkerAcceptWithBackpressure(
        const std::shared_ptr<TcpListen::Lifetime>& State, const Prism::WorkerId TargetWorkerId,
        const std::shared_ptr<PendingWorkerAccept>& Pending)
        -> Net::awaitable<WorkerDispatchResult>
    {
        const auto GenId = Pending->Packet.GenerationPin->Id();
        auto CompleteOnWorker = [Pending]() { CompleteAcceptedOnWorker(Pending); };
        auto Result = WorkerDispatchResult::WorkerUnavailable;
        try
        {
            Result = State->Workers->Dispatch(TargetWorkerId, GenId, CompleteOnWorker);
            while (Result == WorkerDispatchResult::Full &&
                !State->Stopped.load(std::memory_order_acquire))
            {
                std::shared_ptr<Worker::DispatchSignal> Signal;
                try
                {
                    Signal = std::make_shared<Worker::DispatchSignal>(State->Ex, 1U);
                }
                catch (...)
                {
                    co_return WorkerDispatchResult::WorkerUnavailable;
                }
                {
                    std::lock_guard Lock(State->PendingDispatchMutex);
                    State->PendingDispatchSignals.push_back(Signal);
                }
                auto EraseSignal = [&]
                {
                    std::lock_guard Lock(State->PendingDispatchMutex);
                    std::erase(State->PendingDispatchSignals, Signal);
                };
                if (State->Stopped.load(std::memory_order_acquire))
                    (void)Signal->try_send(boost::system::error_code{});
                auto* TargetWorker = State->Workers->Find(TargetWorkerId);
                if (!TargetWorker || !TargetWorker->NotifyWhenDispatchAvailable(Signal))
                {
                    EraseSignal();
                    co_return WorkerDispatchResult::WorkerUnavailable;
                }
                boost::system::error_code WaitError;
                co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
                EraseSignal();
                if (WaitError || State->Stopped.load(std::memory_order_acquire))
                    co_return WorkerDispatchResult::WorkerUnavailable;
                Result = State->Workers->Dispatch(TargetWorkerId, GenId, CompleteOnWorker);
            }
        }
        catch (...)
        {
            Result = WorkerDispatchResult::WorkerUnavailable;
        }
        co_return Result;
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
        auto& State = Item.State;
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
