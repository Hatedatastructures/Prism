/**
 * @file State.hpp
 * @brief Prism 应用进程级运行时状态及 worker owner。
 */

#pragma once

#include <Prism/Account/Account.hpp>
#include <Prism/Application/AccountCatalog.hpp>
#include <Prism/Application/Admin/Controller.hpp>
#include <Prism/Application/App.hpp>
#include <Prism/Application/Composition/Provider/Catalog.hpp>
#include <Prism/Application/Configuration/Model/Config.hpp>
#include <Prism/Application/RunSnapshot.hpp>
#include <Prism/Application/Startup/Plan/Affinity.hpp>
#include <Prism/Application/Startup/Tasks/Diagnostic.hpp>
#include <Prism/Application/Storage/StoreRun.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Infra/Support/WorkCount.hpp>
#include <Prism/Network/AddressPolicy.hpp>
#include <Prism/Network/Boundary/PacketDispatch.hpp>
#include <Prism/Network/Boundary/QuicGateway.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/Packet/Classifier.hpp>
#include <Prism/Network/Packet/Listener.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>
#include <Prism/Runtime/Network/TrafficCounter.hpp>
#include <Prism/Runtime/Process.hpp>
#include <Prism/Runtime/Session/Services.hpp>
#include <Prism/Runtime/WorkGroup.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <expected>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

namespace Prism::Application
{

    namespace Net = boost::asio;
    namespace Configuration = Prism::Application::Configuration;

    /** @brief 应用运行时的启动和停机阶段。 */
    enum class RuntimePhase : std::uint8_t
    {
        /** @brief 尚未发布启动就绪状态。 */
        Created,
        /** @brief 启动已发布就绪状态。 */
        Ready,
        /** @brief 已进入停机阶段。 */
        Stopping,
        /** @brief 已结束停机且未进入失败状态。 */
        Stopped,
        /** @brief 运行或关闭过程记录了失败。 */
        Failed,
    };

    /** @brief 可重复关闭阶段的单 owner 进度；Running 竞争者不得开始第二次 drain。 */
    enum class ShutdownStage : std::uint8_t
    {
        /** @brief 此关闭阶段尚未开始。 */
        NotStarted,
        /** @brief 已有 owner 正在执行此关闭阶段。 */
        Running,
        /** @brief 此关闭阶段已完成。 */
        Completed,
        /** @brief 此关闭阶段的一次尝试失败。 */
        Failed,
    };

    /** @brief 单一 shutdown 终态回执的发布进度；发布在 coordinator strand 串行化。 */
    enum class ShutdownResultStage : std::uint8_t
    {
        /** @brief 尚未发布关闭结果。 */
        NotPublished,
        /** @brief 正在合成并保存关闭结果。 */
        Publishing,
        /** @brief 关闭结果已保存并发布。 */
        Published,
    };

    /** @brief 保存代次 drain 的首个持久失败及代次标识。 */
    struct GenerationRetirementFailure final
    {
        /** @brief 发生历史关闭失败的代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 该代次保留的首个历史失败原因。 */
        Prism::Fault::Failure Cause;
    };

    /** @brief 持有 Prism 进程级资源、listener、worker 和停机状态。 */
    struct App::AppState final : std::enable_shared_from_this<App::AppState>
    {
        /** @brief 保存运行时创建所需的工作线程、代次和资源配置。 */
        struct Options final
        {
            /** @brief 请求的 worker 数量；构造时解析为实际数量。 */
            std::size_t WorkerCount{1};
            /** @brief 创建进程时使用的初始配置代次标识。 */
            Prism::GenerationId Generation{};
            /** @brief 创建进程时转交的 DNS 配置。 */
            Prism::Network::Dns::Config Dns{};
            /** @brief 创建进程时使用的字节池选项。 */
            Prism::Memory::BytePoolOptions BytePool{};
            /** @brief 出站目标 IP 地址访问策略。 */
            Prism::Network::OutboundPolicy Outbound{Prism::Network::OutboundPolicy::AllowAll};
            /** @brief 是否允许使用 IPv6 拨号与解析候选。 */
            bool EnableIpv6{true};
        };

        /** @brief 失败关闭时保留完整状态；分离后等待其他非支撑类关闭实物退休。 */
        struct FailedShutdownOwner final : Prism::Executor::ClosingResource
        {
            /**
             * @brief 预留分离时保存 worker 执行域的空间。
             * @param WorkerCount 预计需要保留的 worker 数量。
             */
            explicit FailedShutdownOwner(const std::size_t WorkerCount)
            {
                WorkerContexts.reserve(WorkerCount);
            }

            /**
             * @brief 保留失败运行时，直到可按条件分离。
             * @param Value 要保留的应用状态。
             */
            auto Bind(std::shared_ptr<AppState> Value) noexcept
                -> void
            {
                std::lock_guard Lock(Mutex);
                State = std::move(Value);
            }

            /**
             * @brief 从匹配的状态分离进程并保留各执行域。
             * @param Value 须与当前保留状态相同的非空应用状态。
             * @param CanRetire 是否允许其他非支撑类实物退休后释放执行域。
             * @details 锁外释放进程后尝试退休，仍有依赖时重试。
             */
            auto Detach(std::shared_ptr<AppState> Value, const bool CanRetire) noexcept
                -> void;

            /** @brief 尝试在其他非支撑类关闭实物退休后释放执行域。 */
            auto RequestRetirement()
                -> void override
            {
                ReleaseIfClear();
            }

            /**
             * @brief 只读取退休标记，允许关闭存储在持有分片锁时查询。
             * @return 已标记退休时为 true，否则为 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override
            {
                return Retired.load(std::memory_order_acquire);
            }

            /**
             * @brief 查询该保活槽位是否存在自身投递失败。
             * @return 此槽位不投递关闭动作，始终返回 false。
             */
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept
                -> bool override
            {
                // 此槽位只保活依赖，不自行向任何 executor 投递关闭动作。
                return false;
            }

            /**
             * @brief 标识此槽位只负责支撑其他资源退休。
             * @return 始终返回 true，其他资源的退休检查会跳过此槽位。
             */
            [[nodiscard]] auto IsRetirementSupport() const noexcept
                -> bool override
            {
                return true;
            }

        private:
            /**
             * @brief 分离已获允许且无其他待退休非支撑类实物时，释放执行域。
             * @details 资源在解锁后释放。
             */
            auto ReleaseIfClear() noexcept
                -> void;

            /** @brief 保护失败 owner 的状态及保留资源。 */
            mutable std::mutex Mutex;
            /** @brief 尚未分离时保留的完整应用状态。 */
            std::shared_ptr<AppState> State;
            /** @brief 分离后保留的 worker 执行上下文。 */
            std::vector<std::shared_ptr<Prism::Executor::IoContextOwner>> WorkerContexts;
            /** @brief 分离后保留的控制执行上下文。 */
            std::shared_ptr<Prism::Executor::IoContextOwner> Control;
            /** @brief 分离后用于判断其他非支撑类实物是否退休的关闭存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 是否已从匹配的应用状态分离。 */
            bool Detached{false};
            /** @brief 是否允许在其他非支撑类实物退休后释放保留资源。 */
            bool RetireWhenClear{false};
            /** @brief 是否已转移保留资源并标记自身退休。 */
            std::atomic<bool> Retired{false};
        };

        /**
         * @brief 创建失败 owner、控制执行域及进程资源。
         * @param Value 工作线程、初始代次及资源配置。
         */
        explicit AppState(Options Value)
            : FailedOwner(std::make_shared<FailedShutdownOwner>(
                  Prism::Foundation::ResolveWorkerCount(Value.WorkerCount))),
              Signals(Io), DiagnoseFlushTimer(Io), StatisticsFlushTimer(Io), StatisticsDrainTimer(Io),
              MemoryMaintenanceTimer(Io), GenerationReaperSignal(Io),
              ShutdownCoordinator(Net::make_strand(Io.get_executor())),
              Tasks(std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor()))
        {
            GenerationReaperSignal.expires_at(Net::steady_timer::time_point::max());
            Process = std::make_unique<Prism::Runtime::Process>(
                Prism::Runtime::Process::Options{Prism::ProcessId{1}, Value.Generation,
                    Prism::Foundation::ResolveWorkerCount(Value.WorkerCount), 1024, std::move(Value.Dns),
                    GenerationPublisher, Value.BytePool, ClosingResources, Value.Outbound,
                    Value.EnableIpv6});
            Events = std::make_shared<Prism::Statistics::EventRing>();
        }

        /** @brief 停止进程并等待已创建的 worker 线程退出。 */
        ~AppState() noexcept
        {
            StopWorkers();
        }

        /**
         * @brief 按进程的 worker 集合创建缺少的驱动线程。
         * @param WorkerCount 请求的 worker 数量，解析后须与进程一致。
         * @details 数量不一致或找不到 worker 时抛异常。
         */
        auto StartWorkers(const std::size_t WorkerCount)
            -> void;

        /** @brief 管理服务已启用时由控制线程读取各驱动线程的累计 CPU 时间。 */
        auto SampleWorkerCpu() noexcept
            -> void;

        /**
         * @brief 捕获 worker 线程中的致命异常并发布失败状态。
         * @param Worker 借用的 worker，调用期间须保持有效。
         * @details 本入口不执行跨 executor 析构。
         */
        auto RunWorkerEntry(Prism::Runtime::Worker& Worker) noexcept
            -> void
        {
            try
            {
                Worker.Run();
            }
            catch (...)
            {
                Worker.Resources().Execution->Fatal->Publish(std::current_exception());
            }
            if (Worker.Resources().Execution->Fatal->HasFailure())
                WorkerFatal.store(true, std::memory_order_release);
        }

        /** @brief 停止控制与 worker 驱动，并按失败路径保留必要资源。 */
        auto StopForFatal()
            -> void
        {
            ExitCode = 1;
            Phase.store(RuntimePhase::Failed, std::memory_order_release);
            ShutdownDrainFailed.store(true, std::memory_order_release);
            StopRequested.store(true, std::memory_order_release);
            Io.stop();
            FinalizeFailedShutdown();
        }

        /**
         * @brief 只记录首次遇到的代次持久 drain 失败。
         * @param Id 发生失败的代次标识。
         * @param Cause 该代次的历史失败原因。
         */
        auto RecordGenerationRetirementFailure(const Prism::GenerationId Id,
            const Prism::Fault::Failure Cause) noexcept
            -> void
        {
            if (!FirstGenerationRetirementFailure)
            {
                FirstGenerationRetirementFailure = GenerationRetirementFailure{Id, Cause};
            }
        }

        /**
         * @brief 请求把失败运行时交给进程级关闭存储保留。
         * @return 失败 owner；owner 不存在时为空。
         * @details 闸门被占用不代表登记已完成。
         */
        auto RetainFailedShutdown() noexcept
            -> std::shared_ptr<FailedShutdownOwner>;

        /** @brief 停止 worker 后，仅在满足分离条件时转交失败运行时的执行域。 */
        auto FinalizeFailedShutdown() noexcept
            -> void;

        /**
         * @brief 检查指定子系统、worker 日志上下文及任务是否允许分离。
         * @return 所列资源为空，且无活动任务和 drain 阻塞时为 true，否则为 false。
         */
        [[nodiscard]] auto CanDetachFailedShutdown() const noexcept
            -> bool;

        /**
         * @brief 保留应用关闭的首个失败原因并请求登记失败运行时。
         * @param Cause 本次关闭失败原因。
         * @return 首次记录的关闭失败原因。
         */
        auto RecordShutdownFailure(const Prism::Fault::Failure Cause) noexcept
            -> Prism::Fault::Failure;

        /** @brief 请求进程停止并等待所有可 join 的 worker 线程退出。 */
        auto StopWorkers() noexcept
            -> void;

        /**
         * @brief 读取发布器当前的运行时代次快照。
         * @return 当前快照；发布器或快照不存在时为空。
         */
        [[nodiscard]] auto ActiveGenerationSnapshot() const noexcept
            -> SharedRuntimeGenerationSnapshot
        {
            if (!GenerationPublisher)
            {
                return {};
            }
            const auto Active = GenerationPublisher->Current();
            if (!Active)
            {
                return {};
            }
            return std::static_pointer_cast<const RunGenSnap>(Active);
        }

        /**
         * @brief 检查 TCP listener 集合的就绪状态。
         * @return 集合非空且每个 listener 均存在并就绪时为 true，否则为 false。
         */
        [[nodiscard]] auto IsTcpReady() const noexcept
            -> bool;

        /**
         * @brief 收集当前非空 TCP listener 的本地端点。
         * @return 按 listener 顺序排列的本地端点；没有非空 listener 时为空。
         */
        [[nodiscard]] auto TcpEndpoints() const
            -> std::vector<Net::ip::tcp::endpoint>
        {
            std::vector<Net::ip::tcp::endpoint> Endpoints;
            Endpoints.reserve(Listeners.size());
            for (const auto& Listener : Listeners)
            {
                if (Listener)
                    Endpoints.push_back(Listener->LocalEndpoint());
            }
            return Endpoints;
        }

        /** @brief 释放只供启动装配使用的 root/worker 初始 epoch 强引用。 */
        auto ReleaseInitialContextPins() noexcept
            -> void
        {
            bool Expected = false;
            if (!InitialContextPinsReleased.compare_exchange_strong(Expected, true,
                    std::memory_order_acq_rel))
            {
                return;
            }
            RootContext = Prism::Diagnose::LogContext::Empty();
            WorkerContexts.clear();
        }

        /**
         * @brief 读取当前进程日志上下文。
         * @return 已发布快照的会话进程上下文；不存在时返回当前 root 上下文。
         */
        [[nodiscard]] auto CurrentProcessContext() const noexcept
            -> Prism::Diagnose::LogContext
        {
            const auto Snapshot = ActiveGenerationSnapshot();
            if (Snapshot)
            {
                if (Snapshot->Services.Session)
                {
                    return Snapshot->Services.Session->ProcessContext;
                }
            }
            return RootContext;
        }

        /** @brief 进程级关闭存储，保留尚未退休的资源。 */
        std::shared_ptr<Prism::Executor::CloseStore> ClosingResources{
            Prism::Executor::CloseStore::ProcessStorage()};
        /** @brief 失败停机时保留运行时及执行域的预构造 owner。 */
        std::shared_ptr<FailedShutdownOwner> FailedOwner;
        /** @brief 拥有控制 io_context 与关联内存池的共享 owner。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> ControlContext{
            Prism::Executor::IoContextOwner::Create(ClosingResources)};
        /** @brief 接收关闭存储不可投递通知的观察者。 */
        std::shared_ptr<Prism::Executor::ClosingFailureObserver> ClosingObserver;
        /** @brief 借用 ControlContext 持有的控制事件循环。 */
        Net::io_context& Io{ControlContext->Io};
        /** @brief 控制事件循环上的进程信号集。 */
        Net::signal_set Signals;
        /** @brief 控制事件循环上的日志刷新定时器。 */
        Net::steady_timer DiagnoseFlushTimer;
        /** @brief 日志刷新定时器的配置间隔。 */
        std::chrono::milliseconds DiagnoseFlushInterval{250};
        /** @brief 控制事件循环上的统计采样定时器。 */
        Net::steady_timer StatisticsFlushTimer;
        /** @brief 控制事件循环上的统计队列排空定时器。 */
        Net::steady_timer StatisticsDrainTimer;
        /** @brief 控制事件循环上的内存回收维护定时器。 */
        Net::steady_timer MemoryMaintenanceTimer;
        /** @brief 唤醒或停止旧代次回收等待的定时器。 */
        Net::steady_timer GenerationReaperSignal;
        /** @brief 已启动统计采样定时器的周期，未启动或完成时为零，单位为毫秒。 */
        std::atomic<std::int64_t> StatisticsFlushArmedIntervalMilliseconds{0};
        /** @brief 统计采样定时器使用的默认间隔。 */
        std::chrono::milliseconds StatisticsFlushInterval{1000};
        /** @brief 统计队列排空重试的当前间隔。 */
        std::chrono::milliseconds StatisticsDrainInterval{5};
        /** @brief 串行发布关闭结果及相关操作的控制执行域。 */
        Net::strand<Net::any_io_executor> ShutdownCoordinator;
        /** @brief 关闭结果的原子发布进度。 */
        std::atomic<ShutdownResultStage> ShutdownResultStatus{ShutdownResultStage::NotPublished};
        /** @brief 已合成的关闭结果；发布前可能为空。 */
        std::optional<std::expected<void, Prism::Fault::Failure>> ShutdownResult;
        /** @brief 代次物理退休前后保留的首个历史关闭失败。 */
        std::optional<GenerationRetirementFailure> FirstGenerationRetirementFailure;
        /** @brief 进程流量统计与采样 owner；统计未启用时可为空。 */
        std::shared_ptr<Prism::Runtime::TrafficCnt> Traffic;
        /** @brief 控制执行域上的进程任务登记表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        /** @brief 进程装配的账户目录。 */
        AccountCatalog Accounts;
        /** @brief 账户持久化存储运行时 owner。 */
        std::shared_ptr<Prism::Application::Storage::StoreRun> StorageOwner;
        /** @brief 启动和 reload 装配持有的配置代次。 */
        Configuration::SharedConfigurationGeneration Generation;
        /** @brief 进程操作事件环。 */
        std::shared_ptr<Prism::Statistics::EventRing> Events;
        /** @brief 控制执行域上的 DNS 解析器，由关闭链路排空。 */
        std::shared_ptr<Prism::Network::Dns::Resolver> DnsResolver;
        /** @brief 进程关闭链路记录的首个失败原因。 */
        std::optional<Prism::Fault::Failure> ShutdownFailure;
        /** @brief 数据面关闭阶段的原子进度。 */
        std::atomic<ShutdownStage> DataPlaneShutdown{ShutdownStage::NotStarted};
        /** @brief 管理面关闭阶段的原子进度。 */
        std::atomic<ShutdownStage> OperationsShutdown{ShutdownStage::NotStarted};
        /** @brief TCP owner 的一次 drain 是否正在执行。 */
        std::atomic<bool> TcpOwnerDrainRunning{false};
        /** @brief 包 owner 的一次 drain 是否正在执行。 */
        std::atomic<bool> DatagramOwnerDrainRunning{false};
        /** @brief 任务 owner 的一次 drain 是否正在执行。 */
        std::atomic<bool> TaskOwnerDrainRunning{false};
        /** @brief provider owner 的一次 drain 是否正在执行。 */
        std::atomic<bool> ProviderOwnerDrainRunning{false};
        /** @brief 包入口的包分类器。 */
        std::shared_ptr<Prism::Boundary::DatagramClassifier> DatagramClassifier;
        /** @brief QUIC 包入口及健康状态网关。 */
        std::shared_ptr<Prism::Boundary::QuicGateway> QuicPacketGateway;
        /** @brief QUIC 连接与连接标识登记表。 */
        std::shared_ptr<Prism::Boundary::QuicRegistry> QuicConnectionRegistry;

        /** @brief 将包分发到对应入口的调度器。 */
        std::shared_ptr<Prism::Boundary::DatagramDispatch> BoundaryDispatcher;
        /** @brief 进程诊断及日志后端运行时。 */
        std::unique_ptr<DiagRun> Diagnose{};
        /** @brief 启动装配阶段保留的进程日志上下文。 */
        Prism::Diagnose::LogContext RootContext{Prism::Diagnose::LogContext::Empty()};
        /** @brief 初始日志上下文解除保留的闸门；置位早于实际清理。 */
        std::atomic<bool> InitialContextPinsReleased{false};
        /** @brief 启动装配阶段保留的各 worker 日志上下文。 */
        std::vector<Prism::Diagnose::LogContext> WorkerContexts{};
        /** @brief 进程级会话共享服务。 */
        Prism::Runtime::SharedSessionServices Services;
        /** @brief 发布及读取当前运行时代次快照的发布器。 */
        std::shared_ptr<Prism::Runtime::GenPublish> GenerationPublisher{
            std::make_shared<Prism::Runtime::GenPublish>()};
        /** @brief 启动时保存的配置文件路径。 */
        std::filesystem::path ConfigurationPath;
        /** @brief 管理接口使用的 Web 资源目录。 */
        std::filesystem::path OperationsWebDirectory;
        /** @brief 进程运行时及其 worker 集合的独占 owner。 */
        std::unique_ptr<Prism::Runtime::Process> Process;
        /** @brief TCP listener 与连接使用的资源 owner。 */
        std::shared_ptr<Prism::Runtime::TcpRes> TcpResources;
        /** @brief 进程级入站源 IP 限流与防暴力破解守卫。 */
        std::shared_ptr<Prism::Foundation::IngressGuard> IngressGuard;
        /** @brief 当前拥有的 TCP listener 集合。 */
        std::vector<std::unique_ptr<Prism::Runtime::TcpListen>> Listeners;
        /** @brief 当前拥有的包入口 listener。 */
        std::unique_ptr<Prism::Boundary::DatagramListener> DatagramListener;
        /** @brief 已装配的 provider 绑定及其 owner。 */
        std::shared_ptr<Prism::Composition::Provider::BoundCatalog> ProviderBindings;
        /** @brief 由回收循环检查、排空或释放的旧代次及未发布候选快照。 */
        std::vector<SharedRuntimeGenerationSnapshot> RetiredGenerationSnapshots;
        /** @brief 旧代次回收循环是否应继续运行。 */
        std::atomic<bool> GenerationReaperRunning{false};
        /** @brief 启动配置中是否存在 QUIC 协议。 */
        bool QuicConfigured{false};
        /** @brief 管理接口的运行控制器。 */
        std::shared_ptr<Prism::Operations::Controller> ManagementController;
        /** @brief 单个工作线程的两次采样差。 */
        struct ThreadSample final
        {
            /** @brief 上次采样的内核态与用户态累计纳秒。 */
            std::optional<std::uint64_t> Nanoseconds;
            /** @brief 上次采样的线程累计 CPU 周期计数。 */
            std::optional<std::uint64_t> Cycles;
            /** @brief 占单个逻辑核的万分比，首次采样和不可读时为空。 */
            std::optional<std::uint64_t> BasisPoints;
        };

        /** @brief 由控制线程维护，按工作线程槽位索引。 */
        std::vector<ThreadSample> WorkerCpu;
        /** @brief 两次 CPU 读数之间的单调时钟基线。 */
        std::chrono::steady_clock::time_point LastCpuSample{};
        /** @brief 两次 CPU 读数之间的 TSC 周期基线。 */
        std::optional<std::uint64_t> LastCpuTsc{};
        /** @brief 驱动各 worker 执行域的线程。 */
        std::vector<std::thread> WorkerThreads;
        /** @brief 整组 worker 线程是否已建立；部分启动时保持 false。 */
        bool WorkersStarted{false};
        /** @brief 各 worker scope 的 drain 与 retirement fence 是否均已完成。 */
        std::atomic<bool> WorkerShutdownSucceeded{false};
        /** @brief 失败 owner 的登记请求闸门；取得闸门不代表登记已完成。 */
        std::atomic<bool> FailedOwnerRetained{false};
        /** @brief 应用运行时的原子阶段。 */
        std::atomic<RuntimePhase> Phase{RuntimePhase::Created};
        /** @brief 是否已请求停止应用。 */
        std::atomic<bool> StopRequested{false};
        /** @brief 关闭驱动是否已到达停止收口；不代表关闭成功。 */
        std::atomic<bool> StopCompleted{false};
        /** @brief 是否已有调用取得关闭调度责任。 */
        std::atomic<bool> ShutdownScheduled{false};
        /** @brief 是否已有配置持久化 reload 正在执行。 */
        std::atomic<bool> ConfigurationPersistenceActive{false};
        /** @brief App::Run 是否正在驱动控制事件循环。 */
        std::atomic<bool> Running{false};
        /** @brief 是否已尝试注册进程信号处理。 */
        std::atomic<bool> SignalsArmed{false};
        /** @brief 正常关闭的最终资源清理是否已完成。 */
        std::atomic<bool> ResourcesFinalized{false};
        /** @brief 关闭 drain 或执行域 fence 是否曾记录失败。 */
        std::atomic<bool> ShutdownDrainFailed{false};
        /** @brief 协议或关闭资源 drain 是否记录失败。 */
        std::atomic<bool> ProtocolDrainFailed{false};
        /** @brief 持久化存储是否已成功完成关闭。 */
        std::atomic<bool> StorageShutdownSucceeded{false};
        /** @brief worker 线程入口是否发布了不可恢复失败。 */
        std::atomic<bool> WorkerFatal{false};

        /** @brief 不改变业务退出结果的观察设施失败次数。 */
        std::atomic<std::uint64_t> ObservationFailures{0};
        /** @brief 关闭和相关 drain 操作使用的时限。 */
        std::chrono::milliseconds ShutdownTimeout{5000};
        /** @brief 应用运行结束时返回的进程退出码。 */
        int ExitCode{0};
        /** @brief 启动绑定完成后保存的就绪信息。 */
        Readiness Ready{};
    };

} // namespace Prism::Application
