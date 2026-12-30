/**
 * @file TcpListenState.hpp
 * @brief TCP 监听器的共享生命周期、连接准入请求与会话运行私有声明。
 */
#pragma once

#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Control/ConnectionDrain.hpp>
#include <Prism/Runtime/Control/ConnectionGate.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/Detail/ListenDone.hpp>
#include <Prism/Runtime/Detail/TraceTiming.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>
#include <Prism/Runtime/PostCode.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Runtime
{
    namespace Detail
    {
        /**
         * @brief 无 worker 时移交独立会话任务根。
         * @param Workers 可选的 worker 组。
         * @param Tasks 无 worker 时移交的任务根。
         * @return 无 worker 时返回任务根，否则返回空值。
         */
        [[nodiscard]] inline auto TakeStandaloneTasks(WorkGroup* Workers,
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
         * @brief 无 worker 时获取共享的独立会话任务根。
         * @param Workers 可选的 worker 组。
         * @param Tasks 独立会话任务根。
         * @return 无 worker 时返回任务根的共享引用，否则返回空值。
         */
        [[nodiscard]] inline auto CopyStandaloneTasks(WorkGroup* Workers,
            const std::shared_ptr<Prism::Lifecycle::TaskRegistry>& Tasks)
            -> std::shared_ptr<Prism::Lifecycle::TaskRegistry>
        {
            if (Workers)
            {
                return {};
            }
            return Tasks;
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
         * @brief 运行会话并按结果处理控制交付与流量退休。
         * @param Input 按值持有会话、载体及可选连接排空对象；会话和其控制对象须非空。
         * @return 等待本轮运行及适用的交付和退休尝试，返回结果或相应失败。
         * @note 遇到可重试排空时先标记排空对象并提前返回成功，由其继续处理。
         */
        [[nodiscard]] auto RunListenerSession(ListenerSessionRunRequest Input)
            -> Net::awaitable<Prism::Fault::Failure>;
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

        /** @brief 保存已接纳套接字及其代次、准入租约与时间快照。 */
        struct AcceptedSocketPacket final
        {
            /** @brief 新接受的 TCP 套接字。 */
            Net::ip::tcp::socket Socket;
            /** @brief 所属监听器的共享状态。 */
            std::shared_ptr<TcpListen::Lifetime> State;
            /** @brief 目标工作线程标识。 */
            Prism::WorkerId Worker{};
            /** @brief 接纳时锁定的配置代次引用。 */
            Prism::Foundation::GenerationPin GenerationPin;
            /** @brief 接受连接时的单调时钟时刻。 */
            std::chrono::steady_clock::time_point AcceptedMonotonic{};
            /** @brief 接受连接时的系统墙钟时刻。 */
            std::chrono::system_clock::time_point AcceptedWall{};
            /** @brief 源 IP 准入守卫租约。 */
            Prism::Foundation::IngressLease IpLease;
            /** @brief 已解析的对端 IP 地址。 */
            std::optional<Net::ip::address> PeerAddress;
        };

        /** @brief 保存投递到目标 worker 执行域前暂存的已接纳连接。 */
        struct PendingWorkerAccept final
        {
            /**
             * @brief 按值接管已接纳的套接字包。
             * @param PacketValue 待投递的连接数据包。
             */
            explicit PendingWorkerAccept(AcceptedSocketPacket PacketValue) noexcept
                : Packet(std::move(PacketValue))
            {
            }

            /** @brief 未被 worker 消费时兜底关闭底层套接字。 */
            ~PendingWorkerAccept() noexcept
            {
                if (!Consumed && Packet.Socket.is_open())
                {
                    boost::system::error_code CloseError;
                    Packet.Socket.close(CloseError);
                }
            }

            /** @brief 暂存的连接数据包。 */
            AcceptedSocketPacket Packet;
            /** @brief 目标 worker 是否已接管该数据包。 */
            bool Consumed{false};
        };

        /** @brief 记录对端源地址准入守卫的判定结果。 */
        struct IngressPeerResult final
        {
            /** @brief 是否允许该连接继续进入准入流程。 */
            bool Allowed{true};
            /** @brief 准入成功时持有的源 IP 租约。 */
            Prism::Foundation::IngressLease IpLease;
            /** @brief 成功读取到的对端 IP 地址。 */
            std::optional<Net::ip::address> PeerAddress;
        };

        /**
         * @brief 接管监听配置及共享资源，并创建接受器和完成通知。
         * @param Input 按值接收的配置和资源。
         */
        explicit Lifetime(Options Input)
            : Ex(std::move(Input.Listener.Executor)), Factory(std::move(Input.Listener.Factory)),
              OnFailure(std::move(Input.Listener.OnFailure)), Workers(Input.Listener.Workers),
              StandaloneTasks(Detail::TakeStandaloneTasks(Workers, Input.StandaloneTasks)),
              Resources(std::move(Input.Resources)), OwnsResources(Input.OwnsResources),
              Publication(std::move(Input.Listener.Publication)),
              AcquireGenerationUse(std::move(Input.Listener.AcquireGenerationUse)),
              Ingress(std::move(Input.Listener.Ingress)), Cursor(Workers),
              ConnectionQuota(std::move(Input.ConnectionQuota)), Acceptor(Ex),
              AcceptCompletion(std::make_shared<Detail::ListenDone>(Ex))
        {
        }

        /**
         * @brief 为已接纳连接准备载体、配额和排空对象并构造准入请求。
         * @param[in,out] Item 待消费的已接纳套接字数据包。
         * @param RecordDispatchTiming 是否将接受时刻直接记录为投递时刻。
         * @return 构造成功返回共享准入请求，拒绝或失败时返回空指针。
         */
        [[nodiscard]] static auto PrepareAndMakeRequest(AcceptedSocketPacket& Item,
            bool RecordDispatchTiming)
            -> std::shared_ptr<TcpListen::AdmissionRequest>;

        /**
         * @brief 在目标 worker 执行域消费暂存连接并启动会话。
         * @param Pending 按值共享持有的待消费连接。
         */
        static auto CompleteAcceptedOnWorker(const std::shared_ptr<PendingWorkerAccept>& Pending)
            -> void;

        /**
         * @brief 在邮箱满时等待容量通知并向目标 worker 投递已接纳连接。
         * @param State 监听器共享状态。
         * @param TargetWorkerId 目标工作线程标识。
         * @param Pending 待投递的连接数据包。
         * @return 等待投递完成后返回投递结果。
         */
        [[nodiscard]] static auto DispatchWorkerAcceptWithBackpressure(
            const std::shared_ptr<TcpListen::Lifetime>& State, Prism::WorkerId TargetWorkerId,
            const std::shared_ptr<PendingWorkerAccept>& Pending)
            -> Net::awaitable<WorkerDispatchResult>;

        /**
         * @brief 校验新连接对端 IP 的准入守卫配额。
         * @param State 监听器共享状态。
         * @param Socket 新接受的 TCP 套接字；拒绝时会关闭该套接字。
         * @return 准入判定、租约和解析出的对端地址。
         */
        [[nodiscard]] static auto CheckAcceptedPeerIngress(const TcpListen::Lifetime& State,
            Net::ip::tcp::socket& Socket)
            -> IngressPeerResult;

        /**
         * @brief 将已接纳连接直接启动或投递到目标执行域。
         * @param Item 按值移交的连接数据包。
         * @param TargetExecutor 目标连接绑定的执行器。
         * @return 允许接受循环继续运行时返回 true，监听器已停止时返回 false。
         */
        [[nodiscard]] static auto DispatchAcceptedDirect(AcceptedSocketPacket Item,
            const Net::any_io_executor& TargetExecutor)
            -> Net::awaitable<bool>;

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
        /** @brief 保护背压唤醒通道列表的互斥锁。 */
        std::mutex PendingDispatchMutex;
        /** @brief 等待 worker 邮箱容量时登记的唤醒通道列表（仅背压慢路径使用）。 */
        std::vector<std::shared_ptr<Worker::DispatchSignal>> PendingDispatchSignals;
        /** @brief 是否已经开始过启动尝试。 */
        std::atomic<bool> Started{false};
        /** @brief 接受循环的启动标志；启动失败或异常完成时清除。 */
        std::atomic<bool> AcceptLoopStarted{false};
        /** @brief 监听器记录的就绪标志。 */
        std::atomic<bool> Ready{false};
        /** @brief 是否记录了不可恢复的监听器失败。 */
        std::atomic<bool> Failed{false};
        /** @brief 是否已请求停止监听；停止或析构后禁止新会话进入工厂。 */
        std::atomic<bool> Stopped{false};
        /** @brief 是否已有监听器停机尝试运行。 */
        std::atomic<bool> ShutdownRunning{false};
        /** @brief 本监听器的停机尝试是否已成功结束。 */
        std::atomic<bool> ShutdownComplete{false};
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
} // namespace Prism::Runtime
