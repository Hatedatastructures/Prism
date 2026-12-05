/**
 * @file NativeSrv.hpp
 * @brief QUIC 流提供者上的 HTTP/3 通用会话适配器。
 * @details QUIC 连接由外层关闭。
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Protocols/Http3/NativeSrv.hpp>
#include <Prism/Protocols/Http3/Server.hpp>
#include <Prism/Protocols/Http3/Detail/BoundQueue.hpp>
#include <Prism/Protocols/Http3/Detail/TaskTrack.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>
#include <Prism/Protocols/Http3/HeaderCap.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Http3::Detail
{

    namespace Net = boost::asio;

    class SrvOwner;
    /** @brief 为 HTTP/3 服务端读循环测试提供受限访问。 */
    struct Http3ReadLoopTestAccess;

    /** @brief 将服务端产生的输出包交给对应 QUIC 流。 */
    struct SrvOutDrv final
    {
        /**
         * @brief 驱动当前可用的输出并提交流的写入关闭。
         * @param[in,out] Owner 会话所有者；须保持有效至等待结束。
         * @return 当前无待输出包时成功；协议、写入、关闭或会话取消失败时返回错误。
         */
        [[nodiscard]] static auto Drain(SrvOwner &Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };

    /** @brief 管理原生 HTTP/3 服务端会话和异步任务。 */
    class SrvOwner final : public std::enable_shared_from_this<SrvOwner>
    {
    public:
        /**
         * @brief 创建原生 HTTP/3 服务端会话。
         * @param Options 执行器、帧会话工厂、流工厂和事件回调。
         */
        explicit SrvOwner(NativeServerSessionOptions Options);

        /**
         * @brief 禁止复制服务端会话及其异步资源。
         * @param 1 不可复制的会话。
         */
        SrvOwner(const SrvOwner &) = delete;

        /**
         * @brief 禁止复制赋值服务端会话。
         * @param 1 不可复制的会话。
         * @return 该赋值操作被禁用。
         */
        auto operator=(const SrvOwner &)
            -> SrvOwner & = delete;

        /**
         * @brief 打开 HTTP/3 控制流并处理对端流事件。
         * @return 正常关闭或处理完成时返回空成功值，否则返回首个失败。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 请求在原 executor 上关闭会话。
         * @return 成功表示关闭命令已发布，不表示资源已完成退休。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 关闭并排空 HTTP/3 子流和任务。
         * @return 等待排空结束；全部资源退休且无首因时返回空成功值，否则返回首个失败。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询 HTTP/3 帧会话是否已打开且服务端尚未关闭。
         * @return 帧会话打开且关闭请求尚未发布时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ProtocolReady() const noexcept
            -> bool;

        /**
         * @brief 查询本会话的物理退休状态。
         * @return 任务退栈、HTTP/3 engine 和受管资源均已释放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /**
         * @brief 在 executor 上完成控制流建立、引擎初始化和事件处理。
         * @return 正常关闭或处理完成时返回空成功值，否则返回失败。
         */
        [[nodiscard]] auto RunCore()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 仅在 factory 存在时创建拥有型 HTTP/3 server。
         * @param Options 提供帧会话工厂和构造参数的选项。
         * @return factory 存在时返回新建 server，否则返回空指针。
         */
        [[nodiscard]] static auto CreateServer(
            const Prism::Http3::NativeServerSessionOptions &Options)
            -> Prism::Http3::SharedServer;

        friend struct SrvOutDrv;
        friend struct Http3ReadLoopTestAccess;

        /** @brief 在作用域结束时归还服务端会话任务预约。 */
        struct TaskReservation final
        {
            /**
             * @brief 引用已有任务预约并接管其归还。
             * @param Value 已成功进入的任务跟踪器。
             */
            explicit TaskReservation(TaskTrack<SrvOwner> &Value) noexcept
                : Tasks(Value) {}

            /** @brief 离开作用域时归还任务预约。 */
            ~TaskReservation() { Tasks.Leave(); }

            /** @brief 析构时执行 Leave 的任务跟踪器。 */
            TaskTrack<SrvOwner> &Tasks;
        };

        /**
         * @brief 允许任务跟踪器访问服务端会话的预约状态。
         * @tparam Owner 被跟踪的会话所有者类型。
         */
        template <class Owner>
        friend class TaskTrack;

        /** @brief 服务端读取任务发布给会话状态机的事件类别。 */
        enum class EventType : std::uint8_t
        {
            /** @brief 已接纳一条单向或双向流。 */
            NewStream,

            /** @brief 已读取一段流数据。 */
            Data,

            /** @brief 流读取以传输错误结束。 */
            Error,
        };

        /** @brief 保存原生服务端会话待处理的流事件。 */
        struct Event final
        {
            /** @brief 事件类别。 */
            EventType Type{EventType::Error};

            /** @brief 事件所属的流是否为对端单向流。 */
            bool Unidirectional{false};

            /** @brief 数据事件是否同时标记流结束。 */
            bool Fin{false};

            /** @brief 是否已为数据从有界队列预约容量。 */
            bool BudgetReserved{false};

            /** @brief 已预约的数据容量字节数。 */
            std::size_t BudgetBytes{0};

            /** @brief 错误事件携带的原生传输错误。 */
            std::error_code Error{};

            /** @brief 事件所属的 QUIC 流。 */
            Prism::Quic::SharedStreamProvider Provider{};

            /** @brief 从流读取并归事件拥有的数据。 */
            std::vector<std::byte> Data;
        };

        /** @brief 保存服务端流事件的有界队列类型。 */
        using EventQueue = BoundQueue<Event>;

        /** @brief 串行化并发 Drain 调用的信号量类型。 */
        using DrainChannel = Net::experimental::channel<void(boost::system::error_code)>;

        /**
         * @brief 接收已结束跟踪任务交付的异常。
         * @param Exception 任务完成异常；为空表示正常完成。
         */
        auto OnTrackedTaskComplete(std::exception_ptr Exception) noexcept
            -> void;

        /**
         * @brief 处理跟踪任务启动失败。
         * @param Exception 启动失败交付的异常。
         */
        auto OnTrackedTaskStartFailure(std::exception_ptr Exception) noexcept
            -> void;

        /** @brief 封止任务、关闭事件队列、受管流和 HTTP/3 帧会话。 */
        auto CloseOnExecutor()
            -> void;

        /**
         * @brief 保存本次会话的首个失败。
         * @param Failure 候选失败；已有首个失败时不替换。
         */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 关闭并等待一个流 provider 退休。
         * @param Provider 按值保持到等待结束的受管流。
         * @return 底层活动确认退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto DrainProvider(
            Prism::Quic::SharedStreamProvider Provider)
            -> Net::awaitable<bool>;

        /**
         * @brief 打开并登记三条本地 HTTP/3 单向控制流。
         * @return 三条流均成功登记时返回空成功值，否则返回失败。
         */
        [[nodiscard]] auto OpenHttp3Streams()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 初始化帧会话并绑定三条控制流。
         * @return 帧会话初始化成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto InitializeHttp3()
            -> bool;

        /**
         * @brief 启动指定方向的流接纳循环。
         * @param Unidirectional 是否接纳对端单向流。
         * @return 任务成功启动并登记跟踪器时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SpawnAcceptLoop(const bool Unidirectional)
            -> bool;

        /**
         * @brief 启动指定流的读取循环。
         * @param Provider 按值移交并由读取任务共享持有的流。
         * @param Unidirectional 流是否为对端单向流。
         * @return 任务成功启动并登记跟踪器时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SpawnReadLoop(
            Prism::Quic::SharedStreamProvider Provider,
            const bool Unidirectional)
            -> bool;

        /**
         * @brief 启动被拒流的独立退休任务。
         * @param Provider 已关闭且须继续保活至退休的流。
         * @return 退休任务成功启动并登记跟踪器时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SpawnRejectedRetirement(Prism::Quic::SharedStreamProvider Provider)
            -> bool;

        /**
         * @brief 等待被拒流退休并从拒绝保活表移除。
         * @param Provider 按值持有的已关闭流。
         * @return 等待退休并在 executor 上完成拒绝表清理。
         */
        [[nodiscard]] auto RetireRejected(Prism::Quic::SharedStreamProvider Provider)
            -> Net::awaitable<void>;

        /**
         * @brief 持续接纳指定方向的流并发布新建事件。
         * @param Unidirectional 是否接纳对端单向流。
         * @return 等待接纳循环因关闭或失败结束。
         */
        [[nodiscard]] auto AcceptLoop(const bool Unidirectional)
            -> Net::awaitable<void>;

        /**
         * @brief 持续读取一条服务端流并发布数据或错误事件。
         * @param Provider 读取期间由循环和事件共享持有的流。
         * @param Unidirectional 流是否为对端单向流。
         * @return 等待读到 FIN、错误、关闭或发布失败。
         */
        [[nodiscard]] auto ReadLoop(
            const Prism::Quic::SharedStreamProvider &Provider,
            const bool Unidirectional)
            -> Net::awaitable<void>;

        /**
         * @brief 向有界事件队列发布事件。
         * @param Event 按值移交的事件；可为空。
         * @return 事件队列存在且接受事件时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Publish(std::shared_ptr<Event> Event)
            -> bool;

        /**
         * @brief 处理一个流事件并驱动帧会话与输出。
         * @param Event 当前从有界队列取得的事件。
         * @return 事件处理成功时返回空成功值，否则返回协议、回调或 I/O 失败。
         */
        [[nodiscard]] auto HandleEvent(Event &Event)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 移除底层活动已退休的受管流及其模式记录。 */
        auto PruneClosedStreams()
            -> void;

        /**
         * @brief 检查指定方向是否仍有对端流额度。
         * @param Unidirectional 是否检查单向流额度。
         * @return 该方向当前仍可接纳新流时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasStreamCapacity(bool Unidirectional) const noexcept
            -> bool;

        /**
         * @brief 处理新接纳的流并决定读取或拒绝。
         * @param Event 包含 provider 和方向的新建流事件。
         * @return 流被接纳、拒绝并托管或无需处理时返回空成功值，否则返回失败。
         */
        [[nodiscard]] auto HandleNewStream(const Event &Event)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 将帧会话事件交给配置的处理器。
         * @param Event 按值移交并记录观察阶段的会话事件。
         * @return 处理器返回的流模式与可选响应；未配置处理器时返回默认动作。
         */
        [[nodiscard]] auto Dispatch(ServerEvent Event)
            -> Net::awaitable<SessionAction>;

        /** @brief 会话使用且退休时释放的执行器、流工厂和回调选项。 */
        Prism::Http3::NativeServerSessionOptions Options_;

        /** @brief 由 factory 创建并持有的 HTTP/3 帧会话。 */
        std::shared_ptr<Server> Server_;

        /** @brief 按预算保存读任务事件的独占队列。 */
        std::unique_ptr<EventQueue> Events_;

        /** @brief 跟踪受管任务并提供封止与排空。 */
        TaskTrack<SrvOwner> Tasks_;

        /** @brief 初始含一个令牌并用于串行化 Drain 调用的门控。 */
        std::shared_ptr<DrainChannel> DrainGate_;

        /** @brief 依次为控制流、QPACK 编码流和解码流的三条本地单向流。 */
        std::array<Prism::Quic::SharedStreamProvider, 3> Http3Streams_{};

        /** @brief 按 HTTP/3 流编号保活的已接纳和对端业务流。 */
        std::unordered_map<std::int64_t, Prism::Quic::SharedStreamProvider> Streams_;

        /** @brief 在完成分类前保持存活的已打开或已接纳流。 */
        std::vector<Prism::Quic::SharedStreamProvider> PendingProviders_;

        /** @brief 已关闭但尚未确认底层退休的拒绝流。 */
        std::vector<Prism::Quic::SharedStreamProvider> RejectedProviders_;

        /** @brief 按流编号记录是否由 HTTP/3 或应用事件处理器读取。 */
        std::unordered_map<std::int64_t, StreamMode> Modes_;

        /** @brief executor 上的同步关闭状态。 */
        bool Closed_{false};

        /** @brief 已发布的关闭状态；当前生产路径只写入该字段。 */
        std::atomic<bool> ClosedAtomic_{false};

        /** @brief 任一受管任务是否以异常或启动失败结束。 */
        std::atomic<bool> TaskFailed_{false};

        /** @brief 已发布的事件队列退休状态；当前生产路径只写入该字段。 */
        std::atomic<bool> EventQueueRetiredAtomic_{false};

        /** @brief 全体受管资源完成退休后发布的状态。 */
        std::atomic<bool> RetiredAtomic_{false};

        /** @brief 会话观察到并按首次失败规则保存的失败。 */
        Prism::Fault::Failure FirstFailure_{};

        /**
         * @brief 忽略观察回调异常地记录一个会话阶段。
         * @param Stage 当前处理阶段。
         * @param Status 阶段结果；默认表示成功。
         * @param StreamId 关联流编号；默认 -1 表示没有特定流。
         */
        auto Observe(const NativeServerSessionStage Stage,
                     const Fault::Code Status = Fault::Code::Success,
                     const std::int64_t StreamId = -1) noexcept
            -> void;
    };

} // namespace Prism::Http3::Detail
