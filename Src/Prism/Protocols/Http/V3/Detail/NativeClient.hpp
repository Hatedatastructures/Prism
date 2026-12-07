/**
 * @file NativeClient.hpp
 * @brief 原生 QUIC 连接上的 HTTP/3 客户端适配器。
 */

#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V3/Detail/BoundQueue.hpp>
#include <Prism/Protocols/Http/V3/Detail/ClientCallApi.hpp>
#include <Prism/Protocols/Http/V3/Detail/TaskTrack.hpp>
#include <Prism/Protocols/Http/V3/NativeClient.hpp>
#include <Prism/Protocols/Http/V3/Qpack.hpp>
#include <Prism/Protocols/Http/V3/Server.hpp>
#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <nghttp3/nghttp3.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Http3::Detail
{

    namespace Net = boost::asio;

    /** @brief 为 HTTP/3 客户端读循环测试提供受限访问。 */
    struct Http3ReadLoopTestAccess;

    /** @brief 管理原生 HTTP/3 客户端会话和异步任务。 */
    class CliOwner final : public std::enable_shared_from_this<CliOwner>
    {
    public:
        /**
         * @brief 创建原生 HTTP/3 客户端会话。
         * @param Options 执行器、连接、随机源和并发限制。
         */
        explicit CliOwner(Prism::Http3::NativeClientSessionOptions Options);

        /**
         * @brief 禁止复制客户端会话及其异步资源。
         * @param 1 不可复制的会话。
         */
        CliOwner(const CliOwner&) = delete;

        /**
         * @brief 禁止复制赋值客户端会话。
         * @param 1 不可复制的会话。
         * @return 该赋值操作被禁用。
         */
        auto operator=(const CliOwner&) -> CliOwner& = delete;

        /**
         * @brief 提交请求并等待响应头。
         * @param Request 按值移交的请求头和结束标志。
         * @return 等待响应头，成功返回响应，失败返回错误。
         * @details 前一响应未结束时先等待其完成。
         */
        [[nodiscard]] auto SendRequest(RequestHead Request)
            -> Net::awaitable<std::expected<ResponseHead, Prism::Fault::Failure>>;

        /**
         * @brief 打开并移交一条双向 QUIC 流。
         * @return 等待打开；成功返回流 provider，否则返回失败原因。
         * @details 返回的 provider 不加入会话的受管流表。
         */
        [[nodiscard]] auto OpenBidirectionalStream()
            -> Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 请求在原 executor 上关闭客户端会话。
         * @return 成功表示关闭命令已发布，不表示资源已完成退休。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoTransport::ControlResult;

        /**
         * @brief 查询底层 QUIC 握手状态。
         * @return 非空连接报告握手就绪时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HandshakeReady() const noexcept
            -> bool
        {
            return Options_.Connection && Options_.Connection->Health().HandshakeReady;
        }

        /**
         * @brief 查询 HTTP/3 客户端是否完成初始化。
         * @return HTTP/3 已就绪且尚未关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ProtocolReady() const noexcept
            -> bool
        {
            return Ready_ && !Closed_;
        }

        /**
         * @brief 关闭并等待客户端任务、流和 QUIC 连接退休。
         * @return 等待排空；全部受管资源退休时返回空成功值，否则返回首个失败。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询客户端资源是否完成物理退休。
         * @return 原生引擎、受管流和事件队列已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /**
         * @brief 在 executor 上执行请求提交和响应接收。
         * @param Request 按值移交的请求头和结束标志。
         * @return 响应头或本次请求的首个失败。
         */
        [[nodiscard]] auto SendRequestCore(RequestHead Request)
            -> Net::awaitable<std::expected<ResponseHead, Prism::Fault::Failure>>;

        /**
         * @brief 在 executor 上打开一条双向流。
         * @return 打开成功的流 provider，或请求就绪检查与打开失败。
         */
        [[nodiscard]] auto OpenBidirectionalStreamCore()
            -> Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 从事件队列等待当前请求的响应头。
         * @return 状态、头字段、流编号和响应 FIN 组成的响应头，或处理失败。
         */
        [[nodiscard]] auto ReceiveResponse()
            -> Net::awaitable<std::expected<ResponseHead, Prism::Fault::Failure>>;

        /**
         * @brief 处理事件直至当前响应流完全结束。
         * @return 响应结束时返回空成功值，否则返回关闭或处理失败。
         */
        [[nodiscard]] auto AwaitResponseDone()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 关闭并等待一个流 provider 退休。
         * @param Provider 要关闭和排空的受管流；等待期间须保持有效。
         * @return 底层活动确认退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto DrainProvider(const Prism::Quic::SharedStreamProvider& Provider)
            -> Net::awaitable<bool>;

        /** @brief 在作用域结束时归还客户端会话任务预约。 */
        struct TaskReservation final
        {
            /**
             * @brief 引用已有任务预约并接管其归还。
             * @param Value 已成功进入的任务跟踪器。
             */
            explicit TaskReservation(TaskTrack<CliOwner>& Value) noexcept : Tasks(Value)
            {
            }

            /** @brief 离开作用域时归还任务预约。 */
            ~TaskReservation()
            {
                Tasks.Leave();
            }

            /** @brief 析构时执行 Leave 的任务跟踪器。 */
            TaskTrack<CliOwner>& Tasks;
        };

        /** @brief 在作用域内标记客户端请求正在处理。 */
        struct RequestReservation final
        {
            /**
             * @brief 标记请求槽已占用。
             * @param Value 当前会话的活动请求标志。
             */
            explicit RequestReservation(bool& Value) noexcept : Active(Value)
            {
                Active = true;
            }

            /** @brief 离开作用域时释放请求槽。 */
            ~RequestReservation()
            {
                Active = false;
            }

            /** @brief 析构时清除的活动请求标志。 */
            bool& Active;
        };

        friend struct NativeClientCallbacks;
        friend struct Http3ReadLoopTestAccess;
        /**
         * @brief 允许任务跟踪器访问会话的预约状态。
         * @tparam Owner 被跟踪的会话所有者类型。
         */
        template <class Owner>
        friend class TaskTrack;

        /** @brief 客户端流读取任务发布给会话状态机的事件类别。 */
        enum class EventType : std::uint8_t
        {
            /** @brief 已接纳一条新的单向流。 */
            NewStream,

            /** @brief 已读取一段流数据。 */
            Data,

            /** @brief 流读取以传输错误结束。 */
            Error,
        };

        /** @brief 保存原生客户端会话待处理的流事件。 */
        struct Event final
        {
            /** @brief 事件类别。 */
            EventType Type{EventType::Error};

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

        /** @brief 保存客户端流事件的有界队列类型。 */
        using EventQueue = BoundQueue<Event>;

        /**
         * @brief 启动单向流接纳循环并纳入任务跟踪。
         * @return 任务成功启动并登记跟踪器时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SpawnAcceptLoop()
            -> bool;

        /**
         * @brief 启动指定流的读取循环并纳入任务跟踪。
         * @param Provider 按值移交并由读取任务共享持有的流。
         * @return 任务成功启动并登记跟踪器时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SpawnReadLoop(Prism::Quic::SharedStreamProvider Provider)
            -> bool;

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

        /**
         * @brief 保存本次会话的首个失败。
         * @param Failure 候选失败；已有首个失败时不替换。
         */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 返回首个失败或当前检查点的失败码。
         * @param Code 尚无首个失败时使用的失败码。
         * @return 已保存的首个失败，否则生成指定码的失败。
         */
        [[nodiscard]] auto CurrentFailure(const Fault::Code Code) const noexcept
            -> Prism::Fault::Failure
        {
            if (FirstFailure_.Failed())
                return FirstFailure_;
            return Prism::Fault::Failure{Code};
        }

        /**
         * @brief 在流完成分类前纳入会话保活。
         * @param Provider 待分类的流；已登记时保持幂等。
         */
        auto TrackPendingProvider(const Prism::Quic::SharedStreamProvider& Provider)
            -> void;

        /**
         * @brief 完成流分类后移除待处理保活。
         * @param Provider 已登记到受管流表或已闭合的流。
         */
        auto ForgetPendingProvider(const Prism::Quic::SharedStreamProvider& Provider)
            -> void;

        /**
         * @brief 确保 QUIC 握手、控制流和 HTTP/3 引擎完成初始化。
         * @return 已就绪或初始化成功时返回空成功值，否则返回失败。
         */
        [[nodiscard]] auto EnsureReady()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 打开并登记三条本地 HTTP/3 单向控制流。
         * @return 三条流均成功登记时返回空成功值，否则返回失败。
         */
        [[nodiscard]] auto OpenInitialStreams()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 创建并绑定客户端 nghttp3 引擎。
         * @return 引擎创建和三条控制流绑定均成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto InitializeHttp3()
            -> bool;

        /**
         * @brief 向 nghttp3 提交当前请求头。
         * @return 请求头和流满足条件且提交成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SubmitRequest()
            -> bool;

        /**
         * @brief 持续接纳对端单向流并发布新建事件。
         * @return 等待接纳循环因关闭或失败结束。
         */
        [[nodiscard]] auto AcceptLoop()
            -> Net::awaitable<void>;

        /**
         * @brief 持续读取一条客户端流并发布数据或错误事件。
         * @param Provider 读取期间由循环和事件共享持有的流。
         * @return 等待读到 FIN、错误、关闭或发布失败。
         */
        [[nodiscard]] auto ReadLoop(const Prism::Quic::SharedStreamProvider& Provider)
            -> Net::awaitable<void>;

        /**
         * @brief 向有界事件队列发布事件。
         * @param Event 按值移交的事件；可为空。
         * @return 会话仍打开且队列接受事件时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Publish(std::shared_ptr<Event> Event)
            -> bool;

        /** @brief 移除已无 provider 或底层活动已退休的受管流。 */
        auto PruneClosedStreams()
            -> void;

        /**
         * @brief 将事件中的数据或错误送入 nghttp3 并推进输出。
         * @param Event 当前从有界队列取得的事件。
         * @return 事件处理成功时返回空成功值，否则返回协议或 I/O 失败。
         */
        [[nodiscard]] auto HandleEvent(Event& Event)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 提取 nghttp3 输出并完整写入对应受管流。
         * @return 当前没有更多输出时返回空成功值，否则返回写入或协议失败。
         */
        [[nodiscard]] auto DrainOutput()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 封止任务、关闭事件队列和全部受管流。 */
        auto CloseOnExecutor()
            -> void;

        /** @brief 释放 HTTP/3 引擎、流引用、回调配置和连接引用。 */
        auto RetireOnExecutor() noexcept
            -> void;

        /** @brief 会话使用且退休时释放的固定选项。 */
        Prism::Http3::NativeClientSessionOptions Options_;

        /** @brief 按预算保存读任务事件的独占队列。 */
        std::unique_ptr<EventQueue> Events_;

        /** @brief 跟踪受管任务并提供封止与排空。 */
        TaskTrack<CliOwner> Tasks_;

        /** @brief 由本会话创建并释放的 nghttp3 客户端引擎。 */
        nghttp3_conn* Conn_{nullptr};

        /** @brief 依次为控制流、QPACK 构建流和解析流的三条本地单向流。 */
        std::array<Prism::Quic::SharedStreamProvider, 3> Http3Streams_{};

        /** @brief 按 HTTP/3 流编号保活的控制流、请求流和对端流。 */
        std::unordered_map<std::int64_t, Prism::Quic::SharedStreamProvider> Streams_;

        /** @brief 在完成分类前保持存活的已打开或已接纳流。 */
        std::vector<Prism::Quic::SharedStreamProvider> PendingProviders_;

        /** @brief 最近一次提交的 HTTP/3 请求流。 */
        Prism::Quic::SharedStreamProvider RequestStream_{};

        /** @brief 最近一次提交请求的流编号。 */
        std::int64_t RequestStreamId_{-1};

        /** @brief 当前回调正在接收响应的流编号。 */
        std::int64_t ResponseStreamId_{-1};

        /** @brief 为 nghttp3 请求提交暂存拥有型请求头。 */
        std::optional<HeaderBlock> RequestHeaders_;

        /** @brief 暂存当前正在复制和交付的拥有型响应头。 */
        std::optional<HeaderBlock> ResponseHeaders_;

        /** @brief 当前响应解析出的三位 HTTP 状态码。 */
        std::uint16_t ResponseStatus_{0};

        /** @brief 当前请求是否在头字段后结束请求流。 */
        bool RequestFin_{false};

        /** @brief nghttp3 初始化期间随机源是否失败。 */
        bool RandomFailed_{false};

        /** @brief QUIC 握手、控制流和 HTTP/3 引擎是否已完成初始化。 */
        bool Ready_{false};

        /** @brief 是否已有请求槽被请求预约占用。 */
        bool RequestActive_{false};

        /** @brief 当前请求的响应头是否已完整解析。 */
        bool ResponseHeadersDone_{false};

        /** @brief 当前请求的响应流是否已完全结束。 */
        bool ResponseDone_{false};

        /** @brief 当前响应是否在头字段或流结束时标记 FIN。 */
        bool ResponseFin_{false};

        /** @brief executor 上的同步关闭状态。 */
        bool Closed_{false};

        /** @brief 已发布的关闭状态；当前生产路径只写入该字段。 */
        std::atomic<bool> ClosedAtomic_{false};

        /** @brief 已发布的原生引擎退休状态；当前生产路径只写入该字段。 */
        std::atomic<bool> NativeEngineRetiredAtomic_{false};

        /** @brief 已发布的事件队列退休状态；当前生产路径只写入该字段。 */
        std::atomic<bool> EventQueueRetiredAtomic_{false};

        /** @brief 可供不读取其他会话状态的调用方查询的退休状态。 */
        std::atomic<bool> RetiredAtomic_{false};

        /** @brief 任一受管任务是否以异常或启动失败结束。 */
        std::atomic<bool> TaskFailed_{false};

        /** @brief 会话观察到并按首次失败规则保存的失败。 */
        Prism::Fault::Failure FirstFailure_{};
    };

} // namespace Prism::Http3::Detail
