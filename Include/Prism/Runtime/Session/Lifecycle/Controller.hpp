/** @file Controller.hpp @brief 会话固定父身份、预建关闭交付与真实任务排空。 */
#pragma once
#include <Prism/Contracts/Plane/StreamCatalog.hpp>
#include <Prism/Infra/Executor/PrepareAction.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Runtime/Session/Delivery.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/this_coro.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>

namespace Prism::Runtime
{
    namespace Net = boost::asio;
    class SessionRegistry;

    /** @brief 保存会话任务、取消和关闭的统计状态。 */
    struct SessionMetrics final
    {
        /** @brief 已启动的任务数。 */
        std::size_t Started{0};
        /** @brief 已完成的任务数。 */
        std::size_t Completed{0};
        /** @brief 当前活动的任务数。 */
        std::size_t Active{0};
        /** @brief 接受的取消请求数。 */
        std::size_t CancelRequests{0};
        /** @brief 已交付的错误观察次数。 */
        std::size_t ErrorCalls{0};
        /** @brief 首次提交关闭动作的次数。 */
        std::size_t CloseCalls{0};
        /** @brief 会话或任务排空是否阻塞。 */
        bool DrainBlocked{false};
        /** @brief 关闭动作提交是否失败。 */
        bool CloseDispatchFailed{false};
        /** @brief 已登记并启动会话根任务。 */
        bool RootActive{false};
        /** @brief 已挂接可供查询的子流目录。 */
        bool StreamsAvailable{false};
    };
    /** @brief 会话取消来源，shutdown 仅在完整退休后可归一化为正常结束。 */
    enum class SessionCancellationReason : std::uint8_t
    {
        /** @brief 没有取消请求。 */
        None,
        /** @brief 收到显式取消请求。 */
        Explicit,
        /** @brief 收到停机取消请求。 */
        Shutdown
    };

    /**
     * @brief 管理会话子任务、关闭交付和固定父身份。
     * @details 取消不代替排空或最终关闭。
     * @note CloseOnce 只提交已安装的动作；真实 owner 负责关闭，失败保留在 CloseStore。
     */
    class SessionControl final
    {
        /** @brief 会话任务注册表类型。 */
        using Registry = Prism::Lifecycle::TaskRegistry;
        /** @brief 会话任务身份类型。 */
        using Identity = Prism::Lifecycle::TaskIdentity;
        /** @brief 会话控制使用的失败类型。 */
        using Failure = Prism::Fault::Failure;
        /** @brief 预建并可等待交付的控制动作。 */
        using Prepared = Prism::Executor::PrepAction;

    public:
        /** @brief 取消通知回调。 */
        using CancelFn = std::function<void()>;
        /** @brief 关闭交付动作。 */
        using CloseFn = Prepared::Action;
        /** @brief 仅接收失败的观察回调。 */
        using ErrorHook = std::function<void(Failure)>;
        /** @brief 接收任务身份和失败的观察回调。 */
        using IdentityErrorHook = std::function<void(const Identity&, Failure)>;
        /** @brief 接收会话统计快照的观察回调。 */
        using MetricsHook = std::function<void(const SessionMetrics&)>;

    private:
        /** @brief 绑定会话任务注册表、取消动作和投递器。 */
        struct Binding final
        {
            /** @brief 会话拥有的任务注册表。 */
            std::shared_ptr<Registry> Tasks;
            /** @brief 派发本会话取消通知的预建动作。 */
            std::shared_ptr<Prepared> CancelAction;
            /** @brief 会话控制动作使用的交付器。 */
            std::shared_ptr<Prism::Runtime::Delivery> Delivery;
        };

        /** @brief 保存会话控制的共享状态及任务身份。 */
        struct State final : Prism::Lifecycle::TaskIdentityObserver
        {
            /** @brief 测试中注入观察回调安装失败的类型。 */
            enum class HookFailureInjection : std::uint8_t
            {
                /** @brief 不注入失败。 */
                None,
                /** @brief 注入运行时异常。 */
                RuntimeError,
                /** @brief 注入内存分配失败。 */
                AllocationFailure,
            };

            /**
             * @brief 首次发布会话的固定父任务身份。
             * @param Value 待发布的任务身份。
             */
            auto PublishIdentity(const Identity& Value)
                -> void override;
            /** @brief 保护会话本地共享指针槽位的 1 字节零分配自旋锁。 */
            mutable Prism::Executor::SpinMutex Mutex;
            std::shared_ptr<Binding> Bound;
            std::shared_ptr<const Identity> ParentIdentity;
            std::shared_ptr<Prism::Contract::Ingress::StreamCatalog> StreamCatalogOwner;
            std::shared_ptr<Prepared> CloseAction;
            std::array<std::shared_ptr<Prepared>, 16> CancelHooks;
            std::atomic<std::size_t> HookCount{0};
            std::shared_ptr<ErrorHook> OnError;
            std::shared_ptr<IdentityErrorHook> OnIdentityError;
            std::shared_ptr<MetricsHook> OnMetrics;
            std::atomic<bool> HasBound{false}, HasParentIdentity{false}, HasStreamCatalog{false};
            std::atomic<bool> HasCloseAction{false}, HasErrorHook{false}, HasIdentityErrorHook{false};
            std::atomic<bool> HasMetricsHook{false};
            [[nodiscard]] auto LoadBound() const noexcept -> std::shared_ptr<Binding>;
            [[nodiscard]] auto LoadParentIdentity() const noexcept -> std::shared_ptr<const Identity>;
            [[nodiscard]] auto LoadCloseAction() const noexcept -> std::shared_ptr<Prepared>;
            [[nodiscard]] auto LoadStreamCatalog() const noexcept
                -> std::shared_ptr<Prism::Contract::Ingress::StreamCatalog>;
            /** @brief 是否已经请求取消。 */
            std::atomic<bool> CancelRequested{false};
            /** @brief 是否已封止新任务。 */
            std::atomic<bool> Sealed{false};
            /** @brief 是否已提交关闭动作。 */
            std::atomic<bool> Closed{false};
            /** @brief 是否已发布关闭调度意图。 */
            std::atomic<bool> CloseScheduled{false};
            /** @brief 是否收到显式取消请求。 */
            std::atomic<bool> ExplicitCancelRequested{false};
            /** @brief 是否收到停机取消请求。 */
            std::atomic<bool> ShutdownCancelRequested{false};
            /** @brief 唯一会话根任务是否已开始登记。 */
            std::atomic<bool> SessionRootStarted{false};
            /** @brief 控制交付或任务排空是否阻塞。 */
            std::atomic<bool> Blocked{false};
            /** @brief 关闭动作提交是否失败。 */
            std::atomic<bool> CloseDispatchFailed{false};
            /** @brief 下一次错误回调安装的测试注入方式。 */
            std::atomic<HookFailureInjection> ErrorHookFailureInjection{HookFailureInjection::None};
            /** @brief 下一次统计回调安装的测试注入方式。 */
            std::atomic<HookFailureInjection> MetricsHookFailureInjection{HookFailureInjection::None};
            /** @brief 控制动作记录的失败。 */
            Prism::Fault::FailState ControlFailure;
            /** @brief 接受的取消请求数。 */
            std::atomic<std::size_t> CancelRequests{0};
            /** @brief 已交付的错误观察次数。 */
            std::atomic<std::size_t> ErrorCalls{0};
            /** @brief 首次提交关闭动作的次数。 */
            std::atomic<std::size_t> CloseCalls{0};
        };

        /** @brief 本次交付的有限动作集合；后续无关提交不能扩大它。 */
        struct DeliveryBatch final
        {
            /** @brief 捕获到的会话取消动作。 */
            std::shared_ptr<Prepared> Cancel;
            /** @brief 捕获到的会话关闭动作。 */
            std::shared_ptr<Prepared> Close;
            /** @brief 捕获到的有限取消动作集合。 */
            std::array<std::shared_ptr<Prepared>, 16> Hooks;
            /** @brief 捕获时是否已经请求取消。 */
            bool Cancellation{false};
        };

        /**
         * @brief 捕获本次需要观察的有限控制动作。
         * @param Value 会话控制的共享状态。
         * @return 捕获时的取消、关闭动作和取消槽位。
         */
        [[nodiscard]] static auto CaptureDelivery(const std::shared_ptr<State>& Value)
            -> DeliveryBatch;

        /**
         * @brief 提交并等待已捕获的取消动作及其有限子动作。
         * @param Batch 借用至等待结束的动作快照；Cancellation 为真时 Cancel 须非空。
         * @return 等待已捕获动作完成；提交或交付失败时返回错误。
         */
        [[nodiscard]] static auto DeliverCancellation(const DeliveryBatch& Batch)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 读取会话及任务注册表的统计快照。
         * @param Value 会话控制的共享状态。
         * @return 当前可观察的会话统计值。
         */
        static auto MakeMetrics(const std::shared_ptr<State>& Value) noexcept
            -> SessionMetrics;

        /**
         * @brief 向已安装的回调交付当前统计快照。
         * @param Value 会话控制的共享状态。
         */
        static auto EmitMetrics(const std::shared_ptr<State>& Value)
            -> void;

        /**
         * @brief 标记控制排空阻塞并阻塞已绑定任务表。
         * @param Value 会话控制的共享状态。
         */
        static auto MarkBlocked(const std::shared_ptr<State>& Value) noexcept
            -> void;

        /**
         * @brief 提交已安装的取消动作并报告统计。
         * @param Value 会话控制的共享状态。
         */
        static auto DispatchCancel(const std::shared_ptr<State>& Value)
            -> void;

        /**
         * @brief 向观察回调交付任务失败及当前统计。
         * @param Value 会话控制的共享状态。
         * @param Error 按值接收的任务身份和失败。
         */
        static auto Report(const std::shared_ptr<State>& Value, std::pair<Identity, Failure> Error)
            -> void;

        /**
         * @brief 为任务注册表创建并安装控制交付资源。
         * @param Tasks 按值接收的共享任务注册表。
         * @return 首次安装成功时为 true，已有绑定时为 false。
         */
        auto InstallBinding(std::shared_ptr<Registry> Tasks)
            -> bool;

        /**
         * @brief 创建弱引用控制状态的任务失败回调。
         * @return 可交给任务注册表的失败回调。
         */
        [[nodiscard]] auto FailureReporter()
            -> Registry::FailureHandler;

        /**
         * @brief 封止任务并提交已安装的关闭动作。
         * @param Value 会话控制的共享状态。
         * @return 关闭动作被接受时成功；动作缺失或提交失败时返回错误。
         */
        [[nodiscard]] static auto Close(const std::shared_ptr<State>& Value)
            -> std::expected<void, Failure>;

    public:
        /** @brief 创建尚未绑定执行域的会话控制器。 */
        SessionControl();

        /**
         * @brief 创建控制器并尝试绑定独立执行域。
         * @param Executor 会话任务使用的执行器。
         */
        explicit SessionControl(Net::any_io_executor Executor);

        /**
         * @brief 禁止复制会话控制器。
         * @param 1 被禁止复制的控制器。
         */
        SessionControl(const SessionControl&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的控制器。
         * @return 此操作已禁用。
         */
        auto operator=(const SessionControl&) -> SessionControl& = delete;

        /**
         * @brief 冷绑定独立 scope；executor 必须活至 Drain 和关闭交付完成。
         * @param Executor 独立任务注册表的基础执行器。
         * @return 绑定成功为 true；已绑定或竞争安装失败为 false。
         */
        [[nodiscard]] auto Bind(Net::any_io_executor Executor)
            -> bool;

        /**
         * @brief 冷绑定 worker 子 scope；借用父只覆盖本调用，之后持有独立子 owner。
         * @param Executor 当前实现不使用；子 scope 继承父 registry 的执行域。
         * @param Parent 同步借用的父任务注册表。
         * @return 绑定成功为 true；已绑定或竞争安装失败为 false。
         */
        [[nodiscard]] auto Bind(Net::any_io_executor Executor, Registry& Parent)
            -> bool;

        /**
         * @brief 冷装配错误观察函数；只在绑定 executor 调用，无所有权回收。
         * @param Hook 按值接收的错误观察函数。
         */
        auto SetErrorHook(ErrorHook Hook)
            -> void;

        /**
         * @brief 安装接收任务身份的错误观察回调。
         * @param Hook 按值接收的观察回调。
         */
        auto SetErrorHook(IdentityErrorHook Hook)
            -> void;

        /**
         * @brief 安装会话统计观察回调。
         * @param Hook 按值接收的观察回调。
         */
        auto SetMetricsHook(MetricsHook Hook)
            -> void;

        /**
         * @brief 冷安装有限取消动作；动作拥有闭包，失败不修改已安装的其他动作。
         * @param Hook 按值接收的取消动作。
         * @return 安装成功或已请求取消时提交成功返回空结果；未绑定、动作为空、容量不足或提交失败返回错误。
         */
        [[nodiscard]] auto AddCancelHook(CancelFn Hook)
            -> std::expected<void, Failure>;

        /**
         * @brief 冷安装唯一关闭动作，拥有实物的闭包必须在提交前构造。
         * @param Work 按值接收的关闭动作。
         * @return 安装成功返回空结果；未绑定、动作为空或已安装关闭动作返回错误。
         */
        [[nodiscard]] auto SetCloseAction(CloseFn Work)
            -> std::expected<void, Failure>;

        /**
         * @brief 接管一次操作与上下文，返回唯一任务身份；不覆盖固定父会话身份。
         * @tparam OperationType 被接管的任务操作类型。
         * @param Request 按值接收的任务上下文与取消动作。
         * @param Operation 按值接收的任务操作。
         * @return 准入成功返回任务句柄；未绑定、已封止或注册表拒绝时返回错误。
         */
        template <class OperationType>
        [[nodiscard]] auto Start(Prism::Lifecycle::TaskRequest Request, OperationType Operation)
            -> std::expected<Prism::Lifecycle::TaskHandle, Failure>
        {
            auto Bound = State_->LoadBound();
            if (!Bound || State_->Sealed.load())
                return std::unexpected(Failure{Prism::Fault::Code::Canceled});
            if (auto Parent = State_->LoadParentIdentity())
                Request.Context = Prism::Lifecycle::FromParent(*Parent);
            Request.StartOnSubmit = true;
            Request.IdentityObserver = State_;
            auto Task = Bound->Tasks->SpawnTracked(std::move(Request), std::move(Operation));
            if (Task)
                (void)SetIdentity(Task->Identity());
            return Task;
        }

        /**
         * @brief 在父 root scope 登记唯一 Session runner。
         * @tparam OperationType Session runner 的操作类型。
         * @param Parent 同步提交期间借用的父 registry；须与 Bind 时的父 registry 一致。
         * @param Request 按值移交 session/worker/generation 身份、task context 与取消动作。
         * @param Operation 按值移交的 runner；返回前须等待关闭交付、载体 Activity 和子任务排空。
         * @return 准入成功返回 task handle；未绑定、已封止、重复启动或父 registry 拒绝时返回错误。
         * @details 子 registry 只负责本会话的子任务。
         * @note 父 registry 持有任务退休回执至 completion handler 退栈；取消不代替关闭或排空。
         */
        template <class OperationType>
        [[nodiscard]] auto StartSession(Registry& Parent, Prism::Lifecycle::TaskRequest Request,
            OperationType Operation)
            -> std::expected<Prism::Lifecycle::TaskHandle, Failure>
        {
            auto Bound = State_->LoadBound();
            if (!Bound || State_->Sealed.load())
                return std::unexpected(Failure{Prism::Fault::Code::Canceled});
            bool Expected = false;
            if (!State_->SessionRootStarted.compare_exchange_strong(Expected, true))
                return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
            if (State_->HasParentIdentity.load(std::memory_order_acquire))
            {
                State_->SessionRootStarted.store(false);
                return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
            }
            Request.StartOnSubmit = true;
            Request.IdentityObserver = State_;
            auto Task = Parent.SpawnTracked(std::move(Request), std::move(Operation));
            if (Task)
            {
                (void)SetIdentity(Task->Identity());
            }
            else
            {
                State_->SessionRootStarted.store(false);
            }
            return Task;
        }

        /**
         * @brief 首次发布固定父身份；后续子任务提交不会修改该值。
         * @param Value 要发布的父任务身份。
         * @return 首次发布成功或调用时已有相同任务 ID 为 true；不同 ID 或并发安装竞争失败为 false。
         */
        [[nodiscard]] auto SetIdentity(const Identity& Value)
            -> bool;

        /**
         * @brief 按值读取固定父身份；未发布返回空值，不受后续子任务提交影响。
         * @return 已发布的身份副本；尚未发布时返回默认空身份。
         */
        [[nodiscard]] auto CurrentIdentity() const noexcept
            -> Identity
        {
            if (auto Value = State_->LoadParentIdentity())
                return *Value;
            return {};
        }

        /**
         * @brief 为本会话绑定唯一的真实协议 stream 查询目录；不建立 callback 或资源别名。
         * @param Value 按值接收的共享目录，须非空。
         * @return 成功绑定为 true；目录为空、会话已封止或已有目录时为 false。
         */
        [[nodiscard]] auto AttachStreamCatalog(
            std::shared_ptr<Prism::Contract::Ingress::StreamCatalog> Value) noexcept
            -> bool;

        /**
         * @brief 跨 executor 返回按值目录快照；不会取得 stream/task/transport owner。
         * @param Identity 要查询的 stream 完整身份。
         * @return 目录查询结果；尚无目录时报告 CapabilityUnavailable。
         */
        [[nodiscard]] auto FindStream(const Prism::Contract::Ingress::StreamIdentity& Identity) const noexcept
            -> Prism::Contract::Ingress::StreamCatalogLookup;

        /**
         * @brief 校验 session 控制 owner 后返回真实 live stream 的有界值页。
         * @param Request 借用的父身份和分页请求。
         * @return 目录值页；父身份不匹配时为 NotFound，无目录时为 CapabilityUnavailable。
         */
        [[nodiscard]] auto ListStreams(const Prism::Contract::Ingress::StreamListRequest& Request) const
            -> Prism::Contract::Ingress::StreamCatalogPage;

        /**
         * @brief 按固定 root 身份取消单一 stream 并等待协议 drain 与 child 任务退休。
         * @param Request 按值接收的 stream 和父任务身份。
         * @return 等待结束后返回目录的重置和排空结果；身份无效或无目录时返回错误。
         * @note 调用方须保活本控制器至等待结束。
         */
        [[nodiscard]] auto ResetStreamAndDrain(Prism::Contract::Ingress::StreamResetRequest Request)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 显式取消；重复请求无副作用，且优先于 shutdown-only 语义。
         * @return 新请求受理或此前请求未记录失败时成功；未绑定、阻断或提交失败返回错误，不表示资源已退休。
         */
        [[nodiscard]] auto Cancel()
            -> std::expected<void, Failure>;

        /**
         * @brief Listener shutdown 取消等待中的操作，并单独记录其停止原因。
         * @return 新请求受理或此前请求未记录失败时成功；未绑定、阻断或提交失败返回错误，不表示资源已退休。
         */
        [[nodiscard]] auto CancelForShutdown()
            -> std::expected<void, Failure>;

        /**
         * @brief 返回当前取消原因；显式取消优先于 shutdown 请求。
         * @return Explicit、Shutdown 或 None，按已记录请求选择。
         */
        [[nodiscard]] auto CancellationReason() const noexcept
            -> SessionCancellationReason;

        /**
         * @brief 读取取消状态；无半关闭、最终关闭或 executor 调度副作用。
         * @return 本会话或已绑定取消域有取消请求时为 true，否则为 false。
         */
        [[nodiscard]] auto IsCancelled() const noexcept
            -> bool;

        /**
         * @brief 提交唯一预建 close；受理不表示 I/O 排空，重复提交可能返回既有失败。
         * @return 关闭动作受理时成功；未安装或交付失败时返回错误。
         */
        [[nodiscard]] auto CloseOnce()
            -> std::expected<void, Failure>;

        /**
         * @brief 等待任务实际退栈；调用者仍须等待关闭交付并退休其传输 owner。
         * @return 等待结束后返回任务注册表的排空结果；未绑定、控制阻断或排空失败返回错误。
         * @note 调用方须保活本控制器至等待结束。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 按值投递错误，保留原生 cause；不创建 exception_ptr。
         * @param Error 要报告的失败，使用当前固定父身份。
         */
        auto ReportError(Failure Error)
            -> void;

        /**
         * @brief 按指定任务身份投递错误观察。
         * @param Id 报告错误的任务身份。
         * @param Error 按值交付的失败。
         */
        auto ReportError(const Identity& Id, Failure Error)
            -> void;

        /**
         * @brief 等待此前动作交付；blocked 不当作成功，取消以 Failure 返回。
         * @return 等待结束后成功表示已覆盖的动作完成交付；阻断或交付失败时返回错误。
         * @note 调用方须保活本控制器至等待结束。
         */
        [[nodiscard]] auto AwaitDelivery()
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 按值读取会话统计；不借用 owner，也不触发关闭或取消。
         * @return 会话统计值快照。
         */
        [[nodiscard]] auto Metrics() const noexcept
            -> SessionMetrics
        {
            return MakeMetrics(State_);
        }

        /**
         * @brief 读取关闭已提交事实；实际交付和退休分别由 AwaitDelivery 与 Finalize 确认。
         * @return 已记录关闭提交时为 true，否则为 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool
        {
            return State_->Closed.load();
        }

        /**
         * @brief 在提交动作前发布的关闭意图；不表示动作交付或资源退休。
         * @return 已发布关闭意图或已记录关闭提交时为 true，否则为 false。
         */
        [[nodiscard]] auto IsClosing() const noexcept
            -> bool
        {
            return State_->CloseScheduled.load(std::memory_order_acquire) ||
                State_->Closed.load(std::memory_order_acquire);
        }

        /**
         * @brief 读取不能继续排空的事实；调用方必须保留资源并处理失败。
         * @return 排空受阻时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDrainBlocked() const noexcept
            -> bool
        {
            return Metrics().DrainBlocked;
        }

        /**
         * @brief 读取关闭投递失败事实；失败实物保留于原 owner 和关闭存储。
         * @return 关闭投递已失败时为 true，否则为 false。
         */
        [[nodiscard]] auto IsCloseDispatchFailed() const noexcept
            -> bool
        {
            return State_->CloseDispatchFailed.load();
        }

    private:
        /**
         * @brief 只投递一次取消；调用方必须先记录取消来源。
         * @return 请求被受理或此前请求未记录失败时成功；未绑定、阻断或提交失败时返回错误。
         */
        [[nodiscard]] auto RequestCancellation()
            -> std::expected<void, Failure>;
        friend class SessionRegistry;

        /**
         * @brief 仅供 SessionRegistry 在固定父 executor 上排队生命周期操作。
         * @return 已绑定时返回任务执行器；未绑定时返回空值。
         */
        [[nodiscard]] auto Executor() const
            -> std::optional<Net::any_io_executor>;

        /** @brief 任务回调和控制器共享的控制状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Runtime
