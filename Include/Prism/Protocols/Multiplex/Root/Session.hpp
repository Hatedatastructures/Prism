/**
 * @file Session.hpp
 * @brief sing-mux 根会话及其租约排空。
 */
#pragma once
#include <Prism/Contracts/Transport/MuxRootTicket.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Protocols/Multiplex/H2Mux/Server.hpp>
#include <Prism/Protocols/Multiplex/Root/Child.hpp>
#include <Prism/Protocols/Multiplex/Root/Retirement.hpp>
#include <Prism/Protocols/Multiplex/Smux/Smux.hpp>
#include <Prism/Protocols/Multiplex/Yamux/Yamux.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <system_error>
#include <type_traits>
#include <utility>

namespace Prism::Mux::Testing
{
    class RootAccess;
}

namespace Prism::Mux::Detail
{
    /**
     * @brief 判断根正常关闭时观察到的运行取消是否属于预期。
     * @param State 可为空的根会话状态。
     * @param Result 根运行结果。
     * @return 正常关闭且结果为 Canceled 时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsExpectedRootRunCancellation(const std::shared_ptr<RootState>& State,
        const std::expected<void, Prism::Fault::Failure>& Result) noexcept
        -> bool;
    /**
     * @brief 记录 HTTP/2 根运行失败，忽略正常关闭引起的取消。
     * @param State 可为空的根会话状态。
     * @param Failure 运行失败原因。
     */
    auto RecordHttp2RunFailure(const std::shared_ptr<RootState>& State,
        Prism::Fault::Failure Failure) noexcept
        -> void;

    /** @brief 管理多路复用根会话及其子流生命周期。 */
    class RootSession final : public Prism::Contract::MuxSession
    {
        friend class RootReg;
        friend class Testing::RootAccess;

        /** @brief 封止并排空根会话的载体活动。 */
        class RootActivity final : public Prism::Contract::TransportAction
        {
        public:
            /**
             * @brief 持有根会话状态以管理活动排空。
             * @param Value 按值持有的根状态。
             */
            explicit RootActivity(std::shared_ptr<RootState> Value);

            /** @brief 封止根活动预约和子任务作用域，不直接关闭入站载体。 */
            auto Seal() noexcept
                -> void override;

            /**
             * @brief 获取根活动的执行器。
             * @return 根状态持有的执行器。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override;

            /**
             * @brief 查询根资源是否已退休。
             * @return 根资源已退休返回 true，否则返回 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override;

            /**
             * @brief 封止活动并尝试排空根运行和持有的资源。
             * @return 资源退休且无非取消终态失败时成功；否则返回错误。
             * @note 调用方须保活活动对象至等待结束。
             */
            [[nodiscard]] auto Drain()
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        private:
            /** @brief 共享持有的根会话状态。 */
            std::shared_ptr<RootState> State_;
        };

        /**
         * @brief 强持有具体 Server；只请求关闭，实际完成由根作用域排空回执提供。
         * @tparam Server 根会话使用的服务端引擎类型。
         */
        template <class Server>
        class EngineCloseOwner final : public RootEngineControl
        {
        public:
            /**
             * @brief 保存待关闭的服务端引擎和根状态。
             * @param Value 按值持有的服务端引擎。
             * @param Root 指向根状态的弱引用。
             */
            EngineCloseOwner(std::shared_ptr<Server> Value, std::weak_ptr<RootState> Root)
                : Server_(std::move(Value)), Root_(std::move(Root))
            {
            }

            /**
             * @brief 请求关闭服务端引擎。
             * @return 请求成功返回空值；引擎会话不可用或请求失败时返回错误。
             */
            auto RequestClose() noexcept
                -> std::expected<void, Prism::Fault::Failure> override
            {
                try
                {
                    if constexpr (requires(Server& Value) { Value.Session(); })
                    {
                        const auto Session = Server_->Session();
                        if (!Session)
                            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                        return Server_->Close();
                    }
                    else
                    {
                        Server_->Close();
                        return std::expected<void, Prism::Fault::Failure>{};
                    }
                }
                catch (...)
                {
                    return std::unexpected(RootState::FailureFromException(std::current_exception()));
                }
            }

            /**
             * @brief 查询具体引擎是否已物理退休。
             * @return 已退休时返回 true，否则返回 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override
            {
                if constexpr (std::is_same_v<Server, H2Mux::Http2Server>)
                {
                    return Server_ && Server_->IsRetired();
                }
                return Retired_.load(std::memory_order_acquire);
            }

            /**
             * @brief 等待具体服务端引擎的退休过程。
             * @return 等待排空尝试；成功返回空值，失败或无法确认退休返回错误。
             */
            [[nodiscard]] auto Drain()
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
            {
                if constexpr (std::is_same_v<Server, H2Mux::Http2Server>)
                {
                    const auto Drained = co_await Server_->Drain();
                    const auto Retired = Server_->IsRetired();
                    Retired_.store(Retired, std::memory_order_release);
                    if (!Drained)
                        co_return std::unexpected(Drained.error());
                    if (!Retired)
                    {
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                    }
                    co_return std::expected<void, Prism::Fault::Failure>{};
                }
                else if constexpr (requires(Server& Value) { Value.Session(); })
                {
                    const auto Root = Root_.lock();
                    if (!Root)
                    {
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                    }
                    const auto Receipt = co_await DrainMuxServerTasks(Root, Server_);
                    Retired_.store(Receipt.Retired, std::memory_order_release);
                    if (Receipt.Failure.Failed())
                        co_return std::unexpected(Receipt.Failure);
                    co_return std::expected<void, Prism::Fault::Failure>{};
                }
                else
                {
                    static_assert(std::is_same_v<Server, H2Mux::Http2Server>,
                        "mux engine owner requires an explicit physical retirement contract");
                }
            }

        private:
            /** @brief 强持有的服务端引擎。 */
            std::shared_ptr<Server> Server_;
            /** @brief 指向根状态的弱引用，用于等待引擎任务。 */
            std::weak_ptr<RootState> Root_;
            /** @brief 保存引擎排空后观察到的退休状态。 */
            std::atomic_bool Retired_{false};
        };

    public:
        /**
         * @brief 从已预约的创建请求构造根会话，并接收父流及代际租约。
         * @param[in,out] Request 创建请求；调用会推进其创建状态。
         * @param Options 根会话配置。
         * @return 创建成功返回共享会话，校验失败返回错误。
         */
        [[nodiscard]] static auto Create(Prism::Contract::MuxRootTicket& Request, const RootOpts& Options)
            -> std::expected<std::shared_ptr<RootSession>, Prism::Fault::Failure>;

        /** @brief 创建已提交时请求关闭根会话。 */
        ~RootSession() override;

        /**
         * @brief 设置接收根退休通知的所有者。
         * @param Owner 共享退休所有者。
         */
        auto SetRetirementOwner(const std::shared_ptr<RootRetirementOwner>& Owner) noexcept
            -> void;

        /**
         * @brief 查询持久失败记录，不含已完成排空的对端读复位。
         * @return 已记录的失败；尚无失败时返回成功值。
         */
        [[nodiscard]] auto HistoricalFailure() const noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 报告正式 Run owner 是否已启动，用于区分 registry 取消与未启动关闭。
         * @return 已启动返回 true，否则返回 false。
         */
        [[nodiscard]] auto WasStarted() const noexcept
            -> bool;

        /**
         * @brief 报告 root 是否已进入停止过程，避免重复改写运行终态。
         * @return 已进入停止过程返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsStopping() const noexcept
            -> bool;

        /**
         * @brief 查询根会话资源是否已退休。
         * @return 已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 启动一次根会话运行，并在结束时尝试排空资源。
         * @details 排空成功后仍向本次会话返回对端读复位及其原生错误。
         * @param Request 按值接收的根租约和运行上下文。
         * @return 重复启动、运行或排空失败时返回错误；资源是否退休由 IsRetired 查询。
         */
        auto Run(Prism::Contract::MuxRootRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /**
         * @brief 获取根会话的协议活动 owner。
         * @return 与会话共享根状态的活动对象。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override;

        /** @brief 封止活动，并在仍可取消时请求根级取消。 */
        auto Cancel() noexcept
            -> void override;

        /** @brief 正常停止根并取消子活动，不把停止本身记为取消结果。 */
        auto Close() noexcept
            -> void override;

        /**
         * @brief 尝试排空根运行与持有的资源。
         * @return 资源退休且无非取消终态失败时成功；否则返回错误。
         * @note 调用方须保活根会话至等待结束。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 供唯一静态 Create 分配正式执行 owner。
         * @param State 按值持有的根状态。
         * @param RegistrationNode 按值持有的预留登记节点。
         */
        explicit RootSession(std::shared_ptr<RootState> State,
            std::shared_ptr<RootRegistryNode> RegistrationNode);

        /**
         * @brief 运行指定多路复用引擎并接纳子流。
         * @tparam Server 负责接收子流的服务端引擎类型。
         * @param State 按值持有至协程完成的根状态。
         * @return 等待引擎处理结束；成功返回空值，接入或子流启动失败返回错误。
         */
        template <class Server>
        static auto ServeEngine(std::shared_ptr<RootState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            auto Engine = std::make_shared<Server>();
            SessionOptions Options;
            Options.Registry = State->Loops;
            Options.Identity = State->Metadata.TaskIdentity;
            Options.MaxStreams = State->Options.MaxStreams;
            const auto Accepted = Engine->Accept(State->Inbound, Options);
            if (!Accepted)
                co_return std::unexpected(Accepted.error());
            if (State->StreamCatalogOwner && !State->StreamCatalogOwner->Enable(State->Options.MaxStreams))
            {
                State->StreamCatalogOwner->Disable();
            }
            if (!State->EngineControl)
                State->EngineControl = std::make_shared<EngineCloseOwner<Server>>(Engine, State);
            while (!State->Stopping.load())
            {
                const auto Stream = co_await Engine->AcceptStream();
                if (!Stream)
                {
                    if (!State->Stopping.load())
                    {
                        (void)Prism::Diagnose::Debug(State->Metadata.Trace,
                            "MuxEngineAcceptStreamEnded Wire={} Session={}",
                            Prism::Mux::ModeName(State->SelectedWire),
                            State->Metadata.TaskIdentity.SessionId.Value());
                    }
                    break;
                }
                const auto Typed = std::static_pointer_cast<StreamTx>(Stream);
                auto Child = std::make_shared<ChildState>();
                Child->Inbound = Stream;
                Child->Identity.StreamId = Prism::StreamId{Typed->Handle()->Id()};
                const auto Weak = std::weak_ptr<StreamTx>(Typed);
                Child->Reject = [Weak]
                {
                    if (const auto Owner = Weak.lock())
                        Owner->Reset();
                };
                Child->Reset = [Weak]() -> std::expected<void, Prism::Fault::Failure>
                {
                    if (const auto Owner = Weak.lock())
                    {
                        Owner->Reset();
                        return {};
                    }
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                };
                Child->Finish = [Typed] { return Typed->DrainTerminations(); };
                if (!StartChild(State, std::move(Child)))
                {
                    (void)Prism::Diagnose::Warn(State->Metadata.Trace,
                        "MuxChildStartFailed Wire={} Stream={} Session={}",
                        Prism::Mux::ModeName(State->SelectedWire), Typed->Handle()->Id(),
                        State->Metadata.TaskIdentity.SessionId.Value());
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                }
            }
            State->Stop();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 运行 HTTP/2 引擎并记录根终态失败。
         * @param State 按值持有至协程完成的根状态。
         * @param Server 按值持有的 HTTP/2 引擎。
         * @return 等待引擎运行结束；异常记录后继续抛出。
         */
        static auto RunHttp2(std::shared_ptr<RootState> State, std::shared_ptr<H2Mux::Http2Server> Server)
            -> Net::awaitable<void>;

        /**
         * @brief 启动 HTTP/2 引擎并接纳其子流。
         * @param State 按值持有至协程完成的根状态。
         * @return 等待接纳处理结束；成功无值，失败返回错误。
         */
        static auto ServeHttp2(std::shared_ptr<RootState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取多路复用请求并运行对应服务端引擎。
         * @param State 按值持有至协程完成的根状态。
         * @return 等待服务结束；成功无值，协商或运行失败返回错误。
         */
        static auto Serve(std::shared_ptr<RootState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /** @brief 共享持有的根会话状态。 */
        std::shared_ptr<RootState> State_;
        /** @brief 共享持有的根活动与排空入口。 */
        std::shared_ptr<RootActivity> Activity_;
        /** @brief 预留并可发布到根目录的登记节点。 */
        std::shared_ptr<RootRegistryNode> RegistrationNode_;
        /** @brief 根创建是否已提交，决定析构时是否请求关闭。 */
        bool CreateCommitted_{false};

        /**
         * @brief 串行排空根运行任务、子流及持有的资源。
         * @param State 按值持有至协程完成的根状态。
         * @return 等待排空尝试；成功无值，失败或资源未退休时返回错误。
         */
        [[nodiscard]] static auto DrainResources(std::shared_ptr<RootState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };
} // namespace Prism::Mux::Detail
