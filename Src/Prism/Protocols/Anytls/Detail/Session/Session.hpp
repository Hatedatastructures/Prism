/** @file Session.hpp @brief AnyTLS 正式根：认证 lease 一次 Run 移交和全部真实 task drain。 */
#pragma once
#include <Prism/Protocols/Anytls/Anytls.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/Relay.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/Retirement.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/State.hpp>
#include <Prism/Lifecycle/DrainFence.hpp>
#include <charconv>
#include <system_error>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

namespace Prism::Anytls::Detail
{
    /**
     * @brief 完成服务端握手，并在构造或握手失败时尝试退休传输。
     * @param Upstream 按值持有的上游传输。
     * @param Config 服务端认证配置，须保持有效至等待结束。
     * @param Retirement 借用的退休 owner 句柄，须保持有效至等待结束。
     * @return 等待握手及所需退休尝试；成功返回连接，失败返回首因及可用原生错误。
     * @note 失败不保证资源已退休。
     */
    [[nodiscard]] auto AcceptWithRetirement(
        SharedIoCarrier Upstream,
        const ServerConfig& Config,
        const std::shared_ptr<TransRet>& Retirement)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 从设置帧载荷读取对端版本。
     * @param Value 含设置文本的帧。
     * @return 首个有效的正版本号；未找到时返回 1。
     */
    inline auto PeerVersion(const Frame& Value) noexcept
        -> std::uint32_t
    {
        const auto Text = std::string_view(reinterpret_cast<const char*>(Value.Payload.data()), Value.Payload.size());
        std::size_t Offset = 0;
        while (Offset < Text.size())
        {
            const auto End = Text.find('\n', Offset);
            auto LineLength = Text.size() - Offset;
            if (End != std::string_view::npos) LineLength = End - Offset;
            const auto Line = Text.substr(Offset, LineLength);
            if (Line.starts_with("v="))
            {
                std::uint32_t Version = 0;
                const auto [Last, ErrorCode] = std::from_chars(Line.data() + 2, Line.data() + Line.size(), Version);
                if (ErrorCode == std::errc{} && Last == Line.data() + Line.size() && Version > 0) return Version;
            }
            if (End == std::string_view::npos) break;
            Offset = End + 1;
        }
        return 1;
    }
    /**
     * @brief 记录协议错误、尝试发送告警并请求根会话停止。
     * @param Root 按值持有的非空根状态。
     * @param Reason 告警文本；须保持有效且不变至协程结束。
     * @return 等待告警发送尝试及停止请求；发送异常可能传播，不表示资源已退休。
     */
    inline auto Alert(std::shared_ptr<State> Root, std::string_view Reason)
        -> Net::awaitable<void>
    {
        Root->RecordTerminalFailure(
            Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        const auto Bytes = std::as_bytes(std::span(Reason));
        const auto Sent = co_await Root->Writer->Send(
            {Command::Alert, 0, std::vector<std::byte>(Bytes.begin(), Bytes.end())});
        if (Sent.Failure.Failed()) Root->RecordTerminalFailure(Sent.Failure);
        Root->Stop();
    }
    /**
     * @brief 判断子流队列发送错误是否需要作为终态记录。
     * @param Error 待检查的发送错误。
     * @param Stream 非空子流状态。
     * @param Root 非空根状态。
     * @return 有错误、子流仍打开且根尚未停止时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsUnexpectedPushFailure(const boost::system::error_code Error,
        const std::shared_ptr<StreamSt>& Stream, const std::shared_ptr<State>& Root) noexcept
        -> bool
    {
        return Error && Stream->Data->is_open() && !Root->Stopping.load(std::memory_order_acquire);
    }

    /**
     * @brief 根据帧类型推进根会话、子流或控制响应。
     * @param Root 按值持有的非空根状态。
     * @param Value 按值移交的帧及载荷。
     * @return 等待本帧处理和所需的队列或响应发送结束。
     */
    inline auto Dispatch(std::shared_ptr<State> Root, Frame Value)
        -> Net::awaitable<void>
    {
        switch (Value.Kind)
        {
        case Command::Settings:
            if (Root->SettingsReceived || Value.StreamId != 0) { co_await Alert(Root, "InvalidSettings"); break; }
            Root->SettingsReceived = true; Root->PeerVersion = PeerVersion(Value);
            if (Root->PeerVersion >= 2)
            {
                constexpr std::string_view Settings{"v=2\nserver=prism\n"};
                const auto Bytes = std::as_bytes(std::span(Settings));
                const auto Sent = co_await Root->Writer->Send({Command::ServerSettings, 0,
                    std::vector<std::byte>(Bytes.begin(), Bytes.end())});
                if (Sent.Failure.Failed())
                {
                    Root->RecordTerminalFailure(Sent.Failure);
                    Root->Stop();
                }
            }
            break;
        case Command::Syn:
            if (!Root->SettingsReceived || Value.StreamId == 0 || Value.StreamId <= Root->LastStreamId || !Value.Payload.empty())
            { co_await Alert(Root, "InvalidStreamIdOrSettings"); break; }
            Root->LastStreamId = Value.StreamId;
            if (!OpenStream(Root, Value.StreamId)) Root->Stop();
            break;
        case Command::Push:
            if (const auto Found = Root->Streams.find(Value.StreamId); Found != Root->Streams.end())
            {
                const auto Stream = Found->second;
                if (!Value.Payload.empty())
                {
                    // 当前 channel 在满或关闭时不移动参数；满队列回退到有界异步等待。
                    if (!Stream->Data->try_send(boost::system::error_code{}, std::move(Value.Payload)))
                    {
                        boost::system::error_code Error;
                        co_await Stream->Data->async_send(boost::system::error_code{}, std::move(Value.Payload),
                            Net::redirect_error(Net::use_awaitable, Error));
                        if (IsUnexpectedPushFailure(Error, Stream, Root))
                        {
                            Root->RecordTerminalFailure(
                                Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                            Root->Stop();
                        }
                    }
                }
            }
            else if (Value.StreamId == 0 || Value.StreamId > Root->LastStreamId)
                co_await Alert(Root, "UnknownStream");
            break;
        case Command::Fin:
            if (const auto Found = Root->Streams.find(Value.StreamId); Found != Root->Streams.end())
            {
                Found->second->MarkInputTermination(StreamSt::InputTermination::PeerFin);
                // FIN 排在已接收的 PUSH 之后；关闭发送端让消费者先排空，再观察 EOF。
                Found->second->Data->close();
            }
            break;
        case Command::HeartRequest:
        {
            const auto Sent = co_await Root->Writer->Send({Command::HeartResponse, 0});
            if (Sent.Failure.Failed())
            {
                Root->RecordTerminalFailure(Sent.Failure);
                Root->Stop();
            }
            break;
        }
        case Command::Alert: Root->Stop(); break;
        case Command::Waste: case Command::UpdatePadding: case Command::HeartResponse: break;
        case Command::SynAck: case Command::ServerSettings: co_await Alert(Root, "InvalidClientCommand"); break;
        }
    }

    /**
     * @brief 记录帧任务失败；根已请求停机时忽略取消结果。
     * @param Root 非空根状态。
     * @param Failure 待记录的帧任务结果。
     */
    inline auto RecordFrameFailure(const std::shared_ptr<State> &Root,
                                   const Prism::Fault::Failure Failure)
        -> void
    {
        if (Root->Stopping.load(std::memory_order_acquire) &&
            Failure.Code == Prism::Fault::Code::Canceled)
        {
            return;
        }
        Root->RecordTerminalFailure(Failure);
    }

    /**
     * @brief 读取并分发根会话帧，循环退出后请求停机。
     * @param Root 按值持有的非空根状态。
     * @return 等待帧循环和停止请求结束；循环内异常记录到根状态。
     * @note 循环启动前的异常可能传播。
     */
    inline auto RunFrames(std::shared_ptr<State> Root)
        -> Net::awaitable<void>
    {
        // 数据面接管激活时读路径必须经 plane 同步读：旧 ReadRelay 在接管后已封止。
        Prism::Transport::ByteStream* Plane = nullptr;
        if (Root->Writer)
        {
            Plane = Root->Writer->Plane();
        }
        std::unique_ptr<Prism::Transport::ByteStream> Fast;
        if (!Plane)
        {
            Fast = Root->Connection->AcquireRelayStream();
        }
        FrameReader Reader(Root->Connection, std::move(Fast), Plane);
        try
        {
            while (!Root->Stopping.load())
            {
                auto Value = co_await Reader.Read();
                if (!Value) break;
                co_await Dispatch(Root, std::move(*Value));
                // 接管后读路径内联完成不挂起：让出 executor 避免读循环独霸串行域。
                if (Reader.UsingPlane())
                {
                    co_await Net::post(Root->Executor, Net::use_awaitable);
                }
            }
        }
        catch (const boost::system::system_error &Error)
        {
            const auto Native = static_cast<std::error_code>(Error.code());
            RecordFrameFailure(Root, Prism::Fault::FromNative(Native));
        }
        catch (const std::system_error &Error)
        {
            RecordFrameFailure(Root, Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            Root->RecordTerminalFailure(FailureFromException(std::current_exception()));
        }
        Root->Stop();
    }
    /**
     * @brief 排空任务域并将排空失败记录到根状态。
     * @param Scope 借用的非空任务域句柄，须保持有效至协程结束。
     * @param Root 借用的非空根状态句柄，须保持有效至协程结束。
     * @return 等待排空尝试；无活动任务且未阻塞时为 true，否则为 false。
     * @note 即使已物理退休，本轮排空失败也会记录。
     */
    inline auto DrainTaskScope(
        const std::shared_ptr<Prism::Lifecycle::TaskReg> &Scope,
        const std::shared_ptr<State> &Root)
        -> Net::awaitable<bool>
    {
        std::expected<void, Prism::Fault::Failure> Result;
        try { Result = co_await Scope->Drain(); }
        catch (...) { Result = std::unexpected(FailureFromException(std::current_exception())); }
        if (!Result) Root->RecordTerminalFailure(Result.error());
        const auto Stats = Scope->Stats();
        co_return Stats.Active == 0U && !Stats.DrainBlocked;
    }
    /**
     * @brief 在会话执行域尝试排空任务、子流及底层载体。
     * @param Root 按值持有的非空根状态。
     * @return 等待本轮退休尝试；资源已退休且无首因时成功，否则返回首因或 Blocked。
     * @note 排空期间禁用协程取消；失败不代表资源已退休。
     */
    inline auto DrainRootResources(std::shared_ptr<State> Root)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Root->ResourcesRetired.load(std::memory_order_acquire))
        {
            const auto Failure = Root->TerminalFailure.Load();
            if (Failure.Failed()) co_return std::unexpected(Failure);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        try
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            co_await Net::dispatch(Root->Executor, Net::use_awaitable);
        }
        catch (...)
        {
            const auto Failure = FailureFromException(std::current_exception());
            Root->RecordTerminalFailure(Failure);
            co_return std::unexpected(Failure);
        }
        Root->StopOnExecutor();
        Root->Lifetime.Seal();
        Root->Loops->Seal();
        Root->Children->Seal();
        Root->Writes->Seal();
        const auto Loops = co_await DrainTaskScope(Root->Loops, Root);
        const auto Children = co_await DrainTaskScope(Root->Children, Root);
        const auto Writes = co_await DrainTaskScope(Root->Writes, Root);
        std::expected<void, Prism::Fault::Failure> ChildDrain;
        try { ChildDrain = co_await Root->DrainChildren(); }
        catch (...)
        {
            ChildDrain = std::unexpected(FailureFromException(std::current_exception()));
            Root->ChildRetirementFailed = true;
        }
        if (!ChildDrain) Root->RecordTerminalFailure(ChildDrain.error());
        std::expected<void, Prism::Fault::Failure> Lifetime;
        try { Lifetime = co_await Root->Lifetime.Drain(); }
        catch (...) { Lifetime = std::unexpected(FailureFromException(std::current_exception())); }
        if (!Lifetime) Root->RecordTerminalFailure(Lifetime.error());
        const bool LifetimeRetired = Root->Lifetime.Active() == 0U && !Root->Lifetime.IsBlocked();
        // 直连 token 阻塞叶 socket 最终关闭：帧与写 task tree 已排空，此时归还数据面
        // 驱动权释放 token，carrier drain 才能完成加密载体的物理退休（T455 TrustTunnel 教训）。
        if (Root->Writer)
        {
            Root->Writer->ReleasePlane();
        }
        const auto Carrier = Root->Connection->Activity();
        if (!Carrier)
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
            Root->RecordTerminalFailure(Failure);
            co_return std::unexpected(Root->TerminalFailure.Load());
        }
        Carrier->Seal();
        std::expected<void, Prism::Fault::Failure> Inbound;
        try { Inbound = co_await Carrier->Drain(); }
        catch (...) { Inbound = std::unexpected(FailureFromException(std::current_exception())); }
        if (!Inbound) Root->RecordTerminalFailure(Inbound.error());
        const auto CarrierRetired = Carrier->IsRetired();
        if (!CarrierRetired && Inbound)
            Root->RecordTerminalFailure(
                Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        const bool Retired = Loops && Children && Writes && LifetimeRetired && !Root->ChildRetirementFailed &&
            Root->Streams.empty() && CarrierRetired;
        if (!Retired)
        {
            auto Failure = Root->TerminalFailure.Load();
            if (!Failure.Failed()) Failure = {Prism::Fault::Code::Blocked};
            co_return std::unexpected(Failure);
        }
        Root->ReleaseRetired();
        const auto Failure = Root->TerminalFailure.Load();
        if (Failure.Failed()) co_return std::unexpected(Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
    /**
     * @brief 接管租约并运行根会话帧任务。
     * @param Root 按值持有的非空根状态。
     * @param Request 按值移交的认证租约、代次和请求元数据。
     * @return 等待运行尝试；入场失败返回 Canceled，其他失败返回首因或 Blocked。
     * @note 根资源的物理退休由调用方另行排空。
     */
    inline auto RunActive(std::shared_ptr<State> Root, Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Root->Lifetime.Enter())
        {
            Root->Stop();
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        Prism::Lifecycle::DrainReservation Lifetime(Root->Lifetime);
        Root->Lease = std::move(Request.Lease);
        Root->Admission = Root->Lease.Streams();
        Root->Metadata = std::move(Request.Metadata);
        if (!Request.GenerationUseState ||
            Request.GenerationUseState != Root->GenerationUseState || !Root->GenerationLease)
        {
            Root->RecordTerminalFailure(
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            Root->Stop();
        }
        Root->Writer->BindIdentity(Root->Metadata.TaskIdentity);
        if (!Root->Stopping.load())
        {
            // 帧循环启动前完成接管尝试：Plane() 必须在 reader 首读前可见，
            // 否则接管激活后旧 ReadRelay 被封死而 reader 仍走旧路径立即 EOF。
            co_await Net::dispatch(Root->Executor, Net::use_awaitable);
            const auto Activated = co_await Root->Writer->EnsurePlane();
            if (!Activated)
            {
                Root->RecordTerminalFailure(Activated.error());
                Root->Stop();
            }
            if (!Root->Stopping.load())
            {
                Prism::Lifecycle::TaskRequest FrameTask{
                    .Context = Prism::Lifecycle::FromParent(Root->Metadata.TaskIdentity),
                    .StartOnSubmit = true};
                const auto Weak = std::weak_ptr<State>(Root);
                FrameTask.Cancel = [Weak] { if (const auto Owner = Weak.lock()) Owner->Stop(); };
                const auto Frame = Root->Loops->SpawnTracked(std::move(FrameTask), RunFrames(Root));
                if (!Frame)
                {
                    Root->RecordTerminalFailure(Frame.error());
                    Root->Stop();
                }
            }
        }
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Loops = co_await DrainTaskScope(Root->Loops, Root);
        Root->Stop();
        if (!Loops)
        {
            auto Failure = Root->TerminalFailure.Load();
            if (!Failure.Failed()) Failure = {Prism::Fault::Code::Blocked};
            co_return std::unexpected(Failure);
        }
        const auto Failure = Root->TerminalFailure.Load();
        if (Failure.Failed()) co_return std::unexpected(Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
    /** @brief 持有 AnyTLS 根会话及其活动回执。 */
    class Session final : public Prism::Contract::MuxSession
    {
        /** @brief 协调 AnyTLS 根会话活动的封止与排空。 */
        class SessionActivity final : public Prism::Contract::CarrAct
        {
        public:
            /**
             * @brief 接管活动回执所需的根状态。
             * @param Value 按值持有的根状态。
             */
            explicit SessionActivity(std::shared_ptr<State> Value) : State_(std::move(Value)) {}

            /** @brief 封止 AnyTLS 的 frame、child 与 writer 三个真实 task scope。 */
            auto Seal() noexcept
                -> void override
            {
                State_->Lifetime.Seal();
                State_->Loops->Seal();
                State_->Children->Seal();
                State_->Writes->Seal();
            }

            /**
             * @brief 获取会话执行器。
             * @return 根状态保存的执行器副本。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override
            { return State_->Executor; }

            /**
             * @brief 查询根会话资源是否已退休。
             * @return 已退休时返回 true，否则返回 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override
            { return State_->ResourcesRetired.load(std::memory_order_acquire); }

            /**
             * @brief 封止并尝试排空根会话活动。
             * @return 资源已退休时成功；尚未退休时返回本轮失败或 Blocked。
             */
            [[nodiscard]] auto Drain()
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
            {
                Seal();
                const auto Result = co_await DrainRootResources(State_);
                if (State_->ResourcesRetired.load(std::memory_order_acquire))
                    co_return std::expected<void, Prism::Fault::Failure>{};
                if (!Result) co_return std::unexpected(Result.error());
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }

        private:
            /** @brief 活动回执共享持有的根状态。 */
            std::shared_ptr<State> State_;
        };

    public:
        /**
         * @brief 从预预约请求创建根会话并附加租约。
         * @param[in,out] Request 持有载体和租约的创建请求。
         * @param Services 按值持有的流服务。
         * @return 创建成功时返回会话，请求无效时返回错误；分配异常可能传播。
         */
        [[nodiscard]] static auto Create(
            Prism::Contract::MuxRootReq &Request,
            Prism::Contract::StreamServices Services)
            -> std::expected<std::shared_ptr<Session>, Prism::Fault::Failure>
        {
            if (!Request.BeginSessionCreation())
            {
                return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            const auto Inbound = Request.Inbound();
            if (!Inbound || !Request.GenerationUseState())
            {
                return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            auto Connection = std::static_pointer_cast<Conn<>>(Inbound);
            auto State = std::make_shared<Prism::Anytls::Detail::State>(
                std::move(Connection), std::move(Services), Request.GenerationUseState());
            auto Owner = std::shared_ptr<Session>(new Session(std::move(State)));
            Request.AttachSession(Owner);
            Owner->State_->ParentStreamLease = Request.TakeParentStreamLease();
            Owner->State_->GenerationLease = Request.TakeGenerationUseLease();
            return Owner;
        }

        /** @brief 请求关闭会话；析构不等待活动排空。 */
        ~Session() override { Close(); }

        /**
         * @brief 运行根会话并尝试排空关联资源。
         * @param Request 按值移交的认证租约和请求元数据。
         * @return 等待运行和排空尝试；重复运行返回 InvalidArgument，否则返回首因或成功。
         * @note 失败与物理退休是独立事实，可用 IsRetired 查询。
         */
        auto Run(Prism::Contract::MuxRootRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            const auto Root = State_;
            if (Root->Started.exchange(true))
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            std::expected<void, Prism::Fault::Failure> RunResult;
            try { RunResult = co_await RunActive(Root, std::move(Request)); }
            catch (...) { RunResult = std::unexpected(FailureFromException(std::current_exception())); }
            if (!RunResult) Root->RecordTerminalFailure(RunResult.error());
            const auto Drained = co_await DrainRootResources(Root);
            if (!Drained) Root->RecordTerminalFailure(Drained.error());
            const auto Failure = Root->TerminalFailure.Load();
            if (Failure.Failed()) co_return std::unexpected(Failure);
            if (!Drained) co_return std::unexpected(Drained.error());
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 暴露 AnyTLS 已有 task tree 的唯一协议活动 owner。
         * @return 共享持有的活动回执。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        { return Activity_; }

        /**
         * @brief 查询根会话资源是否退休。
         * @return 资源已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        { return State_->ResourcesRetired.load(std::memory_order_acquire); }

        /** @brief 封止活动并请求会话停止，不等待资源退休。 */
        auto Cancel() noexcept
            -> void override { Activity_->Seal(); State_->Stop(); }

        /** @brief 封止活动并请求会话停止，不等待资源退休。 */
        auto Close() noexcept
            -> void override { Activity_->Seal(); State_->Stop(); }
    private:
        /**
         * @brief 接管根状态并创建活动回执。
         * @param Value 按值持有的根状态。
         */
        explicit Session(std::shared_ptr<State> Value)
            : State_(std::move(Value)), Activity_(std::make_shared<SessionActivity>(State_)) {}

        /** @brief 会话共享持有的根状态。 */
        std::shared_ptr<State> State_;
        /** @brief 与根状态关联的活动回执。 */
        std::shared_ptr<SessionActivity> Activity_;
    };
}
