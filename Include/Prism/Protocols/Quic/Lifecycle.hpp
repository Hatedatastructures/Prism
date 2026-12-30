/**
 * @file Lifecycle.hpp
 * @brief 单条 QUIC connection 的关闭门与资源所有权声明。
 */
#pragma once

#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>
#include <Prism/Protocols/Common/QuicState.hpp>
#include <Prism/Protocols/Quic/Quic.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <stop_token>
#include <string>
#include <type_traits>

namespace Prism::Protocols
{

    /** @brief 创建一条 Native QUIC connection 所需的 owning 输入。 */
    struct QuicPrep final
    {
        /** @brief 监听器提供的执行器和共享资源。 */
        Prism::Contract::QuicListenerResources Listener;
        /** @brief 接入请求、关闭回调和 generation 预约。 */
        Prism::Contract::QuicAcceptRequest Request;
        /** @brief 所属 QUIC binding 的生命周期状态。 */
        std::shared_ptr<QuicState> Lifetime;
        /** @brief 保持连接所用 generation 的有效性。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 可选的会话流量记录服务。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic{};
    };

    /** @brief 准备 QUIC 接入所需的配置输入、网络服务与生命周期状态。 */
    struct QuicAcceptPrepContext final
    {
        /** @brief 已准备好的配置与代际输入。 */
        const QuicInput& Input;
        /** @brief 已准备好的 QUIC 网络与执行器服务。 */
        const Prism::Contract::QuicBindingServices& Network;
        /** @brief 所属绑定的生命周期状态。 */
        std::shared_ptr<QuicState> Lifetime;
    };

    /**
     * @brief 校验 QUIC 接入请求的生命周期、代际与执行器放置，并组装 QuicPrep。
     * @param Context 已准备好的配置、网络服务与生命周期状态。
     * @param Request 本次接入请求。
     * @return 校验与放置通过时返回组装好的 QuicPrep，否则返回 provider 错误。
     */
    [[nodiscard]] inline auto PrepareQuicAccept(QuicAcceptPrepContext Context,
        Prism::Contract::QuicAcceptRequest Request)
        -> std::expected<QuicPrep, Prism::Contract::ProviderFailure>
    {
        const auto& Input = Context.Input;
        const auto& Network = Context.Network;
        auto Lifetime = std::move(Context.Lifetime);
        using E = Prism::Contract::ProviderError;
        if (!Lifetime || Lifetime->Closed() || !Lifetime->CanAdmit())
        {
            return std::unexpected(
                Prism::Contract::ProviderFailure{E::DispatchUnavailable, Input.Instance, "Quic.Accept"});
        }
        if (!Request.GenerationUse || !Input.Generation ||
            Request.GenerationUse.Generation() != Input.Generation->Id() ||
            Request.GenerationUse.BindingId() != Input.Instance ||
            Request.Metadata.TaskIdentity.Generation != Input.Generation->Id())
        {
            return std::unexpected(
                Prism::Contract::ProviderFailure{E::GenerationMismatch, Input.Instance, "Quic.Generation"});
        }
        auto Listener = Network.Listener;
        auto* ListenerExecutor = &Listener.Executor;
        if (Listener.ProtocolExecutor)
        {
            ListenerExecutor = &Listener.ProtocolExecutor;
        }
        auto Placement = PlaceQuicExecutor(Network.AssociationExecutors,
            Request.Metadata.TaskIdentity.SessionId, *ListenerExecutor);
        if (!Placement)
        {
            return std::unexpected(
                Prism::Contract::ProviderFailure{E::DispatchUnavailable, Input.Instance, "Quic.Executor"});
        }
        Request.Metadata.TaskIdentity.WorkerId = Placement->WorkerId;
        Listener.ProtocolExecutor = Prism::Executor::MakeNewStrand(Placement->Executor);
        auto Generation =
            Prism::Quic::AttachServerConnectionId(Input.Generation, Request.ServerConnectionId);
        return QuicPrep{std::move(Listener), std::move(Request), std::move(Lifetime), std::move(Generation),
            Network.Traffic};
    }

    /**
     * @brief 为 QUIC provider binding 准备接入、构建会话并纳入生命周期跟踪。
     * @tparam SessionType 具体协议 QUIC 会话类型，须提供 Build() 与 (SharedPrepared, QuicPrep) 构造。
     * @tparam PreparedType 已校验绑定材料类型。
     * @param PreparedAtomic 原子保存的当前已准备材料指针。
     * @param Lifetime 所属绑定的生命周期状态。
     * @param Request 本次 QUIC 接入请求。
     * @return 成功返回连接租约，否则返回 provider 错误。
     */
    template <typename SessionType, typename PreparedType>
    [[nodiscard]] inline auto CreateQuicBindingSession(
        const std::atomic<std::shared_ptr<const PreparedType>>& PreparedAtomic,
        const std::shared_ptr<QuicState>& Lifetime, Prism::Contract::QuicAcceptRequest Request)
        -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure>
    {
        auto Value = PreparedAtomic.load();
        if (!Value)
        {
            return std::unexpected(Prism::Contract::ProviderFailure{
                Prism::Contract::ProviderError::DispatchUnavailable, {}, "Quic.Accept"});
        }
        auto Prep = PrepareQuicAccept(
            QuicAcceptPrepContext{Value->Input, Value->Services.Network, Lifetime}, std::move(Request));
        if (!Prep)
        {
            return std::unexpected(Prep.error());
        }
        auto Owner = std::make_shared<SessionType>(Value, std::move(*Prep));
        if constexpr (std::is_void_v<decltype(Owner->Build())>)
        {
            Owner->Build();
        }
        else
        {
            if (const auto Built = Owner->Build(); !Built)
            {
                return std::unexpected(Built.error());
            }
        }
        if (!Lifetime->Track(Owner))
        {
            return std::unexpected(Prism::Contract::ProviderFailure{
                Prism::Contract::ProviderError::Cancelled, Value->Input.Instance, "Quic.Accept"});
        }
        return Prism::Contract::QuicConnectionLease(std::move(Owner));
    }

    /**
     * @brief 读取 QUIC provider binding 当前生效的 ALPN/SNI 路由提示。
     * @tparam PreparedType 已校验绑定材料类型。
     * @param PreparedAtomic 原子保存的当前已准备材料指针。
     * @return 路由提示副本；绑定已释放材料时返回空提示。
     */
    template <typename PreparedType>
    [[nodiscard]] inline auto QuicRouteHintsOf(
        const std::atomic<std::shared_ptr<const PreparedType>>& PreparedAtomic)
        -> Prism::Contract::QuicRouteHints
    {
        const auto State = PreparedAtomic.load(std::memory_order_acquire);
        if (!State)
        {
            return {};
        }
        return Prism::Contract::QuicRouteHints{State->Input.Config.Alpn, State->Input.Config.ServerName,
            false};
    }

    /**
     * @brief 关闭并排空 QUIC provider binding，并在完全退休后释放准备材料。
     * @tparam PreparedType 已校验绑定材料类型。
     * @param PreparedAtomic 原子保存的当前已准备材料指针。
     * @param Lifetime 所属绑定的生命周期状态。
     * @return 等待排空结束；成功无值，失败返回首个错误。
     */
    template <typename PreparedType>
    [[nodiscard]] inline auto DrainQuicBinding(
        std::atomic<std::shared_ptr<const PreparedType>>& PreparedAtomic,
        const std::shared_ptr<QuicState>& Lifetime)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Lifetime->Close();
        const auto Drained = co_await Lifetime->Drain();
        if (Lifetime->IsRetired())
        {
            PreparedAtomic.store({}, std::memory_order_release);
        }
        if (!Drained)
        {
            co_return std::unexpected(Drained.error());
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /**
     * @brief 在停止令牌保护下复核准备材料并构造 QUIC provider binding。
     * @tparam BindingType 具体绑定类型。
     * @tparam PreparedType 已校验绑定材料类型。
     * @tparam PrepareFn 接收 (QuicInput, BindingServices) 返回 expected<PreparedType, ProviderFailure> 的校验函数。
     * @param Value 按值移交的已准备材料。
     * @param Stop 取消令牌。
     * @param PrepareFunction 重新校验输入与服务的函数。
     * @return 成功返回共享绑定，取消或校验失败返回 provider 错误。
     */
    template <typename BindingType, typename PreparedType, typename PrepareFn>
    [[nodiscard]] inline auto BindQuicProvider(PreparedType Value, std::stop_token Stop,
        PrepareFn PrepareFunction)
        -> std::expected<std::shared_ptr<BindingType>, Prism::Contract::ProviderFailure>
    {
        if (Stop.stop_requested())
        {
            return std::unexpected(Prism::Contract::ProviderFailure{
                Prism::Contract::ProviderError::Cancelled, Value.Input.Instance, "Bind"});
        }
        auto Verified = PrepareFunction(std::move(Value.Input), std::move(Value.Services));
        if (!Verified)
        {
            return std::unexpected(Verified.error());
        }
        auto Result = std::make_shared<BindingType>(std::move(*Verified));
        if (Stop.stop_requested())
        {
            Result->Close();
            return std::unexpected(
                Prism::Contract::ProviderFailure{Prism::Contract::ProviderError::Cancelled, {}, "Bind"});
        }
        return Result;
    }

    /**
     * @brief QUIC connection 的唯一关闭 owner。
     * @details 关闭在监听执行域，协议活动在协议执行域。
     */
    class QuicLife : public Prism::Contract::QuicConnectionOwner,
                     public std::enable_shared_from_this<QuicLife>
    {
        /** @brief 关闭请求的提交与完成状态。 */
        enum class CloseRequestState : std::uint8_t
        {
            /** @brief 尚未提交关闭。 */
            Open,
            /** @brief 正在提交关闭终结任务。 */
            Submitting,
            /** @brief 关闭终结任务已提交。 */
            Queued,
            /** @brief 关闭终结任务正在执行。 */
            Finalizing,
            /** @brief 关闭终结成功结果已发布。 */
            Completed,
            /** @brief 关闭终结过程已失败。 */
            Failed,
        };

        /** @brief 对端地址变更处理器的安装状态。 */
        enum class PeerChangeState : std::uint8_t
        {
            /** @brief 允许尝试安装处理器。 */
            Open,
            /** @brief 已封止后续安装。 */
            Sealed,
        };

    public:
        /**
         * @brief 接收连接准备材料。
         * @param Input 监听资源、接入请求及 generation 材料。
         */
        explicit QuicLife(QuicPrep Input);
        /** @brief 销毁生命周期对象及其成员。 */
        ~QuicLife() override;

        /** @brief 封止 peer-change 注册并启动已安装的 native server。 */
        auto Start()
            -> void override;

        /**
         * @brief 将 UDP 包提交给 native 接收队列。
         * @param Payload 包内容；受理时在返回前复制。
         * @param Peer 包的来源地址。
         * @return 成功入队返回 true；服务不可用或拒绝入队返回 false。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer)
            -> bool override;

        /**
         * @brief 批量将同连接 UDP 包提交给 native 接收队列。
         * @param Packets 同步借用的包视图切片。
         * @return 成功接纳的前缀包数。
         */
        [[nodiscard]] auto ReceivePacketBatch(
            std::span<const Prism::Contract::QuicIngressPacketView> Packets)
            -> std::size_t override;

        /**
         * @brief 查询 native 握手和关闭状态。
         * @return 状态快照；未安装 server 时视为未握手且已关闭。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override;

        /**
         * @brief 在 Start 前安装 peer-change 处理器。
         * @param Handler 按值接收的处理器。
         * @return 成功表示已安装；空处理器、调用 Start 后、重复安装或关闭时返回错误。
         */
        [[nodiscard]] auto SetPeerChangeHandler(Prism::Contract::QuicPeerChangeHandler Handler)
            -> std::expected<void, Prism::Fault::Failure> override;

        /**
         * @brief 请求关闭连接和协议活动。
         * @return 成功表示关闭已提交或已提交过；提交正在推进时返回 WouldBlock，其他失败返回原因。
         */
        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override;

        /**
         * @brief 请求关闭并等待连接和协议活动排空。
         * @return 等待结束后返回结果；调度、关闭或排空失败时返回错误。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    protected:
        /**
         * @brief 获取协议内部共享的原生服务端。
         * @return 已安装的服务端；未安装时为空。
         */
        [[nodiscard]] auto NativeServer() const
            -> std::shared_ptr<Prism::Quic::Server>;
        /**
         * @brief 构造连接使用的原生服务端选项和生命周期回调。
         * @return 持有当前连接资源和弱回调的选项。
         */
        [[nodiscard]] auto Options()
            -> Prism::Quic::ServerOptions;
        /**
         * @brief 按选项创建并保存原生服务端。
         * @param Value 移交的服务端选项。
         */
        auto Install(Prism::Quic::ServerOptions Value)
            -> void;
        /**
         * @brief 获取关闭控制使用的执行器。
         * @return 监听侧控制执行器。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor;
        /**
         * @brief 查询所属绑定是否已关闭或释放。
         * @return 绑定不存在或已关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto BindingClosed() const noexcept
            -> bool;
        /**
         * @brief 获取协议活动使用的执行器。
         * @return 协议执行器；未提供时返回监听执行器。
         */
        [[nodiscard]] auto ProtocolExecutor() const
            -> boost::asio::any_io_executor;
        /**
         * @brief 获取接入时对端地址的文本。
         * @return 对端 IP 地址文本。
         */
        [[nodiscard]] auto SourceIp() const
            -> std::string;
        /**
         * @brief 借用接入请求元数据。
         * @return 本对象持有的元数据引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Metadata() const noexcept
            -> const Prism::Contract::RequestMetadata&;

        /**
         * @brief 向派生协议的准入 owner 移交入站认证观察入口。
         * @return 当前观察入口；未配置或已移交时为空。
         */
        [[nodiscard]] auto TakeAuthenticationObserver() noexcept
            -> Prism::Contract::QuicAuthenticationObserver;
        /**
         * @brief 记录派生协议的关闭失败。
         * @param Reason 待记录的失败；WouldBlock 表示提交仍在推进，不记录。
         */
        auto RecordProtocolFailure(Prism::Fault::Failure Reason) noexcept
            -> void;
        /**
         * @brief 提交唯一关闭终结任务。
         * @return 成功表示已提交；无法提交时返回错误。
         */
        [[nodiscard]] virtual auto PostCloseFinalizer()
            -> std::expected<void, Prism::Fault::Failure>;
        /** @brief 请求派生协议关闭其活动。 */
        virtual auto CloseProtocol()
            -> void = 0;
        /**
         * @brief 等待派生协议活动的排空尝试。
         * @return 等待结束后返回排空结果。
         */
        [[nodiscard]] virtual auto DrainProtocol()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;

    private:
        /** @brief 可同时等待关闭进度的调用者数上限。 */
        static constexpr std::size_t MaxCloseWaiters{64U};

        /** @brief 限制等待关闭进度通知的并发 Drain 数。 */
        class CloseWaiter final
        {
        public:
            /**
             * @brief 尝试占用一个关闭进度等待名额。
             * @param Count 借用的等待者计数，须在预约存活期间有效。
             */
            explicit CloseWaiter(std::atomic<std::size_t>& Count) noexcept : Count_(Count)
            {
                Accepted_ = Count_.fetch_add(1U) < MaxCloseWaiters;
                if (!Accepted_)
                    Count_.fetch_sub(1U);
            }

            /** @brief 归还成功取得的等待名额。 */
            ~CloseWaiter()
            {
                if (Accepted_)
                    Count_.fetch_sub(1U);
            }

            /**
             * @brief 禁止复制关闭等待名额。
             * @param 1 被禁止复制的预约。
             */
            CloseWaiter(const CloseWaiter&) = delete;
            /**
             * @brief 禁止复制赋值关闭等待名额。
             * @param 1 被禁止复制的预约。
             * @return 操作已删除，无法调用。
             */
            auto operator=(const CloseWaiter&) -> CloseWaiter& = delete;

            /**
             * @brief 查询是否取得等待名额。
             * @return 已取得时返回 true，否则返回 false。
             */
            [[nodiscard]] explicit operator bool() const noexcept
            {
                return Accepted_;
            }

        private:
            /** @brief 借用的等待者计数。 */
            std::atomic<std::size_t>& Count_;
            /** @brief 是否取得等待名额。 */
            bool Accepted_{false};
        };

        /** @brief 携带关闭进度代次的并发通知通道。 */
        using CloseNotification =
            boost::asio::experimental::concurrent_channel<void(boost::system::error_code, std::uint64_t)>;

        /**
         * @brief 保持生命周期对象并在控制执行器上排空。
         * @param Owner 共享持有的生命周期对象。
         * @return 等待排空尝试结束，返回结果。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<QuicLife> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /**
         * @brief 在控制执行器上请求关闭并等待屏障。
         * @return 等待排空尝试结束，返回结果。
         */
        [[nodiscard]] auto DrainOnExecutor()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /**
         * @brief 等待一次关闭进度通知。
         * @return 等待通知结束；等待名额不足或通道失败时返回错误。
         */
        [[nodiscard]] auto WaitForCloseProgress()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /** @brief 尝试通知等待关闭进度的调用者。 */
        auto NotifyCloseWaiters() noexcept
            -> void;
        /**
         * @brief 检查控制执行域是否可投递工作。
         * @return 所需执行域可投递时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanDispatch() const noexcept
            -> bool;
        /** @brief 响应原生关闭通知，并保留无法提交的关闭请求。 */
        auto RequestCloseFromNativeNotification() noexcept
            -> void;
        /**
         * @brief 调用已安装的对端地址变更处理器。
         * @param Current 当前对端地址。
         * @param Candidate 候选对端地址。
         * @return 处理器结果；关闭、未安装或异常时返回错误。
         */
        [[nodiscard]] auto InvokePeerChange(const boost::asio::ip::udp::endpoint& Current,
            const boost::asio::ip::udp::endpoint& Candidate)
            -> std::expected<void, Prism::Fault::Failure>;
        /**
         * @brief 记录关闭首因并阻止屏障误报成功。
         * @param Reason 待记录的失败。
         */
        auto RecordFailure(Prism::Fault::Failure Reason) noexcept
            -> void;
        /**
         * @brief 发布致命异常并记录关闭失败。
         * @param Error 捕获的异常。
         */
        auto PublishFatal(std::exception_ptr Error) noexcept
            -> void;
        /** @brief 开始协议和原生连接的关闭终结过程。 */
        auto StartFinalizer()
            -> void;
        /**
         * @brief 尝试排空原生连接、协议活动和流量归属。
         * @return 等待终结尝试结束；成功无值，失败返回首个原因。
         */
        [[nodiscard]] auto Finalize()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /**
         * @brief 发布终结结果并在成功时释放代次预约。
         * @param Result 终结尝试结果。
         */
        auto Complete(std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void;

        /** @brief 接入连接使用的监听器资源。 */
        Prism::Contract::QuicListenerResources Listener_;
        /** @brief 在 listener 释放后继续由原生连接 owner 保留的 TLS 材料。 */
        std::shared_ptr<boost::asio::ssl::context> NativeTls_;
        /** @brief 接入时记录的对端地址。 */
        boost::asio::ip::udp::endpoint Peer_;
        /** @brief 终结成功路径调用的连接关闭通知回调。 */
        std::function<void()> Observer_;
        /** @brief 等待移交给协议准入 owner 的认证观察入口。 */
        Prism::Contract::QuicAuthenticationObserver AuthenticationObserver_;
        /** @brief 接入请求的任务与跟踪上下文。 */
        Prism::Contract::RequestMetadata Metadata_;
        /** @brief 可选的会话流量记录服务。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic_;
        /** @brief 不延长所属 QUIC 绑定寿命的弱引用。 */
        std::weak_ptr<QuicState> Lifetime_;
        /** @brief 连接使用的配置代次。 */
        Prism::Foundation::GenerationPin Generation_;
        /** @brief 成功终结前持有的连接代次预约。 */
        Prism::Contract::QuicConnectionGenerationLease GenerationUse_;
        /** @brief 监听执行器所属的上下文 owner。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 向控制执行域提交关闭任务的 reaper。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 跟踪连接关闭终结的排空屏障。 */
        Prism::Lifecycle::DrainFence Barrier_;
        /** @brief 安装后保持的 server 门面；原生排空只清空其内部连接。 */
        std::shared_ptr<Prism::Quic::Server> Server_;
        /** @brief 原子发布的对端地址变更处理器。 */
        std::atomic<std::shared_ptr<const Prism::Contract::QuicPeerChangeHandler>> PeerChangeHandler_{};
        /** @brief 地址变更处理器的安装状态。 */
        std::atomic<PeerChangeState> PeerChangeState_{PeerChangeState::Open};
        /** @brief 关闭终结任务的提交和完成状态。 */
        std::atomic<CloseRequestState> CloseRequest_{CloseRequestState::Open};
        /** @brief 向关闭等待者发送进度代次的通道。 */
        std::shared_ptr<CloseNotification> CloseNotification_;
        /** @brief 当前占用的关闭进度等待名额数。 */
        std::atomic<std::size_t> CloseWaiters_{0};
        /** @brief 已发布的关闭进度通知代次。 */
        std::atomic<std::uint64_t> CloseNotificationEpoch_{0};
        /** @brief 最近一次可重试终结失败码；供 Drain 在退回 Open 时返回给调用方重试。 */
        std::atomic<Prism::Fault::Code> LastRetryableFailure_{Prism::Fault::Code::Success};
        /** @brief 关闭链路记录的首个失败。 */
        Prism::Fault::FailState Failure_;
    };

} // namespace Prism::Protocols
