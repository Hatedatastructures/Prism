/**
 * @file QuicConnectionLifecycle.hpp
 * @brief 单条 QUIC connection 的关闭门与资源所有权声明。
 */
#pragma once

#include <Prism/Contract/Ingress/QuicConnection.hpp>
#include <Prism/Contract/Services/Quic.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Fault/FailureState.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Foundation/Utility/TrafficSink.hpp>
#include <Prism/Lifecycle/DrainBarrier.hpp>
#include <Prism/Protocols/Common/QuicBindingState.hpp>
#include <Prism/Protocols/Quic/Native.hpp>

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
#include <string>

namespace Prism::Protocols
{

    /** @brief 创建一条 Native QUIC connection 所需的 owning 输入。 */
    struct QuicConnectionPreparation final
    {
        Prism::Contract::QuicListenerResources Listener;
        Prism::Contract::QuicAcceptRequest Request;
        std::shared_ptr<QuicBindingState> Lifetime;
        Prism::Foundation::GenerationPin Generation;
        std::shared_ptr<Prism::Foundation::TrafficSink> Traffic{};
    };

    /**
     * @brief QUIC connection 的唯一关闭 owner。
     * @details 控制、关闭和最终 drain 门固定 listener executor；native ngtcp2 与协议 child
     *          固定在连接的 ProtocolExecutor。关闭 observer 异常发布为首因，并通过
     *          RequestClose/Drain 返回；成功完成前不释放 owner 或 generation。最终 UDP
     *          socket 关闭权仍归 Boundary。
     */
    class QuicConnectionLifecycle : public Prism::Contract::QuicConnectionOwner,
                                    public std::enable_shared_from_this<QuicConnectionLifecycle>
    {
        enum class CloseRequestState : std::uint8_t
        {
            Open,
            Submitting,
            Queued,
            Finalizing,
            Completed,
            Failed,
        };

        enum class PeerChangeState : std::uint8_t
        {
            Open,
            Sealed,
        };

    public:
        explicit QuicConnectionLifecycle(QuicConnectionPreparation Input);
        ~QuicConnectionLifecycle() override;

        auto Start() -> void override;
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer) -> bool override;
        [[nodiscard]] auto State() const noexcept -> Prism::Contract::QuicConnectionState override;
        /** @brief 在首次 Start 前安装 Native 与 Boundary 共用的 typed peer-change handler。 */
        [[nodiscard]] auto SetPeerChangeHandler(Prism::Contract::QuicPeerChangeHandler Handler)
            -> std::expected<void, Prism::Fault::Failure> override;
        /** @brief 接受唯一关闭；另一个提交正在推进时以 WouldBlock 立即返回而不等待。 */
        [[nodiscard]] auto RequestClose() noexcept -> std::expected<void, Prism::Fault::Failure> override;
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    protected:
        /** @brief 协议内部共享同一 native server，不向 Boundary 暴露具体实现。 */
        [[nodiscard]] auto NativeServer() const -> std::shared_ptr<Prism::Quic::Server>;
        [[nodiscard]] auto Options() -> Prism::Quic::ServerOptions;
        auto Install(Prism::Quic::ServerOptions Value) -> void;
        /** @brief 返回 listener 控制 executor；关闭提交和最终 drain 门仍在此域。 */
        [[nodiscard]] auto Executor() const -> boost::asio::any_io_executor;
        /** @brief 判断协议错误是否属于显式 binding 关闭，而不是单连接断开。 */
        [[nodiscard]] auto BindingClosed() const noexcept -> bool;
        /** @brief 返回 native ngtcp2、ingress consumer 与协议 child 共用的 worker strand。 */
        [[nodiscard]] auto ProtocolExecutor() const -> boost::asio::any_io_executor;
        [[nodiscard]] auto SourceIp() const -> std::string;
        [[nodiscard]] auto Metadata() const noexcept -> const Prism::Contract::RequestMetadata&;
        /** @brief 派生协议把已发生的协议关闭失败交给本 connection 的唯一首因。 */
        auto RecordProtocolFailure(Prism::Fault::Failure Reason) noexcept -> void;
        /** @brief 投递唯一关闭 finalizer；默认在 control executor 接收，派生测试可冻结或注入失败。 */
        [[nodiscard]] virtual auto PostCloseFinalizer() -> std::expected<void, Prism::Fault::Failure>;
        virtual auto CloseProtocol() -> void = 0;
        [[nodiscard]] virtual auto DrainProtocol()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;

    private:
        static constexpr std::size_t MaxCloseWaiters{64U};

        /** @brief 限制等待关闭进度通知的并发 Drain 数。 */
        class CloseWaiter final
        {
        public:
            explicit CloseWaiter(std::atomic<std::size_t>& Count) noexcept : Count_(Count)
            {
                Accepted_ = Count_.fetch_add(1U) < MaxCloseWaiters;
                if (!Accepted_)
                    Count_.fetch_sub(1U);
            }

            ~CloseWaiter()
            {
                if (Accepted_)
                    Count_.fetch_sub(1U);
            }

            CloseWaiter(const CloseWaiter&) = delete;
            auto operator=(const CloseWaiter&) -> CloseWaiter& = delete;

            [[nodiscard]] explicit operator bool() const noexcept
            {
                return Accepted_;
            }

        private:
            std::atomic<std::size_t>& Count_;
            bool Accepted_{false};
        };

        using CloseNotification =
            boost::asio::experimental::concurrent_channel<void(boost::system::error_code, std::uint64_t)>;

        [[nodiscard]] static auto DrainOwned(std::shared_ptr<QuicConnectionLifecycle> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] auto DrainOnExecutor()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] auto WaitForCloseProgress()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        auto NotifyCloseWaiters() noexcept -> void;
        [[nodiscard]] auto CanDispatch() const noexcept -> bool;
        auto RequestCloseFromNativeNotification() noexcept -> void;
        [[nodiscard]] auto InvokePeerChange(const boost::asio::ip::udp::endpoint& Current,
            const boost::asio::ip::udp::endpoint& Candidate) -> std::expected<void, Prism::Fault::Failure>;
        auto RecordFailure(Prism::Fault::Failure Reason) noexcept -> void;
        auto PublishFatal(std::exception_ptr Error) noexcept -> void;
        auto StartFinalizer() -> void;
        [[nodiscard]] auto Finalize() -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        auto Complete(std::expected<void, Prism::Fault::Failure> Result) noexcept -> void;

        Prism::Contract::QuicListenerResources Listener_;
        /// 释放 listener 时仍由 Native owner 保留 TLS 原始材料。
        std::shared_ptr<boost::asio::ssl::context> NativeTls_;
        boost::asio::ip::udp::endpoint Peer_;
        std::function<void()> Observer_;
        Prism::Contract::RequestMetadata Metadata_;
        std::shared_ptr<Prism::Foundation::TrafficSink> Traffic_;
        std::weak_ptr<QuicBindingState> Lifetime_;
        Prism::Foundation::GenerationPin Generation_;
        Prism::Contract::QuicConnectionGenerationLease GenerationUse_;
        std::shared_ptr<Prism::Executor::ContextOwner> Context_;
        std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer_;
        Prism::Lifecycle::DrainBarrier Barrier_;
        /// 安装后不可变；Native Drain 会清空内部真实连接，facade 保留到 lifecycle 析构。
        std::shared_ptr<Prism::Quic::Server> Server_;
        std::atomic<std::shared_ptr<const Prism::Contract::QuicPeerChangeHandler>> PeerChangeHandler_{};
        std::atomic<PeerChangeState> PeerChangeState_{PeerChangeState::Open};
        std::atomic<CloseRequestState> CloseRequest_{CloseRequestState::Open};
        std::shared_ptr<CloseNotification> CloseNotification_;
        std::atomic<std::size_t> CloseWaiters_{0};
        std::atomic<std::uint64_t> CloseNotificationEpoch_{0};
        Prism::Fault::FailureState Failure_;
    };

} // namespace Prism::Protocols
