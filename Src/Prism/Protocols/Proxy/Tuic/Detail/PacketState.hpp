/** @file PacketState.hpp @brief TUIC UDP 会话共享状态与内部辅助定义。 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Host.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>
#include <Prism/Protocols/Proxy/Tuic/Detail/PacketSession.hpp>
#include <Prism/Protocols/Proxy/Tuic/Packet/Fragment.hpp>
#include <Prism/Protocols/Proxy/Tuic/Packet/Packet.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/unordered/unordered_flat_map.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Tuic
{
    namespace Detail
    {
        [[nodiscard]] inline auto IsCancellation(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::operation_aborted ||
                Error ==
                Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
        }

        /** @brief 对端关闭 QUIC 接收侧属于正常会话终结，而不是数据面失败。 */
        [[nodiscard]] inline auto IsNormalReceiveTerminal(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            if (Failure.Code == Prism::Fault::Code::Eof || Failure.Code == Prism::Fault::Code::Canceled)
            {
                return true;
            }
            return Prism::Protocols::DatagramFailure::IsPeerClose(Failure);
        }

        /**
         * @brief 将 TUIC 地址转换为网络转发目标。
         * @param Input 待转换的地址类型、主机和端口。
         * @return 成功返回网络目标；类型无效或主机解析失败时返回错误。
         */
        [[nodiscard]] inline auto NetworkTarget(const Address& Input)
            -> std::expected<Prism::Network::Target, Prism::Fault::Failure>
        {
            auto Encoding = Prism::Network::HostEncoding::Domain;
            switch (Input.Type)
            {
            case AddressType::Ipv4:
                Encoding = Prism::Network::HostEncoding::Ipv4Text;
                break;
            case AddressType::Ipv6:
                Encoding = Prism::Network::HostEncoding::Ipv6Text;
                break;
            case AddressType::Domain:
                break;
            default:
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            auto Host = Prism::Network::DecodeHost(Encoding, Input.Host);
            if (!Host)
                return std::unexpected(Host.error());
            return Prism::Network::Target{std::move(*Host), Input.Port, Prism::Network::RouteKind::Forward};
        }

    } // namespace Detail

    /** @brief 保存包会话、关联任务及排空状态。 */
    struct DatagramSession::State final : std::enable_shared_from_this<State>
    {
        static constexpr std::size_t AssociationLimit = 64;
        static constexpr std::size_t InputLimit = 16;
        static constexpr std::size_t ReplyLimit = 64;
        static constexpr auto IdleTimeout = std::chrono::seconds(60);
        static constexpr auto ResolveTimeout = std::chrono::seconds(2);
        static constexpr auto TerminalGrace = std::chrono::seconds(2);
        static constexpr auto CacheLifetime = std::chrono::seconds(5);
        static constexpr auto ReportFlushInterval = std::chrono::milliseconds(1);
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        using InputChannel =
            Net::experimental::concurrent_channel<void(boost::system::error_code, ReceivedDatagram)>;

        static auto NotifyCancellationRetry(std::weak_ptr<State> Owner) noexcept
            -> void;

        /** @brief 在回复对象存续期间计入关联的待处理回复数。 */
        struct ReplyReservation final
        {
            explicit ReplyReservation(std::shared_ptr<std::atomic<std::size_t>> Value)
                : Pending(std::move(Value))
            {
                Pending->fetch_add(1, std::memory_order_acq_rel);
            }

            ~ReplyReservation()
            {
                Pending->fetch_sub(1, std::memory_order_acq_rel);
            }

            std::shared_ptr<std::atomic<std::size_t>> Pending;
        };

        /** @brief 保存回复来源、载荷及其待处理计数预约。 */
        struct Reply final
        {
            Address Source;
            DatagramPayload Payload;
            std::shared_ptr<ReplyReservation> Reservation;
        };

        using ReplyChannel = Net::experimental::concurrent_channel<void(boost::system::error_code, Reply)>;

        /** @brief 保存一个关联的套接字、队列及任务状态。 */
        struct Association final : std::enable_shared_from_this<Association>
        {
            /** @brief 表示关联任务的启动阶段。 */
            enum class StartPhase : std::uint8_t
            {
                /** @brief 任务尚未取得启动权。 */
                Pending,
                /** @brief 协程已取得启动权。 */
                Running,
                /** @brief 启动前已撤销。 */
                Aborted
            };

            Association(Net::any_io_executor AssociationExecutor, std::uint16_t AssociationId)
                : Id(AssociationId), Executor(std::move(AssociationExecutor)), Inputs(Executor, InputLimit),
                  Replies(Executor, ReplyLimit), V4Ready(Executor, 1), V6Ready(Executor, 1), Timer(Executor),
                  LastActivity(std::chrono::steady_clock::now())
            {
            }

            template <class Channel>
            static auto CloseSignal(Channel& Value,
                std::expected<void, Prism::Fault::Failure>& Result) noexcept
                -> void
            {
                try
                {
                    Value.close();
                }
                catch (...)
                {
                    if (Result)
                        Result = std::unexpected(
                            Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
                }
            }

            auto CancelOnExecutor(std::weak_ptr<State> StateValue) noexcept
                -> void
            {
                if (Retired.load(std::memory_order_acquire))
                    return;
                bool Retry = false;
                try
                {
                    (void)Timer.cancel();
                }
                catch (...)
                {
                    AsyncCloseFailure.Record(
                        Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
                    Retry = true;
                }
                try
                {
                    Cancellation.emit(Net::cancellation_type::all);
                }
                catch (...)
                {
                    AsyncCloseFailure.Record(
                        Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
                    Retry = true;
                }
                if (Socket && !Retired.load(std::memory_order_acquire))
                {
                    const auto Closed = Socket->Close();
                    if (!Closed)
                    {
                        Retry = true;
                        if (!Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Closed.error()))
                            AsyncCloseFailure.Record(Closed.error());
                    }
                }
                CancellationFailed.store(Retry, std::memory_order_release);
                if (Retry)
                    NotifyCancellationRetry(std::move(StateValue));
            }

            auto DiscardInputs() noexcept
                -> void
            {
                std::size_t Count = 0;
                try
                {
                    while (Inputs.try_receive(
                        [&Count](boost::system::error_code, ReceivedDatagram) { ++Count; }))
                    {
                    }
                }
                catch (...)
                {
                    AsyncCloseFailure.Record(
                        Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
                }
                DiscardedInputs.fetch_add(Count, std::memory_order_relaxed);
            }

            [[nodiscard]] auto DrainOnExecutor()
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
            {
                if (Retired.load(std::memory_order_acquire))
                    co_return std::expected<void, Prism::Fault::Failure>{};
                DiscardInputs();
                if (!Socket)
                {
                    Retired.store(true, std::memory_order_release);
                    co_return std::expected<void, Prism::Fault::Failure>{};
                }
                const auto Closed = Socket->Close();
                if (!Closed)
                {
                    if (!Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Closed.error()))
                        AsyncCloseFailure.Record(Closed.error());
                    co_return std::unexpected(Closed.error());
                }
                const auto Drained = co_await Socket->Drain();
                if (!Drained)
                    co_return std::unexpected(Drained.error());
                Socket.reset();
                Retired.store(true, std::memory_order_release);
                co_return std::expected<void, Prism::Fault::Failure>{};
            }

            [[nodiscard]] auto Stop(std::weak_ptr<State> StateValue) noexcept
                -> std::expected<void, Prism::Fault::Failure>
            {
                Closing = true;
                auto Result = std::expected<void, Prism::Fault::Failure>{};
                if (!Retired.load(std::memory_order_acquire) &&
                    CancellationFailed.load(std::memory_order_acquire))
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                CloseSignal(Inputs, Result);
                CloseSignal(Replies, Result);
                try
                {
                    std::size_t Dropped = 0U;
                    while (Replies.try_receive([&Dropped](boost::system::error_code, Reply) { ++Dropped; }))
                    {
                    }
                    DiscardedReplies.fetch_add(Dropped, std::memory_order_relaxed);
                }
                catch (...)
                {
                    if (Result)
                        Result = std::unexpected(
                            Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
                }
                CloseSignal(V4Ready, Result);
                CloseSignal(V6Ready, Result);
                try
                {
                    Net::post(Executor,
                        [Self = weak_from_this(), StateValue = std::move(StateValue)]
                        {
                            if (const auto Owner = Self.lock())
                                Owner->CancelOnExecutor(StateValue);
                        });
                }
                catch (...)
                {
                    const auto Failure =
                        Prism::Protocols::DatagramFailure::FromException(std::current_exception());
                    AsyncCloseFailure.Record(Failure);
                    if (Result || Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Result.error()))
                        Result = std::unexpected(Failure);
                }
                return Result;
            }

            /** @brief 目标与未过期缓存一致时可直接使用已解析的端点。 */
            [[nodiscard]] auto HasCachedTarget(const Address& Target) const noexcept
                -> bool
            {
                return CachedTarget && CacheExpiry > std::chrono::steady_clock::now() &&
                    CachedTarget->Type == Target.Type && CachedTarget->Host == Target.Host &&
                    CachedTarget->Port == Target.Port;
            }

            std::uint16_t Id;
            Net::any_io_executor Executor;
            std::unique_ptr<Prism::Contract::DatagramAssoc> Socket;
            InputChannel Inputs;
            ReplyChannel Replies;
            Signal V4Ready;
            Signal V6Ready;
            Net::steady_timer Timer;
            Net::cancellation_signal Cancellation;
            Prism::Fault::FailState AsyncCloseFailure;
            Prism::Fault::FailState OpenFailure;
            std::atomic<StartPhase> Phase{StartPhase::Pending};
            std::chrono::steady_clock::time_point LastActivity;
            std::atomic<std::int64_t> InputDeadlineTicks{0};
            std::optional<Address> CachedTarget;
            Net::ip::udp::endpoint CachedEndpoint;
            std::chrono::steady_clock::time_point CacheExpiry{};
            bool V4Started{false};
            bool V6Started{false};
            std::atomic<bool> Closing{false};
            std::atomic<bool> CancellationFailed{false};
            bool Running{false};
            std::atomic<bool> Retired{false};
            bool StartUnknown{false};
            bool OpenThrew{false};
            std::shared_ptr<std::atomic<std::size_t>> PendingReplies =
                std::make_shared<std::atomic<std::size_t>>(0U);
            std::atomic<std::size_t> DiscardedReplies{0U};
            std::atomic<std::size_t> DiscardedInputs{0U};
            std::uint16_t NextPacketId{0};
        };

        /** @brief 保存待投递回复和所属关联。 */
        struct PendingReply final
        {
            std::shared_ptr<Association> Owner;
            Reply Packet;
        };

        /** @brief 保存回复投递的错误及关联是否已失效。 */
        struct ReplyDelivery final
        {
            Prism::Fault::Failure Failure{};
            bool Stale{false};
        };

        explicit State(Options Value)
            : Config(std::move(Value)), Datagram(std::make_shared<Dgram<>>(Config.Transport)),
              DrainCompletion(std::make_shared<Prism::Lifecycle::DrainFence>(
                  Prism::Executor::ExecutorReaper::Create(Config.Executor))),
              Changed(Config.Executor, 1), RootStopped(Config.Executor, 1), ReplyPermit(Config.Executor, 1),
              ReportTimer(Config.Executor), NextAssociationExecutor(Config.AssociationExecutorOffset)
        {
            Report.AccountId = Config.AccountId;
            Report.Metadata = Config.Metadata;
            (void)ReplyPermit.try_send(boost::system::error_code{});
        }

        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        auto FatalFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        auto QueueAssociationFailure(Prism::Fault::Failure Failure, bool FatalValue) noexcept
            -> void;

        [[nodiscard]] auto Notify(Signal& Value) noexcept
            -> bool;

        auto ReportBytes(std::uint64_t Uploaded, std::uint64_t Downloaded, bool Force = false) noexcept
            -> void;

        auto FlushReportBytes() noexcept
            -> void;

        auto RequestReportFlush() noexcept
            -> void;

        auto ArmReportFlush() noexcept
            -> void;

        auto FlushAsyncReportBytes() noexcept
            -> void;

        [[nodiscard]] auto CompleteReport() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        [[nodiscard]] auto Stop() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        auto CloseOnExecutor() noexcept
            -> void;

        auto DissociateOnExecutor(std::uint16_t Id) noexcept
            -> void;

        [[nodiscard]] auto StopAssociation(const std::shared_ptr<Association>& Value) noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        [[nodiscard]] auto HasCancellationRetry() const noexcept
            -> bool;

        [[nodiscard]] auto ObserveCancellationWakeFailure() noexcept
            -> Prism::Fault::Failure;

        auto FinishInput() noexcept
            -> void;

        auto Submit(ReceivedDatagram Packet)
            -> void;

        [[nodiscard]] auto SelectAssociationExecutor() noexcept
            -> std::optional<Net::any_io_executor>;

        auto FinishAssociation(const std::shared_ptr<Association>& Value, std::exception_ptr Error) noexcept
            -> void;

        auto EnqueueReply(const std::shared_ptr<Association>& Owner, Reply Value)
            -> void;

        [[nodiscard]] auto IsCurrent(const std::shared_ptr<Association>& Value) const
            -> bool;

        [[nodiscard]] static auto ReceivePackets(std::shared_ptr<State> Self)
            -> Net::awaitable<void>;

        [[nodiscard]] static auto RunAssociation(std::shared_ptr<State> Self,
            std::shared_ptr<Association> Value)
            -> Net::awaitable<void>;

        [[nodiscard]] static auto SendPackets(std::shared_ptr<State> Self, std::shared_ptr<Association> Value)
            -> Net::awaitable<void>;

        [[nodiscard]] static auto ReceiveReplies(std::shared_ptr<State> Self,
            std::shared_ptr<Association> Value, Prism::Contract::DatagramAddressFamily Family)
            -> Net::awaitable<void>;

        [[nodiscard]] static auto WriteReplies(std::shared_ptr<State> Self,
            std::shared_ptr<Association> Value)
            -> Net::awaitable<void>;

        [[nodiscard]] static auto DeliverReply(std::shared_ptr<State> Self, PendingReply Value)
            -> Net::awaitable<ReplyDelivery>;

        [[nodiscard]] static auto WatchIdle(std::shared_ptr<State> Self, std::shared_ptr<Association> Value)
            -> Net::awaitable<void>;

        [[nodiscard]] static auto Resolve(std::shared_ptr<State> Self, std::shared_ptr<Association> Value,
            Address Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>;

        [[nodiscard]] static auto WaitAssociations(std::shared_ptr<State> Self)
            -> Net::awaitable<void>;

        [[nodiscard]] static auto DrainRemaining(std::shared_ptr<State> Self)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        Options Config;
        std::shared_ptr<Dgram<>> Datagram;
        std::shared_ptr<Prism::Lifecycle::DrainFence> DrainCompletion;
        boost::unordered_flat_map<std::uint16_t, std::shared_ptr<Association>> Associations;
        Signal Changed;
        Signal RootStopped;
        std::atomic<std::uint64_t> CancellationFailures{0};
        Signal ReplyPermit;
        Prism::Fault::FailState CancellationWakeFailure;
        Net::steady_timer ReportTimer;
        DatagramSessionReport Report{};
        std::uint64_t PendingUploadedBytes{0};
        std::uint64_t PendingDownloadedBytes{0};
        std::uint32_t PendingReportCount{0};
        std::atomic<std::uint64_t> AsyncUploadedBytes{0};
        std::atomic<std::uint64_t> AsyncDownloadedBytes{0};
        std::atomic<std::uint64_t> AsyncDroppedDatagrams{0};
        std::atomic<bool> ReportFlushArmed{false};
        Prism::Fault::Failure Fatal{};
        std::optional<Prism::Fault::Failure> CloseFailure{};
        std::optional<Prism::Fault::Failure> ReportDeliveryFailure{};
        std::size_t Running{0};
        std::size_t UnknownStarts{0};
        std::size_t NextAssociationExecutor{0};
        std::atomic<bool> Closing{false};
        bool Stopping{false};
        std::atomic<bool> InputFinished{false};
        bool ControlsAccepted{false};
        bool RootRunning{false};
        std::atomic<bool> Draining{false};
        std::atomic<bool> Retired{false};
        std::atomic<bool> Reported{false};
        std::atomic<bool> ReportCallback{false};
        std::atomic<bool> ReportSealed{false};
    };
} // namespace Prism::Tuic
