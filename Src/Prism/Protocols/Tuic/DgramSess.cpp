/** @file DgramSess.cpp @brief TUIC 持久 UDP association 与受控任务。 */
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <Prism/Lifecycle/DrainFence.hpp>
#include <Prism/Net/Host.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>
#include <Prism/Protocols/Tuic/Datagram/Packets.hpp>
#include <Prism/Protocols/Tuic/Detail/DgramSess.hpp>
#include <Prism/Protocols/Tuic/Dgram.hpp>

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
    namespace
    {
        [[nodiscard]] auto ExceptionFailure(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure
        {
            return Prism::Contract::InboundAdm::ExceptionFailure(std::move(Error));
        }

        [[nodiscard]] auto IsCancellation(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::operation_aborted ||
                Error ==
                Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
        }

        /** @brief 对端关闭 QUIC 接收侧属于正常会话终结，而不是数据面失败。 */
        [[nodiscard]] auto IsNormalReceiveTerminal(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            if (Failure.Code == Prism::Fault::Code::Eof || Failure.Code == Prism::Fault::Code::Canceled)
            {
                return true;
            }
            return Failure.Code == Prism::Fault::Code::IoError &&
                Failure.Native == static_cast<std::error_code>(make_error_code(Error::BrokenPipe));
        }

        [[nodiscard]] auto IsRetryableLifecycleFailure(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            return Failure.Failed() &&
                (Failure.Code == Prism::Fault::Code::Canceled ||
                    Failure.Code == Prism::Fault::Code::WouldBlock ||
                    Failure.Code == Prism::Fault::Code::Blocked);
        }

        auto PreserveLifecycleFailure(std::expected<void, Prism::Fault::Failure>& Primary,
            const Prism::Fault::Failure Secondary) noexcept
            -> void
        {
            if (Secondary.Succeeded())
                return;
            if (Primary || IsRetryableLifecycleFailure(Primary.error()))
            {
                Primary = std::unexpected(Secondary);
            }
        }

        /**
         * @brief 将 TUIC 地址转换为网络转发目标。
         * @param Input 待转换的地址类型、主机和端口。
         * @return 成功返回网络目标；类型无效或主机解码失败时返回错误。
         */
        [[nodiscard]] auto NetworkTarget(const Address& Input)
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

    } // namespace

    /** @brief 保存数据报会话、关联任务及排空状态。 */
    struct DgramSess::State final : std::enable_shared_from_this<State>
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
                        Result = std::unexpected(ExceptionFailure(std::current_exception()));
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
                    AsyncCloseFailure.Record(ExceptionFailure(std::current_exception()));
                    Retry = true;
                }
                try
                {
                    Cancellation.emit(Net::cancellation_type::all);
                }
                catch (...)
                {
                    AsyncCloseFailure.Record(ExceptionFailure(std::current_exception()));
                    Retry = true;
                }
                if (Socket && !Retired.load(std::memory_order_acquire))
                {
                    const auto Closed = Socket->Close();
                    if (!Closed)
                    {
                        Retry = true;
                        if (!IsRetryableLifecycleFailure(Closed.error()))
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
                    AsyncCloseFailure.Record(ExceptionFailure(std::current_exception()));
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
                    if (!IsRetryableLifecycleFailure(Closed.error()))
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
                        Result = std::unexpected(ExceptionFailure(std::current_exception()));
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
                    const auto Failure = ExceptionFailure(std::current_exception());
                    AsyncCloseFailure.Record(Failure);
                    if (Result || IsRetryableLifecycleFailure(Result.error()))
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
            std::unique_ptr<Prism::Contract::DgramAssoc> Socket;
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
                  Prism::Executor::ExecReaper::Create(Config.Executor))),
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
        std::unordered_map<std::uint16_t, std::shared_ptr<Association>> Associations;
        Signal Changed;
        Signal RootStopped;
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

    auto DgramSess::State::NotifyCancellationRetry(std::weak_ptr<State> Owner) noexcept
        -> void
    {
        const auto Root = Owner.lock();
        if (!Root)
            return;
        try
        {
            (void)Root->RootStopped.try_send(boost::system::error_code{});
        }
        catch (...)
        {
            Root->CancellationWakeFailure.Record(ExceptionFailure(std::current_exception()));
            try
            {
                Root->RootStopped.close();
            }
            catch (...)
            {
            }
        }
    }

    auto DgramSess::State::HasCancellationRetry() const noexcept
        -> bool
    {
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            if (!Value->Retired.load(std::memory_order_acquire) &&
                Value->CancellationFailed.load(std::memory_order_acquire))
                return true;
        }
        return false;
    }

    auto DgramSess::State::ObserveCancellationWakeFailure() noexcept
        -> Prism::Fault::Failure
    {
        const auto Failure = CancellationWakeFailure.Load();
        if (Failure.Failed())
        {
            if (!CloseFailure)
                CloseFailure = Failure;
            RecordFailure(Failure);
        }
        return Failure;
    }

    auto DgramSess::State::RecordFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (!IsRetryableLifecycleFailure(Failure) && Report.Failure.Succeeded() && Failure.Failed())
            Report.Failure = Failure;
    }

    auto DgramSess::State::FatalFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Succeeded())
            Failure = {Prism::Fault::Code::Blocked};
        RecordFailure(Failure);
        if (Fatal.Succeeded() || IsRetryableLifecycleFailure(Fatal))
            Fatal = Failure;
        (void)Stop();
    }

    auto DgramSess::State::QueueAssociationFailure(Prism::Fault::Failure Failure,
        const bool FatalValue) noexcept
        -> void
    {
        try
        {
            Net::post(Config.Executor,
                [Self = shared_from_this(), Failure, FatalValue]() mutable
                {
                    if (FatalValue)
                        Self->FatalFailure(Failure);
                    else
                        Self->RecordFailure(Failure);
                });
        }
        catch (...)
        {
            AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
        }
    }

    auto DgramSess::State::Notify(Signal& Value) noexcept
        -> bool
    {
        try
        {
            (void)Value.try_send(boost::system::error_code{});
            return true;
        }
        catch (...)
        {
            const auto Failure = ExceptionFailure(std::current_exception());
            RecordFailure(Failure);
            if (Fatal.Succeeded())
                Fatal = Failure;
            try
            {
                Value.close();
            }
            catch (...)
            {
            }
            return false;
        }
    }

    auto DgramSess::State::ReportBytes(std::uint64_t Uploaded, std::uint64_t Downloaded,
        const bool Force) noexcept
        -> void
    {
        Report.UploadedBytes += Uploaded;
        Report.DownloadedBytes += Downloaded;
        PendingUploadedBytes += Uploaded;
        PendingDownloadedBytes += Downloaded;
        ++PendingReportCount;
        const auto PendingBytes = PendingUploadedBytes + PendingDownloadedBytes;
        if (!Force && PendingReportCount < 64U && PendingBytes < 64U * 1024U)
            return;
        FlushReportBytes();
    }

    auto DgramSess::State::FlushReportBytes() noexcept
        -> void
    {
        const auto Uploaded = std::exchange(PendingUploadedBytes, 0U);
        const auto Downloaded = std::exchange(PendingDownloadedBytes, 0U);
        PendingReportCount = 0U;
        if ((!Uploaded && !Downloaded) || !Config.Report)
            return;
        auto Event = DatagramSessionReport{.AccountId = Config.AccountId,
            .UploadedBytes = Uploaded,
            .DownloadedBytes = Downloaded,
            .Metadata = Config.Metadata,
            .Kind = Prism::Foundation::TrafficEventKind::Bytes};
        try
        {
            Config.Report(std::move(Event));
        }
        catch (...)
        {
            if (!ReportDeliveryFailure)
                ReportDeliveryFailure = ExceptionFailure(std::current_exception());
        }
    }

    auto DgramSess::State::RequestReportFlush() noexcept
        -> void
    {
        if (ReportSealed.load(std::memory_order_acquire))
            return;
        bool Expected = false;
        if (!ReportFlushArmed.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
            return;
        try
        {
            Net::post(Config.Executor, [Self = shared_from_this()] { Self->ArmReportFlush(); });
        }
        catch (...)
        {
            ReportFlushArmed.store(false, std::memory_order_release);
        }
    }

    auto DgramSess::State::ArmReportFlush() noexcept
        -> void
    {
        if (ReportSealed.load(std::memory_order_acquire))
        {
            ReportFlushArmed.store(false, std::memory_order_release);
            return;
        }
        ReportTimer.expires_after(ReportFlushInterval);
        ReportTimer.async_wait(
            [Self = shared_from_this()](const boost::system::error_code& Error)
            {
                Self->ReportFlushArmed.store(false, std::memory_order_release);
                if (!Error)
                    Self->FlushAsyncReportBytes();
            });
    }

    auto DgramSess::State::FlushAsyncReportBytes() noexcept
        -> void
    {
        if (ReportSealed.load(std::memory_order_acquire))
            return;
        const auto Uploaded = AsyncUploadedBytes.exchange(0, std::memory_order_acq_rel);
        const auto Downloaded = AsyncDownloadedBytes.exchange(0, std::memory_order_acq_rel);
        if (Uploaded || Downloaded)
            ReportBytes(Uploaded, Downloaded, true);
    }

    auto DgramSess::State::CompleteReport() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Reported.load(std::memory_order_acquire))
            return {};
        bool Expected = false;
        if (!ReportCallback.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }
        /** @brief 在报告回调结束时解除回调运行标记。 */
        struct CallbackGuard final
        {
            std::atomic<bool>& Running;
            ~CallbackGuard()
            {
                Running.store(false, std::memory_order_release);
            }
        } Callback{ReportCallback};
        Retired.store(true, std::memory_order_release);
        ReportSealed.store(true, std::memory_order_release);
        ReportTimer.cancel();
        Report.DroppedDatagrams += AsyncDroppedDatagrams.exchange(0, std::memory_order_relaxed);
        ReportBytes(AsyncUploadedBytes.exchange(0, std::memory_order_acq_rel),
            AsyncDownloadedBytes.exchange(0, std::memory_order_acq_rel), true);
        if (Report.Failure.Succeeded() && CloseFailure)
            RecordFailure(*CloseFailure);
        Report.Kind = Prism::Foundation::TrafficEventKind::Completed;
        if (Config.Report)
        {
            try
            {
                Config.Report(Report);
            }
            catch (...)
            {
                if (!ReportDeliveryFailure)
                    ReportDeliveryFailure = ExceptionFailure(std::current_exception());
            }
        }
        Reported.store(true, std::memory_order_release);
        return {};
    }

    auto DgramSess::State::Stop() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Retired.load(std::memory_order_acquire) || Stopping)
            return {};
        Stopping = true;
        Closing.store(true, std::memory_order_release);
        auto Result = std::expected<void, Prism::Fault::Failure>{};
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            const auto Failure = Value->AsyncCloseFailure.Load();
            if (Failure.Failed())
            {
                if (!CloseFailure)
                    CloseFailure = Failure;
                RecordFailure(Failure);
            }
            const auto Closed = StopAssociation(Value);
            if (!Closed)
                PreserveLifecycleFailure(Result, Closed.error());
        }
        FinishInput();
        if (!ControlsAccepted)
        {
            try
            {
                const auto Canceled = Datagram->Cancel();
                const auto Closed = Datagram->Close();
                if (!Canceled)
                    PreserveLifecycleFailure(Result, Canceled.error());
                if (!Closed)
                    PreserveLifecycleFailure(Result, Closed.error());
                if (Canceled && Closed)
                    ControlsAccepted = true;
            }
            catch (...)
            {
                if (Result)
                    Result = std::unexpected(ExceptionFailure(std::current_exception()));
            }
        }
        Stopping = false;
        if (!Notify(Changed) && Result)
            Result = std::unexpected(Fatal);
        if (!Result && !IsRetryableLifecycleFailure(Result.error()) && !CloseFailure)
            CloseFailure = Result.error();
        return Result;
    }

    auto DgramSess::State::StopAssociation(const std::shared_ptr<Association>& Value) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        return Value->Stop(weak_from_this());
    }

    auto DgramSess::State::FinishInput() noexcept
        -> void
    {
        if (InputFinished.load(std::memory_order_acquire))
            return;
        InputFinished = true;
        const auto Deadline = std::chrono::steady_clock::now() + TerminalGrace;
        const auto DeadlineTicks = static_cast<std::int64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Deadline.time_since_epoch()).count());
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            Value->InputDeadlineTicks.store(DeadlineTicks, std::memory_order_release);
            try
            {
                Value->Inputs.close();
            }
            catch (...)
            {
                RecordFailure(ExceptionFailure(std::current_exception()));
            }
            try
            {
                Net::post(Value->Timer.get_executor(), [Value] { (void)Value->Timer.cancel(); });
            }
            catch (...)
            {
                RecordFailure(ExceptionFailure(std::current_exception()));
            }
        }
        (void)Notify(Changed);
    }

    auto DgramSess::State::Submit(ReceivedDatagram Packet)
        -> void
    {
        auto Found = Associations.find(Packet.AssocId);
        if (Found == Associations.end())
        {
            if (Associations.size() >= AssociationLimit)
            {
                ++Report.DroppedDatagrams;
                RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                return;
            }
            std::shared_ptr<Association> Value;
            try
            {
                const auto AssociationExecutor = SelectAssociationExecutor();
                if (!AssociationExecutor)
                {
                    ++Report.DroppedDatagrams;
                    RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                    return;
                }
                Value = std::make_shared<Association>(*AssociationExecutor, Packet.AssocId);
                Found = Associations.emplace(Packet.AssocId, Value).first;
                Value->Running = true;
                ++Running;
                auto Self = shared_from_this();
                Net::co_spawn(*AssociationExecutor, RunAssociation(Self, Value),
                    Net::bind_cancellation_slot(Value->Cancellation.slot(),
                        [Self, Value](std::exception_ptr Error)
                        {
                            Net::post(Self->Config.Executor, [Self, Value, Error = std::move(Error)]() mutable
                                { Self->FinishAssociation(Value, std::move(Error)); });
                        }));
            }
            catch (...)
            {
                if (Found != Associations.end())
                {
                    auto Expected = Association::StartPhase::Pending;
                    if (Value->Phase.compare_exchange_strong(Expected, Association::StartPhase::Aborted,
                            std::memory_order_acq_rel))
                    {
                        Value->Running = false;
                        Associations.erase(Found);
                        --Running;
                    }
                    else
                    {
                        Value->StartUnknown = true;
                        ++UnknownStarts;
                    }
                }
                ++Report.DroppedDatagrams;
                FatalFailure(ExceptionFailure(std::current_exception()));
                return;
            }
        }
        auto Value = Found->second;
        if (Value->Closing.load(std::memory_order_acquire))
        {
            ++Report.DroppedDatagrams;
            const auto Failure = Value->OpenFailure.Load();
            RecordFailure([&]() -> Prism::Fault::Failure
            {
                if (Failure.Failed())
                {
                    return Prism::Fault::Failure{Failure};
                }
                return {Prism::Fault::Code::ResourceUnavailable};
            }());
            return;
        }
        if (!Value->Inputs.try_send(boost::system::error_code{}, std::move(Packet)))
        {
            ++Report.DroppedDatagrams;
            const auto Failure = Value->OpenFailure.Load();
            RecordFailure([&]() -> Prism::Fault::Failure
            {
                if (Failure.Failed())
                {
                    return Prism::Fault::Failure{Failure};
                }
                return {Prism::Fault::Code::ResourceUnavailable};
            }());
        }
    }

    auto DgramSess::State::SelectAssociationExecutor() noexcept
        -> std::optional<Net::any_io_executor>
    {
        if (!Config.AssociationExecutors || Config.AssociationExecutors->empty())
        {
            if (!Prism::Protocols::IsUsableQuicExecutor(Config.Executor))
                return std::nullopt;
            return Config.Executor;
        }
        const auto Placement =
            Prism::Protocols::SelectUsableQuicSlot(Config.AssociationExecutors, NextAssociationExecutor++);
        if (!Placement)
            return std::nullopt;
        NextAssociationExecutor = Placement->Offset + 1U;
        return Placement->Executor;
    }

    auto DgramSess::State::FinishAssociation(const std::shared_ptr<Association>& Value,
        std::exception_ptr Error) noexcept
        -> void
    {
        if (!Value->Running)
            return;
        Value->Running = false;
        AsyncDroppedDatagrams.fetch_add(Value->DiscardedInputs.exchange(0U, std::memory_order_acq_rel),
            std::memory_order_relaxed);
        const auto OpenFailure = Value->OpenFailure.Load();
        if (OpenFailure.Failed())
        {
            if (Value->OpenThrew)
                FatalFailure(OpenFailure);
            else
                RecordFailure(OpenFailure);
        }
        AsyncDroppedDatagrams.fetch_add(Value->DiscardedReplies.exchange(0U, std::memory_order_acq_rel),
            std::memory_order_relaxed);
        const auto ClosedFailure = Value->AsyncCloseFailure.Load();
        if (ClosedFailure.Failed())
        {
            if (!CloseFailure)
                CloseFailure = ClosedFailure;
            RecordFailure(ClosedFailure);
        }
        if (Running != 0)
            --Running;
        if (Value->StartUnknown)
        {
            Value->StartUnknown = false;
            if (UnknownStarts != 0U)
                --UnknownStarts;
        }
        if (Error)
        {
            const auto Failure = ExceptionFailure(std::move(Error));
            if (!Value->Closing || Failure.Code != Prism::Fault::Code::Canceled)
                RecordFailure(Failure);
        }
        if (Value->Retired.load(std::memory_order_acquire) && !Stopping &&
            Value->PendingReplies->load(std::memory_order_acquire) == 0U)
        {
            const auto Found = Associations.find(Value->Id);
            if (Found != Associations.end() && Found->second == Value)
                Associations.erase(Found);
        }
        else if (!Value->Retired.load(std::memory_order_acquire))
        {
            FatalFailure([&]() -> Prism::Fault::Failure
            {
                if (Fatal.Failed())
                {
                    return Prism::Fault::Failure{Fatal};
                }
                return {Prism::Fault::Code::Blocked};
            }());
        }
        (void)Notify(Changed);
    }

    auto DgramSess::State::EnqueueReply(const std::shared_ptr<Association>& Owner, Reply Value)
        -> void
    {
        if (!Owner || Owner->Closing.load(std::memory_order_acquire))
        {
            AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        Value.Reservation = std::make_shared<ReplyReservation>(Owner->PendingReplies);
        boost::system::error_code Error;
        if (Owner->Replies.try_send(Error, std::move(Value)))
            return;
        AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
    }

    auto DgramSess::State::IsCurrent(const std::shared_ptr<Association>& Value) const
        -> bool
    {
        const auto Found = Associations.find(Value->Id);
        return Found != Associations.end() && Found->second == Value;
    }

    auto DgramSess::State::ReceivePackets(std::shared_ptr<State> Self)
        -> Net::awaitable<void>
    {
        try
        {
            while (!Self->Closing)
            {
                ReceivedDatagram Packet;
                const auto Result = co_await Self->Datagram->AsyncReceiveFrom(Packet);
                if (Result.Failed())
                {
                    const auto Malformed =
                        Result.Native == static_cast<std::error_code>(make_error_code(Error::BadMessage)) ||
                        Result.Native == static_cast<std::error_code>(make_error_code(Error::BadLength)) ||
                        Result.Native == static_cast<std::error_code>(make_error_code(Error::BadMagic)) ||
                        Result.Native == static_cast<std::error_code>(make_error_code(Error::NeedMore));
                    if (!Self->Closing && Malformed)
                    {
                        ++Self->Report.DroppedDatagrams;
                        Self->RecordFailure(Result);
                        continue;
                    }
                    if (!Self->Closing && !IsNormalReceiveTerminal(Result))
                        Self->RecordFailure(Result);
                    break;
                }
                ++Self->Report.DatagramCount;
                if (!Self->Closing)
                {
                    try
                    {
                        Self->Submit(std::move(Packet));
                    }
                    catch (...)
                    {
                        ++Self->Report.DroppedDatagrams;
                        throw;
                    }
                }
                else
                    ++Self->Report.DroppedDatagrams;
            }
        }
        catch (...)
        {
            if (!Self->Closing)
                Self->FatalFailure(ExceptionFailure(std::current_exception()));
        }
        Self->FinishInput();
    }

    auto DgramSess::State::Resolve(std::shared_ptr<State> Self, std::shared_ptr<Association> Value,
        Address Target)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        auto Network = NetworkTarget(Target);
        if (!Network)
            co_return std::unexpected(Network.error());
        Net::steady_timer Timer(Self->Config.Executor);
        Timer.expires_after(ResolveTimeout);
        using Net::experimental::awaitable_operators::operator||;
        auto Result = co_await (
            Self->Config.Associations->Resolve(std::move(*Network)) || Timer.async_wait(Net::use_awaitable));
        if (Result.index() == 1U)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
        auto Resolved = std::move(std::get<0>(Result));
        if (Resolved)
        {
            Value->CachedTarget = std::move(Target);
            Value->CachedEndpoint = *Resolved;
            Value->CacheExpiry = std::chrono::steady_clock::now() + CacheLifetime;
        }
        co_return Resolved;
    }

    auto DgramSess::State::SendPackets(std::shared_ptr<State> Self, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            if (Self->InputFinished.load(std::memory_order_acquire))
                co_return;
            boost::system::error_code ReceiveError;
            auto Packet =
                co_await Value->Inputs.async_receive(Net::redirect_error(Net::use_awaitable, ReceiveError));
            if (ReceiveError)
            {
                if (Self->InputFinished.load(std::memory_order_acquire) ||
                    Value->Closing.load(std::memory_order_acquire))
                    co_return;
                Self->QueueAssociationFailure(
                    Prism::Fault::FromNative(static_cast<std::error_code>(ReceiveError)), true);
                co_return;
            }
            std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure> Target;
            try
            {
                if (Value->HasCachedTarget(Packet.Target))
                    Target = Value->CachedEndpoint;
                else
                    Target = co_await Resolve(Self, Value, std::move(Packet.Target));
            }
            catch (...)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                throw;
            }
            if (Value->Closing.load(std::memory_order_acquire))
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                co_return;
            }
            if (!Target)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                Self->QueueAssociationFailure(Target.error(), false);
                continue;
            }
            Prism::Contract::DatagramSendResult Sent;
            try
            {
                Sent = co_await Value->Socket->Send(*Target, Packet.Payload);
            }
            catch (...)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                throw;
            }
            if (Sent.Bytes > Packet.Payload.size())
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                Self->QueueAssociationFailure({Prism::Fault::Code::InvalidArgument}, true);
                co_return;
            }
            Self->AsyncUploadedBytes.fetch_add(Sent.Bytes, std::memory_order_relaxed);
            Self->RequestReportFlush();
            if (Value->Closing.load(std::memory_order_acquire))
            {
                if (Sent.Failure.Failed() && Sent.Bytes == 0U)
                    Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                co_return;
            }
            if (Sent.Failure.Failed())
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                Self->QueueAssociationFailure(Sent.Failure, false);
                if (Sent.Bytes == 0U)
                    continue;
            }
            Value->LastActivity = std::chrono::steady_clock::now();
            const bool IsV6 = Target->address().is_v6();
            auto& Started = [&]() -> bool&
            {
                if (IsV6)
                {
                    return Value->V6Started;
                }
                return Value->V4Started;
            }();
            auto& Ready = [&]() -> Signal&
            {
                if (IsV6)
                {
                    return Value->V6Ready;
                }
                return Value->V4Ready;
            }();
            if (!Started)
            {
                Started = true;
                (void)Self->Notify(Ready);
            }
        }
    }

    auto DgramSess::State::ReceiveReplies(std::shared_ptr<State> Self,
        std::shared_ptr<Association> Value, Prism::Contract::DatagramAddressFamily Family)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        auto& Ready = [&]() -> Signal&
        {
            if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
            {
                return Value->V6Ready;
            }
            return Value->V4Ready;
        }();
        boost::system::error_code Error;
        co_await Ready.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error || Value->Closing.load(std::memory_order_acquire))
            co_return;
        std::vector<std::uint8_t> Buffer(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            const auto Received = co_await Value->Socket->Receive(Family, Buffer);
            if (Value->Closing.load(std::memory_order_acquire))
            {
                if (Received.Failure.Succeeded())
                    Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                co_return;
            }
            if (Received.Failure.Failed())
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                Self->QueueAssociationFailure(Received.Failure, false);
                if (Received.Failure.Code == Prism::Fault::Code::OversizedMsg)
                    continue;
                const auto Closed = Self->StopAssociation(Value);
                if (!Closed)
                    Self->QueueAssociationFailure(Closed.error(), true);
                co_return;
            }
            if (Received.Bytes > Buffer.size())
            {
                Self->QueueAssociationFailure({Prism::Fault::Code::InvalidArgument}, true);
                co_return;
            }
            Value->LastActivity = std::chrono::steady_clock::now();
            const auto Type = [&]() -> AddressType
            {
                if (Received.Source.address().is_v4())
                {
                    return AddressType::Ipv4;
                }
                return AddressType::Ipv6;
            }();
            Address ReplyAddress{Type, Received.Source.address().to_string(), Received.Source.port()};
            try
            {
                Self->EnqueueReply(Value,
                    Reply{std::move(ReplyAddress),
                        DatagramPayload(Buffer.begin(), Buffer.begin() + Received.Bytes), {}});
            }
            catch (...)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                throw;
            }
        }
    }

    auto DgramSess::State::WatchIdle(std::shared_ptr<State> Self, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            auto Deadline = Value->LastActivity + IdleTimeout;
            const auto InputDeadlineTicks = Value->InputDeadlineTicks.load(std::memory_order_acquire);
            if (InputDeadlineTicks != 0)
            {
                const auto InputDeadline =
                    std::chrono::steady_clock::time_point{std::chrono::nanoseconds(InputDeadlineTicks)};
                Deadline = (std::min)(Deadline, InputDeadline);
            }
            Value->Timer.expires_at(Deadline);
            boost::system::error_code Error;
            co_await Value->Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (Value->Closing.load(std::memory_order_acquire))
                co_return;
            if (Error && Error != Net::error::operation_aborted)
            {
                Self->QueueAssociationFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)),
                    true);
                co_return;
            }
            const auto Now = std::chrono::steady_clock::now();
            if (Now < Deadline)
                continue;
            const auto CurrentInputTicks = Value->InputDeadlineTicks.load(std::memory_order_acquire);
            if (CurrentInputTicks == 0 && Now < Value->LastActivity + IdleTimeout)
                continue;
            const auto Closed = Self->StopAssociation(Value);
            if (!Closed)
                Self->QueueAssociationFailure(Closed.error(), true);
            co_return;
        }
    }

    auto DgramSess::State::RunAssociation(std::shared_ptr<State> Self,
        std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        auto Expected = Association::StartPhase::Pending;
        if (!Value->Phase.compare_exchange_strong(Expected, Association::StartPhase::Running,
                std::memory_order_acq_rel))
            co_return;
        std::exception_ptr Error;
        try
        {
            if (!Value->Closing.load(std::memory_order_acquire))
            {
                auto Opened = Self->Config.Associations->Open(Value->Executor,
                    {.MaxPayloadBytes = Detail::MaxUdpPayloadSize,
                        .MaxPeers = 256,
                        .Sources = Prism::Contract::DatagramSourcePolicy::Any});
                if (Opened && *Opened)
                    Value->Socket = std::move(*Opened);
                else
                    Value->OpenFailure.Record([&]() -> Prism::Fault::Failure
                    {
                        if (Opened)
                        {
                            return {Prism::Fault::Code::ResourceUnavailable};
                        }
                        return Prism::Fault::Failure{Opened.error()};
                    }());
            }
            if (Value->Socket)
            {
                using Net::experimental::awaitable_operators::operator&&;
                co_await (SendPackets(Self, Value) &&
                    ReceiveReplies(Self, Value, Prism::Contract::DatagramAddressFamily::Ipv4) &&
                    ReceiveReplies(Self, Value, Prism::Contract::DatagramAddressFamily::Ipv6) &&
                    WriteReplies(Self, Value) && WatchIdle(Self, Value));
            }
        }
        catch (...)
        {
            Error = std::current_exception();
            if (!Value->Socket)
            {
                Value->OpenFailure.Record(ExceptionFailure(Error));
                Value->OpenThrew = true;
            }
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Error)
        {
            const auto Failure = ExceptionFailure(Error);
            if (!Value->Closing || Failure.Code != Prism::Fault::Code::Canceled)
                Self->QueueAssociationFailure(Failure, true);
        }
        const auto Closed = Self->StopAssociation(Value);
        if (!Closed)
        {
            Self->QueueAssociationFailure(Closed.error(), true);
        }
        const auto Drained = co_await Value->DrainOnExecutor();
        if (!Drained)
        {
            Self->QueueAssociationFailure(Drained.error(), true);
            co_return;
        }
    }

    auto DgramSess::State::WaitAssociations(std::shared_ptr<State> Self)
        -> Net::awaitable<void>
    {
        while (!Self->InputFinished.load(std::memory_order_acquire) || Self->Running != 0)
        {
            if (Self->UnknownStarts != 0U)
                break;
            boost::system::error_code Error;
            co_await Self->Changed.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                if (!Self->Closing || !IsCancellation(Error))
                    Self->FatalFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                break;
            }
        }
    }

    auto DgramSess::State::WriteReplies(std::shared_ptr<State> Self, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        for (;;)
        {
            boost::system::error_code Error;
            Reply ReplyValue;
            try
            {
                ReplyValue =
                    co_await Value->Replies.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            }
            catch (...)
            {
                const auto Failure = ExceptionFailure(std::current_exception());
                if (!Self->Closing || Failure.Code != Prism::Fault::Code::Canceled)
                    Self->QueueAssociationFailure(Failure, true);
                co_return;
            }
            if (Error)
            {
                if (Value->Closing.load(std::memory_order_acquire) ||
                    Error ==
                        Net::experimental::error::make_error_code(Net::experimental::error::channel_closed))
                {
                    co_return;
                }
                if (!Self->Closing || !IsCancellation(Error))
                    Self->QueueAssociationFailure(
                        Prism::Fault::FromNative(static_cast<std::error_code>(Error)), true);
                co_return;
            }
            const auto Size = ReplyValue.Payload.size();
            ReplyDelivery Result;
            try
            {
                Result = co_await Net::co_spawn(Self->Config.Executor,
                    DeliverReply(Self, PendingReply{Value, std::move(ReplyValue)}), Net::use_awaitable);
            }
            catch (...)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                throw;
            }
            if (Result.Stale)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (Result.Failure.Failed())
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                if (!Value->Closing.load(std::memory_order_acquire) ||
                    Result.Failure.Code != Prism::Fault::Code::Canceled)
                    Self->QueueAssociationFailure(Result.Failure, true);
                co_return;
            }
            Self->AsyncDownloadedBytes.fetch_add(Size, std::memory_order_relaxed);
            Self->RequestReportFlush();
        }
    }

    auto DgramSess::State::DeliverReply(std::shared_ptr<State> Self, PendingReply Value)
        -> Net::awaitable<ReplyDelivery>
    {
        boost::system::error_code Error;
        co_await Self->ReplyPermit.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return ReplyDelivery{Prism::Fault::FromNative(static_cast<std::error_code>(Error)), false};
        /** @brief 在回包发送结束时归还许可并记录归还失败。 */
        struct Release final
        {
            State& Owner;
            ~Release()
            {
                try
                {
                    if (!Owner.ReplyPermit.try_send(boost::system::error_code{}))
                        Owner.FatalFailure({Prism::Fault::Code::Blocked});
                }
                catch (...)
                {
                    Owner.FatalFailure(ExceptionFailure(std::current_exception()));
                }
            }
        } Guard{*Self};
        if (Self->Closing || Value.Owner->Closing.load(std::memory_order_acquire) ||
            !Self->IsCurrent(Value.Owner))
            co_return ReplyDelivery{{}, true};
        DatagramSendRequest Request{Value.Owner->Id, std::move(Value.Packet.Source),
            std::move(Value.Packet.Payload)};
        co_return ReplyDelivery{co_await Self->Datagram->AsyncSendTo(std::move(Request)), false};
    }

    auto DgramSess::State::DrainRemaining(std::shared_ptr<State> Self)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        std::vector<std::shared_ptr<Association>> Pending;
        Pending.reserve(Self->Associations.size());
        for (const auto& [Id, Value] : Self->Associations)
        {
            (void)Id;
            Pending.push_back(Value);
        }
        auto Result = std::expected<void, Prism::Fault::Failure>{};
        for (const auto& Value : Pending)
        {
            if (Value->Running || Value->PendingReplies->load(std::memory_order_acquire) != 0U)
            {
                if (Result)
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                continue;
            }
            if (!Value->Retired.load(std::memory_order_acquire))
            {
                const auto Closed = Self->StopAssociation(Value);
                const auto Drained =
                    co_await Net::co_spawn(Value->Executor, Value->DrainOnExecutor(), Net::use_awaitable);
                Self->AsyncDroppedDatagrams.fetch_add(
                    Value->DiscardedInputs.exchange(0U, std::memory_order_acq_rel),
                    std::memory_order_relaxed);
                if (!Drained)
                {
                    if (!Closed)
                        PreserveLifecycleFailure(Result, Closed.error());
                    PreserveLifecycleFailure(Result, Drained.error());
                    continue;
                }
                if (!Closed && !IsRetryableLifecycleFailure(Closed.error()))
                    PreserveLifecycleFailure(Result, Closed.error());
            }
            const auto Found = Self->Associations.find(Value->Id);
            if (Found != Self->Associations.end() && Found->second == Value)
                Self->Associations.erase(Found);
        }
        co_return Result;
    }

    DgramSess::DgramSess(Options Value) : State_(std::make_shared<State>(std::move(Value)))
    {
    }
    DgramSess::~DgramSess() = default;

    auto DgramSess::Close() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (State_->Retired.load(std::memory_order_acquire))
            return {};
        try
        {
            Net::post(State_->Config.Executor, [Self = State_] { Self->CloseOnExecutor(); });
            return {};
        }
        catch (...)
        {
            return std::unexpected(ExceptionFailure(std::current_exception()));
        }
    }

    auto DgramSess::State::CloseOnExecutor() noexcept
        -> void
    {
        const auto Result = Stop();
        if (!Result)
            RecordFailure(Result.error());
    }

    auto DgramSess::Dissociate(std::uint16_t Id) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (State_->Retired.load(std::memory_order_acquire))
            return {};
        try
        {
            Net::post(State_->Config.Executor, [Self = State_, Id] { Self->DissociateOnExecutor(Id); });
            return {};
        }
        catch (...)
        {
            return std::unexpected(ExceptionFailure(std::current_exception()));
        }
    }

    auto DgramSess::State::DissociateOnExecutor(std::uint16_t Id) noexcept
        -> void
    {
        const auto Found = Associations.find(Id);
        if (Found == Associations.end())
            return;
        const auto Value = Found->second;
        auto Result = StopAssociation(Value);
        if (!Result)
            RecordFailure(Result.error());
    }

    auto DgramSess::Run()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        // Close 显式取消载体和 association；汇合必须持续到它们真正退出。
        co_await Net::dispatch(State_->Config.Executor, Net::use_awaitable);
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Self = State_;
        Self->RootRunning = true;
        std::exception_ptr Error;
        try
        {
            using Net::experimental::awaitable_operators::operator&&;
            co_await (State::ReceivePackets(Self) && State::WaitAssociations(Self));
        }
        catch (...)
        {
            Error = std::current_exception();
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Error)
        {
            const auto Failure = ExceptionFailure(Error);
            if (!Self->Closing || Failure.Code != Prism::Fault::Code::Canceled)
                Self->FatalFailure(Failure);
        }
        const auto Closed = Self->Stop();
        Self->FinishInput();
        auto Remaining = std::expected<void, Prism::Fault::Failure>{};
        std::exception_ptr CleanupError;
        try
        {
            co_await State::WaitAssociations(Self);
            Remaining = co_await State::DrainRemaining(Self);
        }
        catch (...)
        {
            CleanupError = std::current_exception();
        }
        Self->RootRunning = false;
        (void)Self->Notify(Self->RootStopped);
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        if (!Closed)
            PreserveLifecycleFailure(FirstFailure, Closed.error());
        if (CleanupError)
        {
            const auto Failure = ExceptionFailure(std::move(CleanupError));
            Self->RecordFailure(Failure);
            PreserveLifecycleFailure(FirstFailure, Failure);
        }
        if (!Remaining)
            PreserveLifecycleFailure(FirstFailure, Remaining.error());
        if (Self->Fatal.Failed())
            PreserveLifecycleFailure(FirstFailure, Self->Fatal);
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto DgramSess::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return DrainOwned(State_);
    }

    auto DgramSess::DrainOwned(std::shared_ptr<State> Self)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::dispatch(Self->Config.Executor, Net::use_awaitable);
        while (true)
        {
            if (!Self->DrainCompletion->Enter())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            bool Expected = false;
            if (Self->Draining.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                break;
            }
            Self->DrainCompletion->Leave();
            const auto Progress = co_await Self->DrainCompletion->Drain();
            if (!Progress)
                co_return std::unexpected(Progress.error());
        }
        /** @brief 在排空操作退出时解除运行标记并释放排空预约。 */
        struct DrainGuard final
        {
            explicit DrainGuard(State& Value) : Owner(Value)
            {
            }

            ~DrainGuard()
            {
                Owner.Draining.store(false, std::memory_order_release);
                Owner.DrainCompletion->Leave();
            }
            State& Owner;
        } Guard(*Self);
        if (Self->Retired.load(std::memory_order_acquire))
        {
            if (Self->Reported.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }
        const auto Closed = Self->Stop();
        const bool AwaitingCancellationRetry =
            !Closed && IsRetryableLifecycleFailure(Closed.error());
        if (!Closed)
        {
            if (!IsRetryableLifecycleFailure(Closed.error()))
            {
                Self->RecordFailure(Closed.error());
                co_return std::unexpected(Closed.error());
            }
        }
        while (Self->RootRunning)
        {
            const auto WakeFailure = Self->ObserveCancellationWakeFailure();
            if (WakeFailure.Failed())
                co_return std::unexpected(WakeFailure);
            if (!AwaitingCancellationRetry && Self->HasCancellationRetry())
            {
                const auto Retried = Self->Stop();
                if (!Retried && !IsRetryableLifecycleFailure(Retried.error()))
                    Self->RecordFailure(Retried.error());
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            boost::system::error_code Error;
            co_await Self->RootStopped.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                const auto WakeFailureAfterWait = Self->ObserveCancellationWakeFailure();
                if (WakeFailureAfterWait.Failed())
                    co_return std::unexpected(WakeFailureAfterWait);
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
        std::exception_ptr Error;
        try
        {
            co_await State::WaitAssociations(Self);
            const auto Remaining = co_await State::DrainRemaining(Self);
            if (!Remaining)
            {
                if (!IsRetryableLifecycleFailure(Remaining.error()))
                    Self->RecordFailure(Remaining.error());
                co_return std::unexpected(Remaining.error());
            }
            const auto Activity = Self->Datagram->Activity();
            if (!Activity)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            Activity->Seal();
            const auto Drained = co_await Activity->Drain();
            const auto ActivityRetired = Activity->IsRetired();
            if (!Drained && !(ActivityRetired && IsRetryableLifecycleFailure(Drained.error())))
            {
                Self->ControlsAccepted = false;
                if (!IsRetryableLifecycleFailure(Drained.error()))
                    Self->RecordFailure(Drained.error());
                co_return std::unexpected(Drained.error());
            }
            if (!ActivityRetired)
            {
                Self->ControlsAccepted = false;
                Self->RecordFailure({Prism::Fault::Code::Blocked});
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_await Net::dispatch(Self->Config.Executor, Net::use_awaitable);
            const auto Reported = Self->CompleteReport();
            if (!Reported)
                co_return std::unexpected(Reported.error());
            if (Self->CloseFailure)
                co_return std::unexpected(*Self->CloseFailure);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        catch (...)
        {
            Self->ControlsAccepted = false;
            Error = std::current_exception();
        }
        const auto Failure = ExceptionFailure(std::move(Error));
        Self->RecordFailure(Failure);
        co_return std::unexpected(Failure);
    }

    auto DgramSess::IsRetired() const noexcept
        -> bool
    {
        return State_->Retired.load(std::memory_order_acquire);
    }
} // namespace Prism::Tuic
