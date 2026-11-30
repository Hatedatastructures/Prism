/** @file SessionState.hpp @brief Hysteria2 私有会话与 UDP 关联状态。 */
#pragma once

#include <Prism/Contract/Ingress/InboundAdmission.hpp>
#include <Prism/Net/Host.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Session.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Quic/Datagram/Adapter.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/multiple_exceptions.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <initializer_list>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Hysteria2
{
    struct DatagramSession::PumpState final : std::enable_shared_from_this<PumpState>
    {
        static constexpr std::size_t AssociationLimit = 64;
        static constexpr std::size_t InputLimit = 16;
        static constexpr auto MaximumIdleTimeout = std::chrono::seconds(60);
        static constexpr auto ResolveTimeout = std::chrono::seconds(2);
        static constexpr auto TerminalGrace = std::chrono::seconds(2);
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        enum class AssociationFailureAction : std::uint8_t
        {
            Record,
            Publish,
            Fail,
        };
        struct Association;
        struct AssociationFailureEvent final
        {
            AssociationFailureAction Action;
            Prism::Fault::Failure Failure;
            std::shared_ptr<Association> Source;
        };

        [[nodiscard]] static auto NetworkTarget(const Address& Input)
            -> std::expected<Prism::Network::Target, Prism::Fault::Failure>;
        [[nodiscard]] static auto ExceptionFailure(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure;
        static auto PreserveFirst(Prism::Fault::Failure& First, Prism::Fault::Failure Value) noexcept -> void;
        /** @brief 检查关闭期间不应忽略的非取消失败。 */
        [[nodiscard]] static auto IsUnexpectedFailure(const Prism::Fault::Failure& Failure) noexcept -> bool;
        /** @brief 未关闭时报告所有失败，关闭后仍报告非取消失败。 */
        [[nodiscard]] static auto ShouldReportFailure(const Prism::Fault::Failure& Failure,
            bool Closing) noexcept -> bool;
        /** @brief 工厂返回成功且持有实际 association 时才可启动。 */
        [[nodiscard]] static auto HasAssociation(
            const std::expected<std::unique_ptr<Prism::Contract::DatagramAssociation>, Prism::Fault::Failure>&
                Value) noexcept -> bool;
        /** @brief 区分异步唤醒的普通取消和真实错误。 */
        [[nodiscard]] static auto IsUnexpectedSignalError(const boost::system::error_code& Error) noexcept
            -> bool;
        /** @brief 检查错误是否来自本次调用者取消。 */
        [[nodiscard]] static auto IsCallerCancellation(const Prism::Fault::Failure& Failure,
            const Net::cancellation_state& Cancellation) noexcept -> bool;
        /** @brief 判断可继续接收的无效数据报。 */
        [[nodiscard]] static auto IsMalformedDatagram(Error Status) noexcept -> bool;
        [[nodiscard]] static auto InputTerminalFailure(const std::optional<Prism::Fault::Failure>& Terminal,
            Error Status) noexcept -> Prism::Fault::Failure;

        struct Packet final
        {
            Address Target;
            DatagramPayload Payload;
            std::uint32_t SessionId{0};
        };

        struct PendingSend final
        {
            explicit PendingSend(DatagramSession& Session) noexcept : Owner(&Session)
            {
            }

            DatagramSession* Owner;
            bool Delivered{false};
            ~PendingSend()
            {
                if (!Delivered)
                    Owner->RecordAsyncDrop();
            }
        };

        struct Association final : std::enable_shared_from_this<Association>
        {
            Association(Net::any_io_executor Executor, std::uint32_t Id,
                std::unique_ptr<Prism::Contract::DatagramAssociation> SocketValue)
                : SessionId(Id), Socket(std::move(SocketValue)), Inputs(Executor, InputLimit),
                  V4Ready(Executor, 1), V6Ready(Executor, 1), FailureHandled(Executor, 1), Timer(Executor),
                  LastActivity(std::chrono::steady_clock::now())
            {
            }

            /** @brief 仅未关闭且队列未满时接纳新的完整数据报。 */
            [[nodiscard]] auto CanAccept() const noexcept -> bool
            {
                return !Closing;
            }

            /** @brief 数值目标可复用最近一次解析；域名始终遵循 resolver 的 TTL。 */
            [[nodiscard]] auto HasCachedTarget(const Address& Target) const noexcept -> bool
            {
                return CachedTarget && Target.Type != AddressType::Domain &&
                    CachedTarget->Type == Target.Type && CachedTarget->Host == Target.Host &&
                    CachedTarget->Port == Target.Port;
            }

            [[nodiscard]] auto Stop() noexcept -> std::expected<void, Prism::Fault::Failure>
            {
                Closing = true;
                Prism::Fault::Failure First;
                try
                {
                    Inputs.close();
                }
                catch (...)
                {
                    PreserveFirst(First, ExceptionFailure(std::current_exception()));
                }
                for (auto* Channel : {&V4Ready, &V6Ready})
                {
                    try
                    {
                        Channel->close();
                    }
                    catch (...)
                    {
                        PreserveFirst(First, ExceptionFailure(std::current_exception()));
                    }
                }
                try
                {
                    Net::post(Timer.get_executor(),
                        [Self = weak_from_this()]
                        {
                            if (const auto Owner = Self.lock())
                            {
                                (void)Owner->Timer.cancel();
                            }
                        });
                }
                catch (...)
                {
                    PreserveFirst(First, ExceptionFailure(std::current_exception()));
                }
                try
                {
                    Cancellation.emit(Net::cancellation_type::all);
                }
                catch (...)
                {
                    PreserveFirst(First, ExceptionFailure(std::current_exception()));
                }
                if (Socket)
                {
                    const auto Closed = Socket->Close();
                    if (!Closed)
                        PreserveFirst(First, Closed.error());
                }
                else
                    PreserveFirst(First, {Prism::Fault::Code::Blocked});
                if (First.Failed())
                    return std::unexpected(First);
                return {};
            }

            std::uint32_t SessionId;
            std::unique_ptr<Prism::Contract::DatagramAssociation> Socket;
            Net::experimental::concurrent_channel<void(boost::system::error_code, Packet)> Inputs;
            Signal V4Ready;
            Signal V6Ready;
            Signal FailureHandled;
            Net::steady_timer Timer;
            Net::cancellation_signal Cancellation;
            std::chrono::steady_clock::time_point LastActivity;
            std::atomic<std::int64_t> InputDeadlineTicks{0};
            std::atomic<bool> InputFinished{false};
            std::optional<Address> CachedTarget;
            Net::ip::udp::endpoint CachedEndpoint;
            std::array<boost::container::small_vector<std::uint8_t, 2048>, 2> TxWire;
            std::uint16_t NextPacketId{0};
            bool V4Started{false};
            bool V6Started{false};
            std::atomic<bool> Closing{false};
            bool Running{false};
            bool Retired{false};
            bool AwaitFailureHandling{false};
        };

        explicit PumpState(std::shared_ptr<DatagramSession> Session)
            : Owner(std::move(Session)),
              Adapter(std::make_shared<Prism::Quic::DatagramAdapter>(Owner->Options_.Provider)),
              Datagram(std::make_shared<Dgram<>>(Adapter, true)), Changed(Owner->Options_.Executor, 1),
              AssociationFailures(Owner->Options_.Executor, 16), Completed(Owner->Options_.Executor, 1),
              NextAssociationExecutor(Owner->Options_.AssociationExecutorOffset)
        {
        }

        auto RememberFailure(Prism::Fault::Failure Failure) noexcept -> void;
        auto PublishFailure(Prism::Fault::Failure Failure) noexcept -> void;
        auto Fail(Prism::Fault::Failure Failure) noexcept -> void;
        [[nodiscard]] static auto Notify(Signal& Value) noexcept -> Prism::Fault::Failure;
        [[nodiscard]] auto StopAssociation(const std::shared_ptr<Association>& Value) noexcept
            -> std::expected<void, Prism::Fault::Failure>;
        [[nodiscard]] auto Stop() noexcept -> std::expected<void, Prism::Fault::Failure>;
        auto FinishInput() noexcept -> void;
        auto Submit(Packet Value) -> void;
        auto QueueAssociationFailure(AssociationFailureEvent Event) noexcept -> void;
        [[nodiscard]] auto SelectAssociationExecutor() noexcept -> std::optional<Net::any_io_executor>;
        static auto QueueAssociationCompletion(std::shared_ptr<PumpState> State,
            std::shared_ptr<Association> Value, std::exception_ptr Error) noexcept -> void;
        auto FinishAssociation(const std::shared_ptr<Association>& Value, std::exception_ptr Error) noexcept
            -> void;
        auto EraseRetired(const std::shared_ptr<Association>& Value) noexcept -> void;

        /** @brief 输入终止且全部子任务退栈后才结束关联等待。 */
        [[nodiscard]] auto HasPendingAssociations() const noexcept -> bool
        {
            return !InputFinished || Running != 0;
        }

        /** @brief 只有 H2 wire 和底层 adapter 均已物理退休才成立。 */
        [[nodiscard]] auto AreCarriersRetired() const noexcept -> bool
        {
            return Datagram->Activity()->IsRetired() && Adapter->Activity()->IsRetired();
        }

        [[nodiscard]] static auto ReceivePackets(std::shared_ptr<PumpState> State) -> Net::awaitable<void>;
        [[nodiscard]] static auto GuardRootTask(std::shared_ptr<PumpState> State, Net::awaitable<void> Task)
            -> Net::awaitable<void>;
        [[nodiscard]] static auto GuardAssociationTask(std::shared_ptr<PumpState> State,
            std::shared_ptr<Association> Value, Net::awaitable<void> Task) -> Net::awaitable<void>;
        [[nodiscard]] static auto RunAssociation(std::shared_ptr<PumpState> State,
            std::shared_ptr<Association> Value) -> Net::awaitable<void>;
        [[nodiscard]] static auto SendPackets(std::shared_ptr<PumpState> State,
            std::shared_ptr<Association> Value) -> Net::awaitable<void>;
        [[nodiscard]] static auto ReceiveReplies(std::shared_ptr<PumpState> State,
            std::shared_ptr<Association> Value, Prism::Contract::DatagramAddressFamily Family)
            -> Net::awaitable<void>;
        [[nodiscard]] static auto DrainAssociationFailures(std::shared_ptr<PumpState> State)
            -> Net::awaitable<void>;
        [[nodiscard]] static auto WatchIdle(std::shared_ptr<PumpState> State,
            std::shared_ptr<Association> Value) -> Net::awaitable<void>;
        [[nodiscard]] static auto Resolve(std::shared_ptr<PumpState> State,
            std::shared_ptr<Association> Value, Address Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>;
        [[nodiscard]] static auto WaitAssociations(std::shared_ptr<PumpState> State) -> Net::awaitable<void>;
        [[nodiscard]] static auto WaitCompletion(std::shared_ptr<PumpState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] static auto DrainRemaining(std::shared_ptr<PumpState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] static auto DrainCarriers(std::shared_ptr<PumpState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        std::shared_ptr<DatagramSession> Owner;
        std::shared_ptr<Prism::Quic::DatagramAdapter> Adapter;
        std::shared_ptr<Dgram<>> Datagram;
        std::unordered_map<std::uint32_t, std::shared_ptr<Association>> Associations;
        Net::experimental::concurrent_channel<void(boost::system::error_code, AssociationFailureEvent)>
            AssociationFailures;
        Signal Changed;
        Signal Completed;
        Prism::Fault::Failure Fatal{};
        Prism::Fault::Failure InputFailure{};
        Prism::Fault::Failure CompletionWakeFailure{};
        std::size_t Running{0};
        std::size_t NextAssociationExecutor{0};
        bool InputFinished{false};
        bool FailureNotified{false};
        bool Stopping{false};
        bool CarrierControlsAccepted{false};
        bool CarriersRetired{false};
    };

} // namespace Prism::Hysteria2
