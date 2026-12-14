/** @file AssociationFactory.cpp @brief 独占双地址族 socket 的持久 UDP 出站 owner。 */
#ifdef _WIN32
#include <winsock2.h>
#include <mswsock.h>
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#endif

#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/DomainName.hpp>
#include <Prism/Network/Host.hpp>
#include <Prism/Network/Packet/AssociationFactory.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/v6_only.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <span>
#include <system_error>
#include <utility>
#include <variant>

#ifndef _WIN32
#include <unistd.h>
#endif

namespace Prism::Network
{
    namespace
    {
        constexpr std::size_t MaxPeers = 4096;
        constexpr std::size_t MaxReadyReceiveBurst = 32;

        auto ConfigureAssociationSocket(Net::ip::udp::socket& Socket) noexcept
            -> void
        {
#ifdef _WIN32
            BOOL NewBehavior = FALSE;
            DWORD Returned = 0;
            (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_UDP_CONNRESET, &NewBehavior,
                sizeof(NewBehavior), nullptr, 0, &Returned, nullptr, nullptr);
#endif
            constexpr std::array<int, 3> Candidates{1024 * 1024, 512 * 1024, 256 * 1024};
            for (const auto Bytes : Candidates)
            {
                boost::system::error_code Ignored;
                Socket.set_option(Net::socket_base::receive_buffer_size(Bytes), Ignored);
                if (!Ignored)
                {
                    break;
                }
            }
            for (const auto Bytes : Candidates)
            {
                boost::system::error_code Ignored;
                Socket.set_option(Net::socket_base::send_buffer_size(Bytes), Ignored);
                if (!Ignored)
                {
                    break;
                }
            }
        }

        [[nodiscard]] auto CurrentFailure() noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                throw;
            }
            catch (const std::bad_alloc&)
            {
                return {Prism::Fault::Code::ResourceUnavailable};
            }
            catch (const boost::system::system_error& Error)
            {
                return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
            catch (const std::system_error& Error)
            {
                return Prism::Fault::FromNative(Error.code());
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError};
            }
        }

        [[nodiscard]] auto FromDatagramError(const boost::system::error_code& Error) noexcept
            -> Prism::Fault::Failure
        {
            const auto Native = static_cast<std::error_code>(Error);
            if (Error == Net::error::message_size)
                return {Prism::Fault::Code::OversizedMsg, Native};
            return Prism::Fault::FromNative(Native);
        }

        /** @brief 检查调用方指定的地址族。 */
        [[nodiscard]] auto IsValidFamily(const Prism::Contract::DatagramAddressFamily Family) noexcept
            -> bool
        {
            return Family == Prism::Contract::DatagramAddressFamily::Ipv4 ||
                Family == Prism::Contract::DatagramAddressFamily::Ipv6;
        }

        /** @brief 检查数值目标及不支持的 IPv4 映射地址。 */
        [[nodiscard]] auto IsValidTarget(const Net::ip::udp::endpoint& Target) noexcept
            -> bool
        {
            if (Target.port() == 0)
                return false;
            if (Target.address().is_unspecified())
                return false;
            return !Target.address().is_v6() || !Target.address().to_v6().is_v4_mapped();
        }

        /** @brief 检查 association 可接受的容量与来源策略。 */
        [[nodiscard]] auto HasValidLimits(const Prism::Contract::DatagramAssociationLimits& Limits) noexcept
            -> bool
        {
            const bool PayloadValid = Limits.MaxPayloadBytes > 0 &&
                Limits.MaxPayloadBytes <= Prism::Contract::DatagramAssociationLimits::MaximumPayloadBytes;
            const bool PeersValid = Limits.MaxPeers > 0 && Limits.MaxPeers <= MaxPeers;
            const bool SourcesValid = Limits.Sources == Prism::Contract::DatagramSourcePolicy::Contacted ||
                Limits.Sources == Prism::Contract::DatagramSourcePolicy::Any;
            return PayloadValid && PeersValid && SourcesValid;
        }

        /** @brief 持有一个地址族的包 socket 和收发状态。 */
        struct DatagramLane final
        {
            explicit DatagramLane(const Net::any_io_executor& Executor) : Socket(Executor)
            {
            }

            ~DatagramLane() noexcept
            {
#ifdef _WIN32
                if (Native)
                    (void)::closesocket(*Native);
#endif
            }

            Net::ip::udp::socket Socket;
            std::optional<Net::ip::udp::socket::native_handle_type> Native;
            Prism::Fault::Failure UnknownClose{};
            bool Ready{false};
            bool Sending{false};
            bool Receiving{false};
            std::size_t ReadyReceiveBurst{0};
        };

        [[nodiscard]] auto CloseLane(DatagramLane& Lane) noexcept
            -> Prism::Fault::Failure
        {
            if (Lane.UnknownClose.Failed())
                return Lane.UnknownClose;
#ifdef _WIN32
            if (Lane.Socket.is_open())
            {
                boost::system::error_code Error;
                Lane.Socket.close(Error);
                Lane.Ready = false;
                if (Error)
                    return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
            }
            if (!Lane.Native)
                return {};
            if (::closesocket(*Lane.Native) != 0)
            {
                const auto Error =
                    boost::system::error_code(::WSAGetLastError(), boost::system::system_category());
                return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
            }
#else
            if (Lane.Socket.is_open())
            {
                boost::system::error_code Error;
                const auto Handle = Lane.Socket.release(Error);
                if (Error)
                    return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                Lane.Native = Handle;
                Lane.Ready = false;
            }
            if (!Lane.Native)
                return {};
            if (::close(*Lane.Native) != 0)
            {
                Lane.UnknownClose = Prism::Fault::FromNative(std::error_code(errno, std::generic_category()));
                Lane.Native.reset();
                return Lane.UnknownClose;
            }
#endif
            Lane.Native.reset();
            return {};
        }

        [[nodiscard]] auto OpenLane(DatagramLane& Lane, const bool IsV6) noexcept
            -> Prism::Fault::Failure
        {
            if (Lane.Ready)
                return {};
            const auto PreviousClose = CloseLane(Lane);
            if (PreviousClose.Failed())
                return PreviousClose;

            boost::system::error_code Error;
            auto Protocol = Net::ip::udp::v4();
            if (IsV6)
            {
                Protocol = Net::ip::udp::v6();
            }
            Lane.Socket.open(Protocol, Error);
            if (!Error)
            {
                if (IsV6)
                    Lane.Socket.set_option(Net::ip::v6_only(true), Error);
            }
            if (!Error)
            {
                Lane.Socket.non_blocking(true, Error);
                ConfigureAssociationSocket(Lane.Socket);
            }
            if (!Error)
                Lane.Socket.bind(Net::ip::udp::endpoint(Protocol, 0), Error);
            if (Error)
            {
                const auto OpenFailure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                const auto CleanupFailure = CloseLane(Lane);
                if (CleanupFailure.Failed())
                {
                    return CleanupFailure;
                }
                return OpenFailure;
            }
            Lane.Ready = true;
            Lane.ReadyReceiveBurst = 0;
            return {};
        }

        /** @brief 维护包关联的执行域、双地址族通道及排空状态。 */
        struct AssociationState final
        {
            AssociationState(Net::any_io_executor ExecutorValue,
                Prism::Contract::DatagramAssociationLimits Value, const OutboundPolicy PolicyValue)
                : Executor(std::move(ExecutorValue)), Limits(Value), Policy(PolicyValue), V4(Executor),
                  V6(Executor), Wake(Executor)
            {
            }

            [[nodiscard]] auto Lane(const bool IsV6) noexcept
                -> DatagramLane&
            {
                if (IsV6)
                {
                    return V6;
                }
                return V4;
            }

            auto Release(const bool IsV6, const bool IsSend) noexcept
                -> void
            {
                auto& Value = Lane(IsV6);
                if (IsSend)
                {
                    Value.Sending = false;
                }
                else
                {
                    Value.Receiving = false;
                }
                assert(Active != 0);
                --Active;
                if (Active != 0)
                    return;
                WakeDrain();
            }

            auto WakeDrain() noexcept
                -> void
            {
                if (!Draining)
                    return;
                try
                {
                    (void)Wake.cancel();
                }
                catch (...)
                {
                    WakeFailure = CurrentFailure();
                }
            }

            [[nodiscard]] auto RequestClose() noexcept
                -> std::expected<void, Prism::Fault::Failure>
            {
                Closing = true;
                Prism::Fault::Failure Failure;
                CancelLane(V4, Failure);
                CancelLane(V6, Failure);
                CancelFailure = Failure;
                WakeDrain();
                if (Failure.Failed())
                    return std::unexpected(Failure);
                return {};
            }

            [[nodiscard]] auto FinishClose() noexcept
                -> std::expected<void, Prism::Fault::Failure>
            {
                const auto First = CloseLane(V4);
                const auto Second = CloseLane(V6);
                if (First.Failed())
                    return std::unexpected(First);
                if (Second.Failed())
                    return std::unexpected(Second);
                Peers.clear();
                return {};
            }

            const Net::any_io_executor Executor;
            const Prism::Contract::DatagramAssociationLimits Limits;
            const OutboundPolicy Policy;
            DatagramLane V4;
            DatagramLane V6;
            Net::steady_timer Wake;
            std::set<Net::ip::udp::endpoint> Peers;
            std::optional<Net::ip::udp::endpoint> LastPeer;
            std::size_t Active{0};
            Prism::Fault::Failure CancelFailure{};
            Prism::Fault::Failure WakeFailure{};
            std::atomic<bool> Closing{false};
            std::atomic<bool> ClosePosted{false};
            bool Draining{false};

        private:
            static auto CancelLane(DatagramLane& Lane, Prism::Fault::Failure& First) noexcept
                -> void
            {
                if (!Lane.Socket.is_open())
                    return;
                boost::system::error_code Error;
                Lane.Socket.cancel(Error);
                if (Error)
                {
                    if (First.Succeeded())
                        First = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                }
            }
        };

        /** @brief 在收发操作期间保留关联状态并登记活动量。 */
        class Operation final
        {
        public:
            Operation(std::shared_ptr<AssociationState> Value, const bool IsV6, const bool IsSend) noexcept
                : State(std::move(Value)), IsV6_(IsV6), IsSend_(IsSend)
            {
                auto& Lane = State->Lane(IsV6_);
                if (IsSend_)
                {
                    Lane.Sending = true;
                }
                else
                {
                    Lane.Receiving = true;
                }
                ++State->Active;
            }

            Operation(Operation&& Other) noexcept
                : State(std::move(Other.State)), IsV6_(Other.IsV6_), IsSend_(Other.IsSend_)
            {
            }

            Operation(const Operation&) = delete;

            ~Operation() noexcept
            {
                if (State)
                    State->Release(IsV6_, IsSend_);
            }

            std::shared_ptr<AssociationState> State;

        private:
            bool IsV6_;
            bool IsSend_;
        };

        [[nodiscard]] auto Reserve(const std::shared_ptr<AssociationState>& State, const bool IsV6,
            const bool IsSend)
            -> std::expected<Operation, Prism::Fault::Failure>
        {
            if (State->Closing)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            const auto& Lane = State->Lane(IsV6);
            bool Busy;
            if (IsSend)
            {
                Busy = Lane.Sending;
            }
            else
            {
                Busy = Lane.Receiving;
            }
            if (Busy)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            return Operation(State, IsV6, IsSend);
        }

        [[nodiscard]] auto SendFailure(const Prism::Fault::Failure Failure)
            -> Net::awaitable<Prism::Contract::DatagramSendResult>
        {
            co_return Prism::Contract::DatagramSendResult{0, Failure};
        }

        [[nodiscard]] auto ReceiveFailure(const Prism::Fault::Failure Failure)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult>
        {
            co_return Prism::Contract::DatagramReceiveResult{.Failure = Failure};
        }

        [[nodiscard]] auto ReceivePacketFailure(const Prism::Fault::Failure Failure)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult>
        {
            co_return Prism::Contract::DatagramPacketResult{.Failure = Failure};
        }

        [[nodiscard]] auto RememberPeer(AssociationState& State, const Net::ip::udp::endpoint& Target)
            -> Prism::Fault::Failure
        {
            if (State.Limits.Sources == Prism::Contract::DatagramSourcePolicy::Any)
                return {};
            if (State.LastPeer == Target)
                return {};
            if (State.Peers.contains(Target))
                return {};
            if (State.Peers.size() >= State.Limits.MaxPeers)
                return {Prism::Fault::Code::ResourceUnavailable};
            State.Peers.insert(Target);
            State.LastPeer = Target;
            return {};
        }

        /** @brief 按当前来源策略检查接收 endpoint。 */
        [[nodiscard]] auto IsAllowedSource(const AssociationState& State,
            const Net::ip::udp::endpoint& Source) noexcept
            -> bool
        {
            return State.Limits.Sources == Prism::Contract::DatagramSourcePolicy::Any ||
                State.LastPeer == Source || State.Peers.contains(Source);
        }

        /** @brief 检查 association 封止或当前操作的取消状态。 */
        [[nodiscard]] auto IsCanceled(const AssociationState& State,
            const Net::cancellation_state& Cancellation) noexcept
            -> bool
        {
            return State.Closing || !!Cancellation.cancelled();
        }

        [[nodiscard]] auto PrepareSend(AssociationState& State, const Net::ip::udp::endpoint& Target)
            -> Prism::Fault::Failure
        {
            const auto IsV6 = Target.address().is_v6();
            const auto Opened = OpenLane(State.Lane(IsV6), IsV6);
            if (Opened.Failed())
            {
                return Opened;
            }
            return RememberPeer(State, Target);
        }

        [[nodiscard]] auto SendOwned(Operation Reservation, const Net::ip::udp::endpoint Target,
            std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult>
        {
            auto Active = std::move(Reservation);
            auto& State = *Active.State;
            const auto PreviousThrow = co_await Net::this_coro::throw_if_cancelled();
            co_await Net::this_coro::throw_if_cancelled(false);
            Prism::Contract::DatagramSendResult Result;
            try
            {
                const auto Executor = co_await Net::this_coro::executor;
                const auto Cancellation = co_await Net::this_coro::cancellation_state;
                if (Executor != State.Executor)
                    Result.Failure = {Prism::Fault::Code::InvalidArgument};
                else if (IsCanceled(State, Cancellation))
                    Result.Failure = {Prism::Fault::Code::Canceled};
                else
                {
                    const bool IsV6 = Target.address().is_v6();
                    auto& Lane = State.Lane(IsV6);
                    Result.Failure = PrepareSend(State, Target);
                    if (Result.Failure.Succeeded())
                    {
                        boost::system::error_code Error;
                        // 非阻塞 socket 直发：命中即省每包一次 IOCP 完成往返；
                        // 内核缓冲满才回退异步等待，UDP 无部分写。
                        Result.Bytes = Lane.Socket.send_to(Net::buffer(Payload.data(), Payload.size()),
                            Target, 0, Error);
                        if (Error == Net::error::would_block || Error == Net::error::try_again)
                        {
                            Error.clear();
                            Result.Bytes = co_await Lane.Socket.async_send_to(
                                Net::buffer(Payload.data(), Payload.size()), Target,
                                Net::redirect_error(Net::use_awaitable, Error));
                        }
                        Result.Failure = FromDatagramError(Error);
                        if (!Error)
                        {
                            if (Result.Bytes != Payload.size())
                                Result.Failure = {Prism::Fault::Code::IoError};
                        }
                    }
                }
            }
            catch (...)
            {
                Result.Failure = CurrentFailure();
            }
            co_await Net::this_coro::throw_if_cancelled(PreviousThrow);
            co_return Result;
        }

        [[nodiscard]] auto ReceiveOwned(Operation Reservation, const bool IsV6,
            std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult>
        {
            auto Active = std::move(Reservation);
            auto& State = *Active.State;
            const auto PreviousThrow = co_await Net::this_coro::throw_if_cancelled();
            co_await Net::this_coro::throw_if_cancelled(false);
            Prism::Contract::DatagramReceiveResult Result;
            try
            {
                const auto Executor = co_await Net::this_coro::executor;
                const auto Cancellation = co_await Net::this_coro::cancellation_state;
                if (Executor != State.Executor)
                    Result.Failure = {Prism::Fault::Code::InvalidArgument};
                else if (IsCanceled(State, Cancellation))
                    Result.Failure = {Prism::Fault::Code::Canceled};
                else
                {
                    auto& Lane = State.Lane(IsV6);
                    Result.Failure = OpenLane(Lane, IsV6);
                    while (Result.Failure.Succeeded())
                    {
                        if (IsCanceled(State, Cancellation))
                        {
                            Result.Failure = {Prism::Fault::Code::Canceled};
                            break;
                        }
                        boost::system::error_code Error;
                        Result.Bytes = co_await Lane.Socket.async_receive_from(
                            Net::buffer(Buffer.data(), Prism::Contract::DatagramAssoc::ReceiveBufferBytes),
                            Result.Source, Net::redirect_error(Net::use_awaitable, Error));
                        Result.Failure = FromDatagramError(Error);
                        if (!IsAllowedSource(State, Result.Source))
                        {
                            Result.Bytes = 0;
                            Result.Source = {};
                            if (Error)
                                break;
                            continue;
                        }
                        if (Error)
                            break;
                        if (Result.Bytes > State.Limits.MaxPayloadBytes)
                            Result.Failure = {Prism::Fault::Code::OversizedMsg};
                        break;
                    }
                }
            }
            catch (...)
            {
                Result.Failure = CurrentFailure();
            }
            co_await Net::this_coro::throw_if_cancelled(PreviousThrow);
            co_return Result;
        }

        [[nodiscard]] auto IsWouldBlock(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again;
        }

        struct LaneReadResult final
        {
            std::size_t Bytes{0U};
            boost::system::error_code Error{};
        };

        [[nodiscard]] auto WaitAndReadLane(auto& Lane, std::span<std::uint8_t> Scratch,
            Net::ip::udp::endpoint& Source)
            -> Net::awaitable<LaneReadResult>
        {
            Lane.ReadyReceiveBurst = 0;
            LaneReadResult Output{};
#ifdef _WIN32
            // Windows 上直接走原生 IOCP async_receive_from，避开 async_wait 触发的 select_reactor 64-FD 线程。
            Output.Bytes = co_await Lane.Socket.async_receive_from(
                Net::buffer(Scratch.data(), Prism::Contract::DatagramAssoc::ReceiveBufferBytes), Source,
                Net::redirect_error(Net::use_awaitable, Output.Error));
#else
            co_await Lane.Socket.async_wait(Net::socket_base::wait_read,
                Net::redirect_error(Net::use_awaitable, Output.Error));
            if (!Output.Error)
            {
                Output.Bytes = Lane.Socket.receive_from(
                    Net::buffer(Scratch.data(), Prism::Contract::DatagramAssoc::ReceiveBufferBytes), Source,
                    0, Output.Error);
            }
#endif
            co_return Output;
        }

        [[nodiscard]] auto ReceivePacketOwned(Operation Reservation, const bool IsV6,
            std::span<std::uint8_t> Scratch)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult>
        {
            auto Active = std::move(Reservation);
            auto& State = *Active.State;
            const auto PreviousThrow = co_await Net::this_coro::throw_if_cancelled();
            co_await Net::this_coro::throw_if_cancelled(false);
            Prism::Contract::DatagramPacketResult Result;
            try
            {
                const auto Executor = co_await Net::this_coro::executor;
                const auto Cancellation = co_await Net::this_coro::cancellation_state;
                if (Executor != State.Executor)
                    Result.Failure = {Prism::Fault::Code::InvalidArgument};
                else if (IsCanceled(State, Cancellation))
                    Result.Failure = {Prism::Fault::Code::Canceled};
                else
                {
                    auto& Lane = State.Lane(IsV6);
                    Result.Failure = OpenLane(Lane, IsV6);
                    bool WaitForReady = Lane.ReadyReceiveBurst >= MaxReadyReceiveBurst;
                    while (Result.Failure.Succeeded())
                    {
                        if (IsCanceled(State, Cancellation))
                        {
                            Result.Failure = {Prism::Fault::Code::Canceled};
                            break;
                        }
                        LaneReadResult Read{};
                        if (WaitForReady)
                        {
                            Read = co_await WaitAndReadLane(Lane, Scratch, Result.Source);
#ifdef _WIN32
                            if (!Read.Error)
                                WaitForReady = false;
#endif
                        }
                        else
                        {
                            Read.Bytes = Lane.Socket.receive_from(
                                Net::buffer(Scratch.data(), Prism::Contract::DatagramAssoc::ReceiveBufferBytes),
                                Result.Source, 0, Read.Error);
                        }
                        if (Read.Error)
                        {
                            if (IsCanceled(State, Cancellation))
                            {
                                Result.Failure = {Prism::Fault::Code::Canceled};
                                break;
                            }
                            if (IsWouldBlock(Read.Error))
                            {
                                WaitForReady = true;
                                continue;
                            }
                            Result.Failure = FromDatagramError(Read.Error);
                            break;
                        }
                        if (!WaitForReady)
                            ++Lane.ReadyReceiveBurst;
                        if (IsCanceled(State, Cancellation))
                        {
                            Result.Failure = {Prism::Fault::Code::Canceled};
                            break;
                        }
                        if (!IsAllowedSource(State, Result.Source))
                        {
                            Result.Source = {};
                            WaitForReady = true;
                            continue;
                        }
                        if (Read.Bytes > State.Limits.MaxPayloadBytes)
                        {
                            Result.Failure = {Prism::Fault::Code::OversizedMsg};
                            break;
                        }
                        Result.Payload.assign(Scratch.begin(), Scratch.begin() + Read.Bytes);
                        break;
                    }
                }
            }
            catch (...)
            {
                Result.Failure = CurrentFailure();
            }
            co_await Net::this_coro::throw_if_cancelled(PreviousThrow);
            co_return Result;
        }

        /** @brief 在排空期间设置标记并在退出时清除。 */
        struct DrainGuard final
        {
            explicit DrainGuard(AssociationState& Value) noexcept : State(Value)
            {
                State.Draining = true;
            }

            ~DrainGuard() noexcept
            {
                State.Draining = false;
            }

            AssociationState& State;
        };

        [[nodiscard]] auto DrainOwned(std::shared_ptr<AssociationState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            std::expected<void, Prism::Fault::Failure> Result;
            try
            {
                const auto Executor = co_await Net::this_coro::executor;
                const auto Cancellation = co_await Net::this_coro::cancellation_state;
                if (Executor != State->Executor)
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                else if (!State->Closing)
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                else if (State->Draining)
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                else
                {
                    DrainGuard Guard(*State);
                    while (State->Active != 0)
                    {
                        if (State->CancelFailure.Failed())
                        {
                            Result = std::unexpected(State->CancelFailure);
                            break;
                        }
                        if (State->WakeFailure.Failed())
                        {
                            Result = std::unexpected(State->WakeFailure);
                            break;
                        }
                        if (!!Cancellation.cancelled())
                        {
                            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                            break;
                        }
                        boost::system::error_code Error;
                        // 关闭路径的兜底期限使异常唤醒失败也能被等待者观察；不推断预约已经退休。
                        State->Wake.expires_after(std::chrono::seconds(5));
                        co_await State->Wake.async_wait(Net::redirect_error(Net::use_awaitable, Error));
                        if (Error)
                        {
                            if (Error != Net::error::operation_aborted)
                            {
                                Result = std::unexpected(
                                    Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                                break;
                            }
                        }
                    }
                    if (State->Active == 0)
                    {
                        const auto Closed = State->FinishClose();
                        if (!Closed && Result)
                            Result = std::unexpected(Closed.error());
                    }
                    if (Result)
                    {
                        if (State->CancelFailure.Failed())
                            Result = std::unexpected(State->CancelFailure);
                        else if (State->WakeFailure.Failed())
                            Result = std::unexpected(State->WakeFailure);
                        else if (!!Cancellation.cancelled())
                            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                    }
                }
            }
            catch (...)
            {
                Result = std::unexpected(CurrentFailure());
            }
            co_return Result;
        }

        /** @brief 实现包关联接口并持有共享关联状态。 */
        class OutAssoc final : public Prism::Contract::DatagramAssoc
        {
        public:
            explicit OutAssoc(std::shared_ptr<AssociationState> Value) : State_(std::move(Value))
            {
            }

            ~OutAssoc() override
            {
                (void)Close();
            }

            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override
            {
                return State_->Executor;
            }

            [[nodiscard]] auto TrySend(const Net::ip::udp::endpoint& Target,
                std::span<const std::uint8_t> Payload)
                -> Prism::Contract::DatagramSendResult override
            {
                if (!IsValidTarget(Target))
                    return {0, {Prism::Fault::Code::InvalidArgument}};
                if (!Prism::Network::IsAllowedOutboundAddress(Target.address(), State_->Policy))
                    return {0, {Prism::Fault::Code::Forbidden}};
                if (Payload.size() > State_->Limits.MaxPayloadBytes)
                    return {0, {Prism::Fault::Code::OversizedMsg}};
                const auto IsV6 = Target.address().is_v6();
                auto Reservation = Reserve(State_, IsV6, true);
                if (!Reservation)
                    return {0, Reservation.error()};
                try
                {
                    if (const auto Failure = PrepareSend(*State_, Target); Failure.Failed())
                        return {0, Failure};
                    boost::system::error_code Error;
                    const auto Bytes = State_->Lane(IsV6).Socket.send_to(
                        Net::buffer(Payload.data(), Payload.size()), Target, 0, Error);
                    if (IsWouldBlock(Error))
                        return {0, {Prism::Fault::Code::WouldBlock}};
                    if (!Error && Bytes != Payload.size())
                        return {Bytes, {Prism::Fault::Code::IoError}};
                    return {Bytes, FromDatagramError(Error)};
                }
                catch (...)
                {
                    return {0, CurrentFailure()};
                }
            }

            [[nodiscard]] auto Send(Net::ip::udp::endpoint Target, std::span<const std::uint8_t> Payload)
                -> Net::awaitable<Prism::Contract::DatagramSendResult> override
            {
                if (!IsValidTarget(Target))
                    return SendFailure({Prism::Fault::Code::InvalidArgument});
                if (!Prism::Network::IsAllowedOutboundAddress(Target.address(), State_->Policy))
                    return SendFailure({Prism::Fault::Code::Forbidden});
                if (Payload.size() > State_->Limits.MaxPayloadBytes)
                    return SendFailure({Prism::Fault::Code::OversizedMsg});
                auto Reservation = Reserve(State_, Target.address().is_v6(), true);
                if (!Reservation)
                    return SendFailure(Reservation.error());
                return SendOwned(std::move(*Reservation), Target, Payload);
            }

            [[nodiscard]] auto Receive(const Prism::Contract::DatagramAddressFamily Family,
                std::span<std::uint8_t> Buffer)
                -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
            {
                if (!IsValidFamily(Family))
                    return ReceiveFailure({Prism::Fault::Code::InvalidArgument});
                if (Buffer.size() < ReceiveBufferBytes)
                    return ReceiveFailure({Prism::Fault::Code::InvalidArgument});
                const bool IsV6 = Family == Prism::Contract::DatagramAddressFamily::Ipv6;
                auto Reservation = Reserve(State_, IsV6, false);
                if (!Reservation)
                    return ReceiveFailure(Reservation.error());
                return ReceiveOwned(std::move(*Reservation), IsV6, Buffer);
            }

            [[nodiscard]] auto ReceivePacket(const Prism::Contract::DatagramAddressFamily Family,
                std::span<std::uint8_t> Scratch)
                -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
            {
                if (!IsValidFamily(Family))
                    return ReceivePacketFailure({Prism::Fault::Code::InvalidArgument});
                if (Scratch.size() < ReceiveBufferBytes)
                    return ReceivePacketFailure({Prism::Fault::Code::InvalidArgument});
                const bool IsV6 = Family == Prism::Contract::DatagramAddressFamily::Ipv6;
                auto Reservation = Reserve(State_, IsV6, false);
                if (!Reservation)
                    return ReceivePacketFailure(Reservation.error());
                return ReceivePacketOwned(std::move(*Reservation), IsV6, Scratch);
            }

            [[nodiscard]] auto Close() noexcept
                -> std::expected<void, Prism::Fault::Failure> override
            {
                if (!State_ || State_->ClosePosted.exchange(true, std::memory_order_acq_rel))
                {
                    return {};
                }
                const auto State = State_;
                State->Closing.store(true, std::memory_order_release);
                try
                {
                    Net::post(State->Executor,
                        [State]
                        {
                            const auto Requested = State->RequestClose();
                            if (!Requested)
                                State->ClosePosted.store(false, std::memory_order_release);
                        });
                    return {};
                }
                catch (const std::bad_alloc&)
                {
                    State_->ClosePosted.store(false, std::memory_order_release);
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
                }
                catch (...)
                {
                    State_->ClosePosted.store(false, std::memory_order_release);
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                }
            }

            [[nodiscard]] auto Drain()
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
            {
                // Drain 是关闭后完成资源退休的不可取消阶段；继承调用方的 canceled state
                // 会把仍在收尾的正常关闭误报为取消，并绕过保留引用检查。
                co_await Net::this_coro::throw_if_cancelled(false);
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                // Close 为跨线程安全先投递关闭状态；Drain 必须让该前置任务先执行。
                co_await Net::post(State_->Executor, Net::use_awaitable);
                co_return co_await DrainOwned(State_);
            }

        private:
            std::shared_ptr<AssociationState> State_;
        };
    } // namespace

    AssocFactory::AssocFactory(std::shared_ptr<Prism::Network::Dns::Resolver> Resolver,
        const OutboundPolicy Policy)
        : Resolver_(std::move(Resolver)), Policy_(Policy)
    {
    }

    auto AssocFactory::Open(Net::any_io_executor Executor,
        const Prism::Contract::DatagramAssociationLimits Limits)
        -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssoc>, Prism::Fault::Failure>
    {
        if (!Executor)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        if (!HasValidLimits(Limits))
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        try
        {
            auto State = std::make_shared<AssociationState>(std::move(Executor), Limits, Policy_);
            return std::unique_ptr<Prism::Contract::DatagramAssoc>(
                std::make_unique<OutAssoc>(std::move(State)));
        }
        catch (...)
        {
            return std::unexpected(CurrentFailure());
        }
    }

    auto AssocFactory::Resolve(Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        return ResolveOwned(Resolver_, Policy_, std::move(Target));
    }

    auto AssocFactory::ResolveOwned(std::shared_ptr<Prism::Network::Dns::Resolver> Resolver,
        const OutboundPolicy Policy, Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        const auto PreviousThrow = co_await Net::this_coro::throw_if_cancelled();
        co_await Net::this_coro::throw_if_cancelled(false);
        std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure> Result;
        try
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            else if (Target.Host.Empty())
                Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            else if (Target.Port == 0)
                Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            else if (const auto Literal = Prism::Network::IpAddress(Target.Host))
            {
                if (!Prism::Network::IsAllowedOutboundAddress(*Literal, Policy))
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Forbidden});
                else
                    Result = Net::ip::udp::endpoint(*Literal, Target.Port);
            }
            else if (const auto* Domain = std::get_if<Prism::Network::DomainName>(&Target.Host.Get()))
            {
                if (!Resolver)
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
                else
                {
                    const auto Addresses = co_await Resolver->AsyncResolve(Domain->View());
                    if (!Addresses)
                    {
                        if (Policy != Prism::Network::OutboundPolicy::AllowAll &&
                            Addresses.error().Code == Prism::Fault::Code::Blocked)
                        {
                            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Forbidden});
                        }
                        else
                        {
                            Result = std::unexpected(Addresses.error());
                        }
                    }
                    else if (Addresses->Empty())
                        Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
                    else
                    {
                        std::optional<Net::ip::address> Selected;
                        std::size_t BlockedCount = 0;
                        for (const auto& Candidate : *Addresses)
                        {
                            if (!Prism::Network::IsAllowedOutboundAddress(Candidate, Policy))
                            {
                                ++BlockedCount;
                                continue;
                            }
                            Selected = Candidate;
                            break;
                        }
                        if (Selected)
                            Result = Net::ip::udp::endpoint(*Selected, Target.Port);
                        else if (BlockedCount > 0U)
                            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Forbidden});
                        else
                            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
                    }
                }
            }
            else
                Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::UnsupportedAddress});
        }
        catch (...)
        {
            Result = std::unexpected(CurrentFailure());
        }
        co_await Net::this_coro::throw_if_cancelled(PreviousThrow);
        co_return Result;
    }
} // namespace Prism::Network
