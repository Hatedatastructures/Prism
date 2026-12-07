/** @file PathCbTest.cpp @brief 原生 QUIC 路径验证和迁移回调测试。 */
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Protocols/Transport/Quic/Engine/Connection.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Hooks.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Types.hpp>

#include <boost/asio/error.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>

#include "LoopHelp.hpp"

namespace Prism::Quic::Detail
{
    /** @brief 供路径迁移测试读取和设置连接状态。 */
    struct NativePathTestAccess final
    {
        static auto SetPeer(QuicSession& Owner, const Udp::endpoint& Value)
            -> void
        {
            Owner.Peer_ = Value;
        }

        [[nodiscard]] static auto Peer(const QuicSession& Owner)
            -> Udp::endpoint
        {
            return Owner.Peer_;
        }

        static auto SetLocal(QuicSession& Owner, const Udp::endpoint& Value)
            -> void
        {
            Owner.LocalEndpoint_ = Value;
        }

        [[nodiscard]] static auto Local(const QuicSession& Owner)
            -> Udp::endpoint
        {
            return Owner.LocalEndpoint_.value_or(Udp::endpoint{});
        }

        [[nodiscard]] static auto HasCandidate(const QuicSession& Owner) noexcept
            -> bool
        {
            return Owner.Paths_.Candidate.has_value();
        }

        [[nodiscard]] static auto BoundedFailure(const QuicSession& Owner)
            -> Prism::Fault::Failure
        {
            return Owner.BoundedFailure_.Load();
        }

        [[nodiscard]] static auto PendingFlush(const QuicSession& Owner) noexcept
            -> bool
        {
            return Owner.FlushPending_;
        }

        [[nodiscard]] static auto FastDatagramUnavailable(QuicSession& Owner)
            -> bool
        {
            std::error_code Error;
            const std::array<std::byte, 1> Data{std::byte{0x01}};
            return Owner.TryWriteDatagramFast(Data, Error) == FastDatagramWrite::Unavailable;
        }

        static auto QueueFlush(QuicSession& Owner)
            -> void
        {
            Owner.QueueFlush();
        }

        [[nodiscard]] static auto OutboundSize(const QuicSession& Owner)
            -> std::size_t
        {
            return Owner.Outbound_.size();
        }

        [[nodiscard]] static auto QueueSelectedForInspection(QuicSession& Owner, const ngtcp2_path& Path)
            -> std::expected<Udp::endpoint, Prism::Fault::Failure>
        {
            Owner.Sending_ = true;
            QuicSession::OutboundReservation Reservation{Owner, false};
            const auto Queued = Reservation.Queue(1, Path);
            Owner.Sending_ = false;
            if (!Queued)
                return std::unexpected(Queued.error());
            return Owner.Outbound_.front().Peer;
        }

        [[nodiscard]] static auto QueuedPeer(const QuicSession& Owner)
            -> Udp::endpoint
        {
            return Owner.Outbound_.front().Peer;
        }
    };

    /** @brief 记录路径变更回调参数和调用时的连接地址。 */
    struct PathChangeObserver final
    {
        QuicSession* Owner{nullptr};
        bool Called{false};
        bool SawAuthoritativePeer{false};
        boost::asio::ip::udp::endpoint Current;
        boost::asio::ip::udp::endpoint Candidate;

        auto operator()(const boost::asio::ip::udp::endpoint& CurrentValue,
            const boost::asio::ip::udp::endpoint& CandidateValue)
            -> std::expected<void, Prism::Fault::Failure>
        {
            Called = true;
            Current = CurrentValue;
            Candidate = CandidateValue;
            SawAuthoritativePeer = Owner && NativePathTestAccess::Peer(*Owner) == CurrentValue;
            return {};
        }
    };

    /** @brief 检查路径变更回调重入时的发送行为。 */
    struct ReentrantPathObserver final
    {
        QuicSession* Owner{nullptr};
        bool Called{false};
        bool FastUnavailable{false};

        auto operator()(const boost::asio::ip::udp::endpoint&, const boost::asio::ip::udp::endpoint&)
            -> std::expected<void, Prism::Fault::Failure>
        {
            Called = true;
            FastUnavailable = NativePathTestAccess::FastDatagramUnavailable(*Owner);
            NativePathTestAccess::QueueFlush(*Owner);
            return {};
        }
    };
} // namespace Prism::Quic::Detail

namespace
{
    using Prism::Quic::ServerOptions;
    using Prism::Quic::Detail::NativePathTestAccess;
    using Prism::Quic::Detail::QuicSession;

    [[nodiscard]] auto MakeConnection(Net::io_context& Ioc, ServerOptions::PeerChangeHandler Handler)
        -> std::shared_ptr<QuicSession>
    {
        auto Socket = std::make_shared<Net::ip::udp::socket>(Ioc);
        ServerOptions Options;
        Options.Executor = Ioc.get_executor();
        Options.Socket = std::move(Socket);
        Options.OnPeerChange = std::move(Handler);
        return std::make_shared<QuicSession>(Options);
    }

    [[nodiscard]] auto LoopbackEndpoint(const std::uint16_t Port)
        -> Net::ip::udp::endpoint
    {
        return {Net::ip::address_v4::loopback(), Port};
    }

    auto ConfigurePath(ngtcp2_path_storage& Storage, const Net::ip::udp::endpoint& Local,
        const Net::ip::udp::endpoint& Peer)
        -> void
    {
        (void)Prism::Quic::Detail::MakePath(Storage, Local, Peer);
    }

    auto InvokeSuccessPath(QuicSession& Connection, ngtcp2_path_storage& Candidate,
        ngtcp2_path_storage& Fallback)
        -> void
    {
        const auto Callbacks = Prism::Quic::Detail::QuicHooks::MakeCallbacks(true);
        ASSERT_NE(Callbacks.begin_path_validation, nullptr);
        ASSERT_NE(Callbacks.path_validation, nullptr);
        EXPECT_EQ(Callbacks.begin_path_validation(nullptr, 0, &Candidate.path, &Fallback.path, &Connection),
            0);
        EXPECT_EQ(Callbacks.path_validation(nullptr, 0, &Candidate.path, &Fallback.path,
                      NGTCP2_PATH_VALIDATION_RESULT_SUCCESS, &Connection),
            0);
    }

    TEST(NativePathMigration, ValidatedCandidateCommitsOnlyAfterHandlerSuccess)
    {
        Net::io_context Ioc;
        Prism::Quic::Detail::PathChangeObserver Observer;
        auto Connection = MakeConnection(Ioc,
            [&Observer](const auto& Current, const auto& Candidate) { return Observer(Current, Candidate); });
        Observer.Owner = Connection.get();

        const auto OldLocal = LoopbackEndpoint(4400);
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto CandidateLocal = LoopbackEndpoint(4400);
        const auto CandidatePeer = LoopbackEndpoint(4600);
        NativePathTestAccess::SetLocal(*Connection, OldLocal);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, CandidateLocal, CandidatePeer);
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, OldLocal, OldPeer);
        InvokeSuccessPath(*Connection, Candidate, Fallback);

        EXPECT_TRUE(Observer.Called);
        EXPECT_TRUE(Observer.SawAuthoritativePeer);
        EXPECT_EQ(Observer.Current, OldPeer);
        EXPECT_EQ(Observer.Candidate, CandidatePeer);
        EXPECT_EQ(NativePathTestAccess::Peer(*Connection), CandidatePeer);
        EXPECT_EQ(NativePathTestAccess::Local(*Connection), CandidateLocal);
        EXPECT_FALSE(NativePathTestAccess::HasCandidate(*Connection));
    }

    TEST(NativePathMigration, HandlerFailureRollsBackPeerAndPreservesTypedFailure)
    {
        Net::io_context Ioc;
        const Prism::Fault::Failure Expected{Prism::Fault::Code::ResourceUnavailable,
            std::make_error_code(std::errc::not_enough_memory)};
        auto Connection = MakeConnection(Ioc, [Expected](const auto&, const auto&)
            { return std::expected<void, Prism::Fault::Failure>{std::unexpected(Expected)}; });

        const auto OldLocal = LoopbackEndpoint(4400);
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto CandidatePeer = LoopbackEndpoint(4600);
        NativePathTestAccess::SetLocal(*Connection, OldLocal);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, OldLocal, CandidatePeer);
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, OldLocal, OldPeer);
        const auto Callbacks = Prism::Quic::Detail::QuicHooks::MakeCallbacks(true);
        ASSERT_EQ(
            Callbacks.begin_path_validation(nullptr, 0, &Candidate.path, &Fallback.path, Connection.get()),
            0);
        EXPECT_EQ(Callbacks.path_validation(nullptr, 0, &Candidate.path, &Fallback.path,
                      NGTCP2_PATH_VALIDATION_RESULT_SUCCESS, Connection.get()),
            NGTCP2_ERR_CALLBACK_FAILURE);

        EXPECT_EQ(NativePathTestAccess::Peer(*Connection), OldPeer);
        EXPECT_EQ(NativePathTestAccess::Local(*Connection), OldLocal);
        EXPECT_FALSE(NativePathTestAccess::HasCandidate(*Connection));
        const auto Actual = NativePathTestAccess::BoundedFailure(*Connection);
        EXPECT_EQ(Actual.Code, Expected.Code);
        EXPECT_EQ(Actual.Native, Expected.Native);
    }

    TEST(NativePathMigration, HandlerExceptionRollsBackWithoutHalfMigration)
    {
        Net::io_context Ioc;
        auto Connection =
            MakeConnection(Ioc, [](const auto&, const auto&) -> std::expected<void, Prism::Fault::Failure>
                { throw std::runtime_error("peer change rejected"); });

        const auto OldLocal = LoopbackEndpoint(4400);
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto CandidatePeer = LoopbackEndpoint(4600);
        NativePathTestAccess::SetLocal(*Connection, OldLocal);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, OldLocal, CandidatePeer);
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, OldLocal, OldPeer);
        const auto Callbacks = Prism::Quic::Detail::QuicHooks::MakeCallbacks(true);
        ASSERT_EQ(
            Callbacks.begin_path_validation(nullptr, 0, &Candidate.path, &Fallback.path, Connection.get()),
            0);
        EXPECT_EQ(Callbacks.path_validation(nullptr, 0, &Candidate.path, &Fallback.path,
                      NGTCP2_PATH_VALIDATION_RESULT_SUCCESS, Connection.get()),
            NGTCP2_ERR_CALLBACK_FAILURE);

        EXPECT_EQ(NativePathTestAccess::Peer(*Connection), OldPeer);
        EXPECT_EQ(NativePathTestAccess::Local(*Connection), OldLocal);
        EXPECT_FALSE(NativePathTestAccess::HasCandidate(*Connection));
        EXPECT_EQ(NativePathTestAccess::BoundedFailure(*Connection).Code, Prism::Fault::Code::Blocked);
    }

    TEST(NativePathMigration, FailedValidationKeepsAuthoritativePathAndSkipsHandler)
    {
        Net::io_context Ioc;
        Prism::Quic::Detail::PathChangeObserver Observer;
        auto Connection = MakeConnection(Ioc,
            [&Observer](const auto& Current, const auto& Candidate) { return Observer(Current, Candidate); });
        Observer.Owner = Connection.get();

        const auto OldLocal = LoopbackEndpoint(4400);
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto CandidatePeer = LoopbackEndpoint(4600);
        NativePathTestAccess::SetLocal(*Connection, OldLocal);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, OldLocal, CandidatePeer);
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, OldLocal, OldPeer);
        const auto Callbacks = Prism::Quic::Detail::QuicHooks::MakeCallbacks(true);
        ASSERT_EQ(
            Callbacks.begin_path_validation(nullptr, 0, &Candidate.path, &Fallback.path, Connection.get()),
            0);
        EXPECT_EQ(Callbacks.path_validation(nullptr, 0, &Candidate.path, &Fallback.path,
                      NGTCP2_PATH_VALIDATION_RESULT_FAILURE, Connection.get()),
            0);

        EXPECT_FALSE(Observer.Called);
        EXPECT_EQ(NativePathTestAccess::Peer(*Connection), OldPeer);
        EXPECT_EQ(NativePathTestAccess::Local(*Connection), OldLocal);
        EXPECT_FALSE(NativePathTestAccess::HasCandidate(*Connection));
    }

    TEST(NativePathMigration, CallbackReentryDefersEncodingAndLeavesQueuesUntouched)
    {
        Net::io_context Ioc;
        Prism::Quic::Detail::ReentrantPathObserver Observer;
        auto Connection = MakeConnection(Ioc,
            [&Observer](const auto& Current, const auto& Candidate) { return Observer(Current, Candidate); });
        Observer.Owner = Connection.get();
        NativePathTestAccess::SetPeer(*Connection, LoopbackEndpoint(4500));

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, LoopbackEndpoint(4400), LoopbackEndpoint(4600));
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, LoopbackEndpoint(4400), LoopbackEndpoint(4500));
        InvokeSuccessPath(*Connection, Candidate, Fallback);

        EXPECT_TRUE(Observer.Called);
        EXPECT_TRUE(Observer.FastUnavailable);
        EXPECT_TRUE(NativePathTestAccess::PendingFlush(*Connection));
        EXPECT_EQ(NativePathTestAccess::OutboundSize(*Connection), 0U);
    }

    TEST(NativePathMigration, QueuedPacketSnapshotsSelectedPathPeer)
    {
        Net::io_context Ioc;
        auto Connection = MakeConnection(Ioc, {});
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto SelectedPeer = LoopbackEndpoint(4700);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Selected{};
        ConfigurePath(Selected, LoopbackEndpoint(4400), SelectedPeer);
        const auto Queued = NativePathTestAccess::QueueSelectedForInspection(*Connection, Selected.path);
        ASSERT_TRUE(Queued);
        EXPECT_EQ(*Queued, SelectedPeer);
        EXPECT_EQ(NativePathTestAccess::QueuedPeer(*Connection), SelectedPeer);
    }

    TEST(NativePathMigration, ExpiredConfirmationCannotAuthorizeFreshValidation)
    {
        using Prism::Quic::Detail::PathCandidate;
        using Prism::Quic::Detail::PathState;
        const PathCandidate Original{LoopbackEndpoint(4400), LoopbackEndpoint(4500)};
        PathState State;
        State.Confirm(Original);
        ngtcp2_path_storage Path{};
        ConfigurePath(Path, Original.Local, Original.Peer);
        EXPECT_TRUE(State.CanRestore(&Path.path, Original));
        State.Begin(Original, true);
        EXPECT_FALSE(State.CanRestore(&Path.path, Original));
        State.Candidate.reset();
        EXPECT_FALSE(State.CanRestore(&Path.path, Original));
    }

    TEST(NativePathMigration, SuccessFallbackProbeKeepsConfirmedHistory)
    {
        using Prism::Quic::Detail::PathCandidate;
        using Prism::Quic::Detail::PathState;
        const PathCandidate Original{LoopbackEndpoint(4400), LoopbackEndpoint(4500)};
        PathState State;
        State.Confirm(Original);
        ngtcp2_path_storage Path{};
        ConfigurePath(Path, Original.Local, Original.Peer);
        State.Reading = true;
        State.ExpectFallback(&Path.path);
        State.Begin(Original, false);
        State.EndRead();
        EXPECT_FALSE(State.Candidate);
        EXPECT_TRUE(State.CanRestore(&Path.path, Original));
        State.Begin(Original, true);
        State.Candidate.reset();
        EXPECT_FALSE(State.CanRestore(&Path.path, Original));
    }

    TEST(NativePathMigration, RecentlyConfirmedPathRemainsInBoundedHistory)
    {
        using Prism::Quic::Detail::PathCandidate;
        using Prism::Quic::Detail::PathState;
        const auto Local = LoopbackEndpoint(4400);
        const PathCandidate First{Local, LoopbackEndpoint(4500)};
        const PathCandidate Second{Local, LoopbackEndpoint(4501)};
        PathState State;
        State.Confirm(First);
        State.Confirm(Second);
        State.Confirm({Local, LoopbackEndpoint(4502)});
        State.Confirm({Local, LoopbackEndpoint(4503)});
        State.Confirm({Local, LoopbackEndpoint(4504)});
        State.Confirm(First);
        State.Confirm({Local, LoopbackEndpoint(4505)});
        EXPECT_TRUE(State.IsConfirmed(First));
        EXPECT_FALSE(State.IsConfirmed(Second));
    }

} // namespace
