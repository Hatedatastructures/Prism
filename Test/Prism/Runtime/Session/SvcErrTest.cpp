/**
 * @file SvcErrTest.cpp
 * @brief 验证会话数据面保留原生失败并在拒绝复用入口后等待真实活动排空。
 */

#include "LifeHelp.hpp"

#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Protocols/Common/ProtoAct.hpp>
#include <Prism/Runtime/GenPublish.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>

namespace
{
    /** @brief 模拟用于准入失败测试的多路复用会话。 */
    class RejectedMuxProbe final : public Prism::Contract::MuxSession
    {
    public:
        RejectedMuxProbe(Prism::SharedIoCarrier Transport, std::shared_ptr<ByteChannel> Closed)
            : Activity_(std::make_shared<Prism::Protocols::ProtoAct>(Transport->Executor())),
              Closed_(std::move(Closed))
        {
        }

        auto Run(Prism::Contract::MuxRootRequest)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            RunCalled = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Activity_->IsRetired();
        }

        auto Cancel() noexcept
            -> void override
        {
            CancelCalled = true;
            Activity_->Seal();
        }

        auto Close() noexcept
            -> void override
        {
            CloseCalled = true;
            Activity_->Seal();
            (void)Closed_->try_send(boost::system::error_code{});
        }

        bool RunCalled{false};
        bool CancelCalled{false};
        bool CloseCalled{false};
        std::shared_ptr<Prism::Protocols::ProtoAct> Activity_;

    private:
        std::shared_ptr<ByteChannel> Closed_;
    };

    /** @brief 保存多路复用准入失败测试的载体和代次状态。 */
    struct RejectedMuxAdmissionState final
    {
        std::shared_ptr<Prism::MemStream> Client;
        std::shared_ptr<Prism::MemStream> Inbound;
        std::shared_ptr<RejectedMuxProbe> Mux;
        std::shared_ptr<Prism::Runtime::GenPublish> Publisher;
        std::shared_ptr<ByteChannel> Closed;
        std::shared_ptr<ByteChannel> Finished;
        std::shared_ptr<Prism::Account::AccountRuntime> Runtime;
        std::optional<Prism::Protocols::ProtoAct::Reservation> Reservation;
        Prism::Contract::ProtocolDataPlane Plane;
        std::optional<Prism::Contract::AcceptOutcome> Outcome;
        Prism::Fault::Failure PrepareFailure;
        std::uint32_t ActiveDuringDrain{0};
        std::uint32_t ActiveAfterDrain{0};
        bool SetupReady{false};
        bool Prepared{false};
        bool ReservationReady{false};
        bool InboundOpenDuringDrain{false};
        bool InboundOpenAfterDrain{true};
    };

    auto RunRejectedMuxAdmission(std::shared_ptr<RejectedMuxAdmissionState> State)
        -> Net::awaitable<void>
    {
        auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(State->Inbound);
        if (!Prepared)
        {
            State->PrepareFailure = Prepared.error();
            (void)State->Closed->try_send(boost::system::error_code{});
        }
        else
        {
            State->Prepared = true;
            auto Admission = std::move(*Prepared);
            State->Outcome = co_await Admission.Admit(std::move(State->Plane));
        }
        (void)State->Finished->try_send(boost::system::error_code{});
    }

    auto RunRejectedMuxAdmissionScenario(Net::io_context& Io,
                                         std::shared_ptr<RejectedMuxAdmissionState> State)
        -> Net::awaitable<void>
    {
        auto [Client, Inbound] = Prism::MakeMemoryPair(Io.get_executor());
        State->Client = std::make_shared<Prism::MemStream>(std::move(Client));
        State->Inbound = std::make_shared<Prism::MemStream>(std::move(Inbound));
        State->Closed = MakeReleaseChannel(Io.get_executor());
        State->Finished = MakeReleaseChannel(Io.get_executor());
        State->Mux = std::make_shared<RejectedMuxProbe>(State->Inbound, State->Closed);

        auto Directory = Prism::Testing::ProviderAccount(Prism::Account::Credential::Password("rejected-mux"),
                                                         Prism::AccountId{7111}, {.MaxConnections = 1});
        const auto Record = Directory->Store->FindById(Prism::AccountId{7111});
        if (!Record)
            co_return;
        State->Runtime = Record->Runtime();
        State->Publisher = Directory->Publication;
        if (!State->Publisher)
            co_return;
        auto AuthResult = Directory->Authenticator->Authenticate(Prism::AuthenticationRequest{
            .AccountId = {},
            .Identity = {},
            .Credential = Prism::Account::CredentialView::Password("rejected-mux"),
            .Rate = {}});
        if (!AuthResult || !*AuthResult)
            co_return;

        State->Plane.ProtocolAuthenticated = true;
        State->Plane.AccountLease = std::move(*AuthResult);
        // 缺少 AccountId 是本用例刻意构造的 typed plane 违规，触发正式 Admission 拒绝。
        State->Plane.Root = Prism::Contract::MuxRootDataPlane{State->Inbound, State->Mux};
        auto Reservation = State->Mux->Activity_->TryBegin();
        if (Reservation)
        {
            State->ReservationReady = true;
            State->Reservation.emplace(std::move(*Reservation));
        }
        State->SetupReady = true;

        Net::co_spawn(Io, RunRejectedMuxAdmission(State), Net::detached);
        boost::system::error_code Error;
        co_await State->Closed->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        State->ActiveDuringDrain = State->Runtime->ActiveConnections();
        State->InboundOpenDuringDrain = State->Inbound->IsOpen();
        if (State->Reservation)
        {
            State->Reservation->Complete();
            State->Reservation.reset();
        }
        Error.clear();
        co_await State->Finished->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        State->ActiveAfterDrain = State->Runtime->ActiveConnections();
        State->InboundOpenAfterDrain = State->Inbound->IsOpen();
    }

    auto MakeSessionOptions(Net::any_io_executor Executor)
        -> Prism::Runtime::SessionOptions
    {
        Prism::Runtime::SessionOptions Options;
        Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>();
        Options.Control = std::make_shared<Prism::Runtime::SessCtrl>(std::move(Executor));
        return Options;
    }

    auto AcceptTypedDatagram(std::shared_ptr<bool> ServiceCalled,
                             std::shared_ptr<Prism::Fault::Failure> RunFailure,
                             Prism::SharedIoCarrier Inbound)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        Prism::Contract::DatagramDataPlane Datagram;
        Datagram.Transport = Inbound;
        Datagram.Session = std::make_shared<Prism::Testing::DatagramSession>(
            Inbound,
            [ServiceCalled, RunFailure]() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
            {
                *ServiceCalled = true;
                if (RunFailure && RunFailure->Failed())
                {
                    co_return std::unexpected(*RunFailure);
                }
                co_return std::expected<void, Prism::Fault::Failure>{};
            });
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = std::move(Datagram);
        auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(std::move(Inbound));
        if (!Prepared)
        {
            co_return std::unexpected(Prepared.error());
        }
        co_return co_await Prepared->Admit(std::move(Plane));
    }

    /** @brief 为数据报服务失败测试创建类型化准入结果。 */
    struct TypedDatagramFactory final
    {
        std::shared_ptr<bool> ServiceCalled;
        std::shared_ptr<Prism::Fault::Failure> RunFailure;

        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            return AcceptTypedDatagram(ServiceCalled, RunFailure, std::move(Input.Inbound));
        }
    };

    /** @brief 持有数据报服务失败测试的会话、载体和结果。 */
    struct TypedDatagramRequest final
    {
        std::shared_ptr<Prism::Runtime::Session> Session;
        std::shared_ptr<Prism::MemStream> Client;
        std::shared_ptr<Prism::MemStream> Server;
        std::shared_ptr<Prism::Fault::Failure> Result;
    };

    auto RunTypedDatagram(TypedDatagramRequest Request)
        -> Net::awaitable<void>
    {
        const std::string Greeting("\x05\x01\x00", 3);
        std::error_code ErrorCode;
        const auto Write = co_await Request.Client->WriteSome(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Greeting.data()), Greeting.size()));
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        EXPECT_FALSE(ErrorCode);
        *Request.Result = co_await Request.Session->Run(Request.Server);
    }

    /** @brief 模拟资源已物理退休但 drain 返回历史 I/O 错误的接入 owner。 */
    class RetiredAdmissionFailure final : public Prism::Contract::Ingress::SessionRetirementOwner
    {
    public:
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            Retired_ = true;
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

    private:
        bool Retired_{false};
    };

    /** @brief 模拟排空失败且还没有物理退休回执的接入 owner。 */
    class BlockedAdmission final : public Prism::Contract::Ingress::SessionRetirementOwner
    {
    public:
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }
    };

    /** @brief 为准入退休失败测试创建入站接受结果。 */
    struct AdmissionFactory final
    {
        std::weak_ptr<Prism::Contract::Ingress::SessionRetirementOwner> Owner;

        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            Prism::Contract::DatagramDataPlane Datagram;
            Datagram.Transport = Input.Inbound;
            Datagram.Session = std::make_shared<Prism::Testing::DatagramSession>(
                Input.Inbound, []() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
                { co_return std::expected<void, Prism::Fault::Failure>{}; });
            Prism::Contract::ProtocolDataPlane Plane;
            Plane.Root = std::move(Datagram);
            Plane.AdmissionOwner = Owner.lock();
            co_return Plane;
        }
    };

    /** @brief 底层活动已退出，但 drain 仍报告历史原生错误。 */
    class RetiredDatagramActivity final : public Prism::Contract::CarrAct
    {
    public:
        explicit RetiredDatagramActivity(Net::any_io_executor Executor)
            : Inner_(std::make_shared<Prism::Protocols::ProtoAct>(std::move(Executor)))
        {
        }

        auto Seal() noexcept
            -> void override
        {
            Inner_->Seal();
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Inner_->IsRetired();
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            auto Result = co_await Inner_->Drain();
            if (!Result)
                co_return std::unexpected(Result.error());
            co_return std::unexpected(
                Prism::Fault::FromNative(std::make_error_code(std::errc::connection_aborted)));
        }

    private:
        std::shared_ptr<Prism::Protocols::ProtoAct> Inner_;
    };

    /** @brief 提供用于退休失败测试的数据报会话。 */
    class RetiredDatagramFailure final : public Prism::Contract::DgramSess
    {
    public:
        explicit RetiredDatagramFailure(Net::any_io_executor Executor)
            : Activity_(std::make_shared<RetiredDatagramActivity>(std::move(Executor)))
        {
        }

        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        auto Cancel() noexcept
            -> void override
        {
            Activity_->Seal();
        }

        auto Close() noexcept
            -> void override
        {
            Activity_->Seal();
        }

    private:
        std::shared_ptr<RetiredDatagramActivity> Activity_;
    };

    /** @brief 创建用于退休失败测试的数据报会话并保留观察引用。 */
    struct RetiredDatagramFactory final
    {
        std::shared_ptr<std::weak_ptr<RetiredDatagramFailure>> Observer;

        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            auto Datagram = std::make_shared<RetiredDatagramFailure>(Input.Inbound->Executor());
            *Observer = Datagram;
            Prism::Contract::ProtocolDataPlane Plane;
            Plane.Root = Prism::Contract::DatagramDataPlane{Input.Inbound, std::move(Datagram)};
            co_return Plane;
        }
    };
}

TEST(SessionDataPlane, DatagramRunPreservesNativeFailure)
{
    Net::io_context Ioc;
    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Ioc.get_executor());
    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
    auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
    auto ServiceCalled = std::make_shared<bool>(false);
    const auto Native = std::make_error_code(std::errc::connection_reset);
    auto RunFailure = std::make_shared<Prism::Fault::Failure>(Prism::Fault::Code::ConnectionReset, Native);
    auto Result = std::make_shared<Prism::Fault::Failure>();

    auto Options = MakeSessionOptions(Ioc.get_executor());
    Options.Services->AcceptProtocol =
        std::make_shared<Prism::Testing::StreamFact>(TypedDatagramFactory{ServiceCalled, RunFailure});
    auto Session = std::make_shared<Prism::Runtime::Session>(std::move(Options));

    Prism::Testing::RunCoro(Ioc, RunTypedDatagram(TypedDatagramRequest{Session, Client, Server, Result}));

    EXPECT_TRUE(*ServiceCalled);
    EXPECT_EQ(Result->Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Result->Native, Native);
}

TEST(SessionDataPlane, PhysicalAdmissionRetirementAllowsSessionDrain)
{
    Net::io_context Io;
    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Io.get_executor());
    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
    auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
    auto Owner = std::make_shared<RetiredAdmissionFailure>();
    auto Options = MakeSessionOptions(Io.get_executor());
    Options.Services->AcceptProtocol =
        std::make_shared<Prism::Testing::StreamFact>(AdmissionFactory{Owner});
    auto Session = std::make_shared<Prism::Runtime::Session>(std::move(Options));
    auto Result = std::make_shared<Prism::Fault::Failure>();

    Prism::Testing::RunCoro(Io, RunTypedDatagram(TypedDatagramRequest{Session, Client, Server, Result}));

    EXPECT_TRUE(Owner->IsRetired());
    EXPECT_EQ(Result->Code, Prism::Fault::Code::ConnectionAborted);
    EXPECT_TRUE(Session->IsDrained());
}

TEST(SessionDataPlane, UnretiredAdmissionOwnerRemainsHeld)
{
    Net::io_context Io;
    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Io.get_executor());
    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
    auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
    auto Owner = std::make_shared<BlockedAdmission>();
    const std::weak_ptr<BlockedAdmission> Observer = Owner;
    auto Options = MakeSessionOptions(Io.get_executor());
    Options.Services->AcceptProtocol =
        std::make_shared<Prism::Testing::StreamFact>(AdmissionFactory{Observer});
    auto Session = std::make_shared<Prism::Runtime::Session>(std::move(Options));
    auto Result = std::make_shared<Prism::Fault::Failure>();

    Prism::Testing::RunCoro(Io, RunTypedDatagram(TypedDatagramRequest{Session, Client, Server, Result}));

    EXPECT_EQ(Result->Code, Prism::Fault::Code::Blocked);
    EXPECT_FALSE(Session->IsDrained());
    Owner.reset();
    EXPECT_FALSE(Observer.expired());
    Session.reset();
    EXPECT_TRUE(Observer.expired());
}

TEST(SessionDataPlane, PhysicallyRetiredTransportFailureStillDrainsSession)
{
    Net::io_context Io;
    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Io.get_executor());
    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
    auto Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
    auto Observer = std::make_shared<std::weak_ptr<RetiredDatagramFailure>>();
    auto Options = MakeSessionOptions(Io.get_executor());
    Options.Services->AcceptProtocol =
        std::make_shared<Prism::Testing::StreamFact>(RetiredDatagramFactory{Observer});
    auto Session = std::make_shared<Prism::Runtime::Session>(std::move(Options));
    auto Result = std::make_shared<Prism::Fault::Failure>();

    Prism::Testing::RunCoro(Io, RunTypedDatagram(TypedDatagramRequest{Session, Client, Server, Result}));

    EXPECT_EQ(Result->Code, Prism::Fault::Code::ConnectionAborted);
    EXPECT_EQ(Result->Native, std::make_error_code(std::errc::connection_aborted));
    EXPECT_TRUE(Session->IsDrained());
    EXPECT_TRUE(Observer->expired());
}

TEST(SessionDataPlane, RejectedMuxDoesNotRunAndRetainsLeaseUntilActivityDrain)
{
    Net::io_context Io;
    auto State = std::make_shared<RejectedMuxAdmissionState>();
    RunCoro(Io, RunRejectedMuxAdmissionScenario(Io, State));

    ASSERT_TRUE(State->SetupReady);
    EXPECT_TRUE(State->Prepared);
    EXPECT_TRUE(State->ReservationReady);
    EXPECT_TRUE(State->Mux->CancelCalled);
    EXPECT_TRUE(State->Mux->CloseCalled);
    EXPECT_FALSE(State->Mux->RunCalled);
    EXPECT_EQ(State->ActiveDuringDrain, 1U);
    EXPECT_TRUE(State->InboundOpenDuringDrain);
    ASSERT_TRUE(State->Outcome);
    ASSERT_FALSE(*State->Outcome);
    EXPECT_EQ(State->Outcome->error().Code, Prism::Fault::Code::AuthFailed);
    EXPECT_EQ(State->ActiveAfterDrain, 0U);
    EXPECT_FALSE(State->InboundOpenAfterDrain);
}
