/**
 * @file OwnerTest.cpp
 * @brief QUIC typed ingress selection 与 connection-generation owner 合同。
 */
#include <Prism/Boundary/Contract/DgramDisp.hpp>
#include <Prism/Boundary/Datagram/Classifier.hpp>
#include <Prism/Boundary/Quic/Connection/QuicReg.hpp>
#include <Prism/Contract/Ingress/Datagram/Raw.hpp>
#include <Prism/Contract/Ingress/Datagram/DgramSel.hpp>
#include <Prism/Contract/Ingress/QuicConn.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <TestSupport/Prism/QuicFact.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using BoundaryPacket = Prism::Boundary::BoundaryPacket;
    using BoundaryPacketView = Prism::Boundary::BoundaryPacketView;
    using Registry = Prism::Boundary::QuicReg;
    using Udp = Net::ip::udp;
    using GenerationUse = Prism::Contract::QuicConnectionGenerationLease;

    /** @brief 保留一次 admission 的 generation-use 与 owner-close 通知。 */
    class TypedConnectionOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        /** @brief 保存连接启动与关闭的观察回调。 */
        struct Handlers final
        {
            std::function<void()> OnClosed;
            std::function<void()> OnStarted;
        };

        TypedConnectionOwner(GenerationUse Use, Handlers Callbacks, Prism::GenerationId MetadataGeneration)
            : Use_(std::move(Use)), OnClosed_(std::move(Callbacks.OnClosed)),
              OnStarted_(std::move(Callbacks.OnStarted)), MetadataGeneration_(MetadataGeneration)
        {
        }

        auto Start() -> void override
        {
            Started_ = true;
            ++StartCalls_;
            if (OnStarted_)
            {
                OnStarted_();
            }
        }

        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&) -> bool override
        {
            if (!Started_ || Closed_)
                return false;
            ++ReceivedPackets_;
            return true;
        }

        [[nodiscard]] auto State() const noexcept -> Prism::Contract::QuicConnectionState override
        {
            return {HandshakeReady_, Closed_};
        }

        [[nodiscard]] auto SetPeerChangeHandler(Prism::Contract::QuicPeerChangeHandler Handler)
            -> std::expected<void, Prism::Fault::Failure> override
        {
            if (Started_ || PeerChange_)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            PeerChange_ = std::move(Handler);
            return {};
        }

        auto MarkHandshakeReady() noexcept -> void
        {
            HandshakeReady_ = true;
        }

        [[nodiscard]] auto PublishValidatedPeer(const Udp::endpoint& OldPeer, const Udp::endpoint& NewPeer)
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (!PeerChange_)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
            return PeerChange_(OldPeer, NewPeer);
        }

        [[nodiscard]] auto RequestClose() noexcept -> std::expected<void, Prism::Fault::Failure> override
        {
            ++CloseCalls_;
            if (RejectedCloses_ != 0U)
            {
                --RejectedCloses_;
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError,
                    std::make_error_code(std::errc::io_error)});
            }
            Closed_ = true;
            return {};
        }

        auto RejectCloses(std::size_t Count) noexcept -> void
        {
            RejectedCloses_ = Count;
        }

        [[nodiscard]] auto CloseCalls() const noexcept -> std::size_t
        {
            return CloseCalls_;
        }

        [[nodiscard]] auto Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (!Closed_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            Use_ = {};
            auto OnClosed = std::move(OnClosed_);
            if (OnClosed)
            {
                OnClosed();
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto Generation() const noexcept -> Prism::GenerationId
        {
            return Use_.Generation();
        }

        [[nodiscard]] auto BindingId() const noexcept -> std::string_view
        {
            return Use_.BindingId();
        }

        [[nodiscard]] auto MetadataGeneration() const noexcept -> Prism::GenerationId
        {
            return MetadataGeneration_;
        }

        [[nodiscard]] auto HasGenerationUse() const noexcept -> bool
        {
            return static_cast<bool>(Use_);
        }

        [[nodiscard]] auto StartCalls() const noexcept -> std::size_t
        {
            return StartCalls_;
        }

        [[nodiscard]] auto ReceivedPackets() const noexcept -> std::size_t
        {
            return ReceivedPackets_;
        }

    private:
        GenerationUse Use_;
        std::function<void()> OnClosed_;
        std::function<void()> OnStarted_;
        Prism::Contract::QuicPeerChangeHandler PeerChange_;
        Prism::GenerationId MetadataGeneration_;
        std::size_t StartCalls_{0};
        std::size_t ReceivedPackets_{0};
        std::size_t CloseCalls_{0};
        std::size_t RejectedCloses_{0};
        bool Started_{false};
        bool Closed_{false};
        bool HandshakeReady_{false};
    };

    /** @brief 将 typed factory request 的 move-only generation owner 移入连接。 */
    class TypedConnectionFactory final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        explicit TypedConnectionFactory(std::function<void()> OnStarted = {},
            std::function<void()> OnCreate = {}, std::size_t RejectedCloses = 0)
            : OnStarted_(std::move(OnStarted)), OnCreate_(std::move(OnCreate)),
              RejectedCloses_(RejectedCloses)
        {
        }

        [[nodiscard]] auto Create(Prism::Contract::QuicAcceptRequest Request)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProvFail> override
        {
            ServerConnectionIds_.push_back(Request.ServerConnectionId);
            if (OnCreate_)
                OnCreate_();
            auto Owner = std::make_shared<TypedConnectionOwner>(std::move(Request.GenerationUse),
                TypedConnectionOwner::Handlers{std::move(Request.OnClosed), OnStarted_},
                Request.Metadata.TaskIdentity.Generation);
            Owner->RejectCloses(RejectedCloses_);
            Owners_.push_back(Owner);
            std::shared_ptr<Prism::Contract::QuicConnectionOwner> Base = Owner;
            return std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProvFail>{
                std::in_place, std::move(Base)};
        }

        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            return std::all_of(Owners_.begin(), Owners_.end(),
                [](const auto& Owner) { return !Owner->HasGenerationUse(); });
        }

        [[nodiscard]] auto Owners() const noexcept
            -> const std::vector<std::shared_ptr<TypedConnectionOwner>>&
        {
            return Owners_;
        }

        [[nodiscard]] auto ServerConnectionIds() const noexcept
            -> const std::vector<std::optional<Prism::Contract::QuicServerConnectionId>>&
        {
            return ServerConnectionIds_;
        }

    private:
        std::function<void()> OnStarted_;
        std::function<void()> OnCreate_;
        std::size_t RejectedCloses_{0};
        std::vector<std::shared_ptr<TypedConnectionOwner>> Owners_;
        std::vector<std::optional<Prism::Contract::QuicServerConnectionId>> ServerConnectionIds_;
    };

    [[nodiscard]] auto MakePacket(const std::array<std::byte, 4>& ConnectionId, const Udp::endpoint& Peer)
        -> BoundaryPacket
    {
        BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0xC0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
            std::byte{0x04}, ConnectionId[0], ConnectionId[1], ConnectionId[2], ConnectionId[3],
            std::byte{0x00}, std::byte{0x00}, std::byte{0x00}};
        const Prism::Boundary::DatagramClassifier Classifier;
        Packet.Classification = Classifier.Classify(Packet.Payload);
        return Packet;
    }

    [[nodiscard]] auto MakeInitialPacket(const std::span<const std::byte> ConnectionId,
        const Udp::endpoint& Peer) -> BoundaryPacket
    {
        BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0xC0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
            static_cast<std::byte>(ConnectionId.size())};
        Packet.Payload.insert(Packet.Payload.end(), ConnectionId.begin(), ConnectionId.end());
        Packet.Payload.insert(Packet.Payload.end(), {std::byte{0x00}, std::byte{0x00}, std::byte{0x00}});
        const Prism::Boundary::DatagramClassifier Classifier;
        Packet.Classification = Classifier.Classify(Packet.Payload);
        return Packet;
    }

    [[nodiscard]] auto MakeShortHeaderPacket(const std::span<const std::byte> ConnectionId,
        const Udp::endpoint& Peer, Prism::Boundary::DatagramClassifier& Classifier) -> BoundaryPacket
    {
        BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0x41}};
        Packet.Payload.insert(Packet.Payload.end(), ConnectionId.begin(), ConnectionId.end());
        Packet.Payload.push_back(std::byte{0xAA});
        Packet.Classification = Classifier.Classify(Packet.Payload);
        return Packet;
    }

    [[nodiscard]] auto MakeRegistryOptions() -> Registry::Options
    {
        Registry::Options Options;
        Options.AdmissionBudget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4096U});
        return Options;
    }

    /** @brief 借用 CID、对端和观察输出，验证启动前的别名路由。 */
    struct AliasBeforeStartProbe final
    {
        Registry& RegistryOwner;
        Prism::Boundary::DatagramClassifier& Classifier;
        const std::array<std::byte, 8>& ClientCid;
        const Prism::Contract::QuicServerConnectionId& ServerCid;
        const Udp::endpoint& Peer;
        bool& ClassifierVisible;
        bool& ClientRouted;
        bool& ServerRouted;
    };

    auto VerifyAliasesBeforeStart(const AliasBeforeStartProbe& Probe) -> void
    {
        const auto ClientPacket = MakeShortHeaderPacket(Probe.ClientCid, Probe.Peer, Probe.Classifier);
        const auto ServerPacket = MakeShortHeaderPacket(Probe.ServerCid, Probe.Peer, Probe.Classifier);
        Probe.ClassifierVisible =
            ClientPacket.Classification.Route == Prism::Boundary::DatagramRoute::RegisteredCid &&
            ServerPacket.Classification.Route == Prism::Boundary::DatagramRoute::RegisteredCid;
        Probe.ClientRouted = Probe.RegistryOwner.TryHandleKnown(ClientPacket) ==
            Prism::Boundary::QuicAdmissionDisposition::Accepted;
        Probe.ServerRouted = Probe.RegistryOwner.TryHandleKnown(ServerPacket) ==
            Prism::Boundary::QuicAdmissionDisposition::Accepted;
    }
} // namespace

TEST(QuicConnectionRegistryTypedOwner, RejectsCrossGenerationRawOwnerBeforeFactory)
{
    const auto Factory = std::make_shared<TypedConnectionFactory>();
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto ForeignUse = std::make_shared<Prism::Foundation::GenerationUseState>();
    const auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
        Prism::Contract::RawDatagramIngressSnapshot::Options{Ingress->Generation(), ForeignUse, {}, {}});
    const auto Selection = std::make_shared<const Prism::Contract::DgramSel>(
        Prism::Contract::DgramSel::Options{Ingress->GenerationOwner(), Ingress->UseState(),
            Raw, Ingress});
    auto RegistryOwner = std::make_shared<Registry>(MakeRegistryOptions());
    std::size_t AdmissionCalls = 0;
    std::size_t FallbackCalls = 0;
    Prism::Boundary::DgramDisp Dispatcher(Prism::Boundary::DgramDisp::Options{
        .Datagram = [&FallbackCalls](BoundaryPacket) { ++FallbackCalls; },
        .QuicAdmission =
            [&AdmissionCalls, RegistryOwner](const BoundaryPacketView& Packet,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Snapshot)
        {
            ++AdmissionCalls;
            return RegistryOwner->Handle(Packet, Snapshot);
        }});
    const std::array<std::byte, 4> Cid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);

    EXPECT_FALSE(Selection->IsValid());
    Dispatcher.Dispatch(MakePacket(Cid, Peer), Selection);

    EXPECT_EQ(AdmissionCalls, 0U);
    EXPECT_EQ(FallbackCalls, 0U);
    EXPECT_EQ(Factory->Owners().size(), 0U);
    EXPECT_EQ(RegistryOwner->Size(), 0U);
    EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_EQ(ForeignUse->Outstanding(), 0U);
}

TEST(QuicConnectionRegistryTypedOwner, KeepsGenerationBoundOwnersIndependentUntilDrain)
{
    Net::io_context Io;
    auto RegistryOwner = std::make_shared<Registry>(MakeRegistryOptions());
    const auto FactoryA = std::make_shared<TypedConnectionFactory>();
    const auto FactoryB = std::make_shared<TypedConnectionFactory>();
    const auto IngressA = Prism::Testing::Quic::MakeIngress(FactoryA, Prism::GenerationId{31}, "listener-a");
    const auto IngressB = Prism::Testing::Quic::MakeIngress(FactoryB, Prism::GenerationId{32}, "listener-b");
    const auto SelectionA = Prism::Testing::Quic::MakeSelection(IngressA);
    const auto SelectionB = Prism::Testing::Quic::MakeSelection(IngressB);
    Prism::Boundary::DgramDisp Dispatcher(Prism::Boundary::DgramDisp::Options{
        .QuicAdmission =
            [RegistryOwner](const BoundaryPacketView& Packet,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Snapshot)
        { return RegistryOwner->Handle(Packet, Snapshot); }});
    const auto PeerA = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto PeerB = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> CidA{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> CidB{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};

    Dispatcher.Dispatch(MakePacket(CidA, PeerA), SelectionA);
    Dispatcher.Dispatch(MakePacket(CidB, PeerB), SelectionB);

    ASSERT_EQ(FactoryA->Owners().size(), 1U);
    ASSERT_EQ(FactoryB->Owners().size(), 1U);
    const auto OwnerA = FactoryA->Owners().front();
    const auto OwnerB = FactoryB->Owners().front();
    EXPECT_EQ(OwnerA->Generation(), Prism::GenerationId{31});
    EXPECT_EQ(OwnerA->BindingId(), "listener-a");
    EXPECT_EQ(OwnerA->MetadataGeneration(), Prism::GenerationId{31});
    EXPECT_EQ(OwnerB->Generation(), Prism::GenerationId{32});
    EXPECT_EQ(OwnerB->BindingId(), "listener-b");
    EXPECT_EQ(OwnerB->MetadataGeneration(), Prism::GenerationId{32});
    EXPECT_EQ(IngressA->UseState()->Outstanding(), 1U);
    EXPECT_EQ(IngressB->UseState()->Outstanding(), 1U);
    ASSERT_TRUE(RegistryOwner->Close());
    EXPECT_FALSE(RegistryOwner->IsRetired());

    std::optional<std::expected<void, Prism::Fault::Failure>> DrainA;
    std::optional<std::expected<void, Prism::Fault::Failure>> DrainB;
    std::exception_ptr ExceptionA;
    std::exception_ptr ExceptionB;
    Net::co_spawn(Io, OwnerA->Drain(),
        [&DrainA, &ExceptionA](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            ExceptionA = std::move(Error);
            DrainA.emplace(std::move(Result));
        });
    Net::co_spawn(Io, OwnerB->Drain(),
        [&DrainB, &ExceptionB](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            ExceptionB = std::move(Error);
            DrainB.emplace(std::move(Result));
        });
    Io.run();

    ASSERT_FALSE(ExceptionA);
    ASSERT_FALSE(ExceptionB);
    ASSERT_TRUE(DrainA);
    ASSERT_TRUE(DrainB);
    ASSERT_TRUE(*DrainA);
    ASSERT_TRUE(*DrainB);
    EXPECT_TRUE(RegistryOwner->IsRetired());
    EXPECT_TRUE(FactoryA->IsRetired());
    EXPECT_TRUE(FactoryB->IsRetired());
    EXPECT_EQ(IngressA->UseState()->Outstanding(), 0U);
    EXPECT_EQ(IngressB->UseState()->Outstanding(), 0U);
}

TEST(QuicConnectionRegistryTypedOwner, PublishesPreallocatedAliasesBeforeStartingOwner)
{
    Net::io_context Io;
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    const Prism::Contract::QuicServerConnectionId ServerCid{std::byte{0x10}, std::byte{0x11}, std::byte{0x12},
        std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17}};
    const std::array<std::byte, 8> ClientCid{std::byte{0x20}, std::byte{0x21}, std::byte{0x22},
        std::byte{0x23}, std::byte{0x24}, std::byte{0x25}, std::byte{0x26}, std::byte{0x27}};
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    auto Options = MakeRegistryOptions();
    Options.Classifier = Classifier;
    Options.ServerConnectionIdGenerator = [ServerCid] { return std::optional{ServerCid}; };
    auto RegistryOwner = std::make_shared<Registry>(std::move(Options));

    bool ClassifierVisible = false;
    bool ClientRouted = false;
    bool ServerRouted = false;
    const AliasBeforeStartProbe Probe{*RegistryOwner, *Classifier, ClientCid, ServerCid, Peer,
        ClassifierVisible, ClientRouted, ServerRouted};
    const auto Factory =
        std::make_shared<TypedConnectionFactory>([Probe] { VerifyAliasesBeforeStart(Probe); });
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Packet = MakeInitialPacket(ClientCid, Peer);

    ASSERT_EQ(RegistryOwner->Handle(Packet, Ingress), Prism::Boundary::QuicAdmissionDisposition::Accepted);

    ASSERT_EQ(Factory->ServerConnectionIds().size(), 1U);
    ASSERT_TRUE(Factory->ServerConnectionIds().front());
    EXPECT_EQ(*Factory->ServerConnectionIds().front(), ServerCid);
    ASSERT_EQ(Factory->Owners().size(), 1U);
    EXPECT_EQ(Factory->Owners().front()->StartCalls(), 1U);
    EXPECT_TRUE(ClassifierVisible);
    EXPECT_TRUE(ClientRouted);
    EXPECT_TRUE(ServerRouted);
    EXPECT_EQ(Classifier->QuicCidCount(), 2U);
    EXPECT_EQ(RegistryOwner->Size(), 2U);

    ASSERT_TRUE(RegistryOwner->Close());
    std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
    std::exception_ptr Failure;
    Net::co_spawn(Io, Factory->Owners().front()->Drain(),
        [&Drained, &Failure](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            Failure = std::move(Error);
            Drained.emplace(std::move(Result));
        });
    Io.run();
    ASSERT_FALSE(Failure);
    ASSERT_TRUE(Drained);
    EXPECT_TRUE(*Drained);
    EXPECT_TRUE(RegistryOwner->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(QuicConnectionRegistryTypedOwner, SecondAliasFailureRollsBackOnlyItsOwnPublications)
{
    Net::io_context Io;
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    const Prism::Contract::QuicServerConnectionId ServerCid{std::byte{0x10}, std::byte{0x11}, std::byte{0x12},
        std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17}};
    const std::array<std::byte, 8> ClientCid{std::byte{0x20}, std::byte{0x21}, std::byte{0x22},
        std::byte{0x23}, std::byte{0x24}, std::byte{0x25}, std::byte{0x26}, std::byte{0x27}};
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    auto Options = MakeRegistryOptions();
    Options.Classifier = Classifier;
    Options.ServerConnectionIdGenerator = [ServerCid] { return std::optional{ServerCid}; };
    auto RegistryOwner = std::make_shared<Registry>(std::move(Options));
    const auto Factory = std::make_shared<TypedConnectionFactory>(std::function<void()>{},
        [Classifier, ServerCid]
        {
            EXPECT_EQ(Classifier->TryRegisterQuicCid(ServerCid), Prism::Boundary::QuicCidRegistration::Inserted);
        });
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);

    EXPECT_EQ(RegistryOwner->Handle(MakeInitialPacket(ClientCid, Peer), Ingress),
        Prism::Boundary::QuicAdmissionDisposition::Rejected);
    EXPECT_EQ(RegistryOwner->Size(), 0U);
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);
    EXPECT_EQ(MakeShortHeaderPacket(ClientCid, Peer, *Classifier).Classification.Route,
        Prism::Boundary::DatagramRoute::UnknownCid);
    EXPECT_EQ(MakeShortHeaderPacket(ServerCid, Peer, *Classifier).Classification.Route,
        Prism::Boundary::DatagramRoute::RegisteredCid);
    ASSERT_EQ(Factory->Owners().size(), 1U);
    EXPECT_EQ(Factory->Owners().front()->StartCalls(), 0U);
    EXPECT_EQ(RegistryOwner->ActiveConnectionCount(), 1U);

    std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
    std::exception_ptr Failure;
    Net::co_spawn(Io, Factory->Owners().front()->Drain(),
        [&Drained, &Failure](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            Failure = std::move(Error);
            Drained.emplace(std::move(Result));
        });
    Io.run();
    EXPECT_FALSE(Failure);
    ASSERT_TRUE(Drained);
    EXPECT_TRUE(*Drained);
    EXPECT_EQ(RegistryOwner->ActiveConnectionCount(), 0U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);
    Classifier->RemoveQuicCid(ServerCid);
}

TEST(QuicConnectionRegistryTypedOwner, CandidateWaitsForValidationAndConflictClosesOnlyItsOwner)
{
    Net::io_context Io;
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    const Prism::Contract::QuicServerConnectionId FirstServer{std::byte{0x10}, std::byte{0x11},
        std::byte{0x12}, std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17}};
    const Prism::Contract::QuicServerConnectionId SecondServer{std::byte{0x30}, std::byte{0x31},
        std::byte{0x32}, std::byte{0x33}, std::byte{0x34}, std::byte{0x35}, std::byte{0x36}, std::byte{0x37}};
    const std::array<std::byte, 8> FirstClient{std::byte{0x20}, std::byte{0x21}, std::byte{0x22},
        std::byte{0x23}, std::byte{0x24}, std::byte{0x25}, std::byte{0x26}, std::byte{0x27}};
    const std::array<std::byte, 8> SecondClient{std::byte{0x40}, std::byte{0x41}, std::byte{0x42},
        std::byte{0x43}, std::byte{0x44}, std::byte{0x45}, std::byte{0x46}, std::byte{0x47}};
    const auto OldPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto NewPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const auto OccupiedPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4435);
    std::size_t Generated = 0;
    std::vector<Prism::Boundary::QuicConnectionRegistryEvent> Events;
    auto Options = MakeRegistryOptions();
    Options.Classifier = Classifier;
    Options.Executor = Io.get_executor();
    Options.OnEvent = [&Events](const auto Event) { Events.push_back(Event); };
    Options.ServerConnectionIdGenerator = [&]
    {
        if (Generated++ == 0)
        {
            return std::optional{FirstServer};
        }
        return std::optional{SecondServer};
    };
    const auto RegistryOwner = std::make_shared<Registry>(std::move(Options));
    const auto Factory = std::make_shared<TypedConnectionFactory>();
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    ASSERT_EQ(RegistryOwner->Handle(MakeInitialPacket(FirstClient, OldPeer), Ingress),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_EQ(RegistryOwner->Handle(MakeInitialPacket(SecondClient, OccupiedPeer), Ingress),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_EQ(Factory->Owners().size(), 2U);
    const auto Owner = Factory->Owners()[0];
    const auto Candidate = MakeShortHeaderPacket(FirstServer, NewPeer, *Classifier);
    EXPECT_EQ(RegistryOwner->TryHandleKnown(Candidate),
        Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    Owner->MarkHandshakeReady();
    EXPECT_EQ(RegistryOwner->TryHandleKnown(Candidate), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(RegistryOwner->Handle(MakeInitialPacket(FirstServer, NewPeer), {}),
        Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    ASSERT_TRUE(Owner->PublishValidatedPeer(OldPeer, NewPeer));
    EXPECT_EQ(RegistryOwner->Handle(MakeInitialPacket(FirstServer, OldPeer), {}),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    Io.run();
    EXPECT_EQ(RegistryOwner->Handle(MakeInitialPacket(FirstServer, NewPeer), {}),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(RegistryOwner->Handle(MakeInitialPacket(FirstServer, OldPeer), {}),
        Prism::Boundary::QuicAdmissionDisposition::NotHandled);

    Owner->RejectCloses(6U);
    Io.restart();
    ASSERT_TRUE(Owner->PublishValidatedPeer(NewPeer, OccupiedPeer));
    Io.run();
    EXPECT_FALSE(Owner->State().Closed);
    EXPECT_EQ(Owner->CloseCalls(), 5U);
    EXPECT_FALSE(Factory->Owners()[1]->State().Closed);
    EXPECT_EQ(Factory->Owners()[1]->CloseCalls(), 0U);
    EXPECT_EQ(RegistryOwner->Size(), 2U);
    EXPECT_EQ(RegistryOwner->ActiveConnectionCount(), 2U);
    ASSERT_FALSE(Events.empty());
    EXPECT_EQ(Events.back().Stage, Prism::Boundary::QuicConnectionRegistryStage::PeerMigrationCloseFailed);
    EXPECT_EQ(Events.back().Failure.Code, Prism::Fault::Code::IoError);
    const auto OtherPacket = MakeShortHeaderPacket(SecondServer, OccupiedPeer, *Classifier);
    EXPECT_EQ(RegistryOwner->TryHandleKnown(OtherPacket),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_FALSE(Owner->State().Closed);
    EXPECT_EQ(Owner->CloseCalls(), 6U);
    EXPECT_EQ(Events.back().Failure.Native, std::make_error_code(std::errc::io_error));
    EXPECT_EQ(RegistryOwner->TryHandleKnown(OtherPacket),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_TRUE(RegistryOwner->RetryPeerMigrationClose(FirstServer));
    EXPECT_TRUE(Owner->State().Closed);
        // 显式重试即使在前置接受后也必须重新咨询租约（finalizer 失败需要显式关闭可见），
        // 因此计数包含这次幂等咨询。
        EXPECT_EQ(Owner->CloseCalls(), 8U);
    EXPECT_FALSE(Factory->Owners()[1]->State().Closed);
    EXPECT_EQ(RegistryOwner->ActiveConnectionCount(), 2U);
    Io.restart();
    std::optional<std::expected<void, Prism::Fault::Failure>> FirstDrained;
    Net::co_spawn(Io, Owner->Drain(),
        [&FirstDrained](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            EXPECT_FALSE(Error);
            FirstDrained.emplace(std::move(Result));
        });
    Io.run();
    ASSERT_TRUE(FirstDrained);
    EXPECT_TRUE(*FirstDrained);
    EXPECT_EQ(RegistryOwner->ActiveConnectionCount(), 1U);
    EXPECT_FALSE(Factory->Owners()[1]->State().Closed);
    ASSERT_TRUE(RegistryOwner->Close());
    Io.restart();
    std::optional<std::expected<void, Prism::Fault::Failure>> SecondDrained;
    Net::co_spawn(Io, Factory->Owners()[1]->Drain(),
        [&SecondDrained](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            EXPECT_FALSE(Error);
            SecondDrained.emplace(std::move(Result));
        });
    Io.run();
    ASSERT_TRUE(SecondDrained);
    EXPECT_TRUE(*SecondDrained);
    EXPECT_EQ(RegistryOwner->ActiveConnectionCount(), 0U);
}

TEST(QuicConnectionRegistryTypedOwner, RetriesServerCidConflictAndRoutesSamePeerExactCids)
{
    Net::io_context Io;
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    const Prism::Contract::QuicServerConnectionId FirstServerCid{std::byte{0x30}, std::byte{0x31},
        std::byte{0x32}, std::byte{0x33}, std::byte{0x34}, std::byte{0x35}, std::byte{0x36}, std::byte{0x37}};
    const Prism::Contract::QuicServerConnectionId SecondServerCid{std::byte{0x40}, std::byte{0x41},
        std::byte{0x42}, std::byte{0x43}, std::byte{0x44}, std::byte{0x45}, std::byte{0x46}, std::byte{0x47}};
    const std::array<std::byte, 8> FirstClientCid{std::byte{0x50}, std::byte{0x51}, std::byte{0x52},
        std::byte{0x53}, std::byte{0x54}, std::byte{0x55}, std::byte{0x56}, std::byte{0x57}};
    const std::array<std::byte, 8> SecondClientCid{std::byte{0x60}, std::byte{0x61}, std::byte{0x62},
        std::byte{0x63}, std::byte{0x64}, std::byte{0x65}, std::byte{0x66}, std::byte{0x67}};
    const std::array<std::byte, 8> UnknownCid{std::byte{0x70}, std::byte{0x71}, std::byte{0x72},
        std::byte{0x73}, std::byte{0x74}, std::byte{0x75}, std::byte{0x76}, std::byte{0x77}};
    const std::vector<Prism::Contract::QuicServerConnectionId> Generated{FirstServerCid, FirstServerCid,
        SecondServerCid};
    std::size_t GeneratedIndex = 0;
    auto Options = MakeRegistryOptions();
    Options.Classifier = Classifier;
    Options.ServerConnectionIdGenerator = [&]
    {
        if (GeneratedIndex == Generated.size())
            return std::optional<Prism::Contract::QuicServerConnectionId>{};
        return std::optional{Generated[GeneratedIndex++]};
    };
    auto RegistryOwner = std::make_shared<Registry>(std::move(Options));
    const auto Factory = std::make_shared<TypedConnectionFactory>();
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);

    ASSERT_EQ(RegistryOwner->Handle(MakeInitialPacket(FirstClientCid, Peer), Ingress),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_EQ(Factory->Owners().size(), 1U);
    ASSERT_TRUE(Factory->Owners().front()->RequestClose());
    ASSERT_EQ(RegistryOwner->Handle(MakeInitialPacket(SecondClientCid, Peer), Ingress),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);

    ASSERT_EQ(Factory->ServerConnectionIds().size(), 2U);
    ASSERT_TRUE(Factory->ServerConnectionIds()[0]);
    ASSERT_TRUE(Factory->ServerConnectionIds()[1]);
    EXPECT_EQ(*Factory->ServerConnectionIds()[0], FirstServerCid);
    EXPECT_EQ(*Factory->ServerConnectionIds()[1], SecondServerCid);
    EXPECT_EQ(GeneratedIndex, 3U);
    EXPECT_EQ(RegistryOwner->Size(), 4U);

    const auto ClosedExact = MakeShortHeaderPacket(FirstServerCid, Peer, *Classifier);
    const auto ActiveExact = MakeShortHeaderPacket(SecondServerCid, Peer, *Classifier);
    const auto PeerFallback = MakeShortHeaderPacket(UnknownCid, Peer, *Classifier);
    ASSERT_EQ(ClosedExact.Classification.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    ASSERT_EQ(ActiveExact.Classification.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    ASSERT_EQ(PeerFallback.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    EXPECT_EQ(RegistryOwner->TryHandleKnown(ClosedExact),
        Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    EXPECT_EQ(RegistryOwner->TryHandleKnown(ActiveExact),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(RegistryOwner->TryHandleKnown(PeerFallback),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(Factory->Owners()[1]->ReceivedPackets(), 3U);

    ASSERT_TRUE(RegistryOwner->Close());
    std::optional<std::expected<void, Prism::Fault::Failure>> FirstDrained;
    std::optional<std::expected<void, Prism::Fault::Failure>> SecondDrained;
    std::exception_ptr FirstFailure;
    std::exception_ptr SecondFailure;
    Net::co_spawn(Io, Factory->Owners()[0]->Drain(),
        [&FirstDrained, &FirstFailure](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            FirstFailure = std::move(Error);
            FirstDrained.emplace(std::move(Result));
        });
    Net::co_spawn(Io, Factory->Owners()[1]->Drain(),
        [&SecondDrained, &SecondFailure](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            SecondFailure = std::move(Error);
            SecondDrained.emplace(std::move(Result));
        });
    Io.run();
    ASSERT_FALSE(FirstFailure);
    ASSERT_FALSE(SecondFailure);
    ASSERT_TRUE(FirstDrained);
    ASSERT_TRUE(SecondDrained);
    EXPECT_TRUE(*FirstDrained);
    EXPECT_TRUE(*SecondDrained);
    EXPECT_TRUE(RegistryOwner->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
}

TEST(QuicConnectionRegistryTypedOwner, ServerAliasPublicationFailureDoesNotStartOrLeakOwner)
{
    Net::io_context Io;
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    const auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
        Prism::Boundary::QuicAdmissionBudgetLimits{1U});
    const Prism::Contract::QuicServerConnectionId RejectedServerCid{std::byte{0x80}, std::byte{0x81},
        std::byte{0x82}, std::byte{0x83}, std::byte{0x84}, std::byte{0x85}, std::byte{0x86}, std::byte{0x87}};
    const std::array<std::byte, 8> ClientCid{std::byte{0x90}, std::byte{0x91}, std::byte{0x92},
        std::byte{0x93}, std::byte{0x94}, std::byte{0x95}, std::byte{0x96}, std::byte{0x97}};
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    Registry::Options Options;
    Options.AdmissionBudget = Budget;
    Options.Classifier = Classifier;
    Options.Executor = Io.get_executor();
    Options.ServerConnectionIdGenerator = [RejectedServerCid] { return std::optional{RejectedServerCid}; };
    bool CollisionPublished = false;
    Options.OnEvent = [&](const Prism::Boundary::QuicConnectionRegistryEvent Event)
    {
        if (!CollisionPublished && Event.Stage == Prism::Boundary::QuicConnectionRegistryStage::FactoryCalled)
        {
            CollisionPublished = Classifier->TryRegisterQuicCid(RejectedServerCid) ==
                Prism::Boundary::QuicCidRegistration::Inserted;
        }
    };
    auto RegistryOwner = std::make_shared<Registry>(std::move(Options));
    std::size_t StartCalls = 0;
    const auto Factory = std::make_shared<TypedConnectionFactory>(
        [&StartCalls] { ++StartCalls; }, std::function<void()>{}, 2U);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);

    EXPECT_EQ(RegistryOwner->Handle(MakeInitialPacket(ClientCid, Peer), Ingress),
        Prism::Boundary::QuicAdmissionDisposition::Rejected);
    ASSERT_EQ(Factory->Owners().size(), 1U);
    EXPECT_EQ(Factory->Owners().front()->StartCalls(), 0U);
    EXPECT_EQ(StartCalls, 0U);
    EXPECT_TRUE(CollisionPublished);
    EXPECT_EQ(RegistryOwner->Size(), 0U);
    EXPECT_EQ(RegistryOwner->ActiveConnectionCount(), 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);
    EXPECT_EQ(Factory->Owners().front()->CloseCalls(), 1U);
    Io.run();
    EXPECT_EQ(Factory->Owners().front()->CloseCalls(), 3U);
    EXPECT_TRUE(Factory->Owners().front()->State().Closed);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);
    Classifier->RemoveQuicCid(RejectedServerCid);
    EXPECT_EQ(Classifier->QuicCidCount(), 0U);

    Io.restart();
    std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
    std::exception_ptr Failure;
    Net::co_spawn(Io, Factory->Owners().front()->Drain(),
        [&Drained, &Failure](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            Failure = std::move(Error);
            Drained.emplace(std::move(Result));
        });
    Io.run();
    ASSERT_FALSE(Failure);
    ASSERT_TRUE(Drained);
    EXPECT_TRUE(*Drained);
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    ASSERT_TRUE(RegistryOwner->Close());
    EXPECT_TRUE(RegistryOwner->IsRetired());
}
