/**
 * @file GateRun.cpp
 * @brief SS2022 UDP gateway 数据面实现。
 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Binding.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/GateState.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Gateway.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <compare>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include "Detail/AdmissionBatch.hpp"
#include "Detail/GateSession.hpp"

namespace Prism::Shadowsocks2022
{
    namespace
    {
        /**
         * @brief 解密分离头并提取候选会话标识。
         * @param Input 分离头、会话密钥和可选缓存密钥。
         * @param[out] Session 接收解密出的会话标识。
         * @return 解密成功时为 true，头部不足或解密失败时为 false。
         * @details 本步骤不认证数据包载荷。
         */
        [[nodiscard]] auto DecodeRouteKey(const detail::SeparateHeaderDecodeInput<AeadKeyLen>& Input,
            std::array<std::uint8_t, SessionIdLen>& Session)
            -> bool
        {
            const auto Key = Input.SessionKey;
            const auto CachedKey = Input.CachedKey;
            const auto Packet = Input.Packet;
            if (Packet.size() < SeparateHdrLen)
            {
                return false;
            }
            const auto Header = std::span<const std::uint8_t, SeparateHdrLen>(Packet.first(SeparateHdrLen));
            std::optional<std::array<std::uint8_t, SeparateHdrLen>> Output;
            if (CachedKey != nullptr && CachedKey->Valid)
            {
                Output = detail::CryptSeparateCached(*CachedKey, Header, false);
            }
            else
            {
                Output = detail::CryptSeparate(Key, Header, false);
            }
            if (!Output)
            {
                return false;
            }
            std::memcpy(Session.data(), Output->data(), SessionIdLen);
            return true;
        }
    } // namespace

    [[nodiscard]] auto MakeTrafficObservation(const std::shared_ptr<Prism::Foundation::FlowSink>& Traffic,
        Prism::GenerationId Generation, Prism::AccountId Account)
        -> Prism::Foundation::TrafficObservation
    {
        return {Traffic, Prism::Foundation::TrafficEvent{.Generation = Generation, .Account = Account,
            .Protocol = static_cast<std::uint64_t>(Prism::Contract::ProtocolType::Shadowsocks),
            .Ingress = 1U,
            .Transport = Prism::Foundation::TrafficTransport::Udp,
            .PayloadLayer = Prism::Foundation::TrafficPayloadLayer::Datagram}};
    }

    Ss2022Gateway::Ss2022Gateway(std::shared_ptr<const Prepared> Value)
        : State_(std::make_shared<GateState>(std::move(Value)))
    {
        const auto PreparedValue = State_->Value.load();
        if (PreparedValue)
        {
            CredentialHeaderKeys_.reserve(PreparedValue->Credentials.size());
            for (const auto& Record : PreparedValue->Credentials)
            {
                const auto Key = WireKey(Record);
                auto KeySchedule = detail::MakeSeparateAesKey(Key, false);
                CredentialHeaderKeys_.push_back(KeySchedule);
                const auto Duplicate = std::ranges::any_of(HeaderDecryptKeys_,
                    [&Key](const auto& Entry) { return Entry.first == Key; });
                if (!Duplicate)
                {
                    HeaderDecryptKeys_.emplace_back(Key, std::move(KeySchedule));
                }
            }
        }
    }

    Ss2022Gateway::~Ss2022Gateway()
    {
        State_->OwnerReleased();
    }

    [[nodiscard]] auto Ss2022Gateway::HeaderKeyFor(std::span<const std::uint8_t> Key) const
        -> const detail::SeparateAesKey*
    {
        if (Key.size() != 16)
        {
            return nullptr;
        }
        std::array<std::uint8_t, 16> Lookup{};
        std::memcpy(Lookup.data(), Key.data(), Lookup.size());
        for (const auto& Entry : HeaderDecryptKeys_)
        {
            if (Entry.first == Lookup)
            {
                return &Entry.second;
            }
        }
        return nullptr;
    }

    [[nodiscard]] auto Ss2022Gateway::Matches(Prism::Contract::DatagramView Packet) const
        -> bool
    {
        if (State_->Closed.load())
            return false;
        if (auto Storage = State_->Storage.lock(); Storage && Storage->IsSealed())
            return false;
        return Parse(Packet.Payload).has_value();
    }

    [[nodiscard]] auto Ss2022Gateway::MatchesExistingAssociation(Prism::Contract::DatagramView Packet) const
        -> bool
    {
        if (State_->Closed.load(std::memory_order_acquire) || State_->PeerRouteSnapshotUnavailable())
        {
            return false;
        }
        if (auto Storage = State_->Storage.lock(); Storage && Storage->IsSealed())
        {
            return false;
        }
        const auto Routes = State_->PeerRoutes.load(std::memory_order_acquire);
        if (!Routes || Routes->empty())
        {
            return false;
        }
        // 热路径廉价路由键：只解密 16 字节分离头提取会话身份，
        // 完整载荷 AEAD/地址解析留给 strand 上的单次完整 Parse。
        const auto Value = State_->Value.load();
        if (!Value)
        {
            return false;
        }
        const auto Bytes = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(Packet.Payload.data()), Packet.Payload.size());
        for (std::size_t Index = 0U; Index < Value->Credentials.size(); ++Index)
        {
            const auto& Record = Value->Credentials[Index];
            const auto Key = WireKey(Record);
            const detail::SeparateAesKey* HeaderKey = nullptr;
            if (Index < CredentialHeaderKeys_.size())
            {
                HeaderKey = &CredentialHeaderKeys_[Index];
            }
            else
            {
                HeaderKey = HeaderKeyFor(Key);
            }
            std::array<std::uint8_t, SessionIdLen> Session{};
            if (!DecodeRouteKey(detail::SeparateHeaderDecodeInput<AeadKeyLen>{Key, HeaderKey, Bytes},
                    Session))
            {
                continue;
            }
            // 快照只包含已建立的会话键；数据包仍需在 strand 上完整认证并检查编号。
            const GateState::SessionKey RouteKey{&Record.Material(), Session};
            if (std::ranges::binary_search(*Routes, RouteKey))
            {
                return true;
            }
        }
        return false;
    }

    auto Ss2022Gateway::Consume(std::span<Prism::Contract::DatagramPacket> Packets)
        -> std::size_t
    {
        if (Packets.empty())
            return 0U;
        if (auto Storage = State_->Storage.lock(); Storage && Storage->IsSealed())
            return 0U;
        if (State_->Context && !State_->Context->CanDispatch())
        {
            State_->BlockDispatch();
            return 0U;
        }
        auto Admissions = std::make_shared<std::vector<GateState::PacketAdmission>>();
        Admissions->reserve(Packets.size());
        const auto Batch = State_->PrepareBatch();
        if (!Batch)
            return 0U;
        for (auto& Packet : Packets)
        {
            auto Admission = State_->PreparePacketAdmission(Packet, Batch);
            if (!Admission)
                break;
            Admissions->push_back(std::move(*Admission));
        }
        const auto Accepted = Admissions->size();
        if (Accepted == 0U)
            return 0U;
        const auto Self = shared_from_this();
        const auto Published = Detail::PublishAdmissions(
            Detail::AdmissionBatch<GateState::PacketAdmission>{Packets, Admissions},
            [Self, State = State_](const auto& Batch)
            {
                Net::post(State->Strand,
                    [Self, Batch]() mutable
                    {
                        for (auto& Admission : *Batch)
                            Self->Start(std::move(Admission));
                    });
            },
            [](auto& Packet, auto& Admission) { Packet = std::move(Admission).TakePacket(); });
        if (!Published)
        {
            State_->BlockDispatch();
            return 0U;
        }
        return Accepted;
    }

    auto Ss2022Gateway::Close() noexcept
        -> void
    {
        State_->Close();
    }

    [[nodiscard]] auto Ss2022Gateway::IsRetired() const noexcept
        -> bool
    {
        return State_->IsRetired();
    }

    [[nodiscard]] auto Ss2022Gateway::ActiveAssociationCount() const noexcept
        -> std::optional<std::uint64_t>
    {
        if (State_->PeerRouteSnapshotUnavailable())
        {
            return std::nullopt;
        }
        const auto Routes = State_->PeerRoutes.load(std::memory_order_acquire);
        if (Routes)
        {
            return Routes->size();
        }
        return 0U;
    }

    auto Ss2022Gateway::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Close();
        if (State_->Context && !State_->Context->CanDispatch())
        {
            State_->DeferDispatch();
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return co_await Net::co_spawn(State_->Strand, DrainOnStrand(shared_from_this()),
            Net::use_awaitable);
    }

    [[nodiscard]] auto Ss2022Gateway::Parse(std::span<const std::byte> Payload, bool ReuseSession,
        std::vector<std::uint8_t>* DerivedSubkey) const
        -> std::optional<Parsed>
    {
        const auto Value = State_->Value.load();
        if (!Value)
            return {};
        const auto Bytes = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(Payload.data()), Payload.size());
        for (std::size_t Index = 0U; Index < Value->Credentials.size(); ++Index)
        {
            const auto& Record = Value->Credentials[Index];
            Parsed Result;
            Result.Credential = Record;
            const auto Key = WireKey(Record);
            const detail::SeparateAesKey* HeaderKey = nullptr;
            if (Index < CredentialHeaderKeys_.size())
            {
                HeaderKey = &CredentialHeaderKeys_[Index];
            }
            else
            {
                HeaderKey = HeaderKeyFor(Key);
            }
            detail::UdpParseState HeaderState;
            if (detail::DecodeSeparateHeaderCached(
                    detail::SeparateHeaderDecodeInput<>{Key, HeaderKey, Bytes}, HeaderState) !=
                Prism::Error::None)
                continue;
            Prism::Crypto::AeadContext* SessionAead = nullptr;
            if (ReuseSession)
            {
                const GateState::SessionKey RouteKey{&Record.Material(), HeaderState.SessionId};
                const auto Found = State_->Peers.find(RouteKey);
                if (Found != State_->Peers.end() && Found->second.Relay && Found->second.Relay->InboundAead)
                    SessionAead = &*Found->second.Relay->InboundAead;
            }
            std::uint8_t Type = HeaderTypeClient;
            const auto ErrorValue = detail::ParseDecodedUdpPacket(
                UdpParseInput{Key, Bytes, &Result.Target, &Result.Payload, &Result.Session, &Result.PacketId,
                    nullptr, &Type, nullptr, 0, Value->Input.Config.TimeWindow, SessionAead, DerivedSubkey,
                    HeaderKey},
                HeaderState);
            if (ErrorValue == Prism::Error::None && Type == HeaderTypeClient)
                return Result;
        }
        return {};
    }

    [[nodiscard]] auto GateState::SessionKey::operator<=>(const SessionKey& Other) const noexcept
        -> std::strong_ordering
    {
        const auto Credential = std::compare_three_way{}(Material, Other.Material);
        if (Credential != 0)
        {
            return Credential;
        }
        return Client <=> Other.Client;
    }

    [[nodiscard]] auto GateState::SessionHash::operator()(const SessionKey& Key) const noexcept
        -> std::size_t
    {
        const auto Material = std::hash<const void*>{}(Key.Material);
        const auto Session = std::hash<std::uint64_t>{}(std::bit_cast<std::uint64_t>(Key.Client));
        return Material ^ std::rotl(Session, 1);
    }

    namespace
    {
        template <typename Duration>
        [[nodiscard]] auto DeadlineAfter(GateState::Clock::time_point Now, Duration Delay) noexcept
            -> GateState::Clock::time_point
        {
            const auto Room = std::chrono::duration_cast<Duration>(GateState::Clock::time_point::max() - Now);
            return Now + std::min(Delay, Room);
        }

        [[nodiscard]] auto ReplayLifetime(std::uint64_t Window) noexcept
            -> std::chrono::seconds
        {
            // 最远可接受的客户端时间戳可能比当前时刻多一个完整容忍窗口。
            constexpr auto Limit = static_cast<std::uint64_t>(std::chrono::seconds::max().count() / 2 - 1);
            return std::chrono::seconds(2 * std::min(Window, Limit) + 1);
        }
    } // namespace

    auto GateState::TouchSession(Session& Peer, Clock::time_point Now, std::chrono::milliseconds Timeout)
        -> void
    {
        Peer.IdleDeadline = DeadlineAfter(Now, Timeout);
        ArmExpiry(Peer.IdleDeadline);
    }

    [[nodiscard]] auto Ss2022Gateway::AcceptId(GateState::ReplayWindow& Window, std::uint64_t Id)
        -> bool
    {
        if (!Window.Bits)
        {
            Window.Highest = Id;
            Window.Bits = 1;
            return true;
        }
        if (Id > Window.Highest)
        {
            const auto Shift = Id - Window.Highest;
            if (Shift >= 64)
            {
                Window.Bits = 1;
            }
            else
            {
                Window.Bits = (Window.Bits << Shift) | 1;
            }
            Window.Highest = Id;
            return true;
        }
        const auto Distance = Window.Highest - Id;
        if (Distance >= 64 || (Window.Bits & (1ULL << Distance)))
        {
            return false;
        }
        Window.Bits |= 1ULL << Distance;
        return true;
    }

    [[nodiscard]] auto Ss2022Gateway::OpenSession(const Parsed& Packet,
        Prism::Foundation::GenerationUseLease GenerationUse)
        -> std::shared_ptr<GateState::Session>
    {
        if (!GenerationUse || !State_->Barrier.Enter())
        {
            return {};
        }
        Prism::Lifecycle::DrainReservation Activity(State_->Barrier);
        const auto Value = State_->Value.load();
        const auto Account = Packet.Credential.Binding()->AccountId();
        auto Auth = Value->Services.Authentication.Authenticator->Authenticate(
            Prism::AuthenticationRequest{.AccountId = Account,
                .Credential = Packet.Credential.Material().Credential.View()});
        if (!Auth || Auth->Binding() != Packet.Credential.Binding())
        {
            return {};
        }
        auto Peer = std::make_shared<GateState::Session>();
        if (RAND_bytes(Peer->ServerId.data(), Peer->ServerId.size()) != 1 || Peer->ServerId == Packet.Session)
        {
            return {};
        }
        auto Link = Value->Services.Associations->Open(State_->Strand, {});
        if (!Link)
        {
            MakeTrafficObservation(Value->Services.Traffic, Value->Input.Generation->Id(), Account)
                .Complete(Link.error());
            return {};
        }
        Peer->Credential = Packet.Credential;
        Peer->ClientId = Packet.Session;
        Peer->Lease = std::move(*Auth);
        Peer->Budget = Prism::Account::TransferFor(Peer->Lease.Binding());
        Peer->GenerationUse = std::move(GenerationUse);
        Peer->Link = std::move(*Link);
        Peer->Activity.emplace(std::move(Activity));
        return Peer;
    }

    [[nodiscard]] auto Ss2022Gateway::Admit(const Parsed& Packet,
        Prism::Foundation::GenerationUseLease GenerationUse)
        -> std::shared_ptr<GateState::Session>
    {
        const auto Value = State_->Value.load();
        const auto Now = GateState::Clock::now();
        const GateState::SessionKey Key{&Packet.Credential.Material(), Packet.Session};
        auto& Peers = State_->Peers;
        auto Found = Peers.find(Key);
        if (Found == Peers.end() && Peers.size() >= Value->Input.Config.MaxPeers)
        {
            State_->ReapExpired();
            if (Peers.size() >= Value->Input.Config.MaxPeers)
            {
                return {};
            }
            Found = Peers.find(Key);
        }
        if (Found != Peers.end() && !Found->second.Relay && Found->second.ReplayUntil <= Now)
        {
            Peers.erase(Found);
            Found = Peers.end();
        }
        GateState::ReplayWindow Replay{};
        if (Found != Peers.end())
        {
            Replay = Found->second.Replay;
        }
        if (!AcceptId(Replay, Packet.PacketId))
        {
            return {};
        }
        std::shared_ptr<GateState::Session> Peer;
        if (Found != Peers.end())
        {
            Peer = Found->second.Relay;
        }
        if (Peer && Peer->Stopping)
        {
            return {};
        }
        if (Peer && Peer->IdleDeadline <= Now)
        {
            State_->BeginPeerRouteMutation();
            State_->StopSession(Peer);
            (void)State_->PublishPeerRoutes();
            return {};
        }
        const bool Opened = !Peer;
        if (Opened)
        {
            Peer = OpenSession(Packet, std::move(GenerationUse));
            if (!Peer)
            {
                return {};
            }
            if (Found == Peers.end())
            {
                Found = Peers.try_emplace(Key).first;
            }
            State_->BeginPeerRouteMutation();
            Found->second.Relay = Peer;
        }
        Found->second.Replay = Replay;
        Found->second.ReplayUntil = DeadlineAfter(Now, ReplayLifetime(Value->Input.Config.TimeWindow));
        Peer->Client = Packet.Peer;
        State_->TouchSession(*Peer, Now, Value->Input.Config.PeerIdleTimeout);
        if (Opened && !State_->PublishPeerRoutes())
        {
            return {};
        }
        return Peer;
    }

    auto Ss2022Gateway::Start(GateState::PacketAdmission Admission)
        -> void
    {
        if (State_->Closed.load())
        {
            return;
        }
        try
        {
            const auto Value = State_->Value.load();
            std::vector<std::uint8_t> DerivedSubkey;
            auto Decoded = Parse(Admission.Packet().Payload, true, &DerivedSubkey);
            if (!Decoded)
            {
                return;
            }
            Decoded->Peer = Admission.Packet().Peer;
            auto Target = Prism::Protocol::Common::ToNetworkTarget(Decoded->Target);
            if (!Target)
            {
                return;
            }
            const auto Peer = Admit(*Decoded, Admission.TakeGenerationUseLease());
            if (!Peer)
            {
                return;
            }
            if (!Peer->InboundAead && !DerivedSubkey.empty())
            {
                try
                {
                    Peer->InboundSubkey = std::move(DerivedSubkey);
                    Peer->InboundAead.emplace(Prism::Crypto::AeadCipher::Aes128Gcm,
                        std::span<const std::uint8_t>(Peer->InboundSubkey));
                }
                catch (...)
                {
                    Peer->InboundSubkey.clear();
                    Peer->InboundAead.reset();
                }
            }
            State_->Enqueue(Peer,
                GateState::RelayRequest{std::move(Admission.Reservation_), std::move(*Target),
                    std::move(Decoded->Payload),
                    DeadlineAfter(GateState::Clock::now(), Value->Input.Config.RelayTimeout)});
        }
        catch (...)
        {
            State_->BlockDispatch();
            State_->Close();
        }
    }

    auto Ss2022Gateway::DrainOnStrand(std::shared_ptr<Ss2022Gateway> Self)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Drained = co_await Self->State_->Barrier.Drain();
        if (!Drained)
            co_return std::unexpected(Drained.error());
        Self->State_->ReleasePrepared();
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /** @brief 持有关停期间的排空预约。 */
    struct GateState::CloseTicket final
    {
        /** @brief 关闭 finalizer 持有的屏障预约；在释放材料前归还。 */
        std::optional<Prism::Lifecycle::DrainReservation> Reservation;
    };

    GateState::GateState(std::shared_ptr<const Prepared> PreparedValue)
        : Context(Prism::Executor::IoContextOwner::Find(PreparedValue->Services.Executor)),
          Storage(Prism::Executor::IoContextOwner::Storage(PreparedValue->Services.Executor)),
          Value(std::move(PreparedValue)), Strand(Prism::Executor::MakeNewStrand(Value.load()->Services.Executor)),
          Reclaimer(Prism::Executor::ExecutorReaper::Create(Strand)), Barrier(Reclaimer),
          Ticket_(std::make_shared<CloseTicket>())
    {
    }

    GateState::PacketBudget::PacketBudget(PacketBudget&& Other) noexcept
        : Pending_(std::exchange(Other.Pending_, nullptr)), Bytes_(std::exchange(Other.Bytes_, nullptr)),
          Size_(std::exchange(Other.Size_, 0U))
    {
    }

    GateState::PacketBudget::~PacketBudget() noexcept
    {
        Release();
    }

    auto GateState::PacketBudget::Release() noexcept
        -> void
    {
        if (Pending_ == nullptr)
        {
            return;
        }
        Pending_->fetch_sub(1U, std::memory_order_acq_rel);
        Bytes_->fetch_sub(Size_, std::memory_order_acq_rel);
        Pending_ = nullptr;
        Bytes_ = nullptr;
        Size_ = 0U;
    }

    GateState::PacketBudget::PacketBudget(std::atomic<std::size_t>* Pending, std::atomic<std::size_t>* Bytes,
        std::size_t Size)
        : Pending_(Pending), Bytes_(Bytes), Size_(Size)
    {
    }

    GateState::ActivityReservation::ActivityReservation(Key, std::shared_ptr<GateState> Owner,
        Prism::Lifecycle::DrainReservation Activity)
        : Owner_(std::move(Owner)), Activity_(std::move(Activity))
    {
    }

    GateState::ActivityReservation::ActivityReservation(ActivityReservation&& Other) noexcept
        : Owner_(std::move(Other.Owner_)), Activity_(std::move(Other.Activity_))
    {
    }

    GateState::ActivityReservation::~ActivityReservation() noexcept
    {
        if (!Owner_)
            return;
        Activity_.Transfer();
        Owner_->Barrier.Leave();
        Owner_->RequestPreparedRelease();
    }

    GateState::PacketReservation::PacketReservation(PacketReservation&& Other) noexcept
        : Batch_(std::move(Other.Batch_)), Budget_(std::move(Other.Budget_)),
          Completed_(std::exchange(Other.Completed_, true))
    {
    }

    GateState::PacketReservation::PacketReservation(std::shared_ptr<ActivityReservation> Batch,
        PacketBudget Budget)
        : Batch_(std::move(Batch)), Budget_(std::move(Budget)), Completed_(false)
    {
    }

    GateState::PacketAdmission::PacketAdmission(PacketAdmission&& Other) noexcept
        : Reservation_(std::move(Other.Reservation_)), Packet_(std::move(Other.Packet_))
    {
    }

    GateState::PacketAdmission::PacketAdmission(Prism::Contract::DatagramPacket Packet,
        PacketReservation Reservation)
        : Reservation_(std::move(Reservation)), Packet_(std::move(Packet))
    {
    }

    auto GateState::PacketAdmission::Packet() const noexcept
        -> const Prism::Contract::DatagramPacket&
    {
        return Packet_;
    }

    auto GateState::PacketAdmission::TakePacket() && noexcept
        -> Prism::Contract::DatagramPacket
    {
        return std::move(Packet_);
    }

    auto GateState::PacketAdmission::TakeGenerationUseLease() noexcept
        -> Prism::Foundation::GenerationUseLease
    {
        return std::move(Packet_.GenerationUse);
    }

    auto GateState::Close() noexcept
        -> void
    {
        std::optional<Prism::Lifecycle::DrainReservation> Reservation;
        if (Barrier.Enter())
            Reservation.emplace(Barrier);
        if (Closed.exchange(true))
            return;
        if (Reservation)
            Ticket_->Reservation.emplace(std::move(*Reservation));
        Barrier.Seal();
        RequestRetirement();
    }

    auto GateState::OwnerReleased() noexcept
        -> void
    {
        Close();
        if (IsRetired())
            return;
        if (Context && !Context->CanDispatch())
            DeferDispatch();
        if (auto Owner = Storage.lock())
            Owner->Retain(shared_from_this());
    }

    auto GateState::RequestRetirement() noexcept
        -> void
    {
        if (Finalized_.load() || Scheduled_.exchange(true))
            return;
        if (Context && !Context->CanDispatch())
        {
            Scheduled_.store(false);
            DeferDispatch();
            return;
        }
        try
        {
            const auto Self = shared_from_this();
            if (Reclaimer->Post([Self] { Self->CloseOnStrand(); }))
                return;
        }
        catch (...)
        {
        }
        Scheduled_.store(false);
        if (Context && !Context->CanDispatch())
            DeferDispatch();
        else
            BlockDispatch();
    }

    [[nodiscard]] auto GateState::IsRetired() const noexcept
        -> bool
    {
        return ResourcesReleased_.load() && Barrier.Active() == 0 && !Barrier.IsBlocked();
    }

    [[nodiscard]] auto GateState::IsDispatchUnavailable() const noexcept
        -> bool
    {
        return DispatchFailed_.load();
    }

    [[nodiscard]] auto GateState::PrepareBatch()
        -> std::shared_ptr<ActivityReservation>
    {
        const auto Owner = weak_from_this().lock();
        if (!Owner || Closed.load(std::memory_order_acquire) || !Barrier.Enter())
            return {};
        Prism::Lifecycle::DrainReservation Activity(Barrier);
        if (Closed.load(std::memory_order_acquire))
            return {};
        return std::make_shared<ActivityReservation>(ActivityReservation::Key{}, Owner, std::move(Activity));
    }

    [[nodiscard]] auto GateState::PreparePacketAdmission(Prism::Contract::DatagramPacket& Packet,
        const std::shared_ptr<ActivityReservation>& Batch)
        -> std::optional<PacketAdmission>
    {
        if (!Batch || Batch->Owner_.get() != this)
            return std::nullopt;
        auto Budget = ReservePacket(Packet.Payload.size());
        if (!Budget)
            return std::nullopt;
        if (Closed.load(std::memory_order_acquire))
            return std::nullopt;
        auto Reservation = PacketReservation(Batch, std::move(*Budget));
        return PacketAdmission(std::move(Packet), std::move(Reservation));
    }

    [[nodiscard]] auto GateState::ReservePacket(const std::size_t Bytes) noexcept
        -> std::optional<PacketBudget>
    {
        if (Bytes > MaxPendingBytes)
            return std::nullopt;
        auto Active = PendingPackets.load(std::memory_order_acquire);
        while (Active < MaxPendingPackets)
        {
            if (PendingPackets.compare_exchange_weak(Active, Active + 1U, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                auto Current = PendingBytes.load(std::memory_order_acquire);
                while (Current <= MaxPendingBytes - Bytes)
                {
                    if (PendingBytes.compare_exchange_weak(Current, Current + Bytes,
                            std::memory_order_acq_rel, std::memory_order_acquire))
                        return PacketBudget(&PendingPackets, &PendingBytes, Bytes);
                }
                PendingPackets.fetch_sub(1U, std::memory_order_acq_rel);
                return std::nullopt;
            }
        }
        return std::nullopt;
    }

    auto GateState::PublishPeerRoutes() noexcept
        -> bool
    {
        try
        {
            auto Routes = std::make_shared<PeerRouteTable>();
            for (const auto& [Key, Entry] : Peers)
            {
                if (Entry.Relay && !Entry.Relay->Stopping)
                {
                    Routes->push_back(Key);
                }
            }
            if (Routes->empty())
            {
                PeerRoutes.store({}, std::memory_order_release);
            }
            else
            {
                std::ranges::sort(*Routes);
                PeerRoutes.store(std::move(Routes), std::memory_order_release);
            }
            PeerRouteSnapshotUnavailable_.store(false, std::memory_order_release);
            return true;
        }
        catch (...)
        {
            PeerRoutes.store({}, std::memory_order_release);
            PeerRouteSnapshotUnavailable_.store(true, std::memory_order_release);
            BlockDispatch();
            return false;
        }
    }

    auto GateState::BeginPeerRouteMutation() noexcept
        -> void
    {
        PeerRouteSnapshotUnavailable_.store(true, std::memory_order_release);
    }

    [[nodiscard]] auto GateState::PeerRouteSnapshotUnavailable() const noexcept
        -> bool
    {
        return PeerRouteSnapshotUnavailable_.load(std::memory_order_acquire);
    }

    auto GateState::BlockDispatch() noexcept
        -> void
    {
        Barrier.Block();
        DispatchFailed_.store(true);
        if (auto Owner = Storage.lock())
            Owner->Retain(shared_from_this());
    }

    auto GateState::DeferDispatch() noexcept
        -> void
    {
        DispatchFailed_.store(true);
        if (auto Owner = Storage.lock())
            Owner->Retain(shared_from_this());
    }

    auto GateState::CloseOnStrand() noexcept
        -> void
    {
        BeginPeerRouteMutation();
        try
        {
            if (Expiry_)
            {
                (void)Expiry_->cancel();
            }
        }
        catch (...)
        {
            BlockDispatch();
        }
        for (const auto& Entry : Peers)
        {
            if (const auto Peer = Entry.second.Relay)
            {
                StopSession(Peer);
            }
        }
        PeerRoutes.store({}, std::memory_order_release);
        PeerRouteSnapshotUnavailable_.store(false, std::memory_order_release);
        Finalized_.store(true);
        Ticket_->Reservation.reset();
        ReleasePrepared();
    }

    auto GateState::ReleasePrepared() noexcept
        -> void
    {
        if (!Finalized_.load() || Barrier.Active() != 0 || Barrier.IsBlocked())
            return;
        Value.store({});
        Peers.clear();
        Expiry_.reset();
        ResourcesReleased_.store(true);
    }

    /** @brief 原 executor 交付动作；隔离时保留同一关闭 owner。 */
    struct GateState::PreparedRelease final
    {
        /** @brief 保活待释放材料的网关状态。 */
        std::shared_ptr<GateState> Owner;

        /** @brief 在原 strand 尝试释放材料。 */
        auto operator()() const noexcept
            -> void;

        /** @brief 动作被隔离时阻塞排空并尝试保留 owner。 */
        auto OnQuarantine() const noexcept
            -> void;
    };

    auto GateState::RequestPreparedRelease() noexcept
        -> void
    {
        if (!Finalized_.load() || Barrier.Active() != 0 || Barrier.IsBlocked())
            return;
        if (Prism::Executor::RunningInThisThread(Strand))
        {
            ReleasePrepared();
            return;
        }
        try
        {
            const auto Owner = shared_from_this();
            if (Reclaimer->Post(PreparedRelease{Owner}))
                return;
        }
        catch (...)
        {
        }
        BlockDispatch();
    }

    auto GateState::PreparedRelease::operator()() const noexcept
        -> void
    {
        Owner->ReleasePrepared();
    }

    auto GateState::PreparedRelease::OnQuarantine() const noexcept
        -> void
    {
        Owner->BlockDispatch();
    }

    GateState::PacketReservation::~PacketReservation() noexcept
    {
        Complete();
    }

    auto GateState::PacketReservation::Complete() noexcept
        -> void
    {
        if (Completed_)
            return;
        Completed_ = true;
        Budget_.Release();
        Batch_.reset();
    }

} // namespace Prism::Shadowsocks2022
