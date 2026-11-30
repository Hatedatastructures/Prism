/** @file GatewaySession.cpp @brief SS2022 UDP 会话收发、空闲与排空。 */
#include "Detail/GatewaySession.hpp"

#include <Prism/Net/Host.hpp>
#include <Prism/Foundation/Utility/Crypto/Aead.hpp>
#include <Prism/Protocols/Common/Datagram/Deadline.hpp>
#include <Prism/Protocols/Shadowsocks2022/Ss2022Gateway.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstring>
#include <exception>
#include <limits>
#include <utility>

namespace Prism::Shadowsocks2022
{
    namespace
    {
        /** @brief 读任务的地址族槽位。 */
        [[nodiscard]] auto ReaderIndex(Prism::Contract::DatagramAddressFamily Family) noexcept -> std::size_t
        {
            return Family == Prism::Contract::DatagramAddressFamily::Ipv6 ? 1U : 0U;
        }

        /** @brief 同时检查网关封止与当前会话的空闲退休。 */
        [[nodiscard]] auto IsStopping(const GatewayState& State, const GatewayState::Session& Peer) noexcept
            -> bool
        {
            return State.Closed.load(std::memory_order_acquire) || Peer.Stopping;
        }

        struct DatagramWrite final
        {
            GatewayState::RelayRequest Request;
            Prism::Contract::DatagramSendResult Sent;
            Prism::Contract::DatagramAddressFamily Family{Prism::Contract::DatagramAddressFamily::Ipv4};
        };

        /** @brief ICMP 拒绝或过长单包只使本次接收失败。 */
        [[nodiscard]] auto IsRecoverableReceive(Prism::Fault::Code Code) noexcept -> bool
        {
            return Code == Prism::Fault::Code::OversizedMsg || Code == Prism::Fault::Code::ConnectionReset ||
                Code == Prism::Fault::Code::ConnectionRefused;
        }

        [[nodiscard]] auto SendDatagram(const GatewayState& State,
            const std::shared_ptr<GatewayState::Session>& Peer, DatagramWrite& Write)
            -> Net::awaitable<Prism::Fault::Code>
        {
            const auto Settings = State.Value.load();
            auto Resolved =
                co_await Settings->Services.Associations->Resolve(std::move(Write.Request.Target));
            if (!Resolved)
            {
                Write.Sent.Failure = Resolved.error();
                co_return Write.Sent.Failure.Code;
            }
            if (IsStopping(State, *Peer))
            {
                co_return Prism::Fault::Code::Canceled;
            }
            if (Resolved->address().is_v6())
            {
                Write.Family = Prism::Contract::DatagramAddressFamily::Ipv6;
            }
            Write.Sent = co_await Peer->Link->Send(*Resolved, Write.Request.Payload);
            co_return Write.Sent.Failure.Code;
        }

        [[nodiscard]] auto BuildReply(GatewayState::Session& Peer,
            Prism::Contract::DatagramPacketResult Reply) -> std::optional<Prism::Contract::DatagramPacket>
        {
            const auto SourceType = Reply.Source.address().is_v4() ? AddressType::Ipv4 : AddressType::Ipv6;
            const Address Source{SourceType, Reply.Source.address().to_string(), Reply.Source.port()};
            const auto Key = WireKey(Peer.Credential);
            // 每会话 crypto 缓存：subkey 派生与 AEAD key schedule 只在首次构造，
            // 之后逐包只做显式 nonce 的原子 Seal/Open（EVP_AEAD 无状态语义）。
            if (!Peer.CryptoReady)
            {
                Peer.CryptoSubkey = SessionKey(Key,
                    std::span<const std::uint8_t>(Peer.ServerId), AeadKeyLen);
                try
                {
                    Peer.CryptoAead.emplace(Prism::Crypto::AeadCipher::Aes128Gcm,
                        std::span<const std::uint8_t>(Peer.CryptoSubkey));
                }
                catch (...)
                {
                    Peer.CryptoSubkey.clear();
                }
                Peer.CryptoReady = !Peer.CryptoSubkey.empty() && Peer.CryptoAead.has_value();
                if (!Peer.CryptoReady)
                {
                    return std::nullopt;
                }
            }
            if (Peer.CryptoSubkey.empty())
            {
                Peer.CryptoSubkey = SessionKey(Key,
                    std::span<const std::uint8_t>(Peer.ServerId), AeadKeyLen);
            }
            const auto PacketId = Peer.NextPacket++;
            // SeparatePlain: [serverSessionId 8B][packetId 8B BE]
            std::array<std::uint8_t, SeparateHdrLen> SeparatePlain{};
            std::memcpy(SeparatePlain.data(), Peer.ServerId.data(), SessionIdLen);
            for (std::size_t I = 0; I < PacketIdLen; ++I)
            {
                SeparatePlain[SessionIdLen + I] =
                    static_cast<std::uint8_t>((PacketId >> (56 - I * 8)) & 0xFF);
            }
            if (!Detail::EnsureReplyHeaderCipher(Peer, Key,
                    [](EVP_CIPHER_CTX* Context, std::span<const std::uint8_t, 16> Material)
                    {
                        return EVP_EncryptInit_ex(Context, EVP_aes_128_ecb(), nullptr, Material.data(),
                                   nullptr) == 1;
                    }))
                return std::nullopt;
            std::array<std::uint8_t, SeparateHdrLen> Separate{};
            int SeparateBytes = 0;
            // ECB 无 padding 且每次恰好一块；各块独立，整个上下文仅在 gateway strand 使用。
            if (EVP_EncryptUpdate(Peer.ReplyHeaderCipher.get(), Separate.data(), &SeparateBytes,
                    SeparatePlain.data(), SeparatePlain.size()) != 1 ||
                SeparateBytes != SeparateHdrLen)
            {
                Peer.ReplyHeaderCipher.reset();
                return std::nullopt;
            }
            std::vector<std::uint8_t> Plain;
            Plain.reserve(1 + UdpTsLen + 32 + 2 + Reply.Payload.size());
            Plain.push_back(HeaderTypeServer);
            const auto Timestamp =
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                        .count());
            for (std::size_t I = 0; I < UdpTsLen; ++I)
            {
                Plain.push_back(static_cast<std::uint8_t>((Timestamp >> (56 - I * 8)) & 0xFF));
            }
            Plain.insert(Plain.end(), Peer.ClientId.begin(), Peer.ClientId.end());
            Plain.push_back(0);
            Plain.push_back(0);
            if (!EncodeAddress(Source, Plain))
            {
                return std::nullopt;
            }
            Plain.insert(Plain.end(), Reply.Payload.begin(), Reply.Payload.end());
            std::array<std::uint8_t, 12> Nonce{};
            std::memcpy(Nonce.data(), SeparatePlain.data() + SessionIdLen / 2, SessionIdLen / 2);
            std::memcpy(Nonce.data() + SessionIdLen / 2, SeparatePlain.data() + SessionIdLen, PacketIdLen);
            Prism::Contract::DatagramPacket Output{{}, Peer.Client, 0};
            // 直接写入输出 payload，消除临时 wire 的整块复制；布局 [separate][cipher+tag]。
            Output.Payload.resize(Separate.size() + Plain.size() + AeadTagLen);
            std::memcpy(Output.Payload.data(), Separate.data(), Separate.size());
            const auto Sealed = Peer.CryptoAead->Seal(Prism::Crypto::SealInput{
                std::span<std::uint8_t>(
                    reinterpret_cast<std::uint8_t*>(Output.Payload.data()) + Separate.size(),
                    Plain.size() + AeadTagLen),
                std::span<const std::uint8_t>(Plain),
                std::span<const std::uint8_t>(Nonce), {}});
            if (Sealed != Prism::Fault::Code::Success)
            {
                return std::nullopt;
            }
            return Output;
        }
    } // namespace

    auto GatewayState::Enqueue(const std::shared_ptr<Session>& Peer, RelayRequest Request) -> void
    {
        if (IsStopping(*this, *Peer))
        {
            return;
        }
        const bool HasPendingWrite = Peer->Writing || !Peer->Pending.empty();
        if (!HasPendingWrite && TrySendLiteral(Peer, Request))
        {
            return;
        }
        Peer->Pending.push_back(std::move(Request));
        StartWriter(Peer);
    }

    [[nodiscard]] auto GatewayState::TrySendLiteral(const std::shared_ptr<Session>& Peer,
        const RelayRequest& Request) -> bool
    {
        const auto Address = Prism::Network::IpAddress(Request.Target.Host);
        if (!Address)
        {
            return false;
        }
        const auto Settings = Value.load();
        const auto Observation = MakeTrafficObservation(Settings->Services.Traffic,
            Settings->Input.Generation->Id(), Peer->Lease.AccountId());
        if (Request.Deadline <= Clock::now())
        {
            Observation.Complete({Prism::Fault::Code::Timeout});
            return true;
        }
        const auto Sent = Peer->Link->TrySend({*Address, Request.Target.Port}, Request.Payload);
        if (Sent.Failure.Code == Prism::Fault::Code::WouldBlock)
        {
            return false;
        }
        Observation.Transfer(Sent.Bytes, Prism::Foundation::TrafficObservation::Direction::Upload);
        Observation.Complete(Sent.Failure);
        if (Sent.Failure.Succeeded() && !IsStopping(*this, *Peer))
        {
            const auto Family = Address->is_v6() ? Prism::Contract::DatagramAddressFamily::Ipv6
                                                 : Prism::Contract::DatagramAddressFamily::Ipv4;
            StartReader(Peer, Family);
        }
        return true;
    }

    auto GatewayState::StartWriter(const std::shared_ptr<Session>& Peer) -> void
    {
        if (Peer->Writing)
        {
            return;
        }
        Peer->Writing = true;
        const auto State = shared_from_this();
        try
        {
            auto Finished = [State, Peer](std::exception_ptr Failure)
            {
                Peer->Writing = false;
                if (Failure)
                    State->StopSession(Peer);
                if (IsStopping(*State, *Peer))
                    State->TryDrainSession(Peer);
                else if (!Peer->Pending.empty())
                    State->StartWriter(Peer);
            };
            Net::co_spawn(Strand, WriteSession(State, Peer),
                Net::bind_cancellation_slot(Peer->WriteCancel.slot(), std::move(Finished)));
        }
        catch (...)
        {
            Peer->Writing = false;
            StopSession(Peer);
        }
    }

    auto GatewayState::WriteSession(std::shared_ptr<GatewayState> State, std::shared_ptr<Session> Peer)
        -> Net::awaitable<void>
    {
        const auto Settings = State->Value.load();
        const auto Observation = MakeTrafficObservation(Settings->Services.Traffic,
            Settings->Input.Generation->Id(), Peer->Lease.AccountId());
        while (!Peer->Pending.empty())
        {
            if (IsStopping(*State, *Peer))
            {
                break;
            }
            DatagramWrite Write{std::move(Peer->Pending.front()), {}};
            Peer->Pending.pop_front();
            const auto Remaining =
                std::chrono::ceil<std::chrono::milliseconds>(Write.Request.Deadline - Clock::now());
            if (Remaining.count() <= 0)
            {
                Observation.Complete({Prism::Fault::Code::Timeout});
                continue;
            }
            // 数值目标的 Resolve/发送在 loopback 上微秒级完成；期限已在上面的剩余检查中执行，
            // 不再为每包构造定时器+并行组仲裁——那是稳定路径上的纯协程开销。
            // 期限内未完成的发送由 UDP 丢包语义吸收（挂起写最终由会话停止/取消收口）。
            const auto Status = co_await SendDatagram(*State, Peer, Write);
            Observation.Transfer(Write.Sent.Bytes, Prism::Foundation::TrafficObservation::Direction::Upload);
            if (Status == Prism::Fault::Code::Success)
            {
                Observation.Complete();
                if (!IsStopping(*State, *Peer))
                    State->StartReader(Peer, Write.Family);
            }
            else
            {
                auto Failure = Write.Sent.Failure;
                Failure.Code = Status;
                Observation.Complete(Failure);
            }
        }
    }

    auto GatewayState::StartReader(const std::shared_ptr<Session>& Peer,
        Prism::Contract::DatagramAddressFamily Family) -> void
    {
        const auto Index = ReaderIndex(Family);
        if (Peer->Reading[Index])
        {
            return;
        }
        Peer->Reading[Index] = true;
        ++Readers_;
        const auto State = shared_from_this();
        try
        {
            auto Finished = [State, Peer, Index](std::exception_ptr Failure)
            {
                Peer->Reading[Index] = false;
                if (--State->Readers_ == 0)
                    State->Scratch_.reset();
                if (Failure)
                    State->StopSession(Peer);
                if (IsStopping(*State, *Peer))
                    State->TryDrainSession(Peer);
            };
            Net::co_spawn(Strand, ReadSession(State, Peer, Family),
                Net::bind_cancellation_slot(Peer->ReadCancel[Index].slot(), std::move(Finished)));
        }
        catch (...)
        {
            Peer->Reading[Index] = false;
            if (--Readers_ == 0)
                Scratch_.reset();
            StopSession(Peer);
        }
    }

    auto GatewayState::ReadSession(std::shared_ptr<GatewayState> State, std::shared_ptr<Session> Peer,
        Prism::Contract::DatagramAddressFamily Family) -> Net::awaitable<void>
    {
        const auto Settings = State->Value.load();
        const auto Observation = MakeTrafficObservation(Settings->Services.Traffic,
            Settings->Input.Generation->Id(), Peer->Lease.AccountId());
        while (!IsStopping(*State, *Peer))
        {
            auto Reply = co_await Peer->Link->ReceivePacket(Family, State->ReceiveScratch());
            if (IsStopping(*State, *Peer))
            {
                break;
            }
            if (Reply.Failure.Failed())
            {
                Observation.Complete(Reply.Failure);
                if (!IsRecoverableReceive(Reply.Failure.Code))
                {
                    State->StopSession(Peer);
                    break;
                }
                continue;
            }
            if (Peer->NextPacket == std::numeric_limits<std::uint64_t>::max())
            {
                State->StopSession(Peer);
                break;
            }
            const auto Bytes = Reply.Payload.size();
            auto Packet = BuildReply(*Peer, std::move(Reply));
            if (!Packet)
            {
                Observation.Complete({Prism::Fault::Code::ProtocolError});
                continue;
            }
            boost::system::error_code Error;
            // 优先调用线程直发：消除每回包一次跨线程 co_spawn 往返（QUIC 同病灶实测 22.5us/包）。
            // 直发不可用或内核缓冲满才回退跨 executor 异步发送；UDP 容忍丢失，语义不变。
            const auto Direct = Settings->Services.Sender->TryDirect(*Packet);
            if (Direct.has_value())
            {
                if (!*Direct)
                {
                    Error = boost::system::errc::make_error_code(boost::system::errc::io_error);
                }
            }
            else
            {
                Error = co_await Settings->Services.Sender->Send(std::move(*Packet));
            }
            if (!Error)
            {
                Observation.Transfer(Bytes, Prism::Foundation::TrafficObservation::Direction::Download);
                if (!IsStopping(*State, *Peer))
                {
                    State->TouchSession(*Peer, Clock::now(), Settings->Input.Config.PeerIdleTimeout);
                }
            }
            Observation.Complete(Prism::Fault::FromNative(Error));
        }
    }

    auto GatewayState::StopSession(const std::shared_ptr<Session>& Peer) noexcept -> void
    {
        if (std::exchange(Peer->Stopping, true))
        {
            return;
        }
        Peer->Pending.clear();
        const auto ClosedLink = Peer->Link->Close();
        if (!ClosedLink)
        {
            BlockDispatch();
        }
        try
        {
            if (Peer->Writing)
                Peer->WriteCancel.emit(Net::cancellation_type::all);
            for (std::size_t Index = 0; Index < Peer->Reading.size(); ++Index)
            {
                if (Peer->Reading[Index])
                    Peer->ReadCancel[Index].emit(Net::cancellation_type::all);
            }
        }
        catch (...)
        {
            BlockDispatch();
        }
        TryDrainSession(Peer);
    }

    auto GatewayState::TryDrainSession(const std::shared_ptr<Session>& Peer) noexcept -> void
    {
        if (!Peer->Stopping || Peer->Draining || Peer->Writing || Peer->Reading[0] || Peer->Reading[1])
        {
            return;
        }
        Peer->Draining = true;
        try
        {
            const auto State = shared_from_this();
            Net::co_spawn(Strand, Peer->Link->Drain(),
                [State, Peer](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Drained)
                {
                    if (Error || !Drained)
                        State->BlockDispatch();
                    else
                        State->CompleteSession(Peer);
                });
        }
        catch (...)
        {
            BlockDispatch();
        }
    }

    auto GatewayState::CompleteSession(const std::shared_ptr<Session>& Peer) noexcept -> void
    {
        const SessionKey Key{&Peer->Credential.Material(), Peer->ClientId};
        auto Found = Peers.find(Key);
        if (Found != Peers.end() && Found->second.Relay == Peer)
        {
            Found->second.Relay.reset();
        }
        Peer->Link.reset();
        Peer->Lease = {};
        Peer->GenerationUse = {};
        Peer->Activity.reset();
        if (!Closed.load() && !PublishPeerRoutes())
        {
            return;
        }
        RequestPreparedRelease();
    }

    auto GatewayState::ReceiveScratch() -> std::span<std::uint8_t>
    {
        constexpr auto Size = Prism::Contract::DatagramAssociation::ReceiveBufferBytes;
        if (!Scratch_)
        {
            Scratch_ = std::make_unique_for_overwrite<std::uint8_t[]>(Size);
        }
        return {Scratch_.get(), Size};
    }

    auto GatewayState::ArmExpiry(const Clock::time_point Due) -> void
    {
        if (ExpiryPending_ && Due >= Expiry_->expiry())
        {
            return;
        }
        if (!Barrier.Enter())
        {
            return;
        }
        ActivityReservation Activity(ActivityReservation::Key{}, shared_from_this(),
            Prism::Lifecycle::DrainReservation(Barrier));
        if (!Expiry_)
        {
            Expiry_.emplace(Strand);
        }
        Expiry_->expires_at(Due);
        const auto Sequence = ++ExpirySequence_;
        const auto State = shared_from_this();
        auto Expired = [State, Sequence, Activity = std::move(Activity)](
                           const boost::system::error_code& Error) { State->OnExpiry(Sequence, Error); };
        Expiry_->async_wait(std::move(Expired));
        ExpiryPending_ = true;
    }

    auto GatewayState::OnExpiry(std::uint64_t Sequence, const boost::system::error_code& Error) noexcept
        -> void
    {
        if (Sequence != ExpirySequence_)
        {
            return;
        }
        ExpiryPending_ = false;
        const bool CanReap = !Error && !Closed.load();
        if (!CanReap)
        {
            return;
        }
        try
        {
            ReapExpired();
        }
        catch (...)
        {
            BlockDispatch();
        }
    }

    auto GatewayState::ReapExpired() -> void
    {
        const auto Now = Clock::now();
        auto Next = Clock::time_point::max();
        bool Changed = false;
        for (auto It = Peers.begin(); It != Peers.end();)
        {
            auto& Entry = It->second;
            if (Entry.Relay)
            {
                const auto Relay = Entry.Relay;
                if (!Relay->Stopping && Relay->IdleDeadline <= Now)
                {
                    BeginPeerRouteMutation();
                    Changed = true;
                    StopSession(Relay);
                }
                if (!Relay->Stopping)
                    Next = std::min(Next, Relay->IdleDeadline);
            }
            if (!Entry.Relay && Entry.ReplayUntil <= Now)
            {
                It = Peers.erase(It);
                continue;
            }
            if (Entry.ReplayUntil > Now)
                Next = std::min(Next, Entry.ReplayUntil);
            ++It;
        }
        if (Changed && !PublishPeerRoutes())
        {
            return;
        }
        if (Next != Clock::time_point::max())
        {
            ArmExpiry(Next);
        }
    }
} // namespace Prism::Shadowsocks2022
