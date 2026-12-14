/** @file GateSession.cpp @brief SS2022 UDP 会话收发、空闲与排空。 */
#include "Detail/GateSession.hpp"
#include <optional>

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Crypto/AeadContext.hpp>
#include <Prism/Network/Host.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Binding.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Gateway.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstring>
#include <exception>
#include <limits>
#include <utility>
#include <variant>

namespace Prism::Shadowsocks2022
{
    namespace
    {
        /**
         * @brief 查询地址族对应的读取任务槽位。
         * @param Family 包地址族。
         * @return IPv6 返回 1，其余地址族返回 0。
         */
        [[nodiscard]] auto ReaderIndex(Prism::Contract::DatagramAddressFamily Family) noexcept
            -> std::size_t
        {
            if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
            {
                return 1U;
            }
            return 0U;
        }

        /** @brief 同时检查网关封止与当前会话的空闲退休。 */
        [[nodiscard]] auto IsStopping(const GateState& State, const GateState::Session& Peer) noexcept
            -> bool
        {
            return State.Closed.load(std::memory_order_acquire) || Peer.Stopping;
        }

        /** @brief 保存一次网关包发送的请求和结果。 */
        struct DatagramWrite final
        {
            GateState::RelayRequest Request;
            Prism::Contract::DatagramSendResult Sent;
            Prism::Contract::DatagramAddressFamily Family{Prism::Contract::DatagramAddressFamily::Ipv4};
        };

        /** @brief ICMP 拒绝或过长单包只使本次接收失败。 */
        [[nodiscard]] auto IsRecoverableReceive(Prism::Fault::Code Code) noexcept
            -> bool
        {
            return Code == Prism::Fault::Code::OversizedMsg || Code == Prism::Fault::Code::ConnectionReset ||
                Code == Prism::Fault::Code::ConnectionRefused;
        }

        inline constexpr auto TrafficBatchInterval = std::chrono::milliseconds{200};

        /**
         * @brief 判断是否应立即刷出当前会话累计的 UDP 流量增量。
         * @param Peer 当前会话状态。
         * @param Now 当前单调时钟时间点。
         * @param Force 是否强制立即刷出。
         * @return 首次上报、达到包数/字节/时长阈值或强制刷出时返回 true。
         */
        [[nodiscard]] auto ShouldFlushSessionTraffic(const GateState::Session& Peer,
            const GateState::Clock::time_point Now, const bool Force) noexcept
            -> bool
        {
            constexpr std::size_t BatchPacketLimit{32U};
            constexpr std::size_t BatchByteLimit{64U * 1024U};
            const auto PendingBytes = Peer.PendingUploadBytes + Peer.PendingDownloadBytes;
            if (PendingBytes == 0U)
            {
                return false;
            }
            if (Force || !Peer.FirstTrafficReported)
            {
                return true;
            }
            if (Peer.PendingTrafficPackets >= BatchPacketLimit || PendingBytes >= BatchByteLimit)
            {
                return true;
            }
            return (Now - Peer.LastTrafficFlush) >= TrafficBatchInterval;
        }

        /**
         * @brief 合并上报单会话 UDP 字节增量，避免每包触发统计队列事件洪峰。
         * @param Settings 当前网关配置与流量汇句柄。
         * @param Peer 当前会话状态。
         * @param Force 是否强制立即刷出。
         * @return 未达阈值但仍有待刷字节时返回截止时间点；已刷出或为空返回空。
         */
        auto FlushSessionTraffic(const std::shared_ptr<const Prepared>& Settings,
            GateState::Session& Peer, const bool Force) noexcept
            -> std::optional<GateState::Clock::time_point>
        {
            const auto Now = GateState::Clock::now();
            if (!ShouldFlushSessionTraffic(Peer, Now, Force))
            {
                if ((Peer.PendingUploadBytes + Peer.PendingDownloadBytes) != 0U)
                {
                    return Peer.LastTrafficFlush + TrafficBatchInterval;
                }
                return std::nullopt;
            }
            const auto Upload = std::exchange(Peer.PendingUploadBytes, 0U);
            const auto Download = std::exchange(Peer.PendingDownloadBytes, 0U);
            Peer.PendingTrafficPackets = 0U;
            Peer.FirstTrafficReported = true;
            Peer.LastTrafficFlush = Now;
            if (!Settings)
            {
                return std::nullopt;
            }
            const auto Observation = MakeTrafficObservation(Settings->Services.Traffic,
                Settings->Input.Generation->Id(), Peer.Lease.AccountId());
            if (Upload != 0U)
            {
                Observation.Transfer(Upload, Prism::Foundation::TrafficObservation::Direction::Upload);
            }
            if (Download != 0U)
            {
                Observation.Transfer(Download, Prism::Foundation::TrafficObservation::Direction::Download);
            }
            return std::nullopt;
        }

        [[nodiscard]] auto SendDatagram(const GateState& State,
            const std::shared_ptr<GateState::Session>& Peer, DatagramWrite& Write)
            -> Net::awaitable<Prism::Fault::Code>
        {
            try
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
                    co_return Prism::Fault::Code::Canceled;
                if (Write.Request.Deadline <= GateState::Clock::now())
                    co_return Prism::Fault::Code::Timeout;
                if (Resolved->address().is_v6())
                    Write.Family = Prism::Contract::DatagramAddressFamily::Ipv6;
                std::optional<Prism::Contract::PayPermit> UpPermit;
                if (Prism::Contract::RequiresPermit(Peer->Budget))
                {
                    auto Grant = co_await Prism::Contract::ReservePacket(Peer->Budget,
                        Prism::Contract::PayloadDirection::Upload, Write.Request.Payload.size());
                    if (!Grant)
                    {
                        Write.Sent.Failure = Grant.error();
                        co_return Grant.error().Code;
                    }
                    if (IsStopping(State, *Peer))
                    {
                        co_return Prism::Fault::Code::Canceled;
                    }
                    UpPermit.emplace(std::move(*Grant));
                }
                Write.Sent = co_await Peer->Link->Send(*Resolved, Write.Request.Payload);
                if (UpPermit)
                {
                    UpPermit->Finish(Write.Sent.Bytes);
                }
            }
            catch (...)
            {
                Write.Sent.Failure =
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            }
            co_return Write.Sent.Failure.Code;
        }

        /**
         * @brief 按会话密钥和包序号构造加密的 UDP 回包。
         * @param[in,out] Peer 同步借用的会话，可能更新密钥缓存和包序号。
         * @param Reply 按值接收的目标响应。
         * @return 构造成功返回拥有型包，无法构造时返回空值。
         */
        [[nodiscard]] auto BuildReply(GateState::Session& Peer, Prism::Contract::DatagramPacketResult Reply)
            -> std::optional<Prism::Contract::DatagramPacket>
        {
            const auto Key = WireKey(Peer.Credential);
            // 每会话 crypto 缓存：subkey 派生与 AEAD key schedule 只在首次构造，
            // 之后逐包只做显式 nonce 的原子 Seal/Open（EVP_AEAD 无状态语义）。
            if (!Peer.CryptoReady)
            {
                Peer.CryptoSubkey = SessionKey(Key, std::span<const std::uint8_t>(Peer.ServerId), AeadKeyLen);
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
            if (!Peer.ReplyHeaderKey.Valid)
            {
                Peer.ReplyHeaderKey = detail::MakeSeparateAesKey(Key, true);
                if (!Peer.ReplyHeaderKey.Valid)
                {
                    return std::nullopt;
                }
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
            const auto Separate = detail::CryptSeparateCached(Peer.ReplyHeaderKey, SeparatePlain, true);
            if (!Separate)
            {
                return std::nullopt;
            }
            const auto SourceAddr = Reply.Source.address();
            const bool IsV4 = SourceAddr.is_v4();
            std::size_t AddrLen = 19U;
            if (IsV4)
            {
                AddrLen = 7U;
            }
            const std::size_t HeaderLen = 1U + UdpTsLen + Peer.ClientId.size() + 2U + AddrLen;
            const std::size_t PlainSize = HeaderLen + Reply.Payload.size();
            std::array<std::uint8_t, 2048U> StackPlain{};
            std::vector<std::uint8_t> HeapPlain;
            std::span<std::uint8_t> PlainSpan;
            if (PlainSize <= StackPlain.size())
            {
                PlainSpan = std::span<std::uint8_t>(StackPlain.data(), PlainSize);
            }
            else
            {
                HeapPlain.resize(PlainSize);
                PlainSpan = std::span<std::uint8_t>(HeapPlain);
            }
            std::size_t Offset = 0;
            PlainSpan[Offset++] = HeaderTypeServer;
            const auto Timestamp =
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                        .count());
            for (std::size_t I = 0; I < UdpTsLen; ++I)
            {
                PlainSpan[Offset++] = static_cast<std::uint8_t>((Timestamp >> (56 - I * 8)) & 0xFF);
            }
            std::memcpy(PlainSpan.data() + Offset, Peer.ClientId.data(), Peer.ClientId.size());
            Offset += Peer.ClientId.size();
            PlainSpan[Offset++] = 0;
            PlainSpan[Offset++] = 0;
            if (IsV4)
            {
                PlainSpan[Offset++] = static_cast<std::uint8_t>(AddressType::Ipv4);
                const auto Bytes = SourceAddr.to_v4().to_bytes();
                std::memcpy(PlainSpan.data() + Offset, Bytes.data(), Bytes.size());
                Offset += Bytes.size();
            }
            else
            {
                PlainSpan[Offset++] = static_cast<std::uint8_t>(AddressType::Ipv6);
                const auto Bytes = SourceAddr.to_v6().to_bytes();
                std::memcpy(PlainSpan.data() + Offset, Bytes.data(), Bytes.size());
                Offset += Bytes.size();
            }
            const auto Port = Reply.Source.port();
            PlainSpan[Offset++] = static_cast<std::uint8_t>((Port >> 8U) & 0xFFU);
            PlainSpan[Offset++] = static_cast<std::uint8_t>(Port & 0xFFU);
            if (!Reply.Payload.empty())
            {
                std::memcpy(PlainSpan.data() + Offset, Reply.Payload.data(), Reply.Payload.size());
            }
            std::array<std::uint8_t, 12> Nonce{};
            std::memcpy(Nonce.data(), SeparatePlain.data() + SessionIdLen / 2, SessionIdLen / 2);
            std::memcpy(Nonce.data() + SessionIdLen / 2, SeparatePlain.data() + SessionIdLen, PacketIdLen);
            Prism::Contract::DatagramPacket Output{{}, Peer.Client, 0};
            // 直接写入输出 payload，消除临时 wire 的整块复制；布局 [separate][cipher+tag]。
            Output.Payload.resize(Separate->size() + PlainSpan.size() + AeadTagLen);
            std::memcpy(Output.Payload.data(), Separate->data(), Separate->size());
            const auto Sealed = Peer.CryptoAead->Seal(Prism::Crypto::SealInput{
                std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(Output.Payload.data()) +
                        Separate->size(),
                    PlainSpan.size() + AeadTagLen),
                PlainSpan, std::span<const std::uint8_t>(Nonce), {}});
            if (Sealed != Prism::Fault::Code::Success)
            {
                return std::nullopt;
            }
            return Output;
        }
    } // namespace

    auto GateState::Enqueue(const std::shared_ptr<Session>& Peer, RelayRequest Request)
        -> void
    {
        if (IsStopping(*this, *Peer))
        {
            return;
        }
        const bool HasPendingWrite = Peer->Writing || !Peer->Pending.empty();
        const bool Direct = !HasPendingWrite && !Prism::Contract::RequiresPermit(Peer->Budget);
        if (Direct && TrySendLiteral(Peer, Request))
        {
            return;
        }
        Peer->Pending.push_back(std::move(Request));
        StartWriter(Peer);
    }

    [[nodiscard]] auto GateState::TrySendLiteral(const std::shared_ptr<Session>& Peer,
        const RelayRequest& Request)
        -> bool
    {
        const auto Address = Prism::Network::IpAddress(Request.Target.Host);
        if (!Address)
        {
            return false;
        }
        const auto Settings = Value.load();
        if (Request.Deadline <= Clock::now())
        {
            const auto Observation = MakeTrafficObservation(Settings->Services.Traffic,
                Settings->Input.Generation->Id(), Peer->Lease.AccountId());
            Observation.Complete({Prism::Fault::Code::Timeout});
            return true;
        }
        const auto Sent = Peer->Link->TrySend({*Address, Request.Target.Port}, Request.Payload);
        if (Sent.Failure.Code == Prism::Fault::Code::WouldBlock)
        {
            return false;
        }
        if (Sent.Bytes != 0U)
        {
            Peer->PendingUploadBytes += Sent.Bytes;
            ++Peer->PendingTrafficPackets;
            if (const auto FlushDue = FlushSessionTraffic(Settings, *Peer, false))
            {
                if (!IsStopping(*this, *Peer))
                {
                    ArmExpiry(*FlushDue);
                }
            }
        }
        if (Sent.Failure.Failed())
        {
            FlushSessionTraffic(Settings, *Peer, true);
            const auto Observation = MakeTrafficObservation(Settings->Services.Traffic,
                Settings->Input.Generation->Id(), Peer->Lease.AccountId());
            Observation.Complete(Sent.Failure);
        }
        if (Sent.Failure.Succeeded() && !IsStopping(*this, *Peer))
        {
            auto Family = Prism::Contract::DatagramAddressFamily::Ipv4;
            if (Address->is_v6())
            {
                Family = Prism::Contract::DatagramAddressFamily::Ipv6;
            }
            StartReader(Peer, Family);
        }
        return true;
    }

    auto GateState::StartWriter(const std::shared_ptr<Session>& Peer)
        -> void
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

    auto GateState::WriteSession(std::shared_ptr<GateState> State, std::shared_ptr<Session> Peer)
        -> Net::awaitable<void>
    {
        const auto Settings = State->Value.load();
        const auto Observation = MakeTrafficObservation(Settings->Services.Traffic,
            Settings->Input.Generation->Id(), Peer->Lease.AccountId());
        Net::steady_timer Timer(State->Strand);
        while (!Peer->Pending.empty())
        {
            if (IsStopping(*State, *Peer))
            {
                break;
            }
            DatagramWrite Write{std::move(Peer->Pending.front()), {}};
            Peer->Pending.pop_front();
            if (Write.Request.Deadline <= Clock::now())
            {
                Observation.Complete({Prism::Fault::Code::Timeout});
                continue;
            }
            Timer.expires_at(Write.Request.Deadline);
            using Net::experimental::awaitable_operators::operator||;
            auto Result =
                co_await (SendDatagram(*State, Peer, Write) || Timer.async_wait(Net::use_awaitable));
            auto Status = Prism::Fault::Code::Timeout;
            if (Result.index() == 0U)
            {
                Status = std::get<0>(Result);
            }
            if (Write.Sent.Bytes != 0U)
            {
                Peer->PendingUploadBytes += Write.Sent.Bytes;
                ++Peer->PendingTrafficPackets;
                if (const auto FlushDue = FlushSessionTraffic(Settings, *Peer, false))
                {
                    if (!IsStopping(*State, *Peer))
                    {
                        State->ArmExpiry(*FlushDue);
                    }
                }
            }
            if (Status == Prism::Fault::Code::Success)
            {
                if (!IsStopping(*State, *Peer))
                    State->StartReader(Peer, Write.Family);
            }
            else
            {
                FlushSessionTraffic(Settings, *Peer, true);
                auto Failure = Write.Sent.Failure;
                Failure.Code = Status;
                Observation.Complete(Failure);
            }
        }
    }

    auto GateState::StartReader(const std::shared_ptr<Session>& Peer,
        Prism::Contract::DatagramAddressFamily Family)
        -> void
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

    auto GateState::ReadSession(std::shared_ptr<GateState> State, std::shared_ptr<Session> Peer,
        Prism::Contract::DatagramAddressFamily Family)
        -> Net::awaitable<void>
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
                if (!IsRecoverableReceive(Reply.Failure.Code))
                {
                    FlushSessionTraffic(Settings, *Peer, true);
                    Observation.Complete(Reply.Failure);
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
            // 无法直发时回退到异步发送；直发失败则记录 I/O 错误。
            std::optional<Prism::Contract::PayPermit> DownPermit;
            if (Prism::Contract::RequiresPermit(Peer->Budget))
            {
                auto Grant = co_await Prism::Contract::ReservePacket(Peer->Budget,
                    Prism::Contract::PayloadDirection::Download, Bytes);
                if (!Grant)
                {
                    Observation.Complete(Grant.error());
                    continue;
                }
                if (IsStopping(*State, *Peer))
                {
                    break;
                }
                DownPermit.emplace(std::move(*Grant));
            }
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
                if (DownPermit)
                {
                    DownPermit->Finish(Bytes);
                }
                if (Bytes != 0U)
                {
                    Peer->PendingDownloadBytes += Bytes;
                    ++Peer->PendingTrafficPackets;
                    if (const auto FlushDue = FlushSessionTraffic(Settings, *Peer, false))
                    {
                        if (!IsStopping(*State, *Peer))
                        {
                            State->ArmExpiry(*FlushDue);
                        }
                    }
                }
                if (!IsStopping(*State, *Peer))
                {
                    State->TouchSession(*Peer, Clock::now(), Settings->Input.Config.PeerIdleTimeout);
                }
            }
            else
            {
                FlushSessionTraffic(Settings, *Peer, true);
                Observation.Complete(Prism::Fault::FromNative(Error));
            }
        }
    }

    auto GateState::StopSession(const std::shared_ptr<Session>& Peer) noexcept
        -> void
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

    auto GateState::TryDrainSession(const std::shared_ptr<Session>& Peer) noexcept
        -> void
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

    auto GateState::CompleteSession(const std::shared_ptr<Session>& Peer) noexcept
        -> void
    {
        const auto Settings = Value.load();
        FlushSessionTraffic(Settings, *Peer, true);
        if (Settings && Peer->FirstTrafficReported)
        {
            const auto Observation = MakeTrafficObservation(Settings->Services.Traffic,
                Settings->Input.Generation->Id(), Peer->Lease.AccountId());
            Observation.Complete();
        }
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

    auto GateState::ReceiveScratch()
        -> std::span<std::uint8_t>
    {
        constexpr auto Size = Prism::Contract::DatagramAssoc::ReceiveBufferBytes;
        if (!Scratch_)
        {
            Scratch_ = std::make_unique_for_overwrite<std::uint8_t[]>(Size);
        }
        return {Scratch_.get(), Size};
    }

    auto GateState::ArmExpiry(const Clock::time_point Due)
        -> void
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

    auto GateState::OnExpiry(std::uint64_t Sequence, const boost::system::error_code& Error) noexcept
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

    auto GateState::ReapExpired()
        -> void
    {
        const auto Settings = Value.load();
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
                {
                    if (const auto FlushDue = FlushSessionTraffic(Settings, *Relay, false))
                    {
                        Next = std::min(Next, *FlushDue);
                    }
                    Next = std::min(Next, Relay->IdleDeadline);
                }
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
