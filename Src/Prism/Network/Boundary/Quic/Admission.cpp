/**
 * @file Admission.cpp
 * @brief QUIC 包分类、预约与协议接纳实现。
 */
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Network/Boundary/Quic/ConnectionState.hpp>
#include <Prism/Network/Boundary/QuicInitial.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Boundary
{

    namespace
    {
        constexpr std::size_t MaxPendingInitials{512U};
        constexpr std::size_t MaxPendingInitialsPerIp{8U};
        constexpr std::size_t MaxPendingInitialPackets{8U};
        constexpr auto PendingInitialLifetime = std::chrono::seconds{5};

        /**
         * @brief 检查包首字节是否具有 QUIC Initial 标识位。
         * @param Payload 同步借用的包字节。
         * @return 首字节符合长头、固定比特和 Initial 类型时为 true，否则为 false。
         * @note 此检查不证明包其余部分有效。
         */
        [[nodiscard]] auto IsQuicInitialPacket(const std::span<const std::byte> Payload) noexcept
            -> bool
        {
            if (Payload.size() < 5U)
            {
                if (Payload.empty())
                {
                    return false;
                }
                const auto Byte = std::to_integer<std::uint8_t>(Payload.front());
                return (Byte & 0xC0U) == 0xC0U && ((Byte >> 4U) & 3U) == 0U;
            }
            const auto Byte = std::to_integer<std::uint8_t>(Payload[0]);
            if ((Byte & 0xC0U) != 0xC0U)
            {
                return false;
            }
            const auto Version = (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[1])) << 24U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[2])) << 16U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[3])) << 8U) |
                static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[4]));
            const auto Type = (Byte >> 4U) & 3U;
            if (Version == 0x6B3343CFU)
            {
                return Type == 1U;
            }
            return Type == 0U;
        }

        [[nodiscard]] auto SelectBindingFromHello(
            const Prism::Contract::QuicIngressBindingSnapshot& Ingress,
            const QuicInitialHello& Hello) noexcept
            -> const Prism::Contract::QuicIngressBindingSnapshot::Binding*
        {
            std::array<std::string_view, MaxQuicInitialAlpns> Alpns{};
            for (std::size_t Index = 0; Index < Hello.AlpnCount; ++Index)
            {
                Alpns[Index] = Hello.AlpnAt(Index);
            }
            return Ingress.SelectBinding(Hello.ServerName(),
                std::span<const std::string_view>(Alpns.data(), Hello.AlpnCount));
        }

        /**
         * @brief 按创建顺序删除超过存活期的暂存，不触碰已转交的租约。
         * @tparam MapT 按 CID 保存暂存的表类型。
         * @tparam QueueT 保存到期顺序的队列类型。
         * @param[in,out] PendingInitials 与队列一一对应的暂存表。
         * @param[in,out] PendingInitialOrder 存活条目的入队顺序。
         * @param Now 当前单调时钟时刻。
         */
        template <class MapT, class QueueT>
        auto PruneExpiredPendingInitials(MapT& PendingInitials, QueueT& PendingInitialOrder,
            const std::chrono::steady_clock::time_point Now) noexcept
            -> void
        {
            while (!PendingInitialOrder.empty())
            {
                const auto It = PendingInitials.find(PendingInitialOrder.front());
                if (It == PendingInitials.end())
                {
                    PendingInitialOrder.pop_front();
                    continue;
                }
                if (Now <= It->second.CreatedAt || Now - It->second.CreatedAt <= PendingInitialLifetime)
                {
                    break;
                }
                PendingInitials.erase(It);
                PendingInitialOrder.pop_front();
            }
        }

        struct IngressCheckInput final
        {
            const Net::ip::address& PeerAddress;
            bool HasPending{false};
        };

        [[nodiscard]] auto CheckIngressAdmission(const std::shared_ptr<Prism::Foundation::IngressGuard>& Guard,
            const IngressCheckInput& Input, Prism::Foundation::IngressLease& IpLease)
            -> std::optional<QuicAdmissionDisposition>
        {
            if (!Guard || !Guard->IsEnabled())
                return std::nullopt;
            if (Input.HasPending)
            {
                if (Guard->IsBanned(Input.PeerAddress))
                    return QuicAdmissionDisposition::Rejected;
                return std::nullopt;
            }
            auto Admitted = Guard->TryAdmit(Input.PeerAddress);
            if (!Admitted)
            {
                if (Admitted.error() == Prism::Fault::Code::Forbidden)
                    return QuicAdmissionDisposition::Rejected;
                return QuicAdmissionDisposition::CapacityExceeded;
            }
            IpLease = std::move(*Admitted);
            return std::nullopt;
        }

        struct BindingSelectionResult final
        {
            const Prism::Contract::QuicIngressBindingSnapshot::Binding* Binding{nullptr};
            std::vector<std::vector<std::byte>> ReplayedPackets;
            std::optional<QuicAdmissionDisposition> Immediate;
        };

        /**
         * @brief 识别首包或登记暂存和到期节点，分配失败时回滚新条目。
         * @tparam MapT 按 CID 保存暂存的表类型。
         * @tparam QueueT 维护创建顺序的队列类型。
         * @tparam ContextT 本次多包接纳的上下文类型。
         * @param[in,out] PendingInitials 存活的暂存条目。
         * @param[in,out] PendingInitialOrder 与暂存一一对应的到期队列。
         * @param[in,out] Context 提供首包和可转移的准入租约。
         * @return 匹配的绑定或暂存处置结果，分配失败由调用方映射。
         */
        template <class MapT, class QueueT, class ContextT>
        [[nodiscard]] auto SelectFirstInitial(MapT& PendingInitials, QueueT& PendingInitialOrder,
            ContextT& Context)
            -> BindingSelectionResult
        {
            BindingSelectionResult Output;
            QuicInitialAssembler FirstAssembler;
            if (!FirstAssembler.Feed(Context.Packet.Payload))
            {
                Output.Immediate = QuicAdmissionDisposition::Rejected;
                return Output;
            }
            QuicInitialHello Hello{};
            if (FirstAssembler.TryParseHello(Hello))
            {
                Output.Binding = SelectBindingFromHello(Context.Ingress, Hello);
                if (Output.Binding)
                {
                    return Output;
                }
                if (Hello.Complete)
                {
                    Output.Immediate = QuicAdmissionDisposition::Rejected;
                    return Output;
                }
            }
            std::size_t SameIpCount = 0U;
            const auto PeerAddress = Context.Packet.Peer.address();
            for (const auto& Entry : PendingInitials)
            {
                if (Entry.second.Peer.address() == PeerAddress)
                {
                    ++SameIpCount;
                    if (SameIpCount >= MaxPendingInitialsPerIp)
                    {
                        Output.Immediate = QuicAdmissionDisposition::CapacityExceeded;
                        return Output;
                    }
                }
            }
            if (PendingInitials.size() >= Context.MaxPending)
            {
                PendingInitials.erase(PendingInitialOrder.front());
                PendingInitialOrder.pop_front();
            }
            const auto [It, Inserted] = PendingInitials.try_emplace(Context.ClientCid);
            if (!Inserted)
            {
                Output.Immediate = QuicAdmissionDisposition::Rejected;
                return Output;
            }
            try
            {
                auto& Fresh = It->second;
                Fresh.CreatedAt = Context.Now;
                Fresh.Peer = Context.Packet.Peer;
                Fresh.Assembler = std::move(FirstAssembler);
                Fresh.Packets.reserve(Context.MaxPackets);
                Fresh.Packets.emplace_back(Context.Packet.Payload.begin(), Context.Packet.Payload.end());
                Fresh.Order = PendingInitialOrder.insert(PendingInitialOrder.end(), Context.ClientCid);
                Fresh.IpLease = std::move(Context.IpLease);
            }
            catch (...)
            {
                PendingInitials.erase(It);
                throw;
            }
            Output.Immediate = QuicAdmissionDisposition::Accepted;
            return Output;
        }

        /**
         * @brief 继续暂存重组，交付或丢弃时同步解除到期登记。
         * @tparam MapT 按 CID 保存暂存的表类型。
         * @tparam QueueT 维护创建顺序的队列类型。
         * @tparam ContextT 本次多包接纳的上下文类型。
         * @param[in,out] PendingInitials 存活的暂存条目。
         * @param[in,out] PendingInitialOrder 与暂存一一对应的到期队列。
         * @param[in,out] Context 提供当前报文，成功时接回准入租约。
         * @return 匹配的绑定和按到达顺序交付的报文，或本次包的处置结果。
         */
        template <class MapT, class QueueT, class ContextT>
        [[nodiscard]] auto SelectInitialBinding(MapT& PendingInitials, QueueT& PendingInitialOrder,
            ContextT& Context)
            -> BindingSelectionResult
        {
            if (Context.PendingIt == PendingInitials.end())
                return SelectFirstInitial(PendingInitials, PendingInitialOrder, Context);
            BindingSelectionResult Output;
            auto& Pending = Context.PendingIt->second;
            if (!Pending.Assembler.Feed(Context.Packet.Payload))
            {
                Output.Immediate = QuicAdmissionDisposition::Rejected;
                return Output;
            }
            try
            {
                Pending.Packets.emplace_back(Context.Packet.Payload.begin(), Context.Packet.Payload.end());
            }
            catch (...)
            {
                // 重组器已消费本包，无法保留回放副本时不能继续使用该记录。
                PendingInitialOrder.erase(Pending.Order);
                PendingInitials.erase(Context.PendingIt);
                throw;
            }
            QuicInitialHello Hello{};
            if (Pending.Assembler.TryParseHello(Hello))
            {
                Output.Binding = SelectBindingFromHello(Context.Ingress, Hello);
                if (Output.Binding == nullptr && Hello.Complete)
                {
                    PendingInitialOrder.erase(Pending.Order);
                    PendingInitials.erase(Context.PendingIt);
                    Output.Immediate = QuicAdmissionDisposition::Rejected;
                    return Output;
                }
            }
            if (Output.Binding == nullptr)
            {
                if (Pending.Packets.size() >= Context.MaxPackets)
                {
                    PendingInitialOrder.erase(Pending.Order);
                    PendingInitials.erase(Context.PendingIt);
                    Output.Immediate = QuicAdmissionDisposition::Rejected;
                    return Output;
                }
                Output.Immediate = QuicAdmissionDisposition::Accepted;
                return Output;
            }
            Output.ReplayedPackets = std::move(Pending.Packets);
            if (Pending.IpLease.Active())
                Context.IpLease = std::move(Pending.IpLease);
            PendingInitialOrder.erase(Pending.Order);
            PendingInitials.erase(Context.PendingIt);
            return Output;
        }

        template <class CidValue>
        struct ReplayDispatchInput final
        {
            const CidValue& ClientCid;
            const BoundaryPacketView& Packet;
            const std::vector<std::vector<std::byte>>& Replayed;
        };

        template <class EntriesMap, class CidValue, class DispatchFn>
        [[nodiscard]] auto DispatchInitialBatch(EntriesMap& Entries, const ReplayDispatchInput<CidValue>& Input,
            DispatchFn&& Dispatch)
            -> QuicAdmissionDisposition
        {
            if (Input.Replayed.empty())
            {
                const auto Client = Entries.find(Input.ClientCid);
                if (Client == Entries.end())
                    return QuicAdmissionDisposition::NotHandled;
                return Dispatch(Client, Input.Packet);
            }
            QuicAdmissionDisposition LastDisposition = QuicAdmissionDisposition::Accepted;
            for (const auto& Buffered : Input.Replayed)
            {
                const auto CurrentIt = Entries.find(Input.ClientCid);
                if (CurrentIt == Entries.end())
                    return QuicAdmissionDisposition::NotHandled;
                BoundaryPacketView ReplayView = Input.Packet;
                ReplayView.Payload = std::span<const std::byte>(Buffered.data(), Buffered.size());
                LastDisposition = Dispatch(CurrentIt, ReplayView);
                if (LastDisposition != QuicAdmissionDisposition::Accepted)
                    return LastDisposition;
            }
            return LastDisposition;
        }

        template <class CidValue, class PendingItT>
        struct InitialSelectionContext final
        {
            const BoundaryPacketView& Packet;
            const Prism::Contract::QuicIngressBindingSnapshot& Ingress;
            const CidValue& ClientCid;
            PendingItT PendingIt;
            std::chrono::steady_clock::time_point Now;
            Prism::Foundation::IngressLease& IpLease;
            std::size_t MaxPending;
            std::size_t MaxPackets;
        };

        template <class MapT, class QueueT, class CidValue>
        struct InitialAdmitInput final
        {
            MapT& PendingInitials;
            QueueT& PendingInitialOrder;
            const std::shared_ptr<Prism::Foundation::IngressGuard>& Guard;
            const BoundaryPacketView& Packet;
            const Prism::Contract::QuicIngressBindingSnapshot& Ingress;
            const CidValue& ClientCid;
            Prism::Foundation::IngressLease& IpLease;
        };

        template <class MapT, class QueueT, class CidValue>
        [[nodiscard]] auto AdmitAndSelectInitialBinding(InitialAdmitInput<MapT, QueueT, CidValue>& Input)
            -> BindingSelectionResult
        {
            BindingSelectionResult Output;
            const bool HasMultipleBindings = Input.Ingress.ListenerCount() > 1U;
            auto PendingIt = Input.PendingInitials.end();
            std::chrono::steady_clock::time_point Now;
            if (HasMultipleBindings)
            {
                Now = std::chrono::steady_clock::now();
                PruneExpiredPendingInitials(Input.PendingInitials, Input.PendingInitialOrder, Now);
                PendingIt = Input.PendingInitials.find(Input.ClientCid);
                if (PendingIt != Input.PendingInitials.end() && PendingIt->second.Peer != Input.Packet.Peer)
                {
                    Output.Immediate = QuicAdmissionDisposition::Rejected;
                    return Output;
                }
            }
            if (const auto Denied = CheckIngressAdmission(Input.Guard,
                    IngressCheckInput{Input.Packet.Peer.address(), PendingIt != Input.PendingInitials.end()},
                    Input.IpLease))
            {
                Output.Immediate = *Denied;
                return Output;
            }
            if (!HasMultipleBindings)
            {
                Output.Binding = Input.Ingress.BindingAt(0U);
                return Output;
            }
            InitialSelectionContext<CidValue, decltype(PendingIt)> Context{Input.Packet, Input.Ingress,
                Input.ClientCid, PendingIt, Now, Input.IpLease, MaxPendingInitials, MaxPendingInitialPackets};
            try
            {
                return SelectInitialBinding(Input.PendingInitials, Input.PendingInitialOrder, Context);
            }
            catch (const std::bad_alloc&)
            {
                Output.Immediate = QuicAdmissionDisposition::CapacityExceeded;
                return Output;
            }
        }
    } // namespace

    auto QuicRegistry::ReclaimIdle(const std::chrono::steady_clock::time_point Now) noexcept
        -> void
    {
        State_->ReclaimIdle(Now);
    }

    auto QuicRegistry::State::ReclaimIdle(const std::chrono::steady_clock::time_point Now) noexcept
        -> void
    {
        PruneExpiredPendingInitials(PendingInitials_, PendingInitialOrder_, Now);
    }

    auto QuicRegistry::State::ClearPendingInitials() noexcept
        -> void
    {
        PendingInitials_.clear();
        PendingInitialOrder_.clear();
    }

    auto QuicRegistry::Handle(const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress)
        -> QuicAdmissionDisposition
    {
        return State_->Handle(Packet, Ingress, *this);
    }

    auto QuicRegistry::TryHandleKnown(const BoundaryPacketView& Packet)
        -> QuicAdmissionDisposition
    {
        if (Packet.Classification.Kind != DatagramKind::Quic)
        {
            return QuicAdmissionDisposition::NotHandled;
        }
        return State_->Handle(Packet, {}, *this);
    }

    auto QuicRegistry::TryHandleKnownBatch(const std::span<const BoundaryPacketView> Packets)
        -> std::size_t
    {
        if (Packets.size() < 2U || Packets.front().Classification.Kind != DatagramKind::Quic)
            return 0U;
        return State_->TryHandleKnownBatch(Packets, *this);
    }

    auto QuicRegistry::State::TryHandleKnownBatch(const std::span<const BoundaryPacketView> Packets,
        QuicRegistry& Registry)
        -> std::size_t
    {
        if (Packets.size() < 2U || Closed_.load(std::memory_order_acquire) ||
            Draining_.load(std::memory_order_acquire))
            return 0U;
        RetryRegistry_ = Registry.weak_from_this();
        RetryPendingClose(false);

        const auto& First = Packets.front();
        if (First.Classification.Kind != DatagramKind::Quic ||
            First.Classification.ConnectionIdBytes.empty())
            return 0U;
        const auto It = Entries_.find(First.Classification.ConnectionIdBytes);
        if (It == Entries_.end() || It->second.Peer != First.Peer)
            return 0U;
        const auto Owner = It->second.Owner;
        const auto Lease = Owner->LeaseValue;
        if (Lease->State().Closed)
            return 0U;

        constexpr std::size_t MaxBatch = 64U;
        std::array<Prism::Contract::QuicIngressPacketView, MaxBatch> Batch{};
        std::size_t Count = 0U;
        const auto Limit = (std::min)(Packets.size(), MaxBatch);
        for (; Count < Limit; ++Count)
        {
            const auto& Item = Packets[Count];
            if (Item.Classification.Kind != DatagramKind::Quic || Item.Peer != First.Peer ||
                Item.Classification.ConnectionIdBytes.empty() ||
                !QuicConnectionIdEqual{}(It->first, Item.Classification.ConnectionIdBytes))
            {
                break;
            }
            Batch[Count] = Prism::Contract::QuicIngressPacketView{Item.Payload, Item.Peer};
        }
        if (Count < 2U)
            return 0U;

        const auto Accepted =
            Lease->ReceivePacketBatch(std::span<const Prism::Contract::QuicIngressPacketView>(Batch.data(), Count));
        for (std::size_t Index = 0U; Index < Accepted; ++Index)
            Owner->Admission->RecordAcceptedPacket();
        if (Lease->State().Closed)
        {
            if (RequestOwnerClose(Owner))
                EraseAliases(Lease->Identity());
        }
        return Accepted;
    }

    auto QuicRegistry::State::Handle(const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress,
        QuicRegistry& Registry)
        -> QuicAdmissionDisposition
    {
        if (Closed_.load(std::memory_order_acquire) || Draining_.load(std::memory_order_acquire))
        {
            return QuicAdmissionDisposition::NotHandled;
        }

        RetryRegistry_ = Registry.weak_from_this();
        RetryPendingClose(false);

        if (Packet.Classification.ConnectionIdBytes.empty())
        {
            const auto It = FindPeer(Packet.Peer);
            if (It == Entries_.end())
            {
                return QuicAdmissionDisposition::NotHandled;
            }
            // Initial 不允许通过 peer fallback 进入既有 owner。
            if (IsQuicInitialPacket(Packet.Payload))
                return QuicAdmissionDisposition::Rejected;
            return DispatchAndPrune(It, Packet, false);
        }

        const auto It = Entries_.find(Packet.Classification.ConnectionIdBytes);
        if (It != Entries_.end())
        {
            if (It->second.Owner->LeaseValue->State().Closed)
            {
                return QuicAdmissionDisposition::NotHandled;
            }
            return DispatchAndPrune(It, Packet, false);
        }

        return HandleUnknownConnection(Packet, Ingress, Registry);
    }

    auto QuicRegistry::State::HandleUnknownConnection(const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress,
        QuicRegistry& Registry)
        -> QuicAdmissionDisposition
    {
        if (!IsQuicInitialPacket(Packet.Payload))
        {
            const auto Existing = FindPeer(Packet.Peer);
            if (Existing != Entries_.end() && !Existing->second.Owner->LeaseValue->State().HandshakeReady)
                return DispatchAndPrune(Existing, Packet, false);
            return QuicAdmissionDisposition::NotHandled;
        }
        if (!Ingress || !Ingress->HasListener())
            return QuicAdmissionDisposition::NotHandled;
        constexpr std::size_t MinimumInitialDatagramBytes = 1200U;
        if (!Ingress->IsValid() || Packet.Payload.size() < MinimumInitialDatagramBytes)
            return QuicAdmissionDisposition::Rejected;

        const Cid ClientCid(Packet.Classification.ConnectionIdBytes.begin(),
            Packet.Classification.ConnectionIdBytes.end());
        Prism::Foundation::IngressLease IpLease;
        InitialAdmitInput<decltype(PendingInitials_), decltype(PendingInitialOrder_), Cid> AdmitInput{
            PendingInitials_, PendingInitialOrder_, Options_.Ingress, Packet, *Ingress, ClientCid, IpLease};
        auto Selection = AdmitAndSelectInitialBinding(AdmitInput);
        if (Selection.Immediate)
            return *Selection.Immediate;
        if (Selection.Binding == nullptr || !Selection.Binding->Factory)
            return QuicAdmissionDisposition::Rejected;

        auto Metadata = Ingress->Metadata();
        Metadata.TaskIdentity.Generation = Ingress->Generation();
        Metadata.TaskIdentity.SessionId = Prism::Foundation::Identifier::ReserveSessionId();
        if (!Metadata.TaskIdentity.SessionId)
        {
            Notify(QuicConnectionRegistryStage::SessionIdentityUnavailable, false);
            return QuicAdmissionDisposition::Rejected;
        }
        const auto ServerCid = AllocateServerConnectionId(ClientCid);
        if (!ServerCid)
            return QuicAdmissionDisposition::Rejected;
        auto Reservation = CloseOwner_.TryReserve();
        if (!Reservation)
            return QuicAdmissionDisposition::CapacityExceeded;
        auto GenerationUse = Ingress->AcquireUse(Selection.Binding->Id);
        if (!GenerationUse)
        {
            Reservation->Complete();
            return QuicAdmissionDisposition::Rejected;
        }
        Notify(QuicConnectionRegistryStage::FactoryCalled, false);
        Prism::Contract::QuicServerConnectionId ServerBytes{};
        std::copy(ServerCid->begin(), ServerCid->end(), ServerBytes.begin());
        Prism::Contract::QuicAcceptRequest AcceptRequest{
            std::vector<std::byte>(ClientCid.begin(), ClientCid.end()), Packet.Peer,
            CloseObserver(Reservation, Registry.weak_from_this()), std::move(Metadata),
            std::move(*GenerationUse), ServerBytes};
        if (Options_.Ingress && Options_.Ingress->IsEnabled())
        {
            AcceptRequest.OnAuthentication =
                [Guard = Options_.Ingress, Peer = Packet.Peer.address()](const Prism::Fault::Code Result)
            { return Guard->RecordAuthentication(Peer, Result); };
        }
        auto Created = Selection.Binding->Factory->Create(std::move(AcceptRequest));
        if (!Created || !Created->Identity())
        {
            Reservation->Complete();
            Notify(QuicConnectionRegistryStage::FactoryReturnedNull, false);
            return QuicAdmissionDisposition::Rejected;
        }
        auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(std::move(*Created));
        Notify(QuicConnectionRegistryStage::FactoryReturned, true);
        auto Owner = CloseOwner_.Retain({Lease, Reservation, ClientCid, std::move(IpLease),
            Selection.Binding->Id});
        if (!Owner)
        {
            Reservation->Complete();
            (void)Lease->RequestClose();
            return QuicAdmissionDisposition::Rejected;
        }
        const AdmissionPublication Publication{Owner, Lease, Reservation, ClientCid, *ServerCid, Packet.Peer};
        if (PublishAdmissionAliases(Publication) != QuicAdmissionDisposition::Accepted ||
            !InstallPeerChange(Owner, Registry))
        {
            CloseRejectedAdmissionOwner(Owner);
            return QuicAdmissionDisposition::Rejected;
        }
        Lease->Start();
        Notify(QuicConnectionRegistryStage::ServerStarted, true);
        if (Entries_.find(ClientCid) == Entries_.end())
        {
            CloseRejectedAdmissionOwner(Owner);
            return QuicAdmissionDisposition::Rejected;
        }
        const auto Disposition = DispatchInitialBatch(Entries_,
            ReplayDispatchInput<Cid>{ClientCid, Packet, Selection.ReplayedPackets},
            [this](const auto It, const BoundaryPacketView& View)
            { return DispatchAndPrune(It, View, true); });
        if (Disposition == QuicAdmissionDisposition::NotHandled)
            CloseRejectedAdmissionOwner(Owner);
        return Disposition;
    }

    auto QuicRegistry::State::PublishAdmissionAliases(const AdmissionPublication& Input)
        -> QuicAdmissionDisposition
    {
        try
        {
            CloseOwner_.AddConnectionId(*Input.Owner, Input.ServerCid);
        }
        catch (...)
        {
            return RejectAdmissionOwner(Input.Owner);
        }

        auto InsertedIt = Entries_.end();
        try
        {
            InsertedIt = InsertOwnerAliases(Input.ClientCid, Input.ServerCid, Entry{Input.Owner, Input.Peer});
        }
        catch (...)
        {
            return RejectAdmissionOwner(Input.Owner);
        }
        if (InsertedIt == Entries_.end())
        {
            return RejectAdmissionOwner(Input.Owner);
        }
        if (!Input.Reservation->RetainOwner())
        {
            EraseAliases(Input.Lease->Identity());
            CloseOwner_.Retire(Input.Lease->Identity());
            UpdatePhysicalRetirement();
            return QuicAdmissionDisposition::Rejected;
        }
        return QuicAdmissionDisposition::Accepted;
    }

    auto QuicRegistry::State::RejectAdmissionOwner(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner) noexcept
        -> QuicAdmissionDisposition
    {
        (void)RequestOwnerClose(Owner);
        return QuicAdmissionDisposition::Rejected;
    }

    auto QuicRegistry::State::CloseRejectedAdmissionOwner(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner)
        -> void
    {
        EraseAliases(Owner->LeaseValue->Identity());
        (void)RequestOwnerClose(Owner);
        UpdatePhysicalRetirement();
    }
} // namespace Prism::Boundary
