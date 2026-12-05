/**
 * @file FragProbe.cpp
 * @brief Hysteria2 UDP 分片嵌套缓冲与扁平 arena 的机制探针。
 */

#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Hysteria2/Types.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/PerfAlloc.hpp>

namespace
{
    namespace Hysteria = Prism::Hysteria2;

    using Clock = std::chrono::steady_clock;
    using FragmentView = Hysteria::Detail::ReferenceUdpFragmentView;

    /** @brief 保存重组后的会话、报文、地址和载荷。 */
    struct FragmentPacket final
    {
        std::uint32_t SessionId{0};
        std::uint16_t PacketId{0};
        std::string Address;
        Hysteria::DatagramPayload Payload;
    };

    constexpr std::size_t FragmentCount{4U};
    constexpr std::size_t TimedRounds{7U};
    constexpr std::size_t TimedIterations{256U};
    constexpr std::size_t AllocationIterations{64U};
    constexpr std::size_t EndpointAllocationIterations{10'000U};
    constexpr std::size_t EndpointTimedIterations{50'000U};
    constexpr std::size_t MaximumFragmentCount{255U};
    constexpr std::string_view Address{"127.0.0.1:443"};

    /** @brief 描述端点格式化基准的名称和目标地址。 */
    struct EndpointCase final
    {
        std::string_view Name;
        Hysteria::Address Destination;
    };

    /** @brief 保存端点格式化的分配量及校验值。 */
    struct EndpointAllocationResult final
    {
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::uint64_t Hash{0};
    };

    [[nodiscard]] auto FormatEndpoint(const Hysteria::Address& Destination)
        -> std::string;

    /** @brief 缓存地址的格式化结果以比较重复转换成本。 */
    struct EndpointCache final
    {
        [[nodiscard]] auto Resolve(const Hysteria::Address& Destination)
            -> std::string_view
        {
            if (!Address_ || Address_->Type != Destination.Type || Address_->Host != Destination.Host ||
                Address_->Port != Destination.Port)
            {
                Address_ = Destination;
                Text_ = FormatEndpoint(Destination);
            }
            return {Text_.data(), Text_.size()};
        }

    private:
        std::optional<Hysteria::Address> Address_;
        std::string Text_;
    };

    /** @brief 标识一个待重组数据报的会话和报文。 */
    struct FragmentKey final
    {
        std::uint32_t SessionId{0};
        std::uint16_t PacketId{0};

        [[nodiscard]] auto operator==(const FragmentKey&) const noexcept
            -> bool = default;
    };

    /** @brief 计算分片会话与报文标识的哈希。 */
    struct FragmentKeyHash final
    {
        [[nodiscard]] auto operator()(const FragmentKey& Value) const noexcept
            -> std::size_t
        {
            return (static_cast<std::size_t>(Value.SessionId) << 16U) | Value.PacketId;
        }
    };

    /** @brief 拥有分片帧及其解析视图。 */
    struct FragmentSet final
    {
        std::vector<std::vector<std::uint8_t>> Frames;
        std::vector<FragmentView> Views;
    };

    /** @brief 借用分片集合和本次接收次序。 */
    struct FragmentSequence final
    {
        const FragmentSet& Fragments;
        std::span<const std::size_t> Order;
    };

    /** @brief 累计分片载荷复制的字节数。 */
    struct CopyStats final
    {
        std::size_t PayloadBytes{0};
    };

    /** @brief 保存重组分配、复制字节数及校验值。 */
    struct AllocationResult final
    {
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::size_t PayloadCopyBytes{0};
        std::uint64_t Hash{0};
    };

    /** @brief 保存一次重组计时结果和内容校验值。 */
    struct TimedResult final
    {
        double Nanoseconds{0.0};
        std::uint64_t Hash{0};
    };

    enum class ReassemblerKind
    {
        Nested,
        Flat,
    };

    [[nodiscard]] auto MakePayload(const std::size_t Size)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Value(Size);
        for (std::size_t Index = 0U; Index < Value.size(); ++Index)
            Value[Index] = static_cast<std::uint8_t>((Index * 31U + Size) & 0xFFU);
        return Value;
    }

    [[nodiscard]] auto FormatEndpoint(const Hysteria::Address& Destination)
        -> std::string
    {
        std::array<char, 5> PortText{};
        const auto PortEnd =
            std::to_chars(PortText.data(), PortText.data() + PortText.size(), Destination.Port).ptr;
        const auto PortSize = static_cast<std::size_t>(PortEnd - PortText.data());
        std::size_t BracketsBytes = 0U;
        if (Destination.Type == Hysteria::AddressType::Ipv6)
        {
            BracketsBytes = 2U;
        }
        std::string Result;
        Result.reserve(Destination.Host.size() + 1U + PortSize + BracketsBytes);
        if (Destination.Type == Hysteria::AddressType::Ipv6)
        {
            Result.push_back('[');
            Result += Destination.Host;
            Result.push_back(']');
        }
        else
        {
            Result += Destination.Host;
        }
        Result += ':';
        Result.append(PortText.data(), PortSize);
        return Result;
    }

    [[nodiscard]] auto ValidateEndpoint(const std::string_view Text, const Hysteria::AddressType Type)
        -> bool
    {
        std::string_view Host;
        std::string_view PortText;
        if (Type == Hysteria::AddressType::Ipv6 && Text.starts_with('['))
        {
            const auto Close = Text.find(']');
            if (Close == std::string_view::npos || Close + 2U > Text.size() || Text[Close + 1U] != ':')
                return false;
            Host = Text.substr(1U, Close - 1U);
            PortText = Text.substr(Close + 2U);
        }
        else
        {
            const auto Separator = Text.rfind(':');
            if (Separator == std::string_view::npos)
                return false;
            Host = Text.substr(0U, Separator);
            PortText = Text.substr(Separator + 1U);
        }
        if (Host.empty() || PortText.empty())
            return false;
        boost::system::error_code ErrorCode;
        if (Type == Hysteria::AddressType::Ipv4)
            (void)boost::asio::ip::make_address_v4(Host, ErrorCode);
        else if (Type == Hysteria::AddressType::Ipv6)
            (void)boost::asio::ip::make_address_v6(Host, ErrorCode);
        else if (Type != Hysteria::AddressType::Domain)
            return false;
        if (ErrorCode)
            return false;
        std::uint32_t Port = 0U;
        const auto [End, PortError] =
            std::from_chars(PortText.data(), PortText.data() + PortText.size(), Port);
        return PortError == std::errc{} && End == PortText.data() + PortText.size() && Port <= 65535U;
    }

    [[nodiscard]] auto EndpointHash(const std::string_view Text, const std::size_t Index)
        -> std::uint64_t
    {
        std::uint64_t Value = 1469598103934665603ULL ^ Index;
        for (const auto Character : Text)
            Value = (Value * 1099511628211ULL) ^ static_cast<std::uint8_t>(Character);
        return Value;
    }

    [[nodiscard]] auto EndpointAllocations(const EndpointCase& Case, const bool Cached)
        -> EndpointAllocationResult
    {
        EndpointCache Cache;
        if (Cached)
            (void)Cache.Resolve(Case.Destination);
        std::uint64_t Hash = 0U;
        {
            PrismMuxPerfAllocation::Scope Scope;
            for (std::size_t Index = 0U; Index < EndpointAllocationIterations; ++Index)
            {
                if (Cached)
                {
                    Hash ^= EndpointHash(Cache.Resolve(Case.Destination), Index);
                }
                else
                {
                    const auto Text = FormatEndpoint(Case.Destination);
                    if (!ValidateEndpoint(Text, Case.Destination.Type))
                        return {};
                    Hash ^= EndpointHash(Text, Index);
                }
            }
        }
        return {PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
                PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed), Hash};
    }

    [[nodiscard]] auto TimeEndpoint(const EndpointCase& Case, const bool Cached)
        -> TimedResult
    {
        EndpointCache Cache;
        if (Cached)
            (void)Cache.Resolve(Case.Destination);
        std::uint64_t Hash = 0U;
        const auto Begin = Clock::now();
        for (std::size_t Index = 0U; Index < EndpointTimedIterations; ++Index)
        {
            if (Cached)
            {
                Hash ^= EndpointHash(Cache.Resolve(Case.Destination), Index);
            }
            else
            {
                const auto Text = FormatEndpoint(Case.Destination);
                if (!ValidateEndpoint(Text, Case.Destination.Type))
                    return {};
                Hash ^= EndpointHash(Text, Index);
            }
        }
        std::atomic_signal_fence(std::memory_order_seq_cst);
        const auto Elapsed = Clock::now() - Begin;
        return {std::chrono::duration<double, std::nano>(Elapsed).count() /
                    static_cast<double>(EndpointTimedIterations),
                Hash};
    }

    [[nodiscard]] auto Hash(const std::span<const std::uint8_t> Bytes)
        -> std::uint64_t
    {
        std::uint64_t Value = 1469598103934665603ULL;
        for (const auto Byte : Bytes)
            Value = (Value * 1099511628211ULL) ^ Byte;
        return Value;
    }

    [[nodiscard]] auto Hash(const FragmentPacket& Packet)
        -> std::uint64_t
    {
        return Hash(std::span<const std::uint8_t>(Packet.Payload)) ^
            static_cast<std::uint64_t>(Packet.PacketId) << 32U ^
            static_cast<std::uint64_t>(Packet.SessionId) ^
            Hash(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Packet.Address.data()),
                                               Packet.Address.size()));
    }

    [[nodiscard]] auto BuildFragmentSet()
        -> std::optional<FragmentSet>
    {
        const auto Maximum = Hysteria::Detail::MaxReferenceUdpFragmentPayload(Address.size());
        if (!Maximum)
            return {};
        const auto Payload = MakePayload(*Maximum * FragmentCount);
        FragmentSet Result;
        Result.Frames.resize(FragmentCount);
        for (std::size_t Index = 0U; Index < FragmentCount; ++Index)
        {
            const Hysteria::Detail::ReferenceUdpBuildInput Input{
                .SessionId = 0x12345678U,
                .PacketId = 0xBEEFU,
                .FragmentId = static_cast<std::uint8_t>(Index),
                .FragmentCount = static_cast<std::uint8_t>(FragmentCount),
                .Address = Address,
                .Payload = std::span<const std::uint8_t>(Payload.data() + Index * *Maximum, *Maximum)};
            if (!Hysteria::Detail::BuildReferenceUdpFragment(Input, Result.Frames[Index]))
                return {};
        }
        Result.Views.reserve(FragmentCount);
        for (const auto& Frame : Result.Frames)
        {
            const auto Parsed = Hysteria::Detail::ParseReferenceUdpFragment(Frame);
            if (!Parsed)
                return {};
            Result.Views.push_back(*Parsed);
        }
        return Result;
    }

    /** @brief 用独立分片缓冲比较分片重组成本。 */
    class NestedReassembler final
    {
        /** @brief 保存待重组数据报的地址、分片和接收进度。 */
        struct Pending final
        {
            std::string Address;
            std::vector<std::vector<std::uint8_t>> Fragments;
            std::vector<std::uint8_t> Received;
            std::size_t ReceivedCount{0};
            std::size_t PayloadSize{0};
        };

    public:
        [[nodiscard]] auto Accept(const FragmentView& Fragment, CopyStats& Copies)
            -> std::optional<FragmentPacket>
        {
            if (Fragment.FragmentCount == 1U)
            {
                Copies.PayloadBytes += Fragment.Payload.size();
                return FragmentPacket{
                    Fragment.SessionId, Fragment.PacketId, std::string(Fragment.Address),
                    Hysteria::DatagramPayload(Fragment.Payload.begin(), Fragment.Payload.end())};
            }
            const FragmentKey Identity{Fragment.SessionId, Fragment.PacketId};
            auto Entry = Pending_.find(Identity);
            if (Entry == Pending_.end())
            {
                Pending Packet;
                Packet.Address.assign(Fragment.Address);
                Packet.Fragments.resize(Fragment.FragmentCount);
                Packet.Received.resize(Fragment.FragmentCount);
                Entry = Pending_.emplace(Identity, std::move(Packet)).first;
            }
            auto& Packet = Entry->second;
            if (Packet.Fragments.size() != Fragment.FragmentCount || Packet.Address != Fragment.Address)
            {
                Pending_.erase(Entry);
                return {};
            }
            const auto Index = static_cast<std::size_t>(Fragment.FragmentId);
            if (Packet.Received[Index] != 0U)
                return {};
            Packet.Fragments[Index].assign(Fragment.Payload.begin(), Fragment.Payload.end());
            Copies.PayloadBytes += Fragment.Payload.size();
            Packet.Received[Index] = 1U;
            ++Packet.ReceivedCount;
            Packet.PayloadSize += Fragment.Payload.size();
            if (Packet.ReceivedCount != Packet.Fragments.size())
                return std::nullopt;
            FragmentPacket Complete;
            Complete.SessionId = Entry->first.SessionId;
            Complete.PacketId = Entry->first.PacketId;
            Complete.Address = Packet.Address;
            Complete.Payload.reserve(Packet.PayloadSize);
            for (const auto& Part : Packet.Fragments)
            {
                Complete.Payload.insert(Complete.Payload.end(), Part.begin(), Part.end());
                Copies.PayloadBytes += Part.size();
            }
            Pending_.erase(Entry);
            return Complete;
        }

    private:
        std::unordered_map<FragmentKey, Pending, FragmentKeyHash> Pending_;
    };

    /** @brief 用连续载荷区及片段偏移比较分片重组成本。 */
    class FlatReassembler final
    {
        /** @brief 保存待重组数据报的地址、分片和接收进度。 */
        struct Pending final
        {
            std::string Address;
            Hysteria::DatagramPayload Arena;
            std::array<std::uint32_t, MaximumFragmentCount> Offsets{};
            std::array<std::uint16_t, MaximumFragmentCount> Sizes{};
            std::array<std::uint8_t, MaximumFragmentCount> Received{};
            std::uint8_t FragmentCount{0};
            std::size_t ReceivedCount{0};
            std::size_t PayloadSize{0};
        };

    public:
        [[nodiscard]] auto Accept(const FragmentView& Fragment, CopyStats& Copies)
            -> std::optional<FragmentPacket>
        {
            if (Fragment.FragmentCount == 1U)
            {
                Copies.PayloadBytes += Fragment.Payload.size();
                return FragmentPacket{
                    Fragment.SessionId, Fragment.PacketId, std::string(Fragment.Address),
                    Hysteria::DatagramPayload(Fragment.Payload.begin(), Fragment.Payload.end())};
            }
            const FragmentKey Identity{Fragment.SessionId, Fragment.PacketId};
            auto Entry = Pending_.find(Identity);
            if (Entry == Pending_.end())
            {
                Pending Packet;
                Packet.Address.assign(Fragment.Address);
                Packet.FragmentCount = Fragment.FragmentCount;
                const auto PerFragment =
                    Hysteria::Detail::MaxReferenceUdpFragmentPayload(Fragment.Address.size());
                if (!PerFragment)
                    return {};
                Packet.Arena.reserve((std::min<std::size_t>)(Hysteria::Detail::MaxUdpPayloadSize,
                                                             Fragment.FragmentCount * *PerFragment));
                Entry = Pending_.emplace(Identity, std::move(Packet)).first;
            }
            auto& Packet = Entry->second;
            if (Packet.FragmentCount != Fragment.FragmentCount || Packet.Address != Fragment.Address)
            {
                Pending_.erase(Entry);
                return {};
            }
            const auto Index = static_cast<std::size_t>(Fragment.FragmentId);
            if (Packet.Received[Index] != 0U)
                return {};
            const auto Offset = Packet.Arena.size();
            Packet.Arena.insert(Packet.Arena.end(), Fragment.Payload.begin(), Fragment.Payload.end());
            Copies.PayloadBytes += Fragment.Payload.size();
            Packet.Offsets[Index] = static_cast<std::uint32_t>(Offset);
            Packet.Sizes[Index] = static_cast<std::uint16_t>(Fragment.Payload.size());
            Packet.Received[Index] = 1U;
            ++Packet.ReceivedCount;
            Packet.PayloadSize += Fragment.Payload.size();
            if (Packet.ReceivedCount != Packet.FragmentCount)
                return std::nullopt;
            FragmentPacket Complete;
            Complete.SessionId = Entry->first.SessionId;
            Complete.PacketId = Entry->first.PacketId;
            Complete.Address = std::move(Packet.Address);
            if (IsInOrder(Packet))
            {
                Complete.Payload = std::move(Packet.Arena);
            }
            else
            {
                Complete.Payload.reserve(Packet.PayloadSize);
                for (std::size_t Part = 0U; Part < Packet.FragmentCount; ++Part)
                {
                    const auto Begin = Packet.Arena.begin() + Packet.Offsets[Part];
                    const auto End = Begin + Packet.Sizes[Part];
                    Complete.Payload.insert(Complete.Payload.end(), Begin, End);
                    Copies.PayloadBytes += Packet.Sizes[Part];
                }
            }
            Pending_.erase(Entry);
            return Complete;
        }

    private:
        [[nodiscard]] static auto IsInOrder(const Pending& Packet) noexcept
            -> bool
        {
            std::size_t Offset = 0U;
            for (std::size_t Index = 0U; Index < Packet.FragmentCount; ++Index)
            {
                if (Packet.Offsets[Index] != Offset)
                    return false;
                Offset += Packet.Sizes[Index];
            }
            return true;
        }

        std::unordered_map<FragmentKey, Pending, FragmentKeyHash> Pending_;
    };

    template <class Reassembler>
    [[nodiscard]] auto AcceptAll(Reassembler& Value, const FragmentSequence& Sequence, CopyStats& Copies)
        -> std::optional<FragmentPacket>
    {
        std::optional<FragmentPacket> Complete;
        for (const auto Index : Sequence.Order)
        {
            auto Result = Value.Accept(Sequence.Fragments.Views[Index], Copies);
            if (Result)
                Complete = std::move(*Result);
        }
        return Complete;
    }

    [[nodiscard]] auto Run(const ReassemblerKind Kind, const FragmentSequence& Sequence, CopyStats& Copies)
        -> std::optional<FragmentPacket>
    {
        if (Kind == ReassemblerKind::Nested)
        {
            NestedReassembler Value;
            return AcceptAll(Value, Sequence, Copies);
        }
        FlatReassembler Value;
        return AcceptAll(Value, Sequence, Copies);
    }

    [[nodiscard]] auto Allocations(const ReassemblerKind Kind, const FragmentSet& Fragments,
                                   const std::span<const std::size_t> Order)
        -> AllocationResult
    {
        const FragmentSequence Sequence{Fragments, Order};
        CopyStats Copies;
        std::uint64_t ValueHash = 0U;
        {
            PrismMuxPerfAllocation::Scope Scope;
            for (std::size_t Index = 0U; Index < AllocationIterations; ++Index)
            {
                const auto Result = Run(Kind, Sequence, Copies);
                if (!Result)
                    return {};
                ValueHash ^= Hash(*Result) + Index;
            }
        }
        return {PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
                PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed), Copies.PayloadBytes,
                ValueHash};
    }

    [[nodiscard]] auto Time(const ReassemblerKind Kind, const FragmentSet& Fragments,
                            const std::span<const std::size_t> Order)
        -> TimedResult
    {
        const FragmentSequence Sequence{Fragments, Order};
        CopyStats Copies;
        std::uint64_t ValueHash = 0U;
        const auto Begin = Clock::now();
        for (std::size_t Index = 0U; Index < TimedIterations; ++Index)
        {
            const auto Result = Run(Kind, Sequence, Copies);
            if (!Result)
                return {};
            ValueHash ^= Hash(*Result) + Index;
        }
        std::atomic_signal_fence(std::memory_order_seq_cst);
        const auto Elapsed = Clock::now() - Begin;
        return {std::chrono::duration<double, std::nano>(Elapsed).count() /
                    static_cast<double>(TimedIterations),
                ValueHash};
    }

    [[nodiscard]] auto Median(std::vector<double> Values)
        -> double
    {
        std::sort(Values.begin(), Values.end());
        return Values[Values.size() / 2U];
    }

    auto RunOrder(std::string_view Name, const FragmentSet& Fragments,
                  const std::span<const std::size_t> Order)
        -> void
    {
        const FragmentSequence Sequence{Fragments, Order};
        CopyStats VerificationCopies;
        const auto Nested = Run(ReassemblerKind::Nested, Sequence, VerificationCopies);
        const auto Flat = Run(ReassemblerKind::Flat, Sequence, VerificationCopies);
        ASSERT_TRUE(Nested);
        ASSERT_TRUE(Flat);
        EXPECT_EQ(Hash(*Nested), Hash(*Flat));
        EXPECT_EQ(Nested->Payload, Flat->Payload);

        const auto NestedAllocations = Allocations(ReassemblerKind::Nested, Fragments, Order);
        const auto FlatAllocations = Allocations(ReassemblerKind::Flat, Fragments, Order);
        EXPECT_EQ(NestedAllocations.Hash, FlatAllocations.Hash);
        EXPECT_LT(FlatAllocations.Calls, NestedAllocations.Calls);
        EXPECT_LE(FlatAllocations.PayloadCopyBytes, NestedAllocations.PayloadCopyBytes);

        std::vector<double> NestedSamples;
        std::vector<double> FlatSamples;
        NestedSamples.reserve(TimedRounds);
        FlatSamples.reserve(TimedRounds);
        for (std::size_t Round = 0U; Round < TimedRounds; ++Round)
        {
            TimedResult NestedValue;
            TimedResult FlatValue;
            if (Round % 2U == 0U)
            {
                NestedValue = Time(ReassemblerKind::Nested, Fragments, Order);
                FlatValue = Time(ReassemblerKind::Flat, Fragments, Order);
            }
            else
            {
                FlatValue = Time(ReassemblerKind::Flat, Fragments, Order);
                NestedValue = Time(ReassemblerKind::Nested, Fragments, Order);
            }
            EXPECT_EQ(NestedValue.Hash, FlatValue.Hash);
            NestedSamples.push_back(NestedValue.Nanoseconds);
            FlatSamples.push_back(FlatValue.Nanoseconds);
        }
        std::printf("HYSTERIA2_FRAGMENT_REASSEMBLY order=%s nested_ns=%.3f flat_ns=%.3f "
                    "nested_alloc=%zu flat_alloc=%zu nested_alloc_bytes=%zu flat_alloc_bytes=%zu "
                    "copy_bytes=%zu/%zu\n",
                    std::string(Name).c_str(), Median(NestedSamples), Median(FlatSamples),
                    NestedAllocations.Calls, FlatAllocations.Calls, NestedAllocations.Bytes,
                    FlatAllocations.Bytes, NestedAllocations.PayloadCopyBytes,
                    FlatAllocations.PayloadCopyBytes);
    }

    TEST(Hysteria2FragmentReassemblyProbe, CompletedPayloadMoveRemovesFullCopy)
    {
        constexpr std::size_t PayloadBytes{65'507U};
        const auto Source = MakePayload(PayloadBytes);
        Hysteria::DatagramPayload CopySource(Source.begin(), Source.end());
        Hysteria::DatagramPayload MoveSource(Source.begin(), Source.end());

        Hysteria::DatagramPayload Copied;
        {
            PrismMuxPerfAllocation::Scope Scope;
            Copied.assign(CopySource.begin(), CopySource.end());
        }
        const auto CopyAllocations = PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed);
        const auto CopyBytes = PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed);

        Hysteria::DatagramPayload Moved;
        {
            PrismMuxPerfAllocation::Scope Scope;
            Moved = std::move(MoveSource);
        }
        const auto MoveAllocations = PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed);
        const auto MoveBytes = PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed);

        EXPECT_TRUE(MoveSource.empty());
        EXPECT_EQ(Hash(Copied), Hash(Moved));
        EXPECT_EQ(Copied.size(), PayloadBytes);
        EXPECT_EQ(Moved.size(), PayloadBytes);
        EXPECT_GT(CopyAllocations, MoveAllocations);
        EXPECT_GT(CopyBytes, MoveBytes);
        std::printf("HYSTERIA2_FRAGMENT_HANDOFF payload_bytes=%zu copy_alloc=%zu move_alloc=%zu "
                    "copy_alloc_bytes=%zu move_alloc_bytes=%zu\n",
                    PayloadBytes, CopyAllocations, MoveAllocations, CopyBytes, MoveBytes);
    }

    TEST(Hysteria2FragmentReassemblyProbe, RepeatedEndpointFormatCache)
    {
        const std::array<EndpointCase, 3U> Cases{{
            {"ipv4", {Hysteria::AddressType::Ipv4, "127.0.0.1", 443U}},
            {"ipv6", {Hysteria::AddressType::Ipv6, "2001:db8::1234", 8443U}},
            {"domain", {Hysteria::AddressType::Domain, "example.com", 53U}},
        }};
        for (const auto& Case : Cases)
        {
            const auto Text = FormatEndpoint(Case.Destination);
            EndpointCache Cache;
            EXPECT_EQ(Cache.Resolve(Case.Destination), Text);
            EXPECT_TRUE(ValidateEndpoint(Text, Case.Destination.Type));

            const auto Current = EndpointAllocations(Case, false);
            const auto Cached = EndpointAllocations(Case, true);
            EXPECT_EQ(Current.Hash, Cached.Hash);
            EXPECT_LE(Cached.Calls, Current.Calls);

            std::vector<double> CurrentSamples;
            std::vector<double> CachedSamples;
            CurrentSamples.reserve(TimedRounds);
            CachedSamples.reserve(TimedRounds);
            for (std::size_t Round = 0U; Round < TimedRounds; ++Round)
            {
                TimedResult CurrentValue;
                TimedResult CachedValue;
                if (Round % 2U == 0U)
                {
                    CurrentValue = TimeEndpoint(Case, false);
                    CachedValue = TimeEndpoint(Case, true);
                }
                else
                {
                    CachedValue = TimeEndpoint(Case, true);
                    CurrentValue = TimeEndpoint(Case, false);
                }
                EXPECT_EQ(CurrentValue.Hash, CachedValue.Hash);
                CurrentSamples.push_back(CurrentValue.Nanoseconds);
                CachedSamples.push_back(CachedValue.Nanoseconds);
            }
            const auto CurrentNs = Median(CurrentSamples);
            const auto CachedNs = Median(CachedSamples);
            EXPECT_LT(CachedNs, CurrentNs);
            std::printf("HYSTERIA2_ENDPOINT_CACHE case=%s current_ns=%.3f cached_ns=%.3f "
                        "current_alloc=%zu cached_alloc=%zu current_alloc_bytes=%zu "
                        "cached_alloc_bytes=%zu\n",
                        std::string(Case.Name).c_str(), CurrentNs, CachedNs, Current.Calls, Cached.Calls,
                        Current.Bytes, Cached.Bytes);
        }
    }

    TEST(Hysteria2FragmentReassemblyProbe, NestedVersusFlatArena)
    {
        const auto Fragments = BuildFragmentSet();
        ASSERT_TRUE(Fragments);
        const std::array<std::size_t, FragmentCount> InOrder{0U, 1U, 2U, 3U};
        const std::array<std::size_t, FragmentCount> OutOfOrder{3U, 1U, 0U, 2U};
        RunOrder("in-order", *Fragments, InOrder);
        RunOrder("out-of-order", *Fragments, OutOfOrder);
    }
} // namespace
