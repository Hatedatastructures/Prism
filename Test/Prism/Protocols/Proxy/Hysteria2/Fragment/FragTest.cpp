/** @file FragTest.cpp @brief Hysteria2 QUIC UDP fragment 编码、乱序重组和边界。 */
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Fragments.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace Hysteria = Prism::Hysteria2;
    using Error = Prism::Error;
    using FragmentView = Hysteria::Detail::ReferenceUdpFragmentView;
    using BuildInput = Hysteria::Detail::ReferenceUdpBuildInput;
    constexpr std::string_view Address{"127.0.0.1:28053"};

    /**
     * @brief 构造可重复的测试载荷。
     * @param Size 载荷字节数。
     * @return 拥有指定字节数的载荷。
     */
    auto MakePayload(const std::size_t Size)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Result(Size);
        for (std::size_t Index = 0; Index < Size; ++Index)
            Result[Index] = static_cast<std::uint8_t>((Index * 31U + Size) & 0xFFU);
        return Result;
    }

    /**
     * @brief 将非空载荷切分为测试数据报帧。
     * @param Target 调用期间借用的地址。
     * @param Payload 调用期间借用的载荷。
     * @return 拥有的帧列表；空载荷、地址无效、分片超限或构帧失败时返回空列表。
     */
    auto BuildFrames(const std::string_view Target, const std::span<const std::uint8_t> Payload)
        -> std::vector<std::vector<std::uint8_t>>
    {
        const auto Maximum = Hysteria::Detail::MaxReferenceUdpFragmentPayload(Target.size());
        if (!Maximum || Payload.empty())
            return {};
        const auto Count = (Payload.size() + *Maximum - 1U) / *Maximum;
        if (Count == 0U || Count > 255U)
            return {};
        std::vector<std::vector<std::uint8_t>> Result(Count);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            const auto Offset = Index * *Maximum;
            const auto PartSize = (std::min)(*Maximum, Payload.size() - Offset);
            const BuildInput Input{.SessionId = 0x12345678U,
                .PacketId = 0xBEEFU,
                .FragmentId = static_cast<std::uint8_t>(Index),
                .FragmentCount = static_cast<std::uint8_t>(Count),
                .Address = Target,
                .Payload = Payload.subspan(Offset, PartSize)};
            if (!Hysteria::Detail::BuildReferenceUdpFragment(Input, Result[Index]))
                return {};
        }
        return Result;
    }

    /**
     * @brief 解析测试数据报帧。
     * @param Frame 输入帧；使用成功结果中的视图期间须保持其缓冲有效。
     * @return 成功返回借用帧的分片视图，失败返回解析错误。
     */
    auto ParseFragment(const std::vector<std::uint8_t>& Frame)
        -> std::expected<FragmentView, Error>
    {
        return Hysteria::Detail::ParseReferenceUdpFragment(Frame);
    }

    /**
     * @brief 检查重组载荷的长度和内容。
     * @tparam Container 支持 size、begin 和 end 的实际载荷容器。
     * @param Actual 调用期间借用的实际载荷。
     * @param Expected 调用期间借用的预期字节。
     */
    template <class Container>
    auto ExpectPayload(const Container& Actual, const std::span<const std::uint8_t> Expected)
        -> void
    {
        ASSERT_EQ(Actual.size(), Expected.size());
        EXPECT_TRUE(std::equal(Actual.begin(), Actual.end(), Expected.begin()));
    }
} // namespace

TEST(Hysteria2DatagramFragments, Payload1200BytesFitsAndReassemblesOutOfOrder)
{
    const auto Payload = MakePayload(1200U);
    const auto Frames = BuildFrames(Address, Payload);
    ASSERT_EQ(Frames.size(), 2U);
    const auto Maximum = Hysteria::Detail::MaxReferenceUdpFragmentPayload(Address.size());
    ASSERT_TRUE(Maximum);
    EXPECT_EQ(*Maximum, 1176U);
    for (const auto& Frame : Frames)
        EXPECT_LE(Frame.size(), 1200U);

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    const auto Last = ParseFragment(Frames[1]);
    ASSERT_TRUE(Last);
    EXPECT_EQ(Last->FragmentId, 1U);
    EXPECT_EQ(Last->FragmentCount, 2U);
    auto Partial = Reassembler.Accept(*Last);
    ASSERT_TRUE(Partial);
    EXPECT_FALSE(Partial->has_value());

    const auto First = ParseFragment(Frames[0]);
    ASSERT_TRUE(First);
    auto Complete = Reassembler.Accept(*First);
    ASSERT_TRUE(Complete);
    ASSERT_TRUE(Complete->has_value());
    EXPECT_EQ((*Complete)->SessionId, 0x12345678U);
    EXPECT_EQ((*Complete)->PacketId, 0xBEEFU);
    EXPECT_EQ((*Complete)->Address, Address);
    ExpectPayload((*Complete)->Payload, Payload);
}

TEST(Hysteria2DatagramFragments, SmallPayloadUsesOneCompleteDatagram)
{
    const auto Payload = MakePayload(512U);
    const auto Frames = BuildFrames(Address, Payload);
    ASSERT_EQ(Frames.size(), 1U);
    EXPECT_LE(Frames.front().size(), 1200U);
    const auto Parsed = ParseFragment(Frames.front());
    ASSERT_TRUE(Parsed);
    EXPECT_EQ(Parsed->FragmentId, 0U);
    EXPECT_EQ(Parsed->FragmentCount, 1U);

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    const auto Complete = Reassembler.Accept(*Parsed);
    ASSERT_TRUE(Complete);
    ASSERT_TRUE(Complete->has_value());
    ExpectPayload((*Complete)->Payload, Payload);
}

TEST(Hysteria2DatagramFragments, EmptyPayloadRemainsAValidUdpDatagram)
{
    std::vector<std::uint8_t> Frame;
    const BuildInput Input{.SessionId = 7U,
        .PacketId = 9U,
        .FragmentId = 0U,
        .FragmentCount = 1U,
        .Address = Address,
        .Payload = std::span<const std::uint8_t>{}};
    ASSERT_TRUE(Hysteria::Detail::BuildReferenceUdpFragment(Input, Frame));

    const auto Fragment = ParseFragment(Frame);
    ASSERT_TRUE(Fragment);
    EXPECT_TRUE(Fragment->Payload.empty());

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    const auto Complete = Reassembler.Accept(*Fragment);
    ASSERT_TRUE(Complete);
    ASSERT_TRUE(Complete->has_value());
    EXPECT_TRUE((*Complete)->Payload.empty());
    EXPECT_EQ((*Complete)->SessionId, 7U);
    EXPECT_EQ((*Complete)->PacketId, 9U);
}

TEST(Hysteria2DatagramFragments, StandalonePacketKeepsPendingFragments)
{
    const auto FragmentedPayload = MakePayload(1200U);
    const auto FragmentedFrames = BuildFrames(Address, FragmentedPayload);
    ASSERT_EQ(FragmentedFrames.size(), 2U);
    const auto StandalonePayload = MakePayload(64U);
    const auto StandaloneFrames = BuildFrames(Address, StandalonePayload);
    ASSERT_EQ(StandaloneFrames.size(), 1U);

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    EXPECT_FALSE(Reassembler.HasPending());
    const auto First = ParseFragment(FragmentedFrames[0]);
    ASSERT_TRUE(First);
    const auto Partial = Reassembler.Accept(*First);
    ASSERT_TRUE(Partial);
    EXPECT_FALSE(Partial->has_value());
    EXPECT_TRUE(Reassembler.HasPending());

    const auto Standalone = ParseFragment(StandaloneFrames[0]);
    ASSERT_TRUE(Standalone);
    const auto CompleteStandalone = Reassembler.Accept(*Standalone);
    ASSERT_TRUE(CompleteStandalone);
    ASSERT_TRUE(CompleteStandalone->has_value());
    ExpectPayload((*CompleteStandalone)->Payload, StandalonePayload);
    EXPECT_TRUE(Reassembler.HasPending());

    const auto Last = ParseFragment(FragmentedFrames[1]);
    ASSERT_TRUE(Last);
    const auto CompleteFragmented = Reassembler.Accept(*Last);
    ASSERT_TRUE(CompleteFragmented);
    ASSERT_TRUE(CompleteFragmented->has_value());
    ExpectPayload((*CompleteFragmented)->Payload, FragmentedPayload);
    EXPECT_FALSE(Reassembler.HasPending());
}

TEST(Hysteria2DatagramFragments, Payload4096BytesReassemblesAcrossFourOutOfOrderFrames)
{
    const auto Payload = MakePayload(4096U);
    const auto Frames = BuildFrames(Address, Payload);
    ASSERT_EQ(Frames.size(), 4U);
    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    std::optional<Hysteria::Detail::ReferenceUdpPacket> Complete;
    for (auto Index = Frames.size(); Index > 0U; --Index)
    {
        const auto Fragment = ParseFragment(Frames[Index - 1U]);
        ASSERT_TRUE(Fragment);
        auto Result = Reassembler.Accept(*Fragment);
        ASSERT_TRUE(Result);
        if (Result->has_value())
            Complete = std::move(**Result);
    }
    ASSERT_TRUE(Complete);
    EXPECT_EQ(Complete->Address, Address);
    ExpectPayload(Complete->Payload, Payload);
}

TEST(Hysteria2DatagramFragments, AddressVarintBoundaryPreservesDatagramBudget)
{
    for (const auto& [HostSize, ExpectedBudget] : {std::pair{60U, 1128U}, std::pair{61U, 1126U}})
    {
        std::string Target(HostSize, 'a');
        Target += ":53";
        const auto Maximum = Hysteria::Detail::MaxReferenceUdpFragmentPayload(Target.size());
        ASSERT_TRUE(Maximum);
        EXPECT_EQ(*Maximum, ExpectedBudget);
        const auto Frames = BuildFrames(Target, MakePayload(1200U));
        ASSERT_EQ(Frames.size(), 2U);
        for (const auto& Frame : Frames)
            EXPECT_LE(Frame.size(), 1200U);
        const auto Parsed = ParseFragment(Frames[0]);
        ASSERT_TRUE(Parsed);
        EXPECT_EQ(Parsed->Address, Target);
    }
}

TEST(Hysteria2DatagramFragments, RejectsInvalidFragmentIdsAndOversizedFrames)
{
    const auto Frames = BuildFrames(Address, MakePayload(64U));
    ASSERT_EQ(Frames.size(), 1U);

    auto InvalidId = Frames.front();
    InvalidId[6] = 1U;
    EXPECT_FALSE(ParseFragment(InvalidId));

    auto InvalidCount = Frames.front();
    InvalidCount[7] = 0U;
    EXPECT_FALSE(ParseFragment(InvalidCount));

    std::vector<std::uint8_t> Oversized(Hysteria::Detail::MaxDatagramFrameSize + 1U);
    EXPECT_FALSE(ParseFragment(Oversized));
}

TEST(Hysteria2DatagramFragments, FragmentsFromDifferentSessionsRemainIsolated)
{
    const auto Payload = MakePayload(1200U);
    const auto Frames = BuildFrames(Address, Payload);
    ASSERT_EQ(Frames.size(), 2U);
    auto FirstSessionLast = ParseFragment(Frames[1]);
    auto SecondSessionFirst = ParseFragment(Frames[0]);
    auto FirstSessionFirst = ParseFragment(Frames[0]);
    auto SecondSessionLast = ParseFragment(Frames[1]);
    ASSERT_TRUE(FirstSessionLast);
    ASSERT_TRUE(SecondSessionFirst);
    ASSERT_TRUE(FirstSessionFirst);
    ASSERT_TRUE(SecondSessionLast);
    FirstSessionLast->SessionId = 10U;
    FirstSessionFirst->SessionId = 10U;
    SecondSessionFirst->SessionId = 11U;
    SecondSessionLast->SessionId = 11U;

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    auto FirstPartial = Reassembler.Accept(*FirstSessionLast);
    ASSERT_TRUE(FirstPartial);
    EXPECT_FALSE(FirstPartial->has_value());
    auto SecondPartial = Reassembler.Accept(*SecondSessionFirst);
    ASSERT_TRUE(SecondPartial);
    EXPECT_FALSE(SecondPartial->has_value());
    auto First = Reassembler.Accept(*FirstSessionFirst);
    ASSERT_TRUE(First);
    ASSERT_TRUE(First->has_value());
    EXPECT_EQ((*First)->SessionId, 10U);
    ExpectPayload((*First)->Payload, Payload);
    auto Second = Reassembler.Accept(*SecondSessionLast);
    ASSERT_TRUE(Second);
    ASSERT_TRUE(Second->has_value());
    EXPECT_EQ((*Second)->SessionId, 11U);
    ExpectPayload((*Second)->Payload, Payload);
}

TEST(Hysteria2DatagramFragments, InconsistentAddressDropsPendingPacket)
{
    const auto Payload = MakePayload(1200U);
    const auto Frames = BuildFrames(Address, Payload);
    ASSERT_EQ(Frames.size(), 2U);
    const auto First = ParseFragment(Frames[0]);
    const auto Last = ParseFragment(Frames[1]);
    ASSERT_TRUE(First);
    ASSERT_TRUE(Last);

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    const auto Partial = Reassembler.Accept(*First);
    ASSERT_TRUE(Partial);
    EXPECT_FALSE(Partial->has_value());
    auto Conflicting = *Last;
    Conflicting.Address = "127.0.0.2:28053";
    const auto Rejected = Reassembler.Accept(Conflicting);
    ASSERT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error(), Error::BadMessage);
    EXPECT_FALSE(Reassembler.HasPending());
}

TEST(Hysteria2DatagramFragments, IdenticalDuplicateKeepsPendingFragment)
{
    const auto Payload = MakePayload(1200U);
    const auto Frames = BuildFrames(Address, Payload);
    ASSERT_EQ(Frames.size(), 2U);
    const auto First = ParseFragment(Frames[0]);
    const auto Last = ParseFragment(Frames[1]);
    ASSERT_TRUE(First);
    ASSERT_TRUE(Last);

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    const auto Initial = Reassembler.Accept(*First);
    ASSERT_TRUE(Initial);
    EXPECT_FALSE(Initial->has_value());
    const auto Duplicate = Reassembler.Accept(*First);
    ASSERT_TRUE(Duplicate);
    EXPECT_FALSE(Duplicate->has_value());
    EXPECT_TRUE(Reassembler.HasPending());

    const auto Complete = Reassembler.Accept(*Last);
    ASSERT_TRUE(Complete);
    ASSERT_TRUE(Complete->has_value());
    ExpectPayload((*Complete)->Payload, Payload);
    EXPECT_FALSE(Reassembler.HasPending());
}

TEST(Hysteria2DatagramFragments, ConflictingDuplicateDropsPendingPacket)
{
    const auto Payload = MakePayload(1200U);
    const auto Frames = BuildFrames(Address, Payload);
    ASSERT_EQ(Frames.size(), 2U);
    const auto First = ParseFragment(Frames[0]);
    ASSERT_TRUE(First);

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    const auto Initial = Reassembler.Accept(*First);
    ASSERT_TRUE(Initial);
    EXPECT_FALSE(Initial->has_value());

    auto ConflictingFrame = Frames[0];
    ConflictingFrame.back() ^= 0xFFU;
    const auto Conflicting = ParseFragment(ConflictingFrame);
    ASSERT_TRUE(Conflicting);
    const auto Rejected = Reassembler.Accept(*Conflicting);
    ASSERT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error(), Error::BadMessage);
    EXPECT_FALSE(Reassembler.HasPending());
}

TEST(Hysteria2DatagramFragments, InconsistentFragmentCountDropsPendingPacket)
{
    const auto Payload = MakePayload(1200U);
    const auto Frames = BuildFrames(Address, Payload);
    ASSERT_EQ(Frames.size(), 2U);
    const auto First = ParseFragment(Frames[0]);
    ASSERT_TRUE(First);

    Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;
    const auto Initial = Reassembler.Accept(*First);
    ASSERT_TRUE(Initial);
    EXPECT_FALSE(Initial->has_value());

    auto Conflicting = *First;
    Conflicting.FragmentCount = 3U;
    const auto Rejected = Reassembler.Accept(Conflicting);
    ASSERT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error(), Error::BadMessage);
    EXPECT_FALSE(Reassembler.HasPending());
}

TEST(Hysteria2DatagramFragments, ReassemblerMatchesModelAndConservesByteBudget)
{
    for (const auto Seed : {13U, 47U, 199U})
    {
        SCOPED_TRACE(Seed);
        std::mt19937 Random(Seed);
        Hysteria::Detail::ReferenceUdpFragmentReassembler Reassembler;

        struct PendingModel final
        {
            std::uint8_t Count{0};
            std::string Address;
            std::vector<std::vector<std::uint8_t>> Parts;
            std::vector<bool> Seen;
            std::size_t SeenCount{0};
        };

        std::map<std::pair<std::uint32_t, std::uint16_t>, PendingModel> Model;

        for (std::uint16_t PacketId = 1U; PacketId <= 90U; ++PacketId)
        {
            const auto Count = static_cast<std::uint8_t>(1U + (Random() % 6U));
            const auto Target = std::string("127.0.0.") + std::to_string(1U + (PacketId % 4U)) + ":443";
            const auto PartLen = std::size_t{120U + (Random() % 300U)};
            const auto Full = MakePayload(static_cast<std::size_t>(Count) * PartLen);
            std::vector<std::uint8_t> Order(Count);
            for (std::uint8_t Index = 0U; Index < Count; ++Index)
                Order[Index] = Index;
            if (PacketId % 3U == 1U)
                std::ranges::reverse(Order);
            else if (PacketId % 3U == 2U)
                std::ranges::shuffle(Order, Random);

            const auto Key = std::pair{std::uint32_t{0x100U + (PacketId % 5U)}, PacketId};
            const bool DropOne = (PacketId % 7U == 0U) && Count > 1U;
            auto Limit = static_cast<std::size_t>(Count);
            if (DropOne)
            {
                --Limit;
            }
            for (std::size_t Step = 0U; Step < Limit; ++Step)
            {
                const auto FragId = Order[Step];
                const auto Part = std::span<const std::uint8_t>(Full).subspan(
                    static_cast<std::size_t>(FragId) * PartLen, PartLen);
                const FragmentView View{Key.first, Key.second, FragId, Count, Target, Part};
                const auto Outcome = Reassembler.Accept(View);
                ASSERT_TRUE(Outcome) << PacketId << '/' << static_cast<int>(FragId);
                if (Count == 1U)
                {
                    ASSERT_TRUE(Outcome->has_value());
                    ExpectPayload((*Outcome)->Payload, Full);
                    continue;
                }
                auto& Entry = Model[Key];
                if (Entry.Parts.empty())
                {
                    Entry.Count = Count;
                    Entry.Address = Target;
                    Entry.Parts.resize(Count);
                    Entry.Seen.assign(Count, false);
                }
                Entry.Parts[FragId].assign(Part.begin(), Part.end());
                if (!Entry.Seen[FragId])
                {
                    Entry.Seen[FragId] = true;
                    ++Entry.SeenCount;
                }
                if (Entry.SeenCount == Count)
                {
                    ASSERT_TRUE(Outcome->has_value());
                    ExpectPayload((*Outcome)->Payload, Full);
                    Model.erase(Key);
                }
                else
                {
                    EXPECT_FALSE(Outcome->has_value());
                    if (Random() % 3U == 0U)
                    {
                        const auto Dup = Reassembler.Accept(View);
                        ASSERT_TRUE(Dup);
                        EXPECT_FALSE(Dup->has_value());
                    }
                }
            }
            if (PacketId % 11U == 0U && Count > 1U && DropOne)
            {
                const auto BadId = Order.front();
                const std::array<std::uint8_t, 4> BadBytes{1, 2, 3, 4};
                const FragmentView Conflict{Key.first, Key.second, BadId, Count, Target, BadBytes};
                const auto Rejected = Reassembler.Accept(Conflict);
                ASSERT_FALSE(Rejected);
                EXPECT_EQ(Rejected.error(), Error::BadMessage);
                Model.erase(Key);
            }
        }

        // 清空剩余半包不会导致 PendingBytes_ 泄漏，大包仍可正常重组。
        for (std::uint16_t EvictId = 1000U; EvictId < 1000U + Hysteria::Detail::MaxPendingUdpPackets;
            ++EvictId)
        {
            const std::array<std::uint8_t, 8> Stub{9, 8, 7, 6, 5, 4, 3, 2};
            ASSERT_TRUE(Reassembler.Accept(FragmentView{99U, EvictId, 0U, 2U, Address, Stub}));
        }
        for (std::uint16_t BudgetId = 2000U; BudgetId < 2016U; ++BudgetId)
        {
            const auto Full = MakePayload(64000U);
            const auto Frames = BuildFrames(Address, Full);
            ASSERT_GT(Frames.size(), 1U);
            for (const auto& Frame : Frames)
            {
                const auto Parsed = ParseFragment(Frame);
                ASSERT_TRUE(Parsed);
                auto View = *Parsed;
                View.SessionId = 888U;
                View.PacketId = BudgetId;
                const auto Outcome = Reassembler.Accept(View);
                ASSERT_TRUE(Outcome) << BudgetId;
                if (Outcome->has_value())
                    ExpectPayload((*Outcome)->Payload, Full);
            }
        }
    }
}
