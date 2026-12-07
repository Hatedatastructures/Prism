/** @file CidProp.cpp @brief 按独立登记集合核对 CID 变更后的短头路由。 */
#include <Prism/Network/Packet/Classifier.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <random>
#include <set>
#include <utility>
#include <vector>

namespace
{
    using Prism::Boundary::DatagramClassifier;
    using Prism::Boundary::DatagramRoute;
    using Prism::Boundary::QuicCid;
    using Prism::Boundary::QuicCidRegistration;
    using Bytes = std::vector<std::byte>;
    using Registry = std::set<Bytes>;

    auto MakeKey(const std::size_t Length, const std::size_t Family)
        -> Bytes
    {
        Bytes Key(Length, std::byte{0x51});
        if (!Key.empty())
        {
            Key.front() = static_cast<std::byte>(Family);
        }
        return Key;
    }

    auto CheckRoute(const DatagramClassifier& Table, const Registry& Model, const Bytes& Tail)
        -> void
    {
        Bytes Packet{std::byte{0x40}};
        Packet.insert(Packet.end(), Tail.begin(), Tail.end());
        const auto Observed = Table.Classify(Packet);
        Bytes Best;
        for (const auto& Key : Model)
        {
            if (Key.size() > Best.size() && std::ranges::starts_with(Tail, Key))
            {
                Best = Key;
            }
        }
        auto Expected = DatagramRoute::UnknownCid;
        if (!Best.empty())
        {
            Expected = DatagramRoute::RegisteredCid;
        }
        EXPECT_EQ(Observed.Route, Expected);
        EXPECT_TRUE(std::ranges::equal(Observed.ConnectionIdBytes, Best));
    }

    TEST(DatagramClassifier, CidUpdatesMatchIndependentLongestPrefixModel)
    {
        for (const auto Seed : {7U, 31U, 101U, 997U})
        {
            std::mt19937 Random(Seed);
            DatagramClassifier Table;
            Registry Model;
            for (std::size_t Step = 0; Step < 1024; ++Step)
            {
                const auto Length = Random() % (QuicCid::Capacity + 2U);
                const auto Family = Random() % 4U;
                const auto Key = MakeKey(Length, Family);
                SCOPED_TRACE(::testing::Message() << Seed << '/' << Step << '/' << Length << '/' << Family);
                if (Random() % 2U == 0U)
                {
                    auto Expected = QuicCidRegistration::Invalid;
                    if (!Key.empty() && Key.size() <= QuicCid::Capacity)
                    {
                        Expected = QuicCidRegistration::AlreadyRegistered;
                        if (Model.insert(Key).second)
                        {
                            Expected = QuicCidRegistration::Inserted;
                        }
                    }
                    ASSERT_EQ(Table.TryRegisterQuicCid(Key), Expected);
                }
                else
                {
                    Model.erase(Key);
                    Table.RemoveQuicCid(Key);
                }
                ASSERT_EQ(Table.QuicCidCount(), Model.size());
                for (std::size_t Probe = 0; Probe < 5; ++Probe)
                {
                    CheckRoute(Table, Model, MakeKey(QuicCid::Capacity + 1U, Probe));
                    CheckRoute(Table, Model, MakeKey((Random() % QuicCid::Capacity) + 1U, Probe));
                }
            }
            DatagramClassifier Copy = Table;
            auto Moved = std::move(Copy);
            for (const auto& Key : Model)
            {
                Moved.RemoveQuicCid(Key);
                Moved.RemoveQuicCid(Key);
                CheckRoute(Table, Model, Key);
            }
            EXPECT_EQ(Moved.QuicCidCount(), 0U);
            CheckRoute(Moved, {}, MakeKey(QuicCid::Capacity, 0U));
        }
    }

    TEST(DatagramClassifier, RemovingEachLengthKeepsItsSiblingsAndExposesTheNextPrefix)
    {
        DatagramClassifier Table;
        Registry Model;
        for (std::size_t Length = 1; Length <= QuicCid::Capacity; ++Length)
        {
            for (const auto Family : {3U, 9U})
            {
                const auto Key = MakeKey(Length, Family);
                ASSERT_EQ(Table.TryRegisterQuicCid(Key), QuicCidRegistration::Inserted);
                ASSERT_EQ(Table.TryRegisterQuicCid(Key), QuicCidRegistration::AlreadyRegistered);
                Model.insert(Key);
            }
        }
        for (auto Length = QuicCid::Capacity; Length > 0; --Length)
        {
            for (const auto Family : {3U, 9U})
            {
                SCOPED_TRACE(::testing::Message() << Length << '/' << Family);
                const auto Key = MakeKey(Length, Family);
                Table.RemoveQuicCid(Key);
                Table.RemoveQuicCid(Key);
                Model.erase(Key);
                EXPECT_EQ(Table.QuicCidCount(), Model.size());
                CheckRoute(Table, Model, MakeKey(QuicCid::Capacity, 3U));
                CheckRoute(Table, Model, MakeKey(QuicCid::Capacity, 9U));
            }
        }
    }

    TEST(DatagramClassifier, ReplacingAndReusingRegistriesPreservesIndependentMembership)
    {
        for (std::size_t Length = 1; Length <= QuicCid::Capacity; ++Length)
        {
            SCOPED_TRACE(Length);
            const auto Old = MakeKey(QuicCid::Capacity, 7U);
            const auto Key = MakeKey(Length, 2U);
            DatagramClassifier Source;
            DatagramClassifier Target;
            ASSERT_EQ(Source.TryRegisterQuicCid(Key), QuicCidRegistration::Inserted);
            ASSERT_EQ(Target.TryRegisterQuicCid(Old), QuicCidRegistration::Inserted);
            Target = Source;
            EXPECT_EQ(Target.QuicCidCount(), 1U);
            CheckRoute(Target, {Key}, Old);
            CheckRoute(Target, {Key}, Key);
            Source.RemoveQuicCid(Key);
            CheckRoute(Target, {Key}, Key);

            Source = std::move(Target);
            EXPECT_EQ(Target.QuicCidCount(), 0U);
            EXPECT_EQ(Source.QuicCidCount(), 1U);
            ASSERT_EQ(Target.TryRegisterQuicCid(Old), QuicCidRegistration::Inserted);
            CheckRoute(Source, {Key}, Key);
            CheckRoute(Source, {Key}, Old);
            DatagramClassifier Moved(std::move(Target));
            EXPECT_EQ(Target.QuicCidCount(), 0U);
            CheckRoute(Moved, {Old}, Old);
            ASSERT_EQ(Target.TryRegisterQuicCid(Key), QuicCidRegistration::Inserted);
            CheckRoute(Target, {Key}, Key);
            CheckRoute(Target, {Key}, Old);
        }
    }
} // namespace
