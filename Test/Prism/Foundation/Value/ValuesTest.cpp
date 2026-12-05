/** @file ValuesTest.cpp @brief 验证基础标识类型和带类型错误的结果。 */
#include <gtest/gtest.h>

#include <expected>
#include <type_traits>

#include <Prism/Foundation/Error/Expected.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>

namespace
{

    /** @brief 检查强类型标识的值和类型不可互换。 */
    TEST(PrismTask2Identifiers, KeepDifferentIdKindsDistinct)
    {
        const auto Builtin = Prism::BuiltinId{7};
        const auto Snapshot = Prism::SnapshotId{7};
        const auto BuiltinSnapshot = Prism::BuiltinSnapshotId{7};
        const auto Generation = Prism::GenerationId{7};
        const auto Task = Prism::TaskId{7};
        const auto Session = Prism::SessionId{7};
        const auto Stream = Prism::StreamId{7};
        const auto Worker = Prism::WorkerId{7};
        const auto Kind = Prism::KindId::From("transport");
        const auto Name = Prism::NameId::From("tls");

        EXPECT_EQ(Builtin.Value(), 7U);
        EXPECT_EQ(Snapshot.Value(), 7U);
        EXPECT_EQ(BuiltinSnapshot.Value(), 7U);
        EXPECT_EQ(Generation.Value(), 7U);
        EXPECT_EQ(Task.Value(), 7U);
        EXPECT_EQ(Session.Value(), 7U);
        EXPECT_EQ(Stream.Value(), 7U);
        EXPECT_EQ(Worker.Value(), 7U);
        EXPECT_EQ(Kind.Value(), "transport");
        EXPECT_EQ(Name.Value(), "tls");
        EXPECT_NE(Kind, Prism::KindId::From("protocol"));
        static_assert(!std::is_convertible_v<Prism::BuiltinId, Prism::SnapshotId>);
        static_assert(!std::is_same_v<Prism::BuiltinSnapshotId, Prism::SnapshotId>);
        static_assert(!std::is_convertible_v<Prism::BuiltinSnapshotId, Prism::SnapshotId>);
        static_assert(!std::is_convertible_v<Prism::SnapshotId, Prism::BuiltinSnapshotId>);
        static_assert(!std::is_convertible_v<Prism::TaskId, Prism::SessionId>);
        static_assert(!std::is_convertible_v<Prism::KindId, Prism::NameId>);
    }

    /** @brief 检查结果分别携带成功值和类型化错误。 */
    TEST(PrismTask2Error, ExpectedCarriesTypedError)
    {
        Prism::Foundation::Expected<int> Success = 42;
        Prism::Foundation::Expected<int> Failure = std::unexpected(Prism::Foundation::Error::InvalidArgument);

        ASSERT_TRUE(Success);
        EXPECT_EQ(*Success, 42);
        ASSERT_FALSE(Failure);
        EXPECT_EQ(Failure.error(), Prism::Foundation::Error::InvalidArgument);
    }

} // namespace
