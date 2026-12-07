/**
 * @file HeadTest.cpp
 * @brief ProfileModel 独立包含与 Profile 公共类型兼容合同测试。
 */

#include <Prism/Runtime/Recognition/Profile/Profile.hpp>

#include <gtest/gtest.h>

#include <memory>
#include <type_traits>

namespace
{

    namespace Recognition = Prism::Recognition;

    static_assert(std::is_aggregate_v<Recognition::ProfileModel>);
    static_assert(std::is_aggregate_v<Recognition::ProfileWildcardRoute>);
    static_assert(std::is_same_v<Recognition::SharedProfile, std::shared_ptr<const Recognition::Profile>>);

} // namespace

TEST(ProfileModelHeaderContract, ExposesCompiledValueState)
{
    Recognition::ProfileModel Model;

    EXPECT_EQ(Model.Mode, Recognition::RecognitionMode::Configured);
    EXPECT_EQ(Model.ConfiguredCandidate, Recognition::InvalidCandidate);
    EXPECT_EQ(Model.Budget.MaxCandidates, 16U);
    EXPECT_EQ(Model.Candidates, nullptr);
    EXPECT_FALSE(Model.Decision.IsSealed());
    EXPECT_EQ(Model.Routes.DefaultCandidate, Recognition::InvalidCandidate);
}
