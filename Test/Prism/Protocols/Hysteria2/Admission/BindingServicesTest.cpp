/** @file BindingServicesTest.cpp @brief 验证 Hysteria2 association 与 TUIC 现有服务边界。 */
#include <gtest/gtest.h>

#include <utility>

#include "../../../Composition/Provider/QuicFixture.hpp"

namespace
{
    namespace Provider = Prism::Composition::Provider;

    auto VerifyMissingAssociationFactory() -> void
    {
        ProviderTesting::QuicFixture Fixture;
        auto Services = Fixture.Services();
        Services.Quic.Associations.reset();
        auto Prepared = Provider::ProviderCatalog::Prepare(Fixture.Input("hysteria2"), std::move(Services));
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, Prism::Contract::ProviderError::MissingEgress);
        EXPECT_EQ(Prepared.error().Path, "Quic.Associations");
    }

    auto VerifyAssociationFactoryIsSufficient() -> void
    {
        ProviderTesting::QuicFixture Fixture;
        EXPECT_TRUE(Provider::ProviderCatalog::Prepare(Fixture.Input("hysteria2"), Fixture.Services()));
        EXPECT_TRUE(Provider::ProviderCatalog::Prepare(Fixture.Input("tuic"), Fixture.Services()));
    }

    auto VerifyTuicRequiresAssociationFactory() -> void
    {
        ProviderTesting::QuicFixture Fixture;
        auto Services = Fixture.Services();
        Services.Quic.Associations.reset();
        auto Prepared = Provider::ProviderCatalog::Prepare(Fixture.Input("tuic"), std::move(Services));
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, Prism::Contract::ProviderError::MissingEgress);
        EXPECT_EQ(Prepared.error().Path, "Quic.Associations");
    }

    TEST(Hysteria2AssociationBinding, ValidatesHysteria2AndTuicRequirements)
    {
        VerifyMissingAssociationFactory();
        VerifyAssociationFactoryIsSufficient();
        VerifyTuicRequiresAssociationFactory();
    }
} // namespace
