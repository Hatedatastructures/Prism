/**
 * @file Reality.cpp
 * @brief Reality 外层 ClientHello 识别回归测试。
 */

#include <Prism/Application/Composition/Recognition/Transport/TlsFactory.hpp>

#include <gtest/gtest.h>

#include <utility>

/** @brief 验证配置的 Reality 候选对带 ECH 的外层 ClientHello 返回结构匹配。 */
TEST(RealityRecognition, AllowsConfiguredRealityWithOuterEchExtension)
{
    Prism::Composition::Recognition::TlsCandidateOptions Options;
    Options.Id = 1;
    Options.Name = "vless-reality";
    Options.Scheme = "reality";
    Options.Carrier = Prism::Composition::Recognition::TlsCarrier::Reality;
    Options.ServerNames = {"example.com"};

    const auto Binding = Prism::Composition::Recognition::TlsFactory::Make(std::move(Options),
        /**
         * @brief 将测试输入中的入站载体交回结果。
         * @param Input 按值接收的载体接入输入。
         * @return 等待结束后返回包含该入站载体的结果。
         */
        [](Prism::Recognition::CarrierAcceptInput Input)
            -> boost::asio::awaitable<Prism::Recognition::TransportAcceptResult>
        {
            Prism::Recognition::TransportAcceptResult Result;
            Result.Transport = std::move(Input.Inbound);
            co_return Result;
        });

    Prism::Recognition::ClientHelloFeatures Features;
    Features.ServerName = "example.com";
    Features.HasX25519 = true;
    Features.HasEch = true;

    EXPECT_EQ(Binding.Inspect(Features), Prism::Recognition::MatchState::Structural);
}
