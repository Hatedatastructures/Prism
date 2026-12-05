/**
 * @file AuthRdTest.cpp
 * @brief TUIC 精确读取与独立认证流终态测试。
 */
#include <gtest/gtest.h>

#include <Prism/Protocols/Tuic/Connection/Conn.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnIo.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "TermRead.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Tuic = Prism::Tuic;
    namespace Terminal = Prism::Test::TuicTerminalRead;
    using Terminal::CloseAndDrain;
    using Terminal::DrainActivity;
    using Terminal::ReadStep;
    using Terminal::RunCoroutine;
    using Terminal::ScriptedTransport;

    /** @brief 描述认证流携带终态时的输入和预期结果。 */
    struct AuthenticationScenario final
    {
        /** @brief 模拟读取时交付的终态。 */
        Prism::Fault::Failure Terminal{};
        /** @brief 交付的认证帧字节数。 */
        std::size_t ByteCount{0};
        /** @brief 预期的认证帧状态。 */
        Prism::Error Status{Prism::Error::None};
        /** @brief 预期的合并终态后的状态。 */
        Prism::Error EffectiveStatus{Prism::Error::None};
    };

    /**
     * @brief 将固定测试 token 复制到输出缓冲。
     * @param Token 固定的测试 token。
     * @param[out] Output 接收 token 的缓冲。
     * @return 长度匹配并完成复制时返回 true，否则返回 false。
     */
    [[nodiscard]] auto CopyAuthToken(
        const std::array<std::uint8_t, Tuic::TokenLen> &Token,
        const std::span<std::uint8_t> Output)
        -> bool
    {
        if (Output.size() != Token.size())
        {
            return false;
        }
        std::copy(Token.begin(), Token.end(), Output.begin());
        return true;
    }

    /**
     * @brief 创建返回固定 token 的测试 exporter。
     * @param Token 按值捕获的测试 token。
     * @return 忽略标签和上下文并复制 token 的回调。
     */
    auto MakeAuthExporter(const std::array<std::uint8_t, Tuic::TokenLen> &Token)
        -> Tuic::KeyingMaterialExporter
    {
        return [Token](
                   std::span<std::uint8_t> Output,
                   std::span<const std::uint8_t>,
                   std::string_view) -> bool
        {
            return CopyAuthToken(Token, Output);
        };
    }

    /**
     * @brief 验证精确读取同时保留字节和原生失败。
     * @param Executor 测试载体使用的执行器。
     * @return 等待断言和载体排空结束。
     */
    auto VerifyExactReadBytesAndFailure(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto Native = std::make_error_code(std::errc::connection_reset);
        std::deque<ReadStep> Steps;
        Steps.push_back({{'a', 'b', 'c'}, {Prism::Fault::Code::IoError, Native}});
        auto Upstream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        std::array<std::uint8_t, 3> Buffer{};
        const auto Result = co_await Tuic::detail::ConnIo<
            Prism::Memory::SessionResource<>>::ReadExactFrom(
                Upstream, std::span<std::uint8_t>(Buffer));

        EXPECT_EQ(Result.Bytes, Buffer.size());
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Result.Failure.Native, Native);
        EXPECT_EQ(Buffer, (std::array<std::uint8_t, 3>{'a', 'b', 'c'}));
        EXPECT_TRUE(co_await CloseAndDrain(*Upstream));
    }

    /**
     * @brief 验证认证帧和同次读取终态的组合结果。
     * @param Executor 测试载体使用的执行器。
     * @param Scenario 输入终态、读取长度和预期状态；长度不得超过认证帧。
     * @return 等待认证断言和相关载体排空结束。
     */
    auto VerifyAuthenticationTerminal(
        Net::any_io_executor Executor,
        AuthenticationScenario Scenario)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, Tuic::UuidLen> Uuid{};
        std::array<std::uint8_t, Tuic::TokenLen> Token{};
        Token[0] = 0xA5;
        const auto Wire = Tuic::BuildAuthenticate(Uuid, Token);
        std::vector<std::uint8_t> Bytes(
            Wire.begin(), Wire.begin() + Scenario.ByteCount);
        std::deque<ReadStep> Steps;
        Steps.push_back({std::move(Bytes), Scenario.Terminal});
        auto Upstream = std::make_shared<ScriptedTransport>(
            Executor,
            Prism::IoCarrier::Type::Tcp,
            std::deque<ReadStep>{});
        auto Connection = std::make_shared<Tuic::Conn<>>(Upstream, Uuid);
        auto AuthStream = std::make_shared<ScriptedTransport>(
            std::move(Executor), Prism::IoCarrier::Type::Tcp, std::move(Steps));
        Tuic::ServerAuthenticationMaterial Material{
            .Exporter = MakeAuthExporter(Token),
            .ExporterContext = "secret",
            .Credential = {}};

        const auto Result = co_await Connection->ReadAuthentication(
            AuthStream, std::move(Material));
        EXPECT_EQ(Result.Status, Scenario.Status);
        EXPECT_EQ(Result.EffectiveStatus(), Scenario.EffectiveStatus);
        EXPECT_TRUE(Result.Terminal.has_value());
        if (Result.Terminal)
        {
            EXPECT_EQ(Result.Terminal->Code, Scenario.Terminal.Code);
            EXPECT_EQ(Result.Terminal->Native, Scenario.Terminal.Native);
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Connection));
        EXPECT_TRUE(co_await DrainActivity(*Upstream));
        EXPECT_TRUE(co_await CloseAndDrain(*AuthStream));
    }

} // namespace

TEST(TuicTerminalRead, ConnExactReadRetainsBytesAndNativeFailure)
{
    Net::io_context IoContext;
    RunCoroutine(IoContext, VerifyExactReadBytesAndFailure(IoContext.get_executor()));
}

TEST(TuicTerminalRead, CompleteAuthenticationEofIsNormal)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyAuthenticationTerminal(
            IoContext.get_executor(),
            {{Prism::Fault::Code::Eof},
             Tuic::AuthenticateFrameLen,
             Prism::Error::None,
             Prism::Error::None}));
}

TEST(TuicTerminalRead, CompleteAuthenticationResetPropagates)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyAuthenticationTerminal(
            IoContext.get_executor(),
            {{Prism::Fault::Code::IoError,
              std::make_error_code(std::errc::connection_reset)},
             Tuic::AuthenticateFrameLen,
             Prism::Error::None,
             Prism::Error::IoError}));
}

TEST(TuicTerminalRead, IncompleteAuthenticationEofIsTruncated)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyAuthenticationTerminal(
            IoContext.get_executor(),
            {{Prism::Fault::Code::Eof},
             Tuic::AuthenticateFrameLen - 1U,
             Prism::Error::UnexpectedEof,
             Prism::Error::UnexpectedEof}));
}

TEST(TuicTerminalRead, PartialAuthenticationResetPropagates)
{
    Net::io_context IoContext;
    RunCoroutine(
        IoContext,
        VerifyAuthenticationTerminal(
            IoContext.get_executor(),
            {{Prism::Fault::Code::IoError,
              std::make_error_code(std::errc::connection_reset)},
             Tuic::AuthenticateFrameLen - 1U,
             Prism::Error::IoError,
             Prism::Error::IoError}));
}
