/** @file ReuseTest.cpp @brief 验证真实 HTTP/3 连接复用后的响应与退休。 */

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdio>
#include <exception>
#include <memory>

#include "../Header/Loopback.hpp"

namespace
{
    constexpr std::size_t LargeHeaderConnections = 64U;

    /** @brief 记录连接顺序复用测试的请求、字节和失败。 */
    struct SequentialReuseResult final
    {
        std::size_t Requests{0U};
        std::size_t ServerRequests{0U};
        std::size_t MalformedRequests{0U};
        std::size_t Bytes{0U};
        std::size_t FailureIndex{0U};
        Prism::Fault::Code Failure{Prism::Fault::Code::Success};
        Prism::Fault::Code FinalFailure{Prism::Fault::Code::Success};
        bool FinalDone{false};
        bool Clean{false};
    };

    auto ExchangeSequentialRequests(Loopback& Fixture)
        -> Net::awaitable<SequentialReuseResult>
    {
        co_await PrepareConnection(Fixture);
        SequentialReuseResult Result;
        for (std::size_t Index = 0U; Index < LargeHeaderConnections; ++Index)
        {
            const auto Exchange = co_await SendRequestOnce(Fixture.Session, Index);
            if (!Exchange)
            {
                Result.FailureIndex = Index;
                Result.Failure = Exchange.error().Code;
                break;
            }
            ++Result.Requests;
            Result.Bytes += Exchange->RequestHeaderBytes + Exchange->ResponseHeaderBytes;
        }
        if (Result.Requests == LargeHeaderConnections)
        {
            const auto Final =
                co_await Http3::Detail::Http3ReadLoopTestAccess::AwaitResponseDone(*Fixture.Session);
            Result.FinalDone = static_cast<bool>(Final);
            if (!Final)
            {
                Result.FinalFailure = Final.error().Code;
            }
        }
        co_return Result;
    }

    auto RunSequentialReuse(Loopback& Fixture)
        -> Net::awaitable<SequentialReuseResult>
    {
        SequentialReuseResult Result;
        std::exception_ptr Failure;
        try
        {
            Result = co_await ExchangeSequentialRequests(Fixture);
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        try
        {
            const auto DrainResult = co_await DrainConnection(Fixture);
            Result.Clean = DrainResult.Clean;
            Result.ServerRequests = DrainResult.ServerRequests;
            Result.MalformedRequests = DrainResult.MalformedRequests;
        }
        catch (...)
        {
            if (!Failure)
                throw;
        }
        if (Failure)
            std::rethrow_exception(Failure);
        co_return Result;
    }
} // namespace

TEST(Http3RequestLifecycle, SequentialReuse)
{
    Net::io_context Io;
    auto Fixture = std::make_unique<Loopback>(Io);
    SequentialReuseResult Result;
    RunLoopback(
        Io, [&Fixture, &Result]() -> Net::awaitable<void> { Result = co_await RunSequentialReuse(*Fixture); },
        LoopbackLifecycle{[&Fixture] { Fixture->Close(); }, [&Fixture] { Fixture->Close(); },
            ExchangeTimeout});
    std::printf("T189_HTTP3_REUSE requests=%zu expected=%zu server_requests=%zu malformed=%zu bytes=%zu "
                "failure_index=%zu failure=%u final_done=%d final_code=%u clean=%d\n",
        Result.Requests, LargeHeaderConnections, Result.ServerRequests, Result.MalformedRequests,
        Result.Bytes, Result.FailureIndex, static_cast<unsigned int>(Result.Failure),
        static_cast<int>(Result.FinalDone), static_cast<unsigned int>(Result.FinalFailure),
        static_cast<int>(Result.Clean));
    ASSERT_EQ(Result.Requests, LargeHeaderConnections);
    ASSERT_EQ(Result.Failure, Prism::Fault::Code::Success);
    ASSERT_EQ(Result.ServerRequests, LargeHeaderConnections);
    ASSERT_EQ(Result.MalformedRequests, 0U);
    ASSERT_NE(Result.Bytes, 0U);
    ASSERT_TRUE(Result.FinalDone);
    ASSERT_TRUE(Result.Clean);
}
