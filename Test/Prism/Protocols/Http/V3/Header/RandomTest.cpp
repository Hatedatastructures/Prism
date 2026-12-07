/** @file RandomTest.cpp @brief 验证 HTTP/3 初始化的随机源及失败回收。 */
#include <Prism/Protocols/Http/V3/Detail/NativeClient.hpp>
#include <Prism/Protocols/Http/V3/Detail/Session.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <utility>

namespace
{
    std::atomic<int> RandomCalls{0};
    std::atomic<int> ReleasedConnections{0};
    std::atomic<bool> FailRandom{false};
} // namespace

extern "C" void __real_nghttp3_conn_del(nghttp3_conn* Connection);

extern "C" void __wrap_nghttp3_conn_del(nghttp3_conn* Connection)
{
    if (Connection)
    {
        ++ReleasedConnections;
    }
    __real_nghttp3_conn_del(Connection);
}

extern "C" int __wrap_RAND_bytes(std::uint8_t* Destination, int Length)
{
    ++RandomCalls;
    if (FailRandom)
    {
        return 0;
    }
    std::fill_n(Destination, Length, std::uint8_t{0xa5});
    return 1;
}

namespace
{
    TEST(Http3Random, ClientFailureReleasesConnection)
    {
        const auto InitialReleases = ReleasedConnections.load();
        std::atomic<int> Calls{0};
        boost::asio::io_context Io;
        Prism::Http3::NativeClientSessionOptions Options;
        Options.Executor = Io.get_executor();
        Options.Random = [&Calls](std::uint8_t*, int)
        {
            ++Calls;
            return 0;
        };
        auto Owner = std::make_shared<Prism::Http3::Detail::CliOwner>(std::move(Options));
        EXPECT_FALSE(Prism::Http3::Detail::NativeClientCallbacks::Initialize(*Owner));
        Owner.reset();
        EXPECT_EQ(Calls.load(), 1);
        EXPECT_EQ(ReleasedConnections.load() - InitialReleases, 1);
    }

    TEST(Http3Random, ServerUsesRandomAndFreesFailedInitialization)
    {
        const auto InitialReleases = ReleasedConnections.load();
        const auto InitialCalls = RandomCalls.load();
        FailRandom = true;
        std::int64_t NextStream = 3;
        Prism::Http3::Detail::Session Failed(nullptr);
        EXPECT_FALSE(Failed.Init(
            [&NextStream]
            {
                const auto Stream = NextStream;
                NextStream += 4;
                return Stream;
            }));
        EXPECT_EQ(NextStream, 3);
        EXPECT_EQ(RandomCalls.load() - InitialCalls, 1);
        EXPECT_EQ(ReleasedConnections.load() - InitialReleases, 1);
        Failed.Close();

        FailRandom = false;
        Prism::Http3::Detail::Session Successful(nullptr);
        EXPECT_TRUE(Successful.Init(
            [&NextStream]
            {
                const auto Stream = NextStream;
                NextStream += 4;
                return Stream;
            }));
        Successful.Close();
        EXPECT_EQ(RandomCalls.load() - InitialCalls, 2);
        EXPECT_EQ(ReleasedConnections.load() - InitialReleases, 2);
    }
} // namespace
