/** @file TerminalWriteTest.cpp @brief VMess 部分密文写入失败保持终态和原始错误。 */
#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Vmess/Connection/Chunk.hpp>
#include <Prism/Protocols/Vmess/Connection/Io.hpp>
#include <Prism/Protocols/Vmess/Connection/Session.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Vmess = Prism::Vmess;

    class FailingWriter final : public Prism::Transmission
    {
    public:
        explicit FailingWriter(Net::any_io_executor Executor)
            : Prism::Transmission(std::move(Executor)) {}

        std::size_t Writes{0};

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler) -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler) -> void override
        {
            ++Writes;
            PostResult(Executor(), std::move(Handler),
                {1, {Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)}});
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose() -> ControlResult override { return {}; }
        [[nodiscard]] auto OnCancel() -> ControlResult override { return {}; }
    };

    auto RunPartialWrite() -> Net::awaitable<void>
    {
        using Memory = Prism::Memory::SessionResource<>;
        const auto Executor = co_await Net::this_coro::executor;
        auto Carrier = std::make_shared<FailingWriter>(Executor);
        Vmess::detail::ConnSession<Memory> Session({}, {}, {});
        Session.Reset(Carrier, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<Memory> Io(Session, Executor);
        Vmess::detail::ConnChunk<Memory> Chunk(Session, Io);
        Chunk.Configure({});
        const std::array<std::byte, 4> Plain{};
        for (int Attempt = 0; Attempt != 2; ++Attempt)
        {
            const auto Result = co_await Chunk.WriteSome(Plain);
            EXPECT_EQ(Result.Bytes, 0U);
            EXPECT_EQ(Result.Failure.Code, Fault::Code::ConnectionReset);
            EXPECT_EQ(Result.Failure.Native, std::make_error_code(std::errc::connection_reset));
            EXPECT_EQ(Carrier->Writes, 1U);
        }
        EXPECT_TRUE(Session.Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
    }

    TEST(VmessConnTerminalWrite, PartialCiphertextFailureIsStickyAndPreservesNativeError)
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunPartialWrite(),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        ASSERT_FALSE(Failure);
    }
} // namespace
