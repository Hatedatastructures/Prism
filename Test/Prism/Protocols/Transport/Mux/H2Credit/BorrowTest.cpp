/** @file BorrowTest.cpp @brief H2Mux 虚拟流独占 relay 借用契约。 */

#include <Prism/Protocols/Transport/Mux/H2Mux/State.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /** @brief 记录中继流借用、拒绝和重新取得的结果。 */
    struct BorrowObservation final
    {
        bool FirstBorrowed{false};
        bool DuplicateRejected{false};
        bool FrontDoorBlocked{false};
        bool Reacquired{false};
    };

    [[nodiscard]] auto ObserveBorrow(std::shared_ptr<Prism::Mux::H2Mux::H2State> State,
        std::shared_ptr<Prism::Mux::H2Mux::Http2Stream> Stream)
        -> Net::awaitable<BorrowObservation>
    {
        BorrowObservation Result;
        auto First = Stream->AcquireRelayStream();
        Result.FirstBorrowed = static_cast<bool>(First);
        Result.DuplicateRejected = !Stream->AcquireRelayStream();
        First.reset();
        co_await Net::dispatch(State->Strand, Net::use_awaitable);
        auto Again = Stream->AcquireRelayStream();
        Result.Reacquired = static_cast<bool>(Again);
        std::array<std::byte, 1> Buffer{};
        const auto Read = co_await Stream->ReadSome(Buffer);
        Result.FrontDoorBlocked = Read.Bytes == 0U && Read.Failure.Code == Prism::Fault::Code::WouldBlock;
        Again.reset();
        co_return Result;
    }

    TEST(H2MuxRelayBorrow, IsExclusiveAndRejectsFrontDoorIo)
    {
        Net::io_context Io;
        auto Pair = Prism::MakeMemoryPair(Io.get_executor());
        auto Raw = std::make_shared<Prism::MemStream>(std::move(Pair.first));
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 1U);
        auto Stream = std::make_shared<Prism::Mux::H2Mux::Http2Stream>(State, 1);
        auto Failure = std::make_shared<std::exception_ptr>();
        auto Observed = std::make_shared<std::optional<BorrowObservation>>();

        Net::co_spawn(
            State->Strand,
            [State, Stream, Observed]() -> Net::awaitable<void>
            {
                *Observed = co_await ObserveBorrow(State, Stream);
                co_return;
            },
            [Failure](std::exception_ptr Error) { *Failure = Error; });
        Io.run();

        ASSERT_FALSE(*Failure);
        ASSERT_TRUE(*Observed);
        EXPECT_TRUE(Observed->value().FirstBorrowed);
        EXPECT_TRUE(Observed->value().DuplicateRejected);
        EXPECT_TRUE(Observed->value().FrontDoorBlocked);
        EXPECT_TRUE(Observed->value().Reacquired);
    }
} // namespace
