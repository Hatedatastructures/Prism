/** @file IdleTest.cpp @brief 真实 TCP 中继的空闲、缓冲竞争、半关闭和取消测试。 */
#include "IdleCase.hpp"

namespace
{
    TEST(ByteStreamResource, IdleTcpRelayDoesNotReservePoolBuffers)
    {
        RunIdleScenario(false);
    }

    TEST(ByteStreamResource, EmptyHandshakeSegmentsDoNotReservePoolBuffers)
    {
        RunIdleScenario(true);
    }

    TEST(ByteStreamResource, EmptyPeerHalfCloseDoesNotReservePoolBuffers)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyEmptyPeerHalfCloseDoesNotReservePool(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, TerminalOnlyPrefixWithExhaustedPoolPreservesReverseHalfClose)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyTerminalOnlyPrefixWithExhaustedPool(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, ReadableTcpRelayReportsExhaustedPoolAndDrains)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyReadableWithExhaustedPool(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, SharedPoolAdmitsAnotherRelayDuringActiveTraffic)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(),
                {3, 2, 2, 2U * Prism::Transport::BufferPool::BlockSize}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, CancelAfterFirstWriteDoesNotStartAnotherRead)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyCancelAfterFirstWrite(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, SpareBuffersLeaveCapacityForAnotherRelay)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(),
                {4, 3, 3, 2U * Prism::Transport::BufferPool::BlockSize}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, ScatterRetainsCapacityForAnotherRelay)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(),
                {5, 3, 4, 2U * Prism::Transport::BufferPool::BlockSize}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, ReusesWarmScatterBlockWithoutSpendingSharedHeadroom)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(),
                {5, 4, 4, 2U * Prism::Transport::BufferPool::BlockSize, 3}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, EightRelaysKeepMandatoryBuffersAvailableUnderPressure)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyEightRelaysUnderPressure(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, TcpRelayPreservesLayeredPrefixBeforeSocketBytes)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyTcpPrefixBeforeSocket(Io.get_executor(), false),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, EmptyHalfCloseReleasesBuffersAndOppositeDirectionContinues)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyEmptyHalfCloseReleasesBuffers(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, TcpRelayStopsAtTerminalAfterPrefix)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyTcpPrefixBeforeSocket(Io.get_executor(), true),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, SingleBlockReadLimitDoesNotReserveScatterBuffers)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io,
            VerifyCompetingRelays(Io.get_executor(), {5, 2, 2, Prism::Transport::BufferPool::BlockSize}),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, PreacquiredDirectionsSpanHandshakeAndRelay)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyHandshakeGuardTransfer(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

    TEST(ByteStreamResource, MismatchedDirectionsAreRejectedAndReleased)
    {
        Net::io_context Io;
        std::exception_ptr Error;
        Net::co_spawn(Io, VerifyMismatchedDirectionOwner(Io.get_executor()),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Error);
    }

} // namespace
