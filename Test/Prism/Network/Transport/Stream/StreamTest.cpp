/** @file StreamTest.cpp @brief 真实 socket 半关闭、取消和缓冲池耗尽边界。 */
#include "StreamMore.hpp"

namespace
{
    TEST(ByteStreamResource, ImmediateSocketIoYieldsEachDirection)
    {
        Net::io_context Io;
        RunScenario(Io, ImmediateIoFairnessScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, HalfClosePreservesReverseDirectionAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, HalfCloseScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, ScatterHalfClosePreservesReverseDirectionAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, HalfCloseScenario(Io.get_executor(), 4));
    }

    TEST(ByteStreamResource, BufferSizeAndSocketDestructionReceipt)
    {
        Net::io_context Io;
        RunScenario(Io, SizedRelayScenario(Io.get_executor(), false));
        Io.restart();
        RunScenario(Io, RejectedSizeScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, SharedPoolPressureFallsBackToSmallBuffers)
    {
        Net::io_context Io;
        RunScenario(Io, SizedRelayScenario(Io.get_executor(), true));
    }

    TEST(ByteStreamResource, SecondPumpLaunchFailureCancelsAndDrainsRealRead)
    {
        Net::io_context Io;
        RunScenario(Io, PartialLaunchFailureScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, RejectsLifetimeOnAnotherExecutorBeforeStartingIo)
    {
        Net::io_context Io;
        Net::io_context Other;
        RunScenario(Io, LifetimeExecutorMismatchScenario(Io.get_executor(), Other.get_executor()));
    }

    TEST(ByteStreamResource, CancelPendingReadWaitsForPumpsAndReleasesBuffers)
    {
        Net::io_context Io;
        RunScenario(Io, CancelScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, IdleTimeoutCancelsPendingIoAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, IdleScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, PrefixRetainsTerminalAndReverseWrites)
    {
        Net::io_context Io;
        RunScenario(Io, PrefixScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, EarlyFailureCancelsOtherDirectionAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, EarlyFailureScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, ScatterZeroByteFailureCancelsOtherDirectionAndDrains)
    {
        Net::io_context Io;
        RunScenario(Io, EarlyFailureScenario(Io.get_executor(), 4));
    }

    TEST(ByteStreamResource, AlreadyCanceledIoDoesNotStartSocketOperations)
    {
        Net::io_context Io;
        RunScenario(Io, AlreadyCanceledScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, AlreadyCanceledLaneDoesNotStartPumps)
    {
        Net::io_context Io;
        RunScenario(Io, AlreadyCanceledLaneScenario(Io.get_executor()));
    }

    TEST(ByteStreamResource, DrainWaitsForCanceledSocketRead)
    {
        Net::io_context Io;
        RunScenario(Io, DrainScenario(Io.get_executor(), false));
    }

    TEST(ByteStreamResource, DrainRegistrationAfterCompletionDoesNotLoseWake)
    {
        Net::io_context Io;
        RunScenario(Io, DrainScenario(Io.get_executor(), true));
    }

    TEST(ByteStreamResource, CancellationFailureStillWaitsForSocketRead)
    {
        Net::io_context Io;
        RunScenario(Io, DrainScenario(Io.get_executor(), false, true));
    }

    TEST(ByteStreamResource, SlowClientCancellationKeepsBuffersBounded)
    {
        Net::io_context Io;
        RunScenario(Io, SlowClientScenario(Io.get_executor()));
    }
} // namespace
