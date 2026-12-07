// VMess 数据报同次终态用例，由 EndTest 共享真实 wire fixture。
#include "TermRun.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;

    [[nodiscard]] auto ResetFailure()
        -> Fault::Failure
    {
        return {Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)};
    }

    [[nodiscard]] auto EofFailure()
        -> Fault::Failure
    {
        return {Fault::Code::Eof};
    }

    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& Context, Awaitable Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Context, std::move(Operation),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Context.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }
} // namespace

using namespace Prism::Testing::VmessDatagram;

TEST(VmessDatagramTerminalRead, PublicWireDeliversCompletePacketBeforeReset)
{
    Net::io_context Context;
    RunCoroutine(Context, RunCompleteDatagramPrecedesTerminal(ResetFailure()));
}

TEST(VmessDatagramTerminalRead, PublicWireDeliversCompletePacketBeforeEof)
{
    Net::io_context Context;
    RunCoroutine(Context, RunCompleteDatagramPrecedesTerminal(EofFailure()));
}

TEST(VmessDatagramTerminalRead, PublicWireDeliversCompletePacketBeforeCancellation)
{
    Net::io_context Context;
    RunCoroutine(Context,
        RunCompleteDatagramPrecedesTerminal(
            {Fault::Code::Canceled, std::make_error_code(std::errc::operation_canceled)}));
}

TEST(VmessDatagramTerminalRead, CompleteHeaderResetDoesNotProducePacket)
{
    Net::io_context Context;
    RunCoroutine(Context, RunCompleteHeaderTerminal(ResetFailure()));
}

TEST(VmessDatagramTerminalRead, CompleteHeaderEofDoesNotProducePacket)
{
    Net::io_context Context;
    RunCoroutine(Context, RunCompleteHeaderTerminal(EofFailure()));
}

TEST(VmessDatagramTerminalRead, PartialPayloadNativeResetIsSticky)
{
    Net::io_context Context;
    RunCoroutine(Context, RunPartialPayloadTerminalIsSticky(ResetFailure()));
}

TEST(VmessDatagramTerminalRead, PartialPayloadEofIsSticky)
{
    Net::io_context Context;
    RunCoroutine(Context, RunPartialPayloadTerminalIsSticky(EofFailure()));
}

TEST(VmessDatagramTerminalRead, ZeroByteEofBeforeFirstFrameIsStickyWithoutReread)
{
    Net::io_context Context;
    RunCoroutine(Context, RunZeroByteEofBeforeFirstFrameIsSticky());
}

TEST(VmessDatagramTerminalRead, CompleteZeroLengthEofMarkerIsCleanBoundary)
{
    Net::io_context Context;
    RunCoroutine(Context, RunZeroLengthEofMarker(EofFailure()));
}

TEST(VmessDatagramTerminalRead, AuthenticatedEndMarkerPreservesResetTerminal)
{
    Net::io_context Context;
    RunCoroutine(Context, RunZeroLengthEofMarker(ResetFailure()));
}

TEST(VmessDatagramTerminalRead, EmptyAuthenticatedChunkConsumesTagBeforeBoundaryEof)
{
    Net::io_context Context;
    RunCoroutine(Context, RunAuthenticatedLengthRead(false));
}

TEST(VmessDatagramTerminalRead, AuthenticatedOverlengthHeaderFailureIsSticky)
{
    Net::io_context Context;
    RunCoroutine(Context, RunAuthenticatedLengthRead(true));
}
