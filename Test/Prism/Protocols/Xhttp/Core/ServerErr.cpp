/**
 * @file ServerErr.cpp
 * @brief XHTTP Stream-one server read-terminal 映射回归测试。
 */

#include <Prism/Protocols/Xhttp/Detail/Stream/Server.hpp>

#include <memory>
#include <system_error>

#include "MatrixHelp.hpp"

namespace
{
    TEST(XhttpErrorMatrix, ServerCancelResetAndProtocolResetRemainDistinct)
    {
        Net::io_context IoContext;

        const auto Cancel = std::make_shared<Xhttp::Detail::ServerState>();
        Cancel->Transport = MakeTransport(IoContext.get_executor());
        Cancel->Transport->BindStream(7);
        Xhttp::Detail::HandleServerClose(
            std::weak_ptr<Xhttp::Detail::ServerState>(Cancel),
            Prism::Http2::StreamReceiveClosure{7, Prism::Http2::StreamReceiveClosureKind::Reset,
                                               Prism::Http2::ErrorCancel});
        const auto CancelResult = std::make_shared<ReadResult>(1);
        RunCoroutine(IoContext, ReadOnce(Cancel->Transport, CancelResult, 1));
        EXPECT_EQ(CancelResult->Count, 0U);
        EXPECT_EQ(CancelResult->ErrorCode,
                  Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::ConnectionReset}));
        const auto CancelRetirement = DrainTransport(IoContext, Cancel->Transport);
        EXPECT_TRUE(CancelRetirement.Failure.Succeeded());
        EXPECT_TRUE(CancelRetirement.Retired);

        const auto Protocol = std::make_shared<Xhttp::Detail::ServerState>();
        Protocol->Transport = MakeTransport(IoContext.get_executor());
        Protocol->Transport->BindStream(9);
        Xhttp::Detail::HandleServerClose(
            std::weak_ptr<Xhttp::Detail::ServerState>(Protocol),
            Prism::Http2::StreamReceiveClosure{9, Prism::Http2::StreamReceiveClosureKind::Reset,
                                               Prism::Http2::ErrorProtocol});
        const auto ProtocolResult = std::make_shared<ReadResult>(1);
        RunCoroutine(IoContext, ReadOnce(Protocol->Transport, ProtocolResult, 1));
        EXPECT_EQ(ProtocolResult->Count, 0U);
        EXPECT_EQ(ProtocolResult->ErrorCode, std::make_error_code(std::errc::protocol_error));
        const auto ProtocolRetirement = DrainTransport(IoContext, Protocol->Transport);
        EXPECT_TRUE(ProtocolRetirement.Failure.Succeeded());
        EXPECT_TRUE(ProtocolRetirement.Retired);
    }
} // namespace
