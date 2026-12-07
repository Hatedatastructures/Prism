/** @file FaultTest.cpp @brief XUDP 失败首因保留。 */
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Writer.hpp>

#include <gtest/gtest.h>

#include <system_error>

namespace
{
    TEST(VlessXudp, RetryableFailureDoesNotHideLaterDurableCause)
    {
        Prism::Vless::Xudp::RunFailureState Failure;
        Failure.Record({Prism::Fault::Code::WouldBlock});
        Failure.Record({Prism::Fault::Code::IoError, std::make_error_code(std::errc::io_error)});
        Failure.Record(
            {Prism::Fault::Code::ConnectionReset, std::make_error_code(std::errc::connection_reset)});

        ASSERT_TRUE(Failure.First.Failed());
        EXPECT_EQ(Failure.First.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(Failure.First.Native, std::make_error_code(std::errc::io_error));
    }
} // namespace
