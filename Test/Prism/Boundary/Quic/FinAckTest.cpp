/**
 * @file FinAckTest.cpp
 * @brief 验证 native terminal 后 FIN 确认与 stream 排空的边界。
 */
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Quic = Prism::Quic;

    /** @brief 保存等待 FIN 确认的结果和协程异常。 */
    struct AcknowledgementResult final
    {
        /** @brief 等待确认的完成回调收到的异常。 */
        std::exception_ptr Exception;
        /** @brief 完成回调收到的确认结果；回调未执行时为空。 */
        std::optional<Quic::StreamProvider::ShutdownResult> Value;
    };

    /** @brief 构造原生终态的 QUIC 流以检查 FIN 确认。 */
    class FinFixture final
    {
    public:
        /** @brief 构造处于原生终态且 FIN 已确认的测试流。 */
        FinFixture()
        {
            Quic::ClientOptions Options;
            Options.Executor = Io.get_executor();
            Connection = std::make_shared<Quic::Detail::NativeConn>(Options);
            State = std::make_shared<Quic::Detail::StreamState>(Options.Executor, 2);
            State->FinSubmitted = true;
            State->FinOffsetKnown = true;
            State->FinSenderDrained = true;
            State->FinAcknowledged = true;
            State->Closed = true;
            State->NativeTerminal.store(true, std::memory_order_release);
            Stream = std::make_shared<Quic::Detail::NativeStream>(Connection, State);
        }

        /**
         * @brief 驱动等待写入确认的协程。
         * @return 完成回调记录的结果和异常；回调未执行时结果为空。
         */
        [[nodiscard]] auto ReadAcknowledgement()
            -> AcknowledgementResult
        {
            AcknowledgementResult Result;
            Io.restart();
            Net::co_spawn(Io, Stream->WaitForWriteAcknowledgement(),
                          [&Result](std::exception_ptr Error, Quic::StreamProvider::ShutdownResult Value)
                          {
                              Result.Exception = std::move(Error);
                              Result.Value = std::move(Value);
                          });
            Io.run();
            return Result;
        }

        /** @brief 驱动测试协程的事件循环。 */
        Net::io_context Io;
        /** @brief 测试流所属的原生连接。 */
        std::shared_ptr<Quic::Detail::NativeConn> Connection;
        /** @brief 测试流共享的原生状态。 */
        std::shared_ptr<Quic::Detail::StreamState> State;
        /** @brief 等待确认和排空的测试流。 */
        std::shared_ptr<Quic::Detail::NativeStream> Stream;
    };

    /**
     * @brief 关闭测试流，等待活动排空并断言退休状态。
     * @param Fixture 同步借用的测试流夹具。
     */
    auto ExpectRetired(FinFixture& Fixture)
        -> void
    {
        ASSERT_TRUE(Fixture.Stream->Close());
        std::exception_ptr Exception;
        std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
        Fixture.Io.restart();
        Net::co_spawn(
            Fixture.Io, Fixture.Stream->Activity()->Drain(),
            [&Exception, &Drained](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Value)
            {
                Exception = std::move(Error);
                Drained = std::move(Value);
            });
        Fixture.Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Drained.has_value());
        EXPECT_TRUE(*Drained);
        EXPECT_TRUE(Fixture.Stream->Activity()->IsRetired());
    }
} // namespace

TEST(QuicReceiveHolTest, ConfirmedFinRemainsObservableAfterNativeTerminal)
{
    FinFixture Fixture;
    const auto Result = Fixture.ReadAcknowledgement();
    ASSERT_FALSE(Result.Exception);
    ASSERT_TRUE(Result.Value.has_value());
    EXPECT_TRUE(*Result.Value);
    ExpectRetired(Fixture);
}

TEST(QuicReceiveHolTest, UnconfirmedFinAfterNativeTerminalReportsBrokenPipe)
{
    FinFixture Fixture;
    Fixture.State->FinAcknowledged = false;
    const auto Result = Fixture.ReadAcknowledgement();
    ASSERT_FALSE(Result.Exception);
    ASSERT_TRUE(Result.Value.has_value());
    ASSERT_FALSE(*Result.Value);
    EXPECT_EQ(Result.Value->error().Native, Quic::Detail::ToStdError(Prism::Error::BrokenPipe));
    ExpectRetired(Fixture);
}

TEST(QuicReceiveHolTest, UndrainedFinAfterNativeTerminalIsNotAcknowledged)
{
    FinFixture Fixture;
    Fixture.State->FinSenderDrained = false;
    const auto Result = Fixture.ReadAcknowledgement();
    ASSERT_FALSE(Result.Exception);
    ASSERT_TRUE(Result.Value.has_value());
    ASSERT_FALSE(*Result.Value);
    EXPECT_EQ(Result.Value->error().Code, Prism::Fault::Code::InvalidArgument);
    ExpectRetired(Fixture);
}

TEST(QuicReceiveHolTest, CloseAfterTerminalRejectsLaterAcknowledgement)
{
    FinFixture Fixture;
    ASSERT_TRUE(Fixture.Stream->Close());
    const auto Result = Fixture.ReadAcknowledgement();
    ASSERT_FALSE(Result.Exception);
    ASSERT_TRUE(Result.Value.has_value());
    ASSERT_FALSE(*Result.Value);
    EXPECT_EQ(Result.Value->error().Code, Prism::Fault::Code::Canceled);
    ExpectRetired(Fixture);
}

TEST(QuicReceiveHolTest, DrainAfterTerminalRejectsLaterAcknowledgement)
{
    FinFixture Fixture;
    std::exception_ptr Exception;
    std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
    Net::co_spawn(
        Fixture.Io, Fixture.Stream->Activity()->Drain(),
        [&Exception, &Drained](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Value)
        {
            Exception = std::move(Error);
            Drained = std::move(Value);
        });
    Fixture.Io.run();
    ASSERT_FALSE(Exception);
    ASSERT_TRUE(Drained.has_value());
    ASSERT_TRUE(*Drained);
    ASSERT_TRUE(Fixture.Stream->Activity()->IsRetired());
    const auto Result = Fixture.ReadAcknowledgement();
    ASSERT_FALSE(Result.Exception);
    ASSERT_TRUE(Result.Value.has_value());
    ASSERT_FALSE(*Result.Value);
    EXPECT_EQ(Result.Value->error().Code, Prism::Fault::Code::Canceled);
}

TEST(QuicReceiveHolTest, PendingTerminalAcknowledgementParticipatesInDrain)
{
    FinFixture Fixture;
    auto Acknowledgement = Fixture.Stream->WaitForWriteAcknowledgement();
    ASSERT_TRUE(Fixture.Stream->Close());
    ASSERT_FALSE(Fixture.Stream->Activity()->IsRetired());
    std::exception_ptr DrainException;
    std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
    AcknowledgementResult Acknowledged;
    Net::co_spawn(Fixture.Io, Fixture.Stream->Activity()->Drain(),
                  [&DrainException, &Drained](std::exception_ptr Error,
                                              std::expected<void, Prism::Fault::Failure> Value)
                  {
                      DrainException = std::move(Error);
                      Drained = std::move(Value);
                  });
    Net::co_spawn(Fixture.Io, std::move(Acknowledgement),
                  [&Acknowledged](std::exception_ptr Error, Quic::StreamProvider::ShutdownResult Value)
                  {
                      Acknowledged.Exception = std::move(Error);
                      Acknowledged.Value = std::move(Value);
                  });
    Fixture.Io.run();
    ASSERT_FALSE(DrainException);
    ASSERT_TRUE(Drained.has_value());
    EXPECT_TRUE(*Drained);
    ASSERT_FALSE(Acknowledged.Exception);
    ASSERT_TRUE(Acknowledged.Value.has_value());
    EXPECT_TRUE(*Acknowledged.Value);
    EXPECT_TRUE(Fixture.Stream->Activity()->IsRetired());
}
