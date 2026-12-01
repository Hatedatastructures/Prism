/**
 * @file NativeFinAcknowledgementTest.cpp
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

    struct AcknowledgementResult final
    {
        std::exception_ptr Exception;
        std::optional<Quic::StreamProvider::ShutdownResult> Value;
    };

    class TerminalFinFixture final
    {
    public:
        TerminalFinFixture()
        {
            Quic::ClientOptions Options;
            Options.Executor = Io.get_executor();
            Connection = std::make_shared<Quic::Detail::NativeConnection>(Options);
            State = std::make_shared<Quic::Detail::StreamState>(Options.Executor, 2);
            State->FinSubmitted = true;
            State->FinOffsetKnown = true;
            State->FinSenderDrained = true;
            State->FinAcknowledged = true;
            State->Closed = true;
            State->NativeTerminal.store(true, std::memory_order_release);
            Stream = std::make_shared<Quic::Detail::NativeStream>(Connection, State);
        }

        [[nodiscard]] auto ReadAcknowledgement() -> AcknowledgementResult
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

        Net::io_context Io;
        std::shared_ptr<Quic::Detail::NativeConnection> Connection;
        std::shared_ptr<Quic::Detail::StreamState> State;
        std::shared_ptr<Quic::Detail::NativeStream> Stream;
    };

    auto ExpectRetired(TerminalFinFixture& Fixture) -> void
    {
        ASSERT_TRUE(Fixture.Stream->Close());
        std::exception_ptr Exception;
        std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
        Fixture.Io.restart();
        Net::co_spawn(Fixture.Io, Fixture.Stream->Activity()->Drain(),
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
    TerminalFinFixture Fixture;
    const auto Result = Fixture.ReadAcknowledgement();
    ASSERT_FALSE(Result.Exception);
    ASSERT_TRUE(Result.Value.has_value());
    EXPECT_TRUE(*Result.Value);
    ExpectRetired(Fixture);
}

TEST(QuicReceiveHolTest, UnconfirmedFinAfterNativeTerminalReportsBrokenPipe)
{
    TerminalFinFixture Fixture;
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
    TerminalFinFixture Fixture;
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
    TerminalFinFixture Fixture;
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
    TerminalFinFixture Fixture;
    std::exception_ptr Exception;
    std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
    Net::co_spawn(Fixture.Io, Fixture.Stream->Activity()->Drain(),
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
    TerminalFinFixture Fixture;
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
