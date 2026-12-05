/** @file WriteFail.cpp @brief 输出失败的排队回执和接收信用回归。 */
#include <Prism/Protocols/Trusttunnel/Detail/Http2/H2Carrier.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <exception>
#include <memory>
#include <optional>
#include <vector>

namespace Prism::Trusttunnel::Detail
{
    /** @brief 暴露写入完成交接间隙和队列状态供回归测试。 */
    struct Http2TransportWriterTestAccess final
    {
        static auto EnterCompletionGap(H2Carrier& Value)
            -> void
        {
            Value.WriterRunning_ = true;
        }

        [[nodiscard]] static auto HasQueued(const H2Carrier& Value)
            -> bool
        {
            return !Value.WriteQueue_.empty();
        }

        static auto Complete(H2Carrier& Value)
            -> void
        {
            Value.CompleteWriter({});
        }
    };
}

namespace
{
    namespace Net = boost::asio;
    using Stream = Prism::Trusttunnel::Detail::H2Carrier;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Result = std::expected<void, Prism::Fault::Failure>;
    /** @brief 协调写入失败时的启动、释放、完成与观察结果。 */
    struct Gate final
    {
        explicit Gate(Net::any_io_executor Executor)
            : Started(Executor, 1), Release(Executor, 1), Done(Executor, 3)
        {
        }

        Signal Started;
        Signal Release;
        Signal Done;
        std::size_t Consumed{0};
        std::size_t Discarded{0};
        std::array<std::optional<Prism::IoResult>, 3> Results;
        std::exception_ptr Exception;
    };
    /** @brief 等待释放信号后返回断管错误的写入回调。 */
    struct FailingWrite final
    {
        std::shared_ptr<Gate> Value;

        auto operator()(std::int32_t, std::span<const std::byte>) const
            -> Net::awaitable<Result>
        {
            (void)Value->Started.try_send(boost::system::error_code{});
            co_await Value->Release.async_receive(Net::use_awaitable);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError,
                                                            std::make_error_code(std::errc::broken_pipe)});
        }
    };

    auto Finish(std::int32_t)
        -> Net::awaitable<Result>
    {
        co_return Result{};
    }

    auto ExerciseWriterFailure(const std::shared_ptr<Stream>& Transport, const std::shared_ptr<Gate>& Value)
        -> Net::awaitable<void>
    {
        Transport->BindStream(1);
        const std::array<std::byte, 3> Prefix{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
        Transport->Push(Prefix);
        const std::array<std::byte, 1> Data{std::byte{'x'}};
        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            Net::co_spawn(Transport->Executor(), Transport->WriteSome(Data),
                          [Value, Index](std::exception_ptr Error, Prism::IoResult Written)
                          {
                              if (Error)
                                  Value->Exception = Error;
                              Value->Results[Index] = Written;
                              (void)Value->Done.try_send(boost::system::error_code{});
                          });
        }
        co_await Value->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Transport->Executor(), Net::use_awaitable);
        co_await Net::post(Transport->Executor(), Net::use_awaitable);
        Transport->WriteShutdown(
            [Value](Prism::IoResult Written)
            {
                Value->Results[2] = Written;
                (void)Value->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Transport->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Value->Results[0]);
        EXPECT_FALSE(Value->Results[1]);
        EXPECT_FALSE(Value->Results[2]);
        (void)Value->Release.try_send(boost::system::error_code{});
        for (std::size_t Index = 0; Index < 3U; ++Index)
            co_await Value->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Value->Exception);
        for (const auto& Written : Value->Results)
        {
            EXPECT_TRUE(Written);
            if (Written)
                EXPECT_EQ(Written->Failure.Native, std::make_error_code(std::errc::broken_pipe));
        }
        std::array<std::byte, 3> Received{};
        const auto Read = co_await Transport->ReadSome(Received);
        EXPECT_EQ(Read.Bytes, Prefix.size());
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Received, Prefix);
        const auto End = co_await Transport->ReadSome(Received);
        EXPECT_EQ(End.Failure.Native, std::make_error_code(std::errc::broken_pipe));
        EXPECT_EQ(Value->Consumed, Prefix.size());
        EXPECT_EQ(Value->Discarded, 0U);
        EXPECT_TRUE(Transport->Close());
        EXPECT_TRUE(co_await Transport->Activity()->Drain());
        EXPECT_TRUE(Transport->Activity()->IsRetired());
    }

    TEST(TrusttunnelWriter, FailureCompletesQueuedWritesAndPreservesCreditForPrefix)
    {
        Net::io_context Io;
        auto Value = std::make_shared<Gate>(Io.get_executor());
        auto Transport = std::make_shared<Stream>(
            Stream::Options{.Executor = Io.get_executor(),
                            .Write = FailingWrite{Value},
                            .Finish = Finish,
                            .Consume = [Value](std::int32_t, std::size_t Count) -> Net::awaitable<Result>
                            {
                                Value->Consumed += Count;
                                co_return Result{};
                            },
                            .Discard = [Value](std::int32_t, std::size_t Count) -> Result
                            {
                                Value->Discarded += Count;
                                return {};
                            }});
        std::exception_ptr Exception;
        Net::co_spawn(Io, ExerciseWriterFailure(Transport, Value),
                      [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto ConsumeThenDiscard(const std::shared_ptr<Stream>& Transport, const std::shared_ptr<Gate>& Value)
        -> Net::awaitable<void>
    {
        Transport->BindStream(1);
        const std::array<std::byte, 5> Data{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4},
                                            std::byte{5}};
        Transport->Push(Data);
        std::array<std::byte, 2> Received{};
        const auto Read = co_await Transport->ReadSome(Received);
        EXPECT_EQ(Read.Bytes, 2U);
        EXPECT_TRUE(Transport->Close());
        EXPECT_TRUE(co_await Transport->Activity()->Drain());
        EXPECT_EQ(Value->Consumed, 2U);
        EXPECT_EQ(Value->Discarded, 3U);
    }

    TEST(TrusttunnelWriter, CloseReturnsOnlyTheUnconsumedReceiveCredit)
    {
        Net::io_context Io;
        auto Value = std::make_shared<Gate>(Io.get_executor());
        auto Transport = std::make_shared<Stream>(
            Stream::Options{.Executor = Io.get_executor(),
                            .Consume = [Value](std::int32_t, std::size_t Count) -> Net::awaitable<Result>
                            {
                                Value->Consumed += Count;
                                co_return Result{};
                            },
                            .Discard = [Value](std::int32_t, std::size_t Count) -> Result
                            {
                                Value->Discarded += Count;
                                return {};
                            }});
        std::exception_ptr Exception;
        Net::co_spawn(Io, ConsumeThenDiscard(Transport, Value),
                      [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto DiscardAfterOutputFailure(const std::shared_ptr<Stream>& Transport,
                                   const std::shared_ptr<Gate>& Value)
        -> Net::awaitable<void>
    {
        Transport->BindStream(1);
        const std::array<std::byte, 5> Data{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4},
                                            std::byte{5}};
        Transport->Push(Data);
        Transport->NotifyOutputFailure({Prism::Fault::Code::IoError});
        EXPECT_TRUE(Transport->Close());
        EXPECT_TRUE(co_await Transport->Activity()->Drain());
        EXPECT_EQ(Value->Consumed, 0U);
        EXPECT_EQ(Value->Discarded, Data.size());
    }

    TEST(TrusttunnelWriter, ClosingAfterOutputFailureReturnsUnconsumedCredit)
    {
        Net::io_context Io;
        auto Value = std::make_shared<Gate>(Io.get_executor());
        auto Transport = std::make_shared<Stream>(
            Stream::Options{.Executor = Io.get_executor(),
                            .Consume = [Value](std::int32_t, std::size_t Count) -> Net::awaitable<Result>
                            {
                                Value->Consumed += Count;
                                co_return Result{};
                            },
                            .Discard = [Value](std::int32_t, std::size_t Count) -> Result
                            {
                                Value->Discarded += Count;
                                return {};
                            }});
        std::exception_ptr Exception;
        Net::co_spawn(Io, DiscardAfterOutputFailure(Transport, Value),
                      [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    auto CancelDuringCredit(const std::shared_ptr<Stream>& Transport, const std::shared_ptr<Gate>& Value)
        -> Net::awaitable<void>
    {
        Transport->BindStream(1);
        const std::array<std::byte, 3> Data{std::byte{1}, std::byte{2}, std::byte{3}};
        Transport->Push(Data);
        std::array<std::byte, 3> Received{};
        Net::cancellation_signal Cancel;
        Net::co_spawn(Transport->Executor(), Transport->ReadSome(Received),
                      Net::bind_cancellation_slot(Cancel.slot(),
                                                  [Value](std::exception_ptr Error, Prism::IoResult Read)
                                                  {
                                                      Value->Exception = std::move(Error);
                                                      Value->Results[0] = Read;
                                                      (void)Value->Done.try_send(boost::system::error_code{});
                                                  }));
        co_await Value->Started.async_receive(Net::use_awaitable);
        Cancel.emit(Net::cancellation_type::all);
        co_await Net::post(Transport->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Value->Results[0]);
        (void)Value->Release.try_send(boost::system::error_code{});
        co_await Value->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Value->Exception);
        EXPECT_TRUE(Value->Results[0]);
        if (Value->Results[0])
        {
            EXPECT_EQ(Value->Results[0]->Bytes, Data.size());
            EXPECT_FALSE(Value->Results[0]->Failure.Failed());
        }
        EXPECT_EQ(Received, Data);
        EXPECT_EQ(Value->Consumed, Data.size());
        EXPECT_TRUE(Transport->Close());
        EXPECT_TRUE(co_await Transport->Activity()->Drain());
        EXPECT_EQ(Value->Discarded, 0U);
    }

    TEST(TrusttunnelWriter, CancellationCannotSplitDeliveredPrefixAndCreditReturn)
    {
        Net::io_context Io;
        auto Value = std::make_shared<Gate>(Io.get_executor());
        auto Transport = std::make_shared<Stream>(
            Stream::Options{.Executor = Io.get_executor(),
                            .Consume = [Value](std::int32_t, std::size_t Count) -> Net::awaitable<Result>
                            {
                                Value->Consumed += Count;
                                (void)Value->Started.try_send(boost::system::error_code{});
                                co_await Value->Release.async_receive(Net::use_awaitable);
                                co_return Result{};
                            },
                            .Discard = [Value](std::int32_t, std::size_t Count) -> Result
                            {
                                Value->Discarded += Count;
                                return {};
                            }});
        std::exception_ptr Exception;
        Net::co_spawn(Io, CancelDuringCredit(Transport, Value),
                      [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }
    /** @brief 保存写入交接场景的完成信号、字节和异常。 */
    struct HandoffState final
    {
        explicit HandoffState(Net::any_io_executor Executor) : Done(Executor, 1)
        {
        }

        Signal Done;
        std::optional<Prism::IoResult> Written;
        std::vector<std::byte> Bytes;
        std::exception_ptr Exception;
    };

    auto CheckWriterHandoff(const std::shared_ptr<Stream>& Transport,
                            const std::shared_ptr<HandoffState>& Value)
        -> Net::awaitable<void>
    {
        using Access = Prism::Trusttunnel::Detail::Http2TransportWriterTestAccess;
        Transport->BindStream(1);
        Access::EnterCompletionGap(*Transport);
        const std::array<std::byte, 2> Data{std::byte{'o'}, std::byte{'k'}};
        Net::co_spawn(Transport->Executor(), Transport->WriteSome(Data),
                      [Value](std::exception_ptr Error, Prism::IoResult Written)
                      {
                          Value->Exception = Error;
                          Value->Written = Written;
                          (void)Value->Done.try_send(boost::system::error_code{});
                      });
        co_await Net::post(Transport->Executor(), Net::use_awaitable);
        co_await Net::post(Transport->Executor(), Net::use_awaitable);
        co_await Net::post(Transport->Executor(), Net::use_awaitable);
        EXPECT_TRUE(Access::HasQueued(*Transport));
        EXPECT_FALSE(Value->Written);
        Access::Complete(*Transport);
        co_await Value->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Value->Exception);
        EXPECT_TRUE(Value->Written);
        if (Value->Written)
        {
            EXPECT_EQ(Value->Written->Bytes, Data.size());
            EXPECT_FALSE(Value->Written->Failure.Failed());
        }
        EXPECT_EQ(Value->Bytes, std::vector<std::byte>(Data.begin(), Data.end()));
        EXPECT_TRUE(Transport->Close());
        EXPECT_TRUE(co_await Transport->Activity()->Drain());
        EXPECT_TRUE(Transport->Activity()->IsRetired());
    }

    TEST(TrusttunnelWriter, CompletionHandoffStartsRequestQueuedDuringGap)
    {
        Net::io_context Io;
        auto Value = std::make_shared<HandoffState>(Io.get_executor());
        auto Transport = std::make_shared<Stream>(Stream::Options{
            .Executor = Io.get_executor(),
            .Write = [Value](std::int32_t, std::span<const std::byte> Data) -> Net::awaitable<Result>
            {
                Value->Bytes.insert(Value->Bytes.end(), Data.begin(), Data.end());
                co_return Result{};
            }});
        std::exception_ptr Exception;
        Net::co_spawn(Io, CheckWriterHandoff(Transport, Value),
                      [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }
} // namespace
