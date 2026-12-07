/** @file CancelProp.cpp @brief 检查识别控制对调用方取消的不同错误表示。 */
#include <Prism/Runtime/Recognition/Controller.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <optional>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace rec = Prism::Recognition;

    auto CheckCallerCancellation(const auto Error, const bool HasDeadline)
        -> void
    {
        SCOPED_TRACE(Error.what());
        Net::io_context Io;
        using Clock = rec::RecognitionControl::Clock;
        auto Deadline = Clock::time_point::max();
        if (HasDeadline)
            Deadline = Clock::now() + std::chrono::seconds(2);
        rec::RecognitionControl::WaitFn Wait = [Error]() -> Net::awaitable<rec::RecognitionControlEvent>
        {
            co_await Net::post(Net::use_awaitable);
            throw Error;
        };
        std::optional<rec::RecognitionControlEvent> Result;
        Net::co_spawn(Io, rec::detail::WaitForControlSource(std::move(Wait), Deadline),
            [&](std::exception_ptr Failure, rec::RecognitionControlEvent Event)
            {
                EXPECT_FALSE(Failure);
                Result = Event;
            });
        Io.run();
        EXPECT_EQ(Result, rec::RecognitionControlEvent::Cancelled);
    }
} // namespace

TEST(ConfiguredModeTest, CallerCancellationDoesNotDependOnDeadlineOrErrorRepresentation)
{
    const boost::system::error_code Channel = Net::experimental::error::channel_cancelled;
    const boost::system::error_code Aborted = Net::error::operation_aborted;
    for (const bool HasDeadline : {false, true})
    {
        SCOPED_TRACE(HasDeadline);
        CheckCallerCancellation(boost::system::system_error(Channel), HasDeadline);
        CheckCallerCancellation(boost::system::system_error(Aborted), HasDeadline);
        CheckCallerCancellation(std::system_error(static_cast<std::error_code>(Channel)), HasDeadline);
        CheckCallerCancellation(std::system_error(std::make_error_code(std::errc::operation_canceled)),
            HasDeadline);
    }
}
