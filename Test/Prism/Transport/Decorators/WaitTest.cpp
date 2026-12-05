/** @file WaitTest.cpp @brief 验证操作完成回执与真实退休的移交边界。 */
#include <Prism/Transport/Activity/IoActivity.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <memory>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    [[nodiscard]] auto VerifyWaitReturned(std::shared_ptr<Prism::Transport::Detail::IoActivity> Activity)
        -> Net::awaitable<void>
    {
        auto Active = Activity->TryAcquire(std::make_shared<int>(1));
        auto Returned = Activity->TryAcquire(std::make_shared<int>(2));
        EXPECT_TRUE(Active);
        EXPECT_TRUE(Returned);
        if (!Active || !Returned)
            co_return;
        EXPECT_FALSE(co_await Activity->WaitReturned());
        Returned->Returned();
        Returned = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        EXPECT_FALSE(co_await Activity->WaitReturned());
        Active->Returned();
        EXPECT_FALSE(Activity->IsIdle());
        Active = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        EXPECT_TRUE(co_await Activity->WaitReturned());
        EXPECT_TRUE(Activity->IsIdle());
    }

    [[nodiscard]] auto VerifyCanceledWait(std::shared_ptr<Prism::Transport::Detail::IoActivity> Activity,
                                          std::shared_ptr<Net::cancellation_signal> Signal)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        Signal->emit(Net::cancellation_type::terminal);
        EXPECT_FALSE(co_await Activity->WaitReturned());
    }
} // namespace

TEST(CarrierActivityReceipt, WaitReturnedOnlyWaitsForCompletedOperationsToRetire)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    std::exception_ptr Failure;
    bool Completed = false;
    Net::co_spawn(Io, VerifyWaitReturned(Activity),
                  [&](std::exception_ptr Error)
                  {
                      Failure = std::move(Error);
                      Completed = true;
                  });
    Io.run();
    EXPECT_TRUE(Completed);
    EXPECT_EQ(Failure, nullptr);
}

TEST(CarrierActivityReceipt, WaitReturnedHonorsPriorCancellation)
{
    Net::io_context Io;
    auto Activity = std::make_shared<Prism::Transport::Detail::IoActivity>(Io.get_executor());
    auto Signal = std::make_shared<Net::cancellation_signal>();
    std::exception_ptr Failure;
    bool Completed = false;
    Net::co_spawn(Io, VerifyCanceledWait(Activity, Signal),
                  Net::bind_cancellation_slot(Signal->slot(),
                                              [&](std::exception_ptr Error)
                                              {
                                                  Failure = std::move(Error);
                                                  Completed = true;
                                              }));
    Io.run();
    EXPECT_TRUE(Completed);
    EXPECT_EQ(Failure, nullptr);
}
