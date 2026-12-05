/** @file DrainTest.cpp @brief 并发排空、阻断与取消的生命周期测试。 */
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Lifecycle/DrainFence.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <latch>
#include <memory>
#include <thread>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Result = std::expected<void, Prism::Fault::Failure>;

    auto WaitForBarrier(std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier, std::latch& Ready)
        -> Net::awaitable<Result>
    {
        Ready.count_down();
        co_return co_await Barrier->Drain();
    }

    auto RunConcurrentWaiters(const bool Blocked)
        -> void
    {
        constexpr std::size_t Waiters{8U};
        for (std::size_t Round = 0; Round < 100U; ++Round)
        {
            Net::io_context Io;
            auto Work = Net::make_work_guard(Io);
            auto Reclaimer = Prism::Executor::ExecReaper::Create(Io.get_executor());
            auto Barrier = std::make_shared<Prism::Lifecycle::DrainFence>(Reclaimer);
            ASSERT_TRUE(Barrier->Enter());
            std::array<Result, Waiters> Results{};
            std::array<std::exception_ptr, Waiters> Errors{};
            std::atomic<std::size_t> Completed{0};
            std::latch Ready(Waiters);
            for (std::size_t Index = 0; Index < Waiters; ++Index)
            {
                Net::co_spawn(Io, WaitForBarrier(Barrier, Ready),
                              [&, Index](std::exception_ptr Error, Result Value)
                              {
                                  Errors[Index] = std::move(Error);
                                  Results[Index] = std::move(Value);
                                  if (Completed.fetch_add(1U) + 1U == Waiters)
                                      Work.reset();
                              });
            }
            std::thread First([&Io] { Io.run(); });
            std::thread Second([&Io] { Io.run(); });
            Ready.wait();
            Barrier->Seal();
            if (Blocked)
                Barrier->Block();
            else
                Barrier->Leave();
            First.join();
            Second.join();
            EXPECT_EQ(Completed.load(), Waiters);
            for (std::size_t Index = 0; Index < Waiters; ++Index)
            {
                EXPECT_FALSE(Errors[Index]);
                if (Blocked)
                {
                    ASSERT_FALSE(Results[Index]);
                    EXPECT_EQ(Results[Index].error().Code, Prism::Fault::Code::Blocked);
                }
                else
                    EXPECT_TRUE(Results[Index]);
            }
            if (Blocked)
                Barrier->Leave();
            EXPECT_EQ(Barrier->Active(), 0U);
        }
    }

    TEST(LifecycleDrainBarrier, LastLeaveWakesConcurrentWaiters)
    {
        RunConcurrentWaiters(false);
    }

    TEST(LifecycleDrainBarrier, BlockWakesConcurrentWaitersWithoutReleasingReservations)
    {
        RunConcurrentWaiters(true);
    }

    TEST(LifecycleDrainBarrier, CancelingOneWaiterDoesNotCancelAnother)
    {
        Net::io_context Io;
        auto Reclaimer = Prism::Executor::ExecReaper::Create(Io.get_executor());
        auto Barrier = std::make_shared<Prism::Lifecycle::DrainFence>(Reclaimer);
        ASSERT_TRUE(Barrier->Enter());
        Net::cancellation_signal Cancellation;
        std::array<Result, 2U> Results{};
        std::array<std::exception_ptr, 2U> Errors{};
        Net::co_spawn(Io, Barrier->Drain(),
                      Net::bind_cancellation_slot(Cancellation.slot(),
                                                  [&](std::exception_ptr Error, Result Value)
                                                  {
                                                      Errors[0] = std::move(Error);
                                                      Results[0] = std::move(Value);
                                                  }));
        Net::co_spawn(Io, Barrier->Drain(),
                      [&](std::exception_ptr Error, Result Value)
                      {
                          Errors[1] = std::move(Error);
                          Results[1] = std::move(Value);
                      });
        Net::post(Io,
                  [&]
                  {
                      Cancellation.emit(Net::cancellation_type::terminal);
                      Barrier->Seal();
                      Barrier->Leave();
                  });
        Io.run();
        EXPECT_FALSE(Errors[0]);
        EXPECT_FALSE(Errors[1]);
        ASSERT_FALSE(Results[0]);
        EXPECT_EQ(Results[0].error().Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Results[1]);
        EXPECT_EQ(Barrier->Active(), 0U);
    }
} // namespace
