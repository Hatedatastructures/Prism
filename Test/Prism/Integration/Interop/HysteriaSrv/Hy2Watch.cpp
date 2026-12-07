#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <memory>
#include <utility>

#include "../HysteriaCli/Hy2Diag.hpp"

TEST(Hy2Watchdog, HoldsTimerUntilCanceledWaitCompletes)
{
    namespace Net = boost::asio;
    namespace Diagnostics = Prism::Testing::Integration::Hysteria2::Interop::ClientDiagnostics;

    Net::io_context Io;
    auto Timer = std::make_shared<Net::steady_timer>(Io);
    Timer->expires_after(std::chrono::hours(1));
    std::weak_ptr<Net::steady_timer> TimerRef = Timer;
    bool Completed = false;
    std::exception_ptr Failure;
    Net::co_spawn(Io, Diagnostics::WaitForDeadline(Timer, {}),
        [&](std::exception_ptr Error)
        {
            Failure = std::move(Error);
            Completed = true;
        });

    Timer.reset();
    auto PendingTimer = TimerRef.lock();
    ASSERT_NE(PendingTimer, nullptr);
    Io.poll();
    ASSERT_EQ(PendingTimer->cancel(), 1U);
    PendingTimer.reset();
    Io.restart();
    Io.run();

    EXPECT_TRUE(Completed);
    EXPECT_FALSE(Failure);
    EXPECT_TRUE(TimerRef.expired());
}
