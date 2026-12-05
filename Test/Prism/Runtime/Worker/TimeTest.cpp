/** @file TimeTest.cpp @brief worker 截止时保留已发布的首个失败。 */
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Runtime/Process.hpp>
#include <Prism/Runtime/Worker.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <expected>
#include <future>
#include <optional>
#include <thread>
#include <utility>

TEST(WorkerGroupDeadline, KeepsEarlierStoppedExecutorFailureWhenAnotherWorkerMissesDeadline)
{
    boost::asio::io_context Io;
    Prism::Runtime::Process::Options Options;
    Options.Generation = Prism::GenerationId{3};
    Options.WorkerCount = 2;
    Prism::Runtime::Process Process(Options);
    auto* First = Process.Workers().Find(Prism::WorkerId{1});
    ASSERT_NE(First, nullptr);
    First->Resources().Execution->Io.stop();

    std::optional<std::expected<void, Prism::Fault::Failure>> Outcome;
    std::exception_ptr Exception;
    boost::asio::co_spawn(
        Io, Process.Workers().Shutdown(std::chrono::steady_clock::now() + std::chrono::milliseconds(10)),
        [&Outcome, &Exception](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Value)
        {
            Exception = std::move(Error);
            Outcome.emplace(std::move(Value));
        });
    Io.run();

    EXPECT_FALSE(Exception);
    ASSERT_TRUE(Outcome.has_value());
    ASSERT_FALSE(*Outcome);
    EXPECT_EQ(Outcome->error().Code, Prism::Fault::Code::Blocked);
}

TEST(WorkerGroupDeadline, RetryJoinsOriginalAttemptAfterFirstCallerContextIsDestroyed)
{
    Prism::Runtime::Process::Options Options;
    Options.Generation = Prism::GenerationId{8};
    Options.WorkerCount = 1;
    Prism::Runtime::Process Process(Options);
    auto* Worker = Process.Workers().Find(Prism::WorkerId{1});
    ASSERT_NE(Worker, nullptr);
    auto Receipt = Worker->TryReserveAdmission(Options.Generation);
    ASSERT_TRUE(Receipt);
    std::optional<std::expected<void, Prism::Fault::Failure>> First;
    std::exception_ptr FirstException;
    {
        boost::asio::io_context Caller;
        boost::asio::co_spawn(
            Caller,
            Process.Workers().Shutdown(std::chrono::steady_clock::now() + std::chrono::milliseconds(10)),
            [&First, &FirstException](std::exception_ptr Error,
                                      std::expected<void, Prism::Fault::Failure> Result)
            {
                FirstException = std::move(Error);
                First.emplace(std::move(Result));
            });
        Caller.run();
    }
    ASSERT_FALSE(FirstException);
    ASSERT_TRUE(First);
    ASSERT_FALSE(*First);
    ASSERT_EQ(First->error().Code, Prism::Fault::Code::Timeout);

    boost::asio::io_context RetryCaller;
    std::optional<std::expected<void, Prism::Fault::Failure>> Second;
    std::exception_ptr SecondException;
    boost::asio::co_spawn(
        RetryCaller, Process.Workers().Shutdown(std::chrono::steady_clock::now() + std::chrono::seconds(2)),
        [&Second, &SecondException](std::exception_ptr Error,
                                    std::expected<void, Prism::Fault::Failure> Result)
        {
            SecondException = std::move(Error);
            Second.emplace(std::move(Result));
        });
    std::promise<void> Started;
    auto StartedFuture = Started.get_future();
    boost::asio::post(RetryCaller, [&Started] { Started.set_value(); });
    std::thread CallerThread([&RetryCaller] { RetryCaller.run(); });
    const auto StartedResult = StartedFuture.wait_for(std::chrono::seconds(1));
    std::thread WorkerThread([Worker] { Worker->Run(); });
    Receipt->Release();
    CallerThread.join();
    Worker->Stop();
    WorkerThread.join();

    EXPECT_EQ(StartedResult, std::future_status::ready);
    EXPECT_FALSE(SecondException);
    ASSERT_TRUE(Second);
    EXPECT_TRUE(*Second);
}
