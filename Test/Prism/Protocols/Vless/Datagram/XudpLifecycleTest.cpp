/** @file XudpLifecycleTest.cpp @brief 子任务失败后的真实退休证明。 */
#include <Prism/Protocols/Vless/Xudp/Detail/Association.hpp>
#include <boost/asio.hpp>
#include <gtest/gtest.h>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    struct TaskDrainProbe final
    {
        bool Submitted{false}, DrainSucceeded{false}, PhysicallyRetired{false};
        Prism::Fault::Failure FirstFailure{};
        Prism::Lifecycle::TaskStats Stats{};
    };

    auto FailTrackedTask() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return std::unexpected(Prism::Fault::Failure{
            Prism::Fault::Code::IoError, std::make_error_code(std::errc::io_error)});
    }

    auto ProbeCompletedTaskFailure(Net::any_io_executor Executor) -> Net::awaitable<TaskDrainProbe>
    {
        auto Failure = std::make_shared<Prism::Vless::Xudp::RunFailureState>();
        auto Registry = std::make_shared<Prism::Lifecycle::TaskRegistry>(
            std::move(Executor), Prism::Vless::Xudp::MakeRunFailureHandler(Failure));
        Prism::Lifecycle::TaskRequest Request{.Context = {}, .StartOnSubmit = true};
        const auto Submitted = Registry->SpawnTracked(std::move(Request), FailTrackedTask());
        const auto Drained = co_await Registry->Drain();
        const auto Stats = Registry->Stats();
        co_return TaskDrainProbe{static_cast<bool>(Submitted), static_cast<bool>(Drained),
            Prism::Vless::Xudp::TaskScopePhysicallyRetired(Stats), Failure->First, Stats};
    }
}

TEST(XudpSessionOwner, CompletedTaskFailureDoesNotBlockPhysicalRetirementProof)
{
    Net::io_context Io;
    std::optional<TaskDrainProbe> Actual;
    std::exception_ptr Failure;
    Net::co_spawn(Io, ProbeCompletedTaskFailure(Io.get_executor()),
        [&Actual, &Failure](std::exception_ptr Error, TaskDrainProbe Value)
        {
            Failure = std::move(Error);
            Actual = std::move(Value);
        });
    Io.run();
    ASSERT_FALSE(Failure);
    ASSERT_TRUE(Actual);
    EXPECT_TRUE(Actual->Submitted);
    EXPECT_TRUE(Actual->DrainSucceeded);
    EXPECT_EQ(Actual->Stats.Failed, 1U);
    EXPECT_EQ(Actual->Stats.Active, 0U);
    EXPECT_FALSE(Actual->Stats.DrainBlocked);
    EXPECT_TRUE(Actual->PhysicallyRetired);
    EXPECT_TRUE(Actual->FirstFailure.Failed());
    EXPECT_EQ(Actual->FirstFailure.Native, std::make_error_code(std::errc::io_error));
}
