/** @file Publish.cpp @brief 终态提交事实与等待者通知失败的独立回执。 */
#include <Prism/Application/Admin/Detail/RouteState.hpp>
#include <Prism/Application/Admin/Http/Router.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace Operations = Prism::Operations;

    /**
     * @brief 向 Router 状态预登记测试命令。
     * @param State 接收命令的 Router 状态。
     */
    auto PrepareOperation(Operations::Detail::RouteState& State)
        -> void
    {
        State.Operations_.emplace(1U,
            Operations::CommandResult::Accepted(Prism::RequestId{73U}, Operations::OperationId{1U}));
    }
} // namespace

/** @brief 检查终态提交保留原身份并独立报告等待者通知失败。 */
TEST(OperationPublication, CommittedTerminalCarriesIndependentWaiterSignalFailure)
{
    Net::io_context Io;
    Operations::Detail::RouteState State(Io.get_executor(), {}, {});
    PrepareOperation(State);
    // 活动等待者没有已注册 timer wait，实际 cancel 回执为零，应保留通知失败。
    State.OperationWaiterActive_ = true;
    auto Result = Operations::Detail::CompleteOperation(State, Operations::OperationId{1U},
        Operations::CommandResult::Completed(Prism::RequestId{91U}));

    ASSERT_TRUE(Result);
    EXPECT_EQ(Result->WaiterSignalFailure.Code, Prism::Fault::Code::Blocked);
    EXPECT_EQ(State.Operations_.at(1U).Status, Operations::CommandStatus::Completed);
    EXPECT_EQ(State.Operations_.at(1U).Correlation, Prism::RequestId{73U});
    EXPECT_EQ(State.Operations_.at(1U).Operation, Operations::OperationId{1U});
    auto Repeated = Operations::Detail::CompleteOperation(State, Operations::OperationId{1U},
        Operations::CommandResult::Completed(Prism::RequestId{91U}));
    ASSERT_FALSE(Repeated);
    EXPECT_EQ(Repeated.error().Code, Prism::Fault::Code::InvalidArgument);
    EXPECT_EQ(State.Operations_.at(1U).Status, Operations::CommandStatus::Completed);
}

/** @brief 检查非终态结果不会提交或登记通知失败。 */
TEST(OperationPublication, InvalidTerminalDoesNotCommitOrNotify)
{
    Net::io_context Io;
    Operations::Detail::RouteState State(Io.get_executor(), {}, {});
    PrepareOperation(State);
    State.OperationWaiterActive_ = true;
    auto Result = Operations::Detail::CompleteOperation(State, Operations::OperationId{1U},
        Operations::CommandResult::Accepted(Prism::RequestId{91U}, Operations::OperationId{1U}));

    ASSERT_FALSE(Result);
    EXPECT_EQ(Result.error().Code, Prism::Fault::Code::InvalidArgument);
    EXPECT_EQ(State.Operations_.at(1U).Status, Operations::CommandStatus::Accepted);
    EXPECT_FALSE(State.OperationSignalFailure_);
}
