/** @file WorkFail.cpp @brief 验证 worker 致命异常诊断及敏感文本隔离。 */
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Startup/Detail/WorkFail.hpp>
#include <Prism/Application/Shutdown/Detail/Shutdown.hpp>

#include <gtest/gtest.h>

#include <exception>
#include <memory>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <system_error>

namespace
{
    namespace Detail = Prism::Application::Startup::Detail;
    namespace App = Prism::Application;

    /** @brief 通过返回 EOF 模拟输出失败的流缓冲。 */
    class FailedOutputBuffer final : public std::streambuf
    {
        /**
         * @brief 使输出流缓冲报告写入失败。
         * @param 1 被忽略的流缓冲输入。
         * @return 返回 traits_type::eof()。
         */
        auto overflow(int_type)
            -> int_type override
        {
            return traits_type::eof();
        }
    };
} // namespace

TEST(ApplicationWorkerFailure, FindsWorkerCauseAndRedactsExceptionText)
{
    auto State = std::make_shared<App::App::AppState>(
        App::App::AppState::Options{.WorkerCount = 2U});
    EXPECT_FALSE(Detail::FindWorkerFailure(State));
    auto* Worker = State->Process->Workers().Find(Prism::WorkerId{2U});
    ASSERT_NE(Worker, nullptr);
    Worker->Resources().Execution->Fatal->Publish(std::make_exception_ptr(
        std::system_error(std::make_error_code(std::errc::connection_reset), "secret-test-value")));
    const auto Error = Detail::FindWorkerFailure(State);
    ASSERT_TRUE(Error);
    std::ostringstream Output;
    Detail::ReportWorkerFailure(Output, Error);
    const auto Message = Output.str();
    EXPECT_NE(Message.find("kind=system_error"), std::string::npos);
    EXPECT_NE(Message.find(" native="), std::string::npos);
    EXPECT_EQ(Message.find("secret-test-value"), std::string::npos);
}

TEST(ApplicationWorkerFailure, ShutdownFindsWorkerNativeCauseAndRetainsEarlierFailure)
{
    auto State = std::make_shared<App::App::AppState>(
        App::App::AppState::Options{.WorkerCount = 1U});
    auto* Worker = State->Process->Workers().Find(Prism::WorkerId{1U});
    ASSERT_NE(Worker, nullptr);
    const auto Native = std::make_error_code(std::errc::connection_reset);
    Worker->Resources().Execution->Fatal->Publish(
        std::make_exception_ptr(std::system_error(Native, "secret-test-value")));
    State->WorkerFatal.store(true, std::memory_order_release);
    const auto Cause = Prism::Application::Shutdown::FindShutdownFatalCause(State);
    ASSERT_TRUE(Cause);
    EXPECT_EQ(Cause->Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Cause->Native, Native);

    const auto EarlierNative = std::make_error_code(std::errc::timed_out);
    State->ShutdownFailure = Prism::Fault::Failure{Prism::Fault::Code::Timeout, EarlierNative};
    const auto Earlier = Prism::Application::Shutdown::FindShutdownFatalCause(State);
    ASSERT_TRUE(Earlier);
    EXPECT_EQ(Earlier->Code, Prism::Fault::Code::Timeout);
    EXPECT_EQ(Earlier->Native, EarlierNative);
}

TEST(ApplicationWorkerFailure, NonSystemExceptionDoesNotExposeItsText)
{
    const auto Error = std::make_exception_ptr(std::runtime_error("secret-test-value"));
    std::ostringstream Output;
    Detail::ReportWorkerFailure(Output, Error);
    const auto Message = Output.str();
    EXPECT_NE(Message.find("kind=runtime_error code=21"), std::string::npos);
    EXPECT_EQ(Message.find("secret-test-value"), std::string::npos);
}

TEST(ApplicationWorkerFailure, HandlesMissingCauseAndFailedOutput)
{
    EXPECT_EQ(Detail::FailureKind({}), "none");
    const auto Error = std::make_exception_ptr(std::runtime_error("secret-test-value"));
    FailedOutputBuffer Buffer;
    std::ostream Output(&Buffer);
    Output.exceptions(std::ios::badbit);
    EXPECT_NO_THROW(Detail::ReportWorkerFailure(Output, Error));
}
