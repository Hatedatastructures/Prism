/**
 * @file StartTransaction.cpp
 * @brief 启动事务回滚与提交实现。
 */

#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Application/Startup/StartTransaction.hpp>

#include <utility>

namespace Prism::Application::Startup
{

    StartTxn::StartTxn(std::shared_ptr<App::AppState> Runtime) : Runtime_(std::move(Runtime))
    {
    }

    StartTxn::~StartTxn() noexcept
    {
        if (Runtime_)
        {
            Shutdown::RunStartupRollback(Runtime_);
        }
    }

    auto StartTxn::Commit() noexcept
        -> std::shared_ptr<App::AppState>
    {
        return std::exchange(Runtime_, {});
    }

} // namespace Prism::Application::Startup
