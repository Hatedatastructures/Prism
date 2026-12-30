/**
 * @file StartTransaction.hpp
 * @brief 启动期间资源的唯一回滚合同。
 */
#pragma once

#include <Prism/Application/App.hpp>

#include <memory>

namespace Prism::Application::Startup
{

    /** @brief 持有启动中的运行时；未提交时析构触发回滚。 */
    class StartTxn final
    {
    public:
        /**
         * @brief 接管待启动的运行时。
         * @param Runtime 要管理的运行时；为空时无需回滚。
         */
        explicit StartTxn(std::shared_ptr<App::AppState> Runtime);

        /**
         * @brief 禁止复制启动事务。
         * @param 1 被禁止复制的事务。
         */
        StartTxn(const StartTxn&) = delete;

        /**
         * @brief 禁止复制赋值启动事务。
         * @param 1 被禁止复制的事务。
         * @return 此操作已禁用。
         */
        auto operator=(const StartTxn&) -> StartTxn& = delete;

        /** @brief 尚持有运行时时执行启动回滚。 */
        ~StartTxn() noexcept;

        /**
         * @brief 启动和发布成功后转交最终关闭责任。
         * @return 原先持有的运行时；已提交或输入为空时返回空指针。
         */
        [[nodiscard]] auto Commit() noexcept
            -> std::shared_ptr<App::AppState>;

    private:
        /** @brief 待提交或回滚的运行时。 */
        std::shared_ptr<App::AppState> Runtime_;
    };

} // namespace Prism::Application::Startup
