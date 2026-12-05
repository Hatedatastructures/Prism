/**
 * @file DrainNote.hpp
 * @brief 执行域 service 收尾期间的排空通知许可。
 */
#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/execution_context.hpp>
#include <atomic>
#include <memory>

namespace Prism::Lifecycle::Detail
{
    /** @brief 原执行域的通知许可，service shutdown 后不可再次开放。 */
    class DrainNote final : public boost::asio::execution_context::service
    {
    public:
        /** @brief Asio 服务注册使用的类型标识。 */
        static boost::asio::execution_context::id id;

        /**
         * @brief 创建执行上下文的通知许可。
         * @param Context 所属执行上下文。
         */
        explicit DrainNote(boost::asio::execution_context& Context);

        /**
         * @brief 为执行器绑定共享通知许可。
         * @param Executor 通知通道所属的执行器，调用方负责保持上下文存活。
         * @return 初始为 true 的共享标志；上下文关闭时变为 false。
         * @details 须在通知通道构造后调用。
         */
        [[nodiscard]] static auto Bind(const boost::asio::any_io_executor& Executor)
            -> std::shared_ptr<const std::atomic<bool>>;

    private:
        /** @brief 上下文关闭时禁止后续通知。 */
        auto shutdown()
            -> void override;

        /** @brief 与通知者共享的许可；不拥有执行上下文。 */
        std::shared_ptr<std::atomic<bool>> Available_;
    };
} // namespace Prism::Lifecycle::Detail
