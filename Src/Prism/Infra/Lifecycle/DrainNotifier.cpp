/**
 * @file DrainNotifier.cpp
 * @brief 执行域排空通知许可实现。
 */
#include <Prism/Infra/Lifecycle/DrainFence.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/execution/context.hpp>
#include <boost/asio/execution_context.hpp>
#include <boost/asio/query.hpp>

#include <atomic>
#include <memory>

namespace Prism::Lifecycle
{
    namespace
    {
        /** @brief 原执行域的通知许可，service shutdown 后不可再次开放。 */
        class DrainNotifier final : public boost::asio::execution_context::service
        {
        public:
            /** @brief Asio 服务注册使用的类型标识。 */
            static boost::asio::execution_context::id id;

            /**
             * @brief 创建执行上下文的通知许可。
             * @param Context 所属执行上下文。
             */
            explicit DrainNotifier(boost::asio::execution_context& Context)
                : service(Context), Available_(std::make_shared<std::atomic<bool>>(true))
            {
            }

            /**
             * @brief 为执行器绑定共享通知许可。
             * @param Executor 通知通道所属的执行器，调用方负责保持上下文存活。
             * @return 初始为 true 的共享标志；上下文关闭时变为 false。
             * @details 须在通知通道构造后调用。
             */
            [[nodiscard]] static auto Bind(const boost::asio::any_io_executor& Executor)
                -> std::shared_ptr<const std::atomic<bool>>
            {
                auto& Context = boost::asio::query(Executor, boost::asio::execution::context);
                return boost::asio::use_service<DrainNotifier>(Context).Available_;
            }

        private:
            /** @brief 上下文关闭时禁止后续通知。 */
            auto shutdown()
                -> void override
            {
                Available_->store(false, std::memory_order_release);
            }

            /** @brief 与通知者共享的许可；不拥有执行上下文。 */
            std::shared_ptr<std::atomic<bool>> Available_;
        };

        boost::asio::execution_context::id DrainNotifier::id;
    } // namespace

    auto BindDrainNotification(const Net::any_io_executor& Executor)
        -> std::shared_ptr<const std::atomic<bool>>
    {
        return DrainNotifier::Bind(Executor);
    }
} // namespace Prism::Lifecycle
