/**
 * @file CloseRule.hpp
 * @brief 安装预建会话关闭动作，调用线程不接管传输关闭权。
 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>
#include <Prism/Runtime/Session/Trace/State.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <expected>
#include <memory>

namespace Prism::Runtime
{
    /** @brief 提供请求关闭会话所需的控制和载体状态。 */
    struct SessionCloseRequest final
    {
        /** @brief 提交已安装关闭动作的会话控制器。 */
        std::shared_ptr<SessionControl> Control;
        /** @brief 请求携带的载体状态；CloseAndLog 当前不直接读取。 */
        std::shared_ptr<ActTrans> Active;
        /** @brief 请求携带的日志状态；CloseAndLog 当前不直接读取。 */
        std::shared_ptr<SessionSupport::LogState> LogState;
    };

    /** @brief 提供请求取消会话所需的控制、载体和通知资源。 */
    struct SessionCancellationRequest final
    {
        /** @brief 接收关闭动作和取消 hook 的会话控制器。 */
        std::shared_ptr<SessionControl> Control;
        /** @brief 由动作请求关闭、由取消 hook 标记的活动载体状态。 */
        std::shared_ptr<ActTrans> Active;
        /** @brief 可选日志状态；关闭请求成功时记录日志。 */
        std::shared_ptr<SessionSupport::LogState> LogState;
        /** @brief 向会话 runner 通知取消的通道。 */
        std::shared_ptr<boost::asio::experimental::channel<void(boost::system::error_code)>> Cancellation;
        /** @brief 请求携带的会话执行器；当前 hook 安装过程不读取。 */
        boost::asio::any_io_executor Executor;
    };

    /** @brief 安装阶段绑定 owner；运行阶段只提交预建动作，最终 drain 由会话编排等待。 */
    class CloseRule final
    {
    public:
        /**
         * @brief 请求各原 executor 关闭；失败由槽保活，不在调用线程做 fallback。
         * @param Active 待关闭的活动载体状态，不得为空。
         * @return 成功表示关闭请求未报告错误；输入为空或请求失败时返回错误，不等待退休。
         */
        [[nodiscard]] static auto CloseActive(const std::shared_ptr<ActTrans>& Active)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 提交已安装的关闭动作，不等待载体退休。
         * @param Request 包含用于提交动作的会话控制器。
         * @return 动作受理返回成功；控制器为空或提交失败时返回错误，不等待退休。
         * @note 动作执行时，关闭请求成功且日志状态非空才记录日志。
         */
        [[nodiscard]] static auto CloseAndLog(const SessionCloseRequest& Request)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 安装会话关闭动作和取消通知 hook。
         * @param Request 包含 control、载体 owner、日志和取消通知通道的请求。
         * @return 安装成功返回空结果；输入无效或安装失败时返回错误。
         * @details 取消 hook 只记录意图并通知 runner。
         * @note 后续 hook 安装失败时，已安装的关闭动作不会回滚。
         * @note 内部创建关闭动作或取消 hook 时，分配异常可传播。
         * @note 资源退休须以 ActTrans::Finalize 的成功结果确认。
         */
        [[nodiscard]] static auto InstallCancelHook(const SessionCancellationRequest& Request)
            -> std::expected<void, Prism::Fault::Failure>;
    };
} // namespace Prism::Runtime
