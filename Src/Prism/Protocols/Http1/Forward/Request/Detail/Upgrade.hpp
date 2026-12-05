/**
 * @file Upgrade.hpp
 * @brief HTTP/1.1 Upgrade 响应门控。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http1/Forward/Request/Detail/Framing.hpp>
#include <Prism/Protocols/Http1/Parser.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Http11::Detail
{
    /** @brief Upgrade 门控使用的 Boost.Asio 命名空间。 */
    namespace Net = boost::asio;

    /** @brief Upgrade 响应门控状态。 */
    enum class UpgradeState : std::uint8_t
    {
        /** @brief 正在等待最终响应。 */
        Awaiting,
        /** @brief 收到状态码 101。 */
        Accepted,
        /** @brief 收到不在 100 至 199 范围内的状态码。 */
        Rejected,
    };

    /** @brief 根据响应状态唤醒等待 Upgrade 结果的操作。 */
    class Upgrade final
    {
    public:
        /**
         * @brief 创建响应门控。
         * @param Executor 唤醒事件使用的执行器。
         */
        explicit Upgrade(Net::any_io_executor Executor) : Event_(Executor, 1)
        {
        }

        /**
         * @brief 查询是否仍在等待响应状态。
         * @return 尚未接受或拒绝时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Awaiting() const noexcept
            -> bool
        {
            return State_ == UpgradeState::Awaiting;
        }

        /**
         * @brief 查询 Upgrade 是否已接受且门控未失败或关闭。
         * @return 条件全部满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Accepted() const noexcept
            -> bool
        {
            return State_ == UpgradeState::Accepted && !Closed_ && Failure_.Succeeded();
        }

        /**
         * @brief 获取当前门控失败。
         * @return 本对象持有的失败引用；后续操作可能改变其内容。
         */
        [[nodiscard]] auto Failure() const noexcept
            -> const Prism::Fault::Failure &
        {
            return Failure_;
        }

        /** @brief 标记门控关闭并唤醒等待者。 */
        auto Close() noexcept
            -> void;

        /** @brief 等待响应时记录提前结束错误并唤醒等待者。 */
        auto Shutdown()
            -> void;

        /**
         * @brief 记录取消并尝试通知等待者。
         * @return 返回成功，表示本对象已记录取消；不表示底层传输已取消。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 记录失败并唤醒等待者。
         * @param Failure 失败原因；成功值按 IoError 处理。
         */
        auto Fail(Prism::Fault::Failure Failure)
            -> void;

        /**
         * @brief 增量观察响应头并更新门控状态。
         * @param Buffer 本次收到的响应字节，仅在调用期间借用。
         */
        auto Observe(std::span<const std::byte> Buffer)
            -> void;

        /**
         * @brief 等待响应接受、拒绝、关闭或失败。
         * @return 等待状态变化；已接受、未关闭且无失败时返回 true，其余情况返回 false。
         * @note 等待期间须保持本对象存活。
         */
        [[nodiscard]] auto Wait()
            -> Net::awaitable<bool>;

    private:
        /**
         * @brief 保存失败并尝试通知等待者。
         * @param Failure 要保存的失败；成功值转换为 IoError。
         */
        auto SetFailure(Prism::Fault::Failure Failure)
            -> void;

        /** @brief 尝试向事件通道提交唤醒通知。 */
        auto Signal() noexcept
            -> void;

        /** @brief 尚待处理或已接受的响应头字节。 */
        std::string Response_;
        /** @brief 当前响应的接受或拒绝状态。 */
        UpgradeState State_{UpgradeState::Awaiting};
        /** @brief 当前保存的门控失败。 */
        Prism::Fault::Failure Failure_;
        /** @brief 门控是否已关闭。 */
        bool Closed_{false};
        /** @brief 等待响应状态的通知通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Event_;
    };
} // namespace Prism::Http11::Detail
