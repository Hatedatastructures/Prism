/**
 * @file AssociationGate.hpp
 * @brief SOCKS5 UDP_ASSOCIATE bind 与 BND wire 的唯一准入 owner。
 * @details 并发调用共享绑定和回复结果。
 */
#pragma once

#include <Prism/Protocols/Proxy/Socks5/Address.hpp>
#include <Prism/Protocols/Proxy/Socks5/Messages.hpp>
#include <Prism/Protocols/Proxy/Socks5/Packet/Retirement.hpp>
#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <vector>

namespace Prism::Socks5
{
    namespace Net = boost::asio;

    /**
     * @class AssocGate
     * @brief 拥有一次性 UDP bind、BND 回复和并发等待结果。
     * @details 状态在关联执行器上访问。
     */
    class AssocGate final : public std::enable_shared_from_this<AssocGate>
    {
    public:
        using Endpoint = Net::ip::udp::endpoint;
        using Result = ReplyResult<std::size_t>;

        /**
         * @brief 接收执行器和关联退休 owner。
         * @param Executor 驱动绑定和等待的执行器。
         * @param Retirement 非空的关联退休 owner。
         */
        AssocGate(Net::any_io_executor Executor, std::shared_ptr<UdpRetire> Retirement);

        /**
         * @brief 执行或等待唯一的 bind 与 BND 回复。
         * @return 等待绑定与回复结束，交付 wire 字节数或包含进度的失败。
         * @note 首个调用启动底层操作；取消等待者只结束自己的等待，不取消共享操作。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<Result>;

        /**
         * @brief 查询本地 BND 端点。
         * @return 已记录的端点，或从入口套接字查询的端点。
         * @note 套接字端点查询失败时可能抛出异常。
         */
        [[nodiscard]] auto LocalEndpoint() const
            -> Endpoint;

        /**
         * @brief 查询用于 SOCKS5 peer 检查的控制端点快照。
         * @return 已取得快照时返回端点，否则为空。
         */
        [[nodiscard]] auto ControlPeer() const
            -> std::optional<Endpoint>
        {
            return ControlPeer_;
        }

    private:
        /** @brief 表示关联绑定的执行、等待或已完成状态。 */
        enum class Action
        {
            /** @brief 首次调用执行绑定和回复。 */
            Start,
            /** @brief 其他调用正在执行，等待共享结果。 */
            Wait,
            /** @brief 已有结果，可以直接返回。 */
            Completed,
        };

        /**
         * @brief 只由 strand 调用，选择唯一执行者或共享等待者。
         * @return 已有结果返回 Completed，正在执行返回 Wait，否则返回 Start。
         */
        [[nodiscard]] auto Enter() noexcept
            -> Action;

        /**
         * @brief 等待首个调用发布结果；本 timer 仅属于当前 waiter。
         * @return 等待共享结果或本次等待失败后返回结果。
         */
        [[nodiscard]] auto Wait()
            -> Net::awaitable<Result>;

        /**
         * @brief 绑定并记录 socket/native 失败；不发送第二份 BND wire。
         * @param Control TCP 控制连接的本地和对端端点快照。
         * @return 绑定成功返回本地 UDP 端点，失败返回协议及传输错误。
         */
        [[nodiscard]] auto BindSockets(const UdpRetire::ControlEndpointSnapshot& Control)
            -> ReplyResult<Endpoint>;

        /**
         * @brief 把原生 socket 失败同时投递到 public Drain 与当前 bind 结果。
         * @param ErrorCode 要记录的原生 socket 错误。
         * @return 包含协议错误、原生原因和零写入进度的失败。
         */
        [[nodiscard]] auto SocketFailure(const boost::system::error_code ErrorCode)
            -> ReplyFailure;

        /**
         * @brief setup 失败后尽力提交 GeneralFailure，并保留原始 typed/native cause。
         * @param Tcp 借用至协程结束的 TCP 控制连接句柄。
         * @param Failure 按值保留的原始失败。
         * @return 等待错误回复尝试后交付原始失败。
         */
        [[nodiscard]] auto SendGeneralFailure(const std::shared_ptr<Conn<>>& Tcp, ReplyFailure Failure)
            -> Net::awaitable<Result>;

        /**
         * @brief 在唯一调用者中绑定并提交完整 BND 应答。
         * @return 等待绑定和应答处理结束，返回字节数或失败。
         */
        [[nodiscard]] auto BindAndReplyCore()
            -> Net::awaitable<Result>;

        /**
         * @brief 发布唯一结果后再唤醒全部等待者。
         * @param Value 要发布的绑定和应答结果。
         */
        auto Complete(Result Value)
            -> void;

        /**
         * @brief 构造单一 typed 协议/传输失败结果。
         * @param Protocol SOCKS5 协议错误。
         * @param Transport 关联的传输失败。
         * @param Bytes 应答已写入的字节数。
         * @return 包含三项事实的失败结果。
         */
        [[nodiscard]] static auto FailureResult(const Error Protocol, const Prism::Fault::Failure Transport,
            const std::size_t Bytes)
            -> Result
        {
            return std::unexpected(ReplyFailure{Protocol, Transport, Bytes});
        }

        /** @brief 绑定操作和等待者使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 关联的 socket 与退休状态所有者。 */
        std::shared_ptr<UdpRetire> Retirement_;
        /** @brief 等待唯一结果的计时器弱引用。 */
        std::vector<std::weak_ptr<Net::steady_timer>> Waiters_;
        /** @brief 已发布的唯一绑定和回复结果。 */
        std::optional<Result> Result_;
        /** @brief 绑定成功后保存的本地 UDP 端点。 */
        std::optional<Endpoint> BoundEndpoint_;
        /** @brief TCP 控制连接的对端端点快照。 */
        std::optional<Endpoint> ControlPeer_;
        /** @brief 唯一绑定和回复操作是否正在执行。 */
        bool Running_{false};
    };
} // namespace Prism::Socks5
