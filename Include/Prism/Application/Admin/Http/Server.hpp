/**
 * @file Server.hpp
 * @brief Prism Operations loopback HTTP/1.1 管理监听器。
 */

#pragma once

#include <Prism/Application/Admin/Http/Limits.hpp>
#include <Prism/Application/Admin/Http/Request.hpp>
#include <Prism/Application/Admin/Http/Router.hpp>
#include <Prism/Application/Admin/RequestAuth.hpp>
#include <Prism/Application/Admin/Web/Catalog.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Operations
{
    /** @brief 本模块使用的 Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 成功时包含绑定的 TCP 端点，失败时包含 Boost.System 错误码。 */
    using StartRes = std::expected<boost::asio::ip::tcp::endpoint, boost::system::error_code>;

    /**
     * @brief 单请求单连接的 Operations HTTP/1.1 listener。
     * @details 每个连接在自己的 strand 上处理 socket。
     * @note 调用方须保持外部执行域存活至排空或失败资源被上层 owner 接管。
     */
    class HttpServer final
    {
    public:
        /** @brief 管理 listener 的 TCP 端点类型。 */
        using Endpoint = Net::ip::tcp::endpoint;
        /** @brief 排空使用的单调时钟绝对截止时间。 */
        using Deadline = std::chrono::steady_clock::time_point;

        /** @brief 一次排空等待的失败值和剩余连接观察值。 */
        struct DrainResult final
        {
            /** @brief 一次排空返回的失败值；正常完成分支返回成功值。 */
            Prism::Fault::Failure Failure{};
            /** @brief 返回时读取的活动连接数；失败时不保证这些连接已关闭。 */
            std::size_t RemainingConnections{0};
        };

        /**
         * @brief listener 冷启动配置。
         * @details Executor 不拥有其 io_context。
         */
        struct Options final
        {
            /** @brief listener 的执行器；其调度域须保持至排空结束。 */
            Net::any_io_executor Executor;
            /** @brief 请求绑定的回环端点；端口为零时由系统分配。 */
            Endpoint BindEndpoint;
            /** @brief 按值复制并共享路由状态的管理路由句柄。 */
            Router OperationsRouter;
            /** @brief 单个 HTTP 请求读取使用的相对时限。 */
            std::chrono::milliseconds ReadDeadline{std::chrono::milliseconds{5000}};
            /** @brief 首次排空使用的相对时限，与调用者截止时间取较早值。 */
            std::chrono::milliseconds DrainTimeout{std::chrono::milliseconds{5000}};
            /** @brief 共享的只读引导身份；为空时 Start 返回配置错误。 */
            std::shared_ptr<const BootstrapIdentity> Bootstrap;
            /** @brief 可选的共享只读 Web 资源目录。 */
            std::shared_ptr<const Web::Catalog> WebResources;
            /** @brief 同时允许的最大活动 HTTP 连接数；0 表示不限。 */
            std::size_t MaxConnections{32};
            /** @brief 是否允许未鉴权读取 /Operations/Bootstrap 中的命令凭据。 */
            bool ExposeBootstrapToken{false};
            /** @brief 可选的按源 IP 限流与认证失败封禁守卫。 */
            std::shared_ptr<Prism::Foundation::IngressGuard> Ingress;
        };

        /**
         * @brief 复制冷配置并创建 listener 状态 owner。
         * @param OptionsValue 调用期间借用的配置；状态保存其值和共享 owner 的副本。
         */
        explicit HttpServer(const Options& OptionsValue);

        /** @brief 尽力投递关闭且不等待连接退栈；调用者应在析构前等待 Drain 的结果。 */
        ~HttpServer() noexcept;

        /**
         * @brief 禁止复制 listener owner。
         * @param 1 复制来源；该操作已删除。
         */
        HttpServer(const HttpServer&) = delete;

        /**
         * @brief 禁止复制赋值 listener owner。
         * @param 1 复制来源；该操作已删除。
         * @return 该操作不可调用，不产生返回值。
         */
        auto operator=(const HttpServer&) -> HttpServer& = delete;

        /**
         * @brief 禁止移动构造 listener owner。
         * @param 1 移动来源；该操作已删除。
         */
        HttpServer(HttpServer&&) = delete;

        /**
         * @brief 禁止移动赋值 listener owner。
         * @param 1 移动来源；该操作已删除。
         * @return 该操作不可调用，不产生返回值。
         */
        auto operator=(HttpServer&&) -> HttpServer& = delete;

        /**
         * @brief 在配置的执行域绑定端点并启动 accept 循环。
         * @return 等待启动后返回绑定端点；状态不允许、缺少身份、端点非回环或 socket 操作失败时返回错误。
         * @details 调度异常沿协程异常路径传播。
         * @note 成功表示接受循环已发起；调用方须保持 HttpServer 与外部执行域存活至 Drain 完成。
         */
        [[nodiscard]] auto Start()
            -> Net::awaitable<StartRes>;

        /**
         * @brief 向 state strand 提交关闭新连接准入的命令。
         * @return 成功表示命令已排队，投递失败时返回错误。
         * @details 提交不等待已有连接退出。
         * @note 处理关闭命令时，无待发响应的已有连接也可收到关闭请求。
         */
        [[nodiscard]] auto CloseAdmission() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 关闭准入并等待接受循环结束及活动连接数归零。
         * @param Limit 按值接收的绝对截止时间；首次等待还受 DrainTimeout 限制。
         * @return 等待结束后返回失败值和活动连接数；正常完成分支要求接受循环结束且连接数为零。
         * @note 截止或状态失败时请求关闭剩余连接；再次调用不会延长已有截止时间。
         * @note 完成条件使用登记计数和接受循环状态，不单独等待连接完成回调。
         * @note 调度或取消可沿协程异常路径传播；已关闭的 admission 不会重开，调用方仍须持有
         *       server，并继续 Drain 或把失败 owner 保留到进程终态处理。
         */
        [[nodiscard]] auto Drain(Deadline Limit)
            -> Net::awaitable<DrainResult>;

        /**
         * @brief 读取 listener 保存的本地端点。
         * @return 已保存的本地端点副本；初始为默认端点，启动失败时也可能已经写入。
         * @note 须与可能写入端点的启动操作同步。
         */
        [[nodiscard]] auto LocalEndpoint() const
            -> Endpoint;

        /**
         * @brief 读取 listener 的运行和停机请求状态。
         * @return 运行中且未记录停机请求时返回 true，否则返回 false；不代表连接已退栈。
         */
        [[nodiscard]] auto IsRunning() const noexcept
            -> bool;

    private:
        /** @brief listener 和连接使用的共享内部状态。 */
        struct State;

        /**
         * @brief 在状态执行域关闭准入并等待排空。
         * @param StateValue 按值持有的 listener 状态 owner。
         * @param Limit 排空的绝对截止时间。
         * @return 等待结束后返回失败值和活动连接数。
         */
        [[nodiscard]] static auto DrainOnState(std::shared_ptr<State> StateValue, Deadline Limit)
            -> Net::awaitable<DrainResult>;

        /** @brief 析构时尽力投递关闭请求；投递失败只记录状态。 */
        auto ForceCloseOnDestruction() noexcept
            -> void;

        /** @brief 与连接及已投递操作共享的 listener 状态 owner。 */
        std::shared_ptr<State> State_;
    };

} // namespace Prism::Operations
