/**
 * @file Router.hpp
 * @brief Prism 管理面的查询、命令和异步操作路由。
 */

#pragma once
#include <Prism/Operations/Publication/Receipt.hpp>

#include <Prism/Operations/Models.hpp>
#include <Prism/Operations/Redaction.hpp>
#include <Prism/Operations/ReplyDone.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <string>

namespace Prism::Operations
{

    /** @brief 本模块使用的 Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    namespace Detail
    {
        /** @brief 由 Router 句柄共享的内部路由状态。 */
        struct RouteState;
    }

    /** @brief 独立管理面监听端点的值配置；实际 HTTP listener 由外层单独拥有。 */
    struct ManagementEndpoint final
    {
        /** @brief 管理监听地址的文本配置。 */
        std::string Address{"127.0.0.1"};
        /** @brief 管理监听端口配置。 */
        std::uint16_t Port{9090};
    };

    /** @brief typed in-process router 的冷路径配置。 */
    struct RouterOptions final
    {
        /** @brief 按值保存的管理端点配置。 */
        ManagementEndpoint Endpoint{};
        /** @brief 操作表条数上限；构造时零值按 1 处理。 */
        std::size_t MaxOperations{1024};
    };

    /**
     * @brief 已登记命令的终态提交句柄。
     * @details Router 在调用 handler 前登记操作身份。
     */
    class OperationCompletion final
    {
    public:
        /** @brief 等待操作使用的单调时钟绝对截止时间。 */
        using Deadline = ReplyDone::Deadline;

        /**
         * @brief 获取 Router 预先登记的操作标识。
         * @return 本句柄对应的操作标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> OperationId;

        /**
         * @brief 在 Router 执行域提交已登记操作的终态。
         * @param Result 按值接收的终态；关联标识和操作标识由已登记记录覆盖。
         * @return 等待提交结束；成功回执表示终态已存储，通知失败另记于回执；
         *         路由状态已释放时返回 Blocked，操作或终态无效时返回 InvalidArgument。
         * @note Completed 不得带失败；Failed、TimedOut 和 Blocked 必须带失败。
         *       调用者须保持本句柄及路由执行域存活至协程结束。
         */
        [[nodiscard]] auto CompleteAsync(CommandResult Result) const
            -> Net::awaitable<std::expected<OperationPublicationReceipt, Prism::Fault::Failure>>;

        /**
         * @brief 等待关联的 HTTP 初始响应写入回执。
         * @param Limit 等待使用的单调时钟绝对截止时间。
         * @return 等待结束后返回写入回执；超时或通知失败时返回对应失败。
         * @note 成功不表示对端已处理响应；调用者须保持本句柄存活至协程结束。
         */
        [[nodiscard]] auto WaitForResponseDeliveryAsync(const Deadline Limit) const
            -> Net::awaitable<ReplyDone::Outcome>;

        /**
         * @brief 等待操作表中除本操作外不再存在 Accepted 项。
         * @param Limit 等待使用的单调时钟绝对截止时间。
         * @return 条件满足时返回成功；路由已释放或已有等待者时返回 Blocked，超时或等待错误返回失败。
         * @note 每次唤醒重新检查当前操作表；调用者须保持本句柄存活至协程结束。
         */
        [[nodiscard]] auto WaitForPriorOperationsAsync(const Deadline Limit) const
            -> Net::awaitable<ReplyDone::Outcome>;

    private:
        /** @brief 由 Router 在登记操作后构造终态句柄。 */
        friend class Router;

        /**
         * @brief 绑定已登记操作、路由弱引用及响应回执。
         * @param StateValue Router 状态的弱引用。
         * @param OperationValue 已登记的操作标识。
         * @param DeliveryValue 按值接收的响应写入回执。
         */
        OperationCompletion(std::weak_ptr<Detail::RouteState> StateValue, OperationId OperationValue,
                            ReplyDone DeliveryValue);

        /** @brief Router 状态的弱引用；不延长 Router 状态的生命周期。 */
        std::weak_ptr<Detail::RouteState> State_;
        /** @brief 本句柄对应的操作标识。 */
        OperationId Operation_{};
        /** @brief 共享响应写入状态的值回执。 */
        ReplyDone Delivery_;
    };

    /** @brief 同一管理路由的查询与命令绑定；冷构造按值接管，后续调用均在 router strand。 */
    struct RouterHandlers final
    {
        /** @brief 接收查询值并异步返回查询结果的处理器。 */
        std::function<Net::awaitable<QueryRes>(Query)> Query;
        /** @brief 接收命令及其终态句柄并异步返回命令结果的处理器。 */
        std::function<Net::awaitable<CommandResult>(Command, OperationCompletion)> Command;
    };

    inline auto OperationCompletion::Id() const noexcept
        -> OperationId
    {
        return Operation_;
    }

    inline auto OperationCompletion::WaitForResponseDeliveryAsync(const Deadline Limit) const
        -> Net::awaitable<ReplyDone::Outcome>
    {
        co_return co_await Delivery_.WaitAsync(Limit);
    }

    /**
     * @brief 在调用方执行器上的 strand 处理 Operations 查询和命令。
     * @details 处理函数均在路由 strand 调用。
     * @note 命令 handler 使用预先登记的 OperationCompletion 提交终态。
     */
    class Router final
    {
    public:
        /** @brief 接收查询值并交付查询结果的异步处理器类型。 */
        using QueryHandler = std::function<Net::awaitable<QueryRes>(Query)>;
        /** @brief 接收命令和终态句柄并交付命令结果的异步处理器类型。 */
        using CommandHandler = std::function<Net::awaitable<CommandResult>(Command, OperationCompletion)>;

        /**
         * @brief 在执行器上创建路由 strand，并按值接管处理器与配置。
         * @param Executor 路由使用的执行器；其执行域须保持运行至操作结束。
         * @param Handlers 按值接收的查询和命令处理器；未绑定时返回 Unavailable。
         * @param Options 按值接收的端点和操作表配置。
         */
        Router(Net::any_io_executor Executor, RouterHandlers Handlers = {}, RouterOptions Options = {});

        /**
         * @brief 复制路由句柄并共享其操作状态。
         * @param Other 要复制的路由句柄。
         */
        Router(const Router& Other) noexcept;

        /**
         * @brief 赋值后与来源句柄共享路由状态。
         * @param Other 要复制的路由句柄。
         * @return 当前句柄的引用。
         */
        auto operator=(const Router& Other) noexcept
            -> Router&;

        /**
         * @brief 转移路由状态句柄。
         * @param Other 移动来源；其状态在转移后为空。
         */
        Router(Router&& Other) noexcept;

        /**
         * @brief 转移路由状态句柄。
         * @param Other 移动来源；非自移动时其状态在转移后为空。
         * @return 当前句柄的引用。
         */
        auto operator=(Router&& Other) noexcept
            -> Router&;

        /**
         * @brief 读取路由保存的管理端点配置。
         * @return 端点配置的独立副本；不表示 HTTP listener 已启动。
         */
        [[nodiscard]] auto Endpoint() const
            -> ManagementEndpoint;

        /**
         * @brief 在路由 strand 调用查询处理器。
         * @param QueryValue 按值移交的查询。
         * @return 等待处理结束后返回查询结果；未绑定时返回 Unavailable，处理阶段异常映射为 Failed。
         * @note 调度异常可沿协程传播；调用者须保持路由句柄和执行域存活至协程结束。
         */
        [[nodiscard]] auto QueryAsync(Query QueryValue) const
            -> Net::awaitable<QueryRes>;

        /**
         * @brief 在路由 strand 登记并调用命令处理器。
         * @param CommandValue 按值移交的命令。
         * @param Delivery 按值接收的初始响应写入回执。
         * @return 等待处理器返回命令结果；未绑定时为 Unavailable，无法分配操作标识时为 Rejected，
         *         Accepted 携带已登记的操作标识，处理器异常时为 Failed。
         * @note 处理器返回前可能已提交终态；调用者须保持路由句柄和执行域存活至协程结束。
         */
        [[nodiscard]] auto ExecuteAsync(Command CommandValue, ReplyDone Delivery) const
            -> Net::awaitable<CommandResult>;

        /**
         * @brief 在路由 strand 查询已登记操作的状态。
         * @param Operation 要查询的操作标识。
         * @param Correlation 非零时覆盖结果中的关联标识；零值保留已登记的关联标识。
         * @return 等待查询结束后返回状态；标识为零或记录不存在时返回 Invalid。
         * @note 调用者须保持路由句柄和执行域存活至协程结束。
         */
        [[nodiscard]] auto StatusAsync(const OperationId Operation,
                                       const Prism::RequestId Correlation = {}) const
            -> Net::awaitable<CommandResult>;

    private:
        /**
         * @brief 将查询处理异常转换为失败值。
         * @param Error 待转换的异常，可为空。
         * @return 可识别异常的原生失败；其他异常或空值返回 IoError。
         */
        [[nodiscard]] static auto QueryFailureFromException(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 在路由 strand 执行查询并处理返回值。
         * @param StateValue 借用的状态 owner 引用；调用方须保持其存活至协程结束。
         * @param QueryValue 按值接收的查询。
         * @return 等待处理器结束后返回查询结果或映射后的失败结果。
         */
        [[nodiscard]] static auto QueryOnStrand(const std::shared_ptr<Detail::RouteState>& StateValue,
                                                Query QueryValue)
            -> Net::awaitable<QueryRes>;

        /**
         * @brief 在路由 strand 登记操作并执行命令。
         * @param StateValue 借用的状态 owner 引用；调用方须保持其存活至协程结束。
         * @param CommandValue 按值接收的命令。
         * @param Delivery 按值接收的响应写入回执。
         * @return 等待处理器返回后交付命令结果。
         */
        [[nodiscard]] static auto ExecuteOnStrand(const std::shared_ptr<Detail::RouteState>& StateValue,
                                                  Command CommandValue, ReplyDone Delivery)
            -> Net::awaitable<CommandResult>;

        /**
         * @brief 在路由 strand 查询操作表。
         * @param StateValue 借用的状态 owner 引用；调用方须保持其存活至协程结束。
         * @param Operation 待查操作标识。
         * @param Correlation 非零时替换返回结果的关联标识。
         * @return 等待查询结束后返回状态或 Invalid 结果。
         */
        [[nodiscard]] static auto StatusOnStrand(const std::shared_ptr<Detail::RouteState>& StateValue,
                                                 const OperationId Operation,
                                                 const Prism::RequestId Correlation)
            -> Net::awaitable<CommandResult>;

        /** @brief 可由多个 Router 句柄共享的路由状态。 */
        std::shared_ptr<Detail::RouteState> State_;
    };

} // namespace Prism::Operations
