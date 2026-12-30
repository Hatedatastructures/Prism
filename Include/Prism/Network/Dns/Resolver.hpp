/**
 * @file Resolver.hpp
 * @brief DNS 解析服务的轻量公开门面。
 * @details 门面持有共享解析状态。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/Dns/Message/AddrList.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Network::Dns
{
    namespace Net = boost::asio;

    namespace Detail
    {
        class ResolverState;
    }

    /**
     * @class Resolver
     * @brief DNS 解析服务门面。
     * @details 共享状态持有缓存、规则和维护任务。
     * @note 仅 IoContextOwner 注册的 executor 自动固定 context；外部 context 由调用方保活至 Shutdown 完成。
     */
    class Resolver
    {
    public:
        /**
         * @brief 用默认 DNS 策略构造解析器。
         * @param Executor 解析器使用的执行器。
         */
        explicit Resolver(Net::any_io_executor Executor);

        /**
         * @brief 接收执行器并复制配置快照。
         * @param Executor 解析器使用的执行器。
         * @param ConfigValue 待复制的 DNS 配置。
         */
        explicit Resolver(Net::any_io_executor Executor, const Config& ConfigValue);

        /**
         * @brief 禁止复制解析器门面。
         * @param 1 被禁止复制的解析器。
         */
        Resolver(const Resolver&) = delete;

        /**
         * @brief 禁止复制赋值解析器门面。
         * @param 1 被禁止复制的解析器。
         * @return 此操作已禁用。
         */
        auto operator=(const Resolver&) -> Resolver& = delete;

        /** @brief 销毁门面；已创建的异步操作仍持有解析状态。 */
        ~Resolver();

        /**
         * @brief 停止维护协程并等待其真实退栈。
         * @return 等待结束后返回维护停止结果；调度拒绝、执行异常或未真实完成时保留类型化失败。
         * @note 调用方必须先停止新解析并排空在途查询；executor context 至少存活到 awaitable 完成。
         */
        [[nodiscard]] auto Shutdown()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 解析域名或 IP 字面量。
         * @param Host 域名或数值地址；在返回 awaitable 前复制为自有字符串。
         * @return 等待结束后返回独占有界地址列表，或保留领域类别和原生 cause 的失败；规则 Negative 为成功空表。
         * @details 快查在调用方执行，上游查询在串行执行域运行。
         * @note 返回前切回调用者 executor；解析流程捕获的取消映射为 Canceled。状态和输入保活至操作结束。
         */
        [[nodiscard]] auto AsyncResolve(std::string_view Host)
            -> Net::awaitable<std::expected<AddrList, Prism::Fault::Failure>>;

        /**
         * @brief 按数值地址检查已冻结规则中的黑名单。
         * @param Address 待检查的地址。
         * @return 地址被黑名单匹配时为 true，否则为 false。
         */
        [[nodiscard]] auto IsBlacklisted(const Net::ip::address& Address) const
            -> bool;

        /**
         * @brief 读取缓存命中数；须在解析器的串行执行域调用。
         * @return 累计命中次数。
         */
        [[nodiscard]] auto HitCount() const noexcept
            -> std::uint64_t;

        /**
         * @brief 读取缓存条目数；须在解析器的串行执行域调用。
         * @return 当前缓存条目数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

        /** @brief 清空缓存；须在解析器的串行执行域调用。 */
        auto Clear()
            -> void;

    private:
        /** @brief 保存缓存、规则及维护任务的共享解析状态。 */
        std::shared_ptr<Detail::ResolverState> State_;
    };
} // namespace Prism::Network::Dns
