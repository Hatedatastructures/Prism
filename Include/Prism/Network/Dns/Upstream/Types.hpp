/**
 * @file Types.hpp
 * @brief DNS 上游查询结果与配置类型。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/Dns/Message/Answer.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Prism::Network::Dns
{

    namespace Net = boost::asio;

    /**
     * @struct QueryResult
     * @brief 上游查询或地址族合并后的结果。
     * @note Response 同时是唯一地址事实与热路径扫描摘要；ServerAddr 和
     *       Error 保留给 Resolver 的聚合与错误策略使用。
     */
    struct QueryResult
    {
        /** @brief 唯一地址事实与响应摘要。 */
        AnswerSet Response;
        /** @brief 记录的查询耗时，以毫秒为单位；未记录或不足一毫秒时可为零。 */
        std::uint64_t RttMs{0};
        /** @brief 与结果关联的上游地址；未记录时为空。 */
        std::string ServerAddr;
        /** @brief 失败分类及原生原因；成功为默认值。 */
        Prism::Fault::Failure Error;
    };

    /**
     * @struct UpstreamOptions
     * @brief 上游服务器、调度策略、超时和连接池容量配置。
     */
    struct UpstreamOptions
    {
        /** @brief 上游服务器列表。 */
        std::vector<Server> Servers;
        /** @brief 多上游查询策略。 */
        Mode QueryMode{Mode::Fastest};
        /** @brief 默认查询超时。 */
        std::chrono::milliseconds DefaultTimeout{4000};
        /** @brief 每个服务器允许的最大闲置连接数；零表示禁用连接池。 */
        std::size_t MaxConnsPerServer{4};
        /** @brief 每个协议连接池的闲置连接总数上限。 */
        std::size_t MaxIdleConnsPerPool{64};
    };

} // namespace Prism::Network::Dns
