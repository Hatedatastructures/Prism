/** @file UpReq.hpp @brief 多上游 DNS 查询在异步边界持有的输入。 */
#pragma once

#include <Prism/Net/Dns/QueryType.hpp>

#include <memory>
#include <string>

namespace Prism::Network::Dns
{
    class Upstream;
}

namespace Prism::Network::Dns::Detail
{
    /** @brief DNS 查询在异步边界接管的输入及调用对象所有权。 */
    struct UpReq final
    {
        /** @brief 自有的待解析域名。 */
        std::string Domain;
        /** @brief DNS 查询类型。 */
        QType QueryType;
        /** @brief 公开门面的共享 owner；非空表示门面由 shared_ptr 持有，多上游并发查询要求非空。 */
        std::shared_ptr<Prism::Network::Dns::Upstream> FacadeOwner;
    };

} // namespace Prism::Network::Dns::Detail
