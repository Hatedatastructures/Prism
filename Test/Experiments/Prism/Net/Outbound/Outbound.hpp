/**
 * @file Outbound.hpp
 * @brief 实验用的路由查询和出站拨号组合。
 */

#pragma once

#include <cstdint>
#include <memory>
#include <string_view>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Dialer/Egress.hpp>
#include "../Route/Route.hpp"
#include <Prism/Network/Transport/IoTransport.hpp>

namespace Prism::Experiments::Outbound
{

    namespace Net = boost::asio;

    /** @brief 描述一次实验出站拨号。 */
    struct Target
    {
        /** @brief 目标主机或域名。 */
        std::string_view Host;
        /** @brief 目标端口。 */
        std::uint16_t Port{0};
        /** @brief 是否跳过反向路由查询。 */
        bool Positive{false};
    };

    /** @brief 根据实验路由表选择目标并拨号。 */
    class Outbound
    {
    public:
        /**
         * @brief 创建实验出站拨号器。
         * @param Executor 拨号执行器。
         * @param Routes 共享的实验路由表。
         */
        explicit Outbound(Net::any_io_executor Executor,
                          std::shared_ptr<Prism::Experiments::Routing::RouteTable> Routes)
            : Ex_(std::move(Executor)), Routes_(std::move(Routes))
        {
        }

        /**
         * @brief 按目标及路由选择端点并拨号。
         * @param TargetValue 借用的拨号目标，目标及其主机文本须保持至协程完成。
         * @param[out] ErrorCode 接收地址或拨号错误，成功时为空。
         * @return 等待拨号结束并返回载体；失败时返回空指针。
         * @details 未强制正向时查询路由表。
         */
        [[nodiscard]] auto Dial(const Target& TargetValue, std::error_code& ErrorCode)
            -> Net::awaitable<SharedIoTransport>
        {
            std::string_view DialHost = TargetValue.Host;
            std::uint16_t DialPort = TargetValue.Port;
            if (!TargetValue.Positive && Routes_)
            {
                if (const auto Route = Routes_->Lookup(TargetValue.Host); Route.has_value())
                {
                    DialHost = Route->Host;
                    DialPort = Route->Port;
                }
            }
            if (DialPort == 0)
            {
                ErrorCode = make_error_code(Error::BadAddress);
                co_return nullptr;
            }
            Prism::Network::DialEgress Dialer({Ex_, {}, std::chrono::seconds(10)});
            auto Dialed = co_await Dialer.Connect(
                {Prism::Network::ParseHost(DialHost).value_or(Prism::Network::Host{}), DialPort});
            if (!Dialed)
            {
                ErrorCode = make_error_code(Error::IoError);
                co_return nullptr;
            }
            ErrorCode.clear();
            co_return std::move(*Dialed);
        }

    private:
        /** @brief 执行拨号操作的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 共享的路由表，可为空。 */
        std::shared_ptr<Prism::Experiments::Routing::RouteTable> Routes_;
    };

} // namespace Prism::Experiments::Outbound
