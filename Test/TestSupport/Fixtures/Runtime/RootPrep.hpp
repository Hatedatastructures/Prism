/**
 * @file RootPrep.hpp
 * @brief 测试多路复用根创建所需的准入准备。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Transport/MuxRootTicket.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace Prism::Testing::MuxRoot
{
    /** @brief 保存已准备的入站准入和根创建请求。 */
    struct PreparedCreate final
    {
        /** @brief 准入成功后持有的入站 owner。 */
        std::optional<Prism::Contract::InboundAdmission> Admission;
        /** @brief 已准备并等待交给根绑定的创建请求。 */
        std::optional<Prism::Contract::MuxRootTicket> Request;
    };

    /**
     * @brief 准备入站准入及根创建请求。
     * @param Inbound 转入准入和根数据面的传输载体。
     * @param UseState 根创建使用的代际占用状态。
     * @return 等待准备完成；成功时交付准入与请求，失败时交付准备或拒绝错误。
     */
    inline auto PrepareCreate(Prism::SharedIoTransport Inbound,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        -> boost::asio::awaitable<std::expected<PreparedCreate, Prism::Fault::Failure>>
    {
        auto Reserved = co_await Prism::Contract::InboundAdmission::Prepare(Inbound);
        if (!Reserved)
            co_return std::unexpected(Reserved.error());
        auto Admission = std::move(*Reserved);
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Protocol = Prism::Contract::ProtocolType::AnyTls;
        Plane.Root = Prism::Contract::MuxRootDataPlane{std::move(Inbound), {}};
        auto Request = Prism::Contract::MuxRootTicket::Prepare(Admission.RootCreateOwner(),
            std::move(UseState), std::move(Plane));
        if (!Request)
        {
            const auto Failure = Request.error();
            if (Plane.HasTransport())
            {
                const auto Rejected = co_await Admission.Reject(std::move(Plane), Failure);
                if (!Rejected)
                {
                    co_return std::unexpected(Rejected.error());
                }
                co_return std::unexpected(Failure);
            }
            const auto Rejected = co_await Admission.Reject(Failure);
            if (!Rejected)
            {
                co_return std::unexpected(Rejected.error());
            }
            co_return std::unexpected(Failure);
        }
        co_return PreparedCreate{std::move(Admission), std::move(*Request)};
    }
} // namespace Prism::Testing::MuxRoot
