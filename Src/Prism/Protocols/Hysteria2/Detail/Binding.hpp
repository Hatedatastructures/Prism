/**
 * @file Binding.hpp
 * @brief Hysteria2 私有 admission 服务绑定声明。
 */
#pragma once

#include <Prism/Protocols/Hysteria2/ConnAdmit.hpp>
#include <Prism/Contract/Services/Quic.hpp>

namespace Prism::Hysteria2
{

    /**
     * @brief 从 QUIC 绑定服务构造 Hysteria2 准入服务。
     * @param Services 按值接收的网络、转发和流量服务。
     * @return 持有相关服务的准入服务集合。
     */
    [[nodiscard]] auto BindServices(Prism::Contract::QuicBindingServices Services)
        -> AdmissionServices;

} // namespace Prism::Hysteria2
