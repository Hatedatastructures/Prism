/**
 * @file Binding.hpp
 * @brief TUIC 私有 admission 服务绑定声明。
 */
#pragma once

#include <Prism/Protocols/Tuic/ConnAdmit.hpp>
#include <Prism/Contract/Services/Quic.hpp>

#include <string>

namespace Prism::Tuic
{

    /**
     * @brief 为 TUIC 连接组装准入、转发和观测服务。
     * @param Services 按值传入的 QUIC 网络服务。
     * @param SourceIp 用于数据报会话报告的来源地址文本。
     * @return 持有服务句柄和回调的准入服务集合。
     */
    [[nodiscard]] auto BindServices(
        Prism::Contract::QuicBindingServices Services,
        std::string SourceIp)
        -> AdmissionServices;

} // namespace Prism::Tuic
