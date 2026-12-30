/**
 * @file Options.hpp
 * @brief Mux root 的正式 wire、service 与代次选项。
 */
#pragma once
#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Relay.hpp>
#include <Prism/Protocols/Multiplex/Types.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

namespace Prism::Mux
{
    /** @brief sing-mux 根连接使用的目标主机名。 */
    inline constexpr std::string_view DestinationHost = "sp.mux.sing-box.arpa";
    /** @brief sing-mux 根连接使用的目标端口。 */
    inline constexpr std::uint16_t DestinationPort = 444;

    /**
     * @brief 判断网络目标是否请求建立 sing-mux 根连接。
     * @param Host 目标域名文本。
     * @param Port 目标主机端口。
     * @return 域名和端口都匹配 magic destination 时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsDestination(const std::string_view Host, const std::uint16_t Port) noexcept
        -> bool
    {
        return Port == DestinationPort && Host == DestinationHost;
    }

    /**
     * @brief 将协议名称解析为固定的 wire 类型。
     * @param Value 区分大小写的协议名称。
     * @return Auto、Smux、Yamux 或 H2Mux 对应的类型；其他名称返回空值。
     */
    [[nodiscard]] inline auto ParseMode(const std::string_view Value) noexcept
        -> std::optional<Mode>
    {
        if (Value == "Auto")
            return Mode::Auto;
        if (Value == "Smux")
            return Mode::Smux;
        if (Value == "Yamux")
            return Mode::Yamux;
        if (Value == "H2Mux")
            return Mode::H2Mux;
        return {};
    }

    /**
     * @brief 获取 wire 类型的名称。
     * @param Value 待查询的类型。
     * @return 已知类型的静态名称；未知枚举值返回 Unknown。
     */
    [[nodiscard]] inline auto ModeName(const Mode Value) noexcept
        -> std::string_view
    {
        switch (Value)
        {
        case Mode::Auto:
            return "Auto";
        case Mode::Smux:
            return "Smux";
        case Mode::Yamux:
            return "Yamux";
        case Mode::H2Mux:
            return "H2Mux";
        }
        return "Unknown";
    }

    /** @brief 子流转发与关闭处理的值报告；不转移子流或其资源所有权。 */
    struct ChildReport final
    {
        /** @brief 子流任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity;
        /** @brief 子流请求的目标地址。 */
        Prism::Network::Target Target;
        /** @brief 子流的转发结果。 */
        Prism::Network::Relay::Result Relay;
    };

    /**
     * @brief 绑定时固定的 root engine 选项。
     * @details 服务与认证状态属于同一代次。
     */
    struct RootOpts final
    {
        /** @brief 接受的 wire 类型；Auto 接受协商出的受支持类型。 */
        Mode Wire{Mode::Auto};
        /** @brief 每条根连接的子流数上限；已占用槽位保留至子流退休。 */
        std::size_t MaxStreams{1024};
        /** @brief 子流拨号、中继及流量观察所用服务。 */
        Prism::Contract::StreamServices Services;
        /** @brief 为子流预约账户配额的入站能力。 */
        Prism::Account::StreamAdmission Admission;
        /** @brief 本绑定所属代次的使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief 接收子流处理的值报告；调用时子流资源可能尚未退休。 */
        std::function<void(ChildReport)> Observe;
    };
} // namespace Prism::Mux
