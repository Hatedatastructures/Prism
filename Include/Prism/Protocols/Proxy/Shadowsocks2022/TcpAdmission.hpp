/**
 * @file TcpAdmission.hpp
 * @brief SS2022 多账户 wire 认证；候选检查不取得 quota/rate lease。
 */
#pragma once
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Binding.hpp>
#include <Prism/Protocols/Transport/Mux/RootBind.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <span>

namespace Prism::Shadowsocks2022
{
    /**
     * @brief 同步借用 Prepared 与 wire 字节做候选检查，不取 quota/rate lease。
     * @param Value 只借用到同步返回；不得在调用完成前销毁或修改 prepared credential。
     * @param Bytes 只借用到同步返回；span 的底层存储由调用者保持有效。
     * @return None 表示某个 key 完整且时间窗有效，NeedMore 表示仍需更多字节，BadAuth
     *         表示候选均失败；没有认证器、网络 executor、取消点或 stream half-close。
     */
    [[nodiscard]] auto InspectTcp(const Prepared& Value, std::span<const std::byte> Bytes)
        -> Prism::Error;

    /** @brief SS2022 TCP 接入所需的载体、路由与接入状态。 */
    struct TcpIngress final
    {
        /** @brief 共享持有的入站载体。 */
        Prism::SharedIoTransport Inbound;
        /** @brief 可选的共享 mux 根绑定。 */
        std::shared_ptr<Prism::Mux::RootBind> Mux;
        /** @brief 回放缓冲使用的字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        /** @brief 接入成功或拒绝时使用的准入状态。 */
        Prism::Contract::InboundAdmission Admission;
    };

    /**
     * @brief 在入站 executor 上依次试验 prepared 凭据并发布唯一结果。
     * @param Input 按值接收的入站资源；调用方须驱动相关执行器。
     * @param Value 借用的准备材料，须保持有效至协程完成。
     * @return 等待接入结束；成功返回 stream 或 mux 数据面，失败返回相应错误。
     * @details 可重试认证失败后回放并尝试下一个凭据。
     */
    [[nodiscard]] auto AcceptTcp(TcpIngress Input, const Prepared& Value)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>;
} // namespace Prism::Shadowsocks2022
