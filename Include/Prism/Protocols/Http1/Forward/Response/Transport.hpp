/**
 * @file Transport.hpp
 * @brief HTTP/1.1 源站响应定界传输的公开构造契约。
 */

#pragma once

#include <memory>

#include <Prism/Foundation/Utility/Http/RspFraming.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Http11
{
    /**
     * @brief 构造响应定界传输所需的拥有数据。
     */
    struct ForwardResponseTransportOptions final
    {
        /** @brief 共享持有的内层源站连接。 */
        SharedIoCarrier Inner;
        /** @brief 请求方法及升级响应的定界选项。 */
        ForwardResponseFramingOptions Framing;
    };

    /**
     * @brief 构造源站响应定界传输。
     * @param Options 内层源站连接与请求响应语义。
     * @return 定界后的传输；Inner 为空时返回空指针。
     * @details 非升级响应正常完成后返回 EOF。
     * @note 读取结果可同时包含数据与 EOF；关闭、取消和半关闭委托内层连接。
     */
    [[nodiscard]] auto MakeForwardResponseTransport(ForwardResponseTransportOptions Options)
        -> SharedIoCarrier;
} // namespace Prism::Http11
