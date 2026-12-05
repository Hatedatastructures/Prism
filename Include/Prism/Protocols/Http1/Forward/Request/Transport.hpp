/**
 * @file Transport.hpp
 * @brief HTTP/1.1 首请求边界传输的公开构造契约。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Http11
{
    /**
     * @brief 首个 HTTP/1.1 请求的消息体边界。
     */
    enum class ForwardBodyMode : std::uint8_t
    {
        /** @brief 请求没有消息体。 */
        None,
        /** @brief 请求正文由 Content-Length 定界。 */
        ContentLength,
        /** @brief 请求正文由 chunked 编码定界。 */
        Chunked,
    };

    /**
     * @brief 构造首请求边界传输所需的拥有数据。
     */
    struct ForwardRequestOptions final
    {
        /** @brief 共享持有的内层传输。 */
        SharedIoCarrier Inner;
        /** @brief 已重写的请求头。 */
        std::string Header;
        /** @brief 读取请求头时同时预读的后续字节。 */
        std::vector<std::byte> Preread;
        /** @brief 预读字节耗尽后交付的读取终态；正文不足时按正文结束错误映射。 */
        Fault::Failure PrereadFailure;
        /** @brief 首个请求的正文定界方式。 */
        ForwardBodyMode BodyMode{ForwardBodyMode::None};
        /** @brief Content-Length 正文的字节数。 */
        std::uint64_t ContentLength{0};
        /** @brief 等待上游完整 101 响应后进入升级隧道。 */
        bool AwaitUpgrade{false};
    };

    /**
     * @brief 构造有界首请求转发传输。
     * @param Options 按值接收内层传输、请求头、预读数据和消息定界值。
     * @return 新传输；内层为空时返回空指针。
     * @details 非升级请求正常完成后返回 EOF。
     * @note 读取结果可同时包含数据与终态；写方向、关闭和取消委托内层。
     *       执行器与内层一致。
     */
    [[nodiscard]] auto MakeForwardRequestTransport(ForwardRequestOptions Options)
        -> SharedIoCarrier;
} // namespace Prism::Http11
