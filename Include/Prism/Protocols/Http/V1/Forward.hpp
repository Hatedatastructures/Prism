/**
 * @file Forward.hpp
 * @brief HTTP/1.1 正向代理请求与响应边界传输契约。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Http/ResponseFraming.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Http11
{
    struct HttpRequest;

    /**
     * @brief 序列化普通正向代理请求并处理逐跳头字段。
     * @param Raw 包含请求头及后续字节的原始输入，调用期间保持有效。
     * @param Request 已解析的请求信息；借用的字段须在调用期间保持有效。
     * @return 可转发的请求字节；CONNECT 请求或目标、头边界、分帧无效时返回空字符串。
     * @note 升级请求保留必要的 Connection 和 Upgrade 字段。
     */
    [[nodiscard]] auto BuildForwardRequest(std::string_view Raw, const HttpRequest& Request)
        -> std::string;

    /**
     * @brief 首个 HTTP/1.1 请求的消息体边界。
     */
    enum class ForwardBodyMode : std::uint8_t
    {
        /** @brief 请求没有消息体。 */
        None,
        /** @brief 请求正文由 Content-Length 定界。 */
        ContentLength,
        /** @brief 请求正文由 chunked 构建定界。 */
        Chunked,
    };

    /**
     * @brief 构造首请求边界传输所需的拥有数据。
     */
    struct ForwardRequestOptions final
    {
        /** @brief 共享持有的内层传输。 */
        SharedIoTransport Inner;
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
        -> SharedIoTransport;

    /**
     * @brief 构造响应定界传输所需的拥有数据。
     */
    struct ForwardResponseTransportOptions final
    {
        /** @brief 共享持有的内层源站连接。 */
        SharedIoTransport Inner;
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
        -> SharedIoTransport;
} // namespace Prism::Http11
