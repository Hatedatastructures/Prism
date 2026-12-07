/**
 * @file GrpcApi.hpp
 * @brief Gun gRPC endpoint 的配置、metadata 与请求结果类型。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Transport/Gun/Wire.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Gun::Grpc
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;

    /** @brief 单条 gRPC 消息默认允许的最大载荷字节数。 */
    inline constexpr std::size_t DefaultMaxMessageBytes = 16U * 1024U * 1024U;

    /** @brief gRPC 端点的请求路径、目标和消息大小配置。 */
    struct Config final
    {
        /** @brief 请求使用的服务路径。 */
        std::string Path{"/GunService/Tun"};
        /** @brief 请求使用的目标名称。 */
        std::string Authority{"gun"};
        /** @brief 单条消息的最大载荷字节数。 */
        std::size_t MaxMessageBytes{DefaultMaxMessageBytes};
    };

    /** @brief 从 gRPC HTTP/2 请求解析出的字段。 */
    struct RequestHeaders final
    {
        /** @brief 请求路径。 */
        std::string Path;
        /** @brief 请求目标名称。 */
        std::string Authority;
        /** @brief 请求的内容类型。 */
        std::string ContentType;
        /** @brief 请求携带的 TE 值。 */
        std::string Te;
    };

    /**
     * @brief 接收单条消息载荷并返回拥有型响应载荷的处理函数。
     * @details 输入视图仅在回调期间有效。
     */
    using MessageHandler = std::function<std::vector<std::byte>(std::span<const std::byte>)>;

    /** @brief 已完整解析的 gRPC 客户端响应。 */
    struct ClientResponse final
    {
        /** @brief 响应尾部的 gRPC 状态码；未取得时默认为 1。 */
        std::uint32_t GrpcStatus{1};
        /** @brief 响应初始头字段。 */
        H2::HeaderList ResponseHeaders;
        /** @brief 响应尾部字段。 */
        H2::HeaderList Trailers;
        /** @brief 拥有型响应载荷。 */
        std::vector<std::byte> Payload;
    };

    /**
     * @brief unary client 的响应、请求/读取终态及独立关闭收尾结果。
     * @details 完整响应可与读取终态同时存在。
     */
    struct ClientOutcome final
    {
        /** @brief 完整 gRPC 响应；终态失败时仍可能保留已经完整解析的响应。 */
        std::optional<ClientResponse> Response;
        /** @brief 请求发送或响应读取的终态；干净完成时为 Success。 */
        Prism::Fault::Failure Terminal{};
        /** @brief wrapper Close 命令失败，与响应及读写终态独立。 */
        Prism::Fault::Failure CloseFailure{};
        /** @brief wrapper Activity Drain 失败，与 Close 命令结果独立。 */
        Prism::Fault::Failure DrainFailure{};
    };

    /**
     * @brief 构造 gRPC HTTP/2 请求头。
     * @param Path 请求路径，调用期间保持有效。
     * @param Authority 请求目标名称，调用期间保持有效。
     * @return 包含请求伪头和 gRPC 元数据的拥有型字段列表。
     */
    [[nodiscard]] auto MakeRequestHeaders(std::string_view Path, std::string_view Authority)
        -> H2::HeaderList;

    /**
     * @brief 解析并校验 gRPC HTTP/2 请求头。
     * @param Headers 待解析的字段列表，调用期间保持有效。
     * @return POST、scheme、路径、目标和 gRPC 内容类型有效且 TE 为空或为 trailers 时返回结果；
     *         否则返回空值。
     */
    [[nodiscard]] auto ParseRequestHeaders(const H2::HeaderList& Headers)
        -> std::optional<RequestHeaders>;

    /**
     * @brief 构造 gRPC HTTP/2 成功响应的初始头。
     * @return 拥有型响应头字段列表。
     */
    [[nodiscard]] auto MakeResponseHeaders()
        -> H2::HeaderList;

    /**
     * @brief 构造 gRPC 响应尾部。
     * @param Status 要交付的 gRPC 状态码。
     * @return 包含状态和消息字段的拥有型列表。
     */
    [[nodiscard]] auto MakeResponseTrailers(std::uint32_t Status)
        -> H2::HeaderList;
} // namespace Prism::Gun::Grpc

namespace Prism::Gun::Grpc
{

    /**
     * @brief 为载荷生成未压缩的 gRPC 消息。
     * @param Payload 待构建的载荷，调用期间保持有效。
     * @return 包含帧头和载荷的字节；载荷长度超过 32 位上限时返回空数组。
     */
    [[nodiscard]] auto EncodeMessage(std::span<const std::byte> Payload)
        -> std::vector<std::byte>;

    /**
     * @brief 将载荷构建为 gun 隧道消息。
     * @param Payload 待构建的载荷，调用期间保持有效。
     * @return 构建后的字节；长度无法表示或构建失败时返回空数组。
     */
    [[nodiscard]] auto EncodeTunMessage(std::span<const std::byte> Payload)
        -> std::vector<std::byte>;

    /**
     * @brief 解析单个 gun 隧道消息。
     * @param Message 包含字段和载荷的消息，调用期间保持有效。
     * @return 成功时返回载荷；字段标记或长度无效时返回空值。
     */
    [[nodiscard]] auto DecodeTunMessage(std::span<const std::byte> Message)
        -> std::optional<std::vector<std::byte>>;

} // namespace Prism::Gun::Grpc

namespace Prism::Gun::Grpc
{
    /**
     * @brief 构造接收 gRPC 流的载体。
     * @details 最终关闭由返回的载体负责。
     */
    class GrpcStream final
    {
    public:
        /**
         * @brief 接收 gRPC 流并完成首个请求头握手。
         * @param Lower 按值持有的下层载体；成功后由返回的载体负责关闭。
         * @param ConfigValue 按值传入的路径和消息大小配置。
         * @return 等待请求头处理结束；成功返回流载体，失败返回错误及已有的原生信息。
         * @note 失败时可能由准入 owner 保留资源以便重试；返回错误不保证已物理退休。
         */
        [[nodiscard]] static auto Accept(Prism::SharedIoTransport Lower, Config ConfigValue)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>;
    };
} // namespace Prism::Gun::Grpc
