/**
 * @file Types.hpp
 * @brief TUIC 协议基础类型。
 * @details 包含认证、地址和数据报类型。
 * @note 参考 TUIC 协议规范。
 */

#pragma once

#include <boost/container/small_vector.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Tuic
{

    /** @brief 常见数据报内联到协议 owner 中，超出 2 KiB 时回退堆存储。 */
    using DatagramPayload = boost::container::small_vector<std::uint8_t, 2048>;

    /** @brief TUIC 协议版本。 */
    inline constexpr std::uint8_t ProtocolVersion = 0x05;

    /** @brief UUID 长度（字节）。 */
    inline constexpr std::size_t UuidLen = 16;

    /** @brief TLS exporter 令牌长度（字节）。 */
    inline constexpr std::size_t TokenLen = 32;

    /** @brief 认证帧长度（字节）。 */
    inline constexpr std::size_t AuthenticateFrameLen = 2 + UuidLen + TokenLen;

    /** @brief 认证命令的编码值。 */
    inline constexpr std::uint8_t CmdAuthenticate = 0x00;

    /** @brief 连接命令的编码值。 */
    inline constexpr std::uint8_t CmdConnect = 0x01;
    /** @brief 数据报命令的编码值。 */
    inline constexpr std::uint8_t CmdPacket = 0x02;
    /** @brief 解除关联命令的编码值。 */
    inline constexpr std::uint8_t CmdDissociate = 0x03;
    /** @brief 心跳命令的编码值。 */
    inline constexpr std::uint8_t CmdHeartbeat = 0x04;

    /** @brief 表示 TUIC 地址的编码类型。 */
    enum class AddressType : std::uint8_t
    {
        /** @brief 域名。 */
        Domain = 0x00,
        /** @brief IPv4 地址。 */
        Ipv4 = 0x01,
        /** @brief IPv6 地址。 */
        Ipv6 = 0x02,
        /** @brief 后续分片没有地址。 */
        None = 0xFF,
    };

    /**
     * @brief 导出 TLS 会话密钥材料的回调。
     * @param Output 接收导出结果的缓冲，仅在调用期间借用。
     * @param Label 原始 UUID 标签，仅在调用期间借用。
     * @param Context 认证密码上下文，仅在调用期间借用。
     * @return 导出成功返回 true，失败返回 false。
     */
    using KeyingMaterialExporter = std::function<bool(
        std::span<std::uint8_t> Output, std::span<const std::uint8_t> Label, std::string_view Context)>;

    /** @brief 表示 TUIC v5 认证帧。 */
    struct AuthenticateFrame
    {
        /** @brief 用户 UUID。 */
        std::array<std::uint8_t, UuidLen> Uuid{};
        /** @brief TLS exporter 导出的认证令牌。 */
        std::array<std::uint8_t, TokenLen> Token{};
    };

    /** @brief 表示 TUIC 目标地址。 */
    struct Address
    {
        /** @brief 地址的编码类型。 */
        AddressType Type{AddressType::Domain};
        /** @brief 主机；解析出的 IPv4 和 IPv6 使用数值文本，域名保留协议文本。 */
        std::string Host;
        /** @brief 主机端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 一个完整接收包；association、地址和载荷均由结果拥有。 */
    struct ReceivedDatagram final
    {
        /** @brief 数据报所属的关联标识。 */
        std::uint16_t AssocId{0};
        /** @brief 数据报携带的地址。 */
        Address Target{};
        /** @brief 接收到的载荷。 */
        DatagramPayload Payload{};
    };

    /** @brief 一个拥有型发送请求；调用方显式指定 association、地址和载荷。 */
    struct DatagramSendRequest final
    {
        /**
         * @brief 创建拥有载荷的数据报发送请求。
         * @param Association 数据报所属的关联标识。
         * @param Target 按值移交的目标地址。
         * @param Bytes 按值移交的载荷。
         */
        DatagramSendRequest(std::uint16_t Association, Address Target, DatagramPayload Bytes)
            : AssocId(Association), Destination(std::move(Target)), Payload(std::move(Bytes))
        {
        }

        /**
         * @brief 创建数据报发送请求并复制载荷。
         * @param Association 数据报所属的关联标识。
         * @param Target 按值移交的目标地址。
         * @param Bytes 调用期间借用并复制的载荷。
         */
        DatagramSendRequest(std::uint16_t Association, Address Target, const std::vector<std::uint8_t>& Bytes)
            : AssocId(Association), Destination(std::move(Target)), Payload(Bytes.begin(), Bytes.end())
        {
        }

        /** @brief 数据报所属的关联标识。 */
        std::uint16_t AssocId;
        /** @brief 数据报的目标地址。 */
        Address Destination;
        /** @brief 待发送的载荷。 */
        DatagramPayload Payload;
    };

    /** @brief 表示解析或待编码的 TUIC 消息。 */
    struct Message
    {
        /** @brief 消息命令字节。 */
        std::uint8_t Cmd{CmdConnect};
        /** @brief 数据报或解除关联命令的关联标识。 */
        std::uint16_t AssocId{0};
        /** @brief 数据报的包标识。 */
        std::uint16_t PktId{0};
        /** @brief 数据报的分片总数。 */
        std::uint8_t FragTotal{1};
        /** @brief 当前数据报的分片序号。 */
        std::uint8_t FragId{0};
        /** @brief 数据报载荷长度（字节）。 */
        std::uint16_t Size{0};
        /** @brief 数据报或连接的目标地址。 */
        Address dst;
        /** @brief 数据报载荷。 */
        DatagramPayload payload;
    };

} // namespace Prism::Tuic
