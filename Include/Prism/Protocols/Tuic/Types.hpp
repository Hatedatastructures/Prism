/**
 * @file Types.hpp
 * @brief TUIC 协议基础类型
 * @details TUIC 是 QUIC 之上的代理协议，消息经 TLV 编码：
 *          [Ver 1B][Cmd 1B][...载荷]
 *          本测试库实现纯逻辑帧编解码（不含 QUIC 传输）。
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

    /// 协议版本
    inline constexpr std::uint8_t ProtocolVersion = 0x05;

    /// UUID 长度
    inline constexpr std::size_t UuidLen = 16;

    /// TLS exporter 令牌长度
    inline constexpr std::size_t TokenLen = 32;

    /// 认证帧长度
    inline constexpr std::size_t AuthenticateFrameLen = 2 + UuidLen + TokenLen;

    /// 命令常量（TUIC v5）
    inline constexpr std::uint8_t CmdAuthenticate = 0x00;

    inline constexpr std::uint8_t CmdConnect = 0x01;
    inline constexpr std::uint8_t CmdPacket = 0x02;
    inline constexpr std::uint8_t CmdDissociate = 0x03;
    inline constexpr std::uint8_t CmdHeartbeat = 0x04;

    /// 地址类型
    enum class AddressType : std::uint8_t
    {
        /// 域名
        Domain = 0x00,
        /// IPv4
        Ipv4 = 0x01,
        /// IPv6
        Ipv6 = 0x02,
        /// 后续分片无地址
        None = 0xFF,
    };

    /**
     * @brief TLS exporter 回调
     * @param Output 导出密钥输出缓冲区
     * @param Label 原始 UUID 标签
     * @param Context 认证密码上下文
     * @return 成功返回 true
     * @note Label 必须为原始 UUID，Context 必须为密码。
     */
    using KeyingMaterialExporter = std::function<bool(std::span<std::uint8_t> Output,
                                                       std::span<const std::uint8_t> Label,
                                                       std::string_view Context)>;

    /// TUIC v5 认证帧
    struct AuthenticateFrame
    {
        std::array<std::uint8_t, UuidLen> Uuid{};
        std::array<std::uint8_t, TokenLen> Token{};
    };

    /// 目标地址
    struct Address
    {
        /// 地址类型
        AddressType Type{AddressType::Domain};
        /// 主机；解析出的 IPv4/IPv6 使用数值文本，域名保留协议文本。
        std::string Host;
        /// 端口
        std::uint16_t Port{0};
    };

    /** @brief 一个完整接收包；association、地址和载荷均由结果拥有。 */
    struct ReceivedDatagram final
    {
        std::uint16_t AssocId{0};
        Address Target{};
        DatagramPayload Payload{};
    };

    /** @brief 一个拥有型发送请求；调用方显式指定 association、地址和载荷。 */
    struct DatagramSendRequest final
    {
        DatagramSendRequest(std::uint16_t Association, Address Target, DatagramPayload Bytes)
            : AssocId(Association), Destination(std::move(Target)), Payload(std::move(Bytes))
        {
        }

        DatagramSendRequest(std::uint16_t Association, Address Target,
            const std::vector<std::uint8_t>& Bytes)
            : AssocId(Association), Destination(std::move(Target)),
              Payload(Bytes.begin(), Bytes.end())
        {
        }

        std::uint16_t AssocId;
        Address Destination;
        DatagramPayload Payload;
    };

    /// Tuic 消息
    struct Message
    {
        /// 命令
        std::uint8_t Cmd{CmdConnect};
        /// 会话关联 ID（packet/dissociate）
        std::uint16_t AssocId{0};
        /// 包 ID（packet）
        std::uint16_t PktId{0};
        /// 分片总数（packet）
        std::uint8_t FragTotal{1};
        /// 分片序号（packet）
        std::uint8_t FragId{0};
        /// 载荷长度（packet）
        std::uint16_t Size{0};
        /// 目标地址
        Address dst;
        /// 载荷
        DatagramPayload payload;
    };

} // namespace Prism::Tuic
