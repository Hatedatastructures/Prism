/**
 * @file Xudp.hpp
 * @brief VLESS XUDP（CommandMux）数据面解析与 UDP relay
 * @note 对齐 metacubex/sing-vmess v0.2.5 `xudp.go` / `mux.go` 的 wire：
 *          - 帧头 [2B Length][2B SessionId][1B Status][1B Option]
 *          - Length = 4 + body；body = [Network 1B][port-first AddrPort][globalID?]
 *          - payload 长度位于 body 之后，独立 2B 大端
 *          - 地址族：IPv4=0x01 / Fqdn=0x02 / IPv6=0x03；端口先于地址族字节
 *          - New 帧携带目标；Keep 短帧（Length=4）沿用会话已存目标
 *          - 非 End 帧携带 OptionError 时解析返回协议错误；OptionData 未置位时无载荷
 * @note 回包帧使用长格式（network + 源地址），与 sing 服务端 writePacketFrame 对齐。
 */

#pragma once
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Vless::Xudp
{

    namespace Net = boost::asio;

    /** @brief XUDP 帧状态。 */
    enum class Status : std::uint8_t
    {
        /** @brief 请求创建关联的帧。 */
        New = 1,
        /** @brief 继续已有关联的帧。 */
        Keep = 2,
        /** @brief 结束关联的帧。 */
        End = 3,
        /** @brief 保活帧。 */
        KeepAlive = 4,
    };

    /** @brief 帧携带数据载荷。 */
    inline constexpr std::uint8_t OptionData = 0x01U;
    /** @brief 帧携带错误标志。 */
    inline constexpr std::uint8_t OptionError = 0x02U;
    /** @brief XUDP 帧中的 UDP 网络类型。 */
    inline constexpr std::uint8_t NetworkUdp = 0x02U;
    /** @brief XUDP 帧中的 IPv4 地址族。 */
    inline constexpr std::uint8_t FamilyIpv4 = 0x01U;
    /** @brief XUDP 帧中的域名地址族。 */
    inline constexpr std::uint8_t FamilyFqdn = 0x02U;
    /** @brief XUDP 帧中的 IPv6 地址族。 */
    inline constexpr std::uint8_t FamilyIpv6 = 0x03U;
    /** @brief 帧内 16 位载荷长度允许的最大字节数。 */
    inline constexpr std::size_t MaxDatagram = 65535U;
    /** @brief 上游回包超时常量。 */
    inline constexpr auto ResponseTimeout = std::chrono::seconds(5);

    /**
     * @struct Frame
     * @brief 解析后的 XUDP 帧
     */
    struct Frame final
    {
        /** @brief 帧所属的会话标识。 */
        std::uint16_t SessionId{0};
        /** @brief 帧状态。 */
        Status StatusValue{Status::Keep};
        /** @brief 本帧是否携带目标地址。 */
        bool HasTarget{false};
        /** @brief 本帧解析出的目标地址。 */
        Prism::Network::Target Target;
        /** @brief 本帧拥有的载荷字节。 */
        std::vector<std::uint8_t> Payload;
    };

    /** @brief 拥有型地址解析结果及实际消费长度。 */
    struct Address final
    {
        /** @brief 解析出的目标地址。 */
        Prism::Network::Target Target;
        /** @brief 消费的地址字节数。 */
        std::size_t Consumed{0};
    };

    /**
     * @brief 解析 port-first 地址（[Port 2B BE][Family 1B][Addr body]）。
     * @param Data 借用的地址 wire。
     * @return 拥有的目标与准确 Consumed；不足或非法返回空，不执行 I/O。
     * @note 地址之后允许保留 globalID 等尾随字节。
     */
    [[nodiscard]] auto ReadAddress(std::span<const std::uint8_t> Data)
        -> std::optional<Address>;

    /**
     * @brief 从入站传输读取并解析一条 XUDP 帧。
     * @param Inbound 协程共享持有的入站传输。
     * @return 等待读帧结束；成功返回帧，失败返回协议或传输错误。
     * @note 本次读取禁用超出当前字段长度的预读。
     */
    [[nodiscard]] auto ReadFrame(Prism::SharedIoTransport Inbound)
        -> Net::awaitable<std::expected<Frame, Prism::Fault::Failure>>;

    /** @brief 一条完整回包；Payload 只借用到同步构建返回。 */
    struct Reply final
    {
        /** @brief 回包所属的会话标识。 */
        std::uint16_t SessionId;
        /** @brief 回包源地址。 */
        Net::ip::udp::endpoint Source;
        /** @brief 同步构建期间借用的载荷。 */
        std::span<const std::uint8_t> Payload;
    };

    /**
     * @brief 同步构建一条 XUDP UDP 回包。
     * @param Value 回包信息；载荷只借用至返回。
     * @return 拥有的完整 wire；载荷超出上限时返回空缓冲。
     */
    [[nodiscard]] auto EncodeReply(Reply Value)
        -> std::vector<std::byte>;
    /**
     * @brief 构建指定会话的 XUDP End 控制帧。
     * @param Id 会话标识。
     * @return 拥有的控制帧 wire。
     */
    [[nodiscard]] auto EncodeEnd(std::uint16_t Id)
        -> std::vector<std::byte>;
} // namespace Prism::Vless::Xudp
