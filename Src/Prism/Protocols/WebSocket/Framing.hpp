/**
 * @file Framing.hpp
 * @brief WebSocket 帧 wire 类型与构建与解析接口。
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Ws::Detail
{
    /** @brief 计算 WebSocket Accept 值时追加的协议 GUID。 */
    inline constexpr std::string_view WsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    /** @brief SHA-1 摘要长度，单位为字节。 */
    inline constexpr std::size_t Sha1Len = 20;
    /** @brief Base64 编码的 Accept 值长度，单位为字节。 */
    inline constexpr std::size_t AcceptLen = 28;
    /** @brief 帧掩码长度，单位为字节。 */
    inline constexpr std::size_t MaskLen = 4;

    /** @brief WebSocket 帧操作码。 */
    enum class Opcode : std::uint8_t
    {
        /** @brief 消息的延续帧。 */
        Continuation = 0x0,
        /** @brief 文本帧。 */
        Text = 0x1,
        /** @brief 二进制帧。 */
        Binary = 0x2,
        /** @brief 关闭控制帧。 */
        Close = 0x8,
        /** @brief Ping 控制帧。 */
        Ping = 0x9,
        /** @brief Pong 控制帧。 */
        Pong = 0xA,
    };

    /** @brief 解析后的 WebSocket 帧头。 */
    struct FrameHeader final
    {
        /** @brief 是否为消息的最后一帧。 */
        bool Fin{false};
        /** @brief 帧操作码。 */
        std::uint8_t Opcode{0};
        /** @brief 载荷是否带掩码。 */
        bool Masked{false};
        /** @brief 载荷长度，单位为字节。 */
        std::uint64_t PayloadLen{0};
        /** @brief 完整帧头长度，包含可选掩码，单位为字节。 */
        std::size_t HeaderLen{0};
        /** @brief 帧头中的掩码；无掩码时保持零值。 */
        std::array<std::uint8_t, MaskLen> MaskKey{};
    };

    /** @brief 构建未掩码帧所需的输入。 */
    struct FrameInput final
    {
        /** @brief 待构建帧的操作码。 */
        Opcode op{Opcode::Binary};
        /** @brief 是否设置最后一帧标志。 */
        bool Fin{true};
        /** @brief 待构建的借用载荷。 */
        std::span<const std::byte> payload;
    };

    /** @brief 带掩码相位的复制输入。 */
    struct MaskCopyInput final
    {
        /** @brief 接收掩码结果的缓冲区。 */
        std::span<std::byte> Destination;
        /** @brief 待处理的源字节。 */
        std::span<const std::byte> Source;
        /** @brief 循环使用的四字节掩码。 */
        std::span<const std::uint8_t, MaskLen> Key;
        /** @brief 源字节相对于掩码起始位置的偏移。 */
        std::size_t MaskOffset{0};
    };

    /**
     * @brief 根据客户端密钥计算 Sec-WebSocket-Accept。
     * @param Key 客户端提供的 Sec-WebSocket-Key 值。
     * @return 成功返回 28 字节 Base64 文本，构建失败返回空字符串。
     */
    [[nodiscard]] auto ComputeAccept(std::string_view Key)
        -> std::string;

    /**
     * @brief 解析并验证 WebSocket 帧头。
     * @param Input 包含帧头的输入字节，不要求包含载荷。
     * @param[out] Header 接收解析字段；失败时可能已被部分写入。
     * @return 帧头完整且有效时返回 true，数据不足或帧头无效时返回 false。
     */
    [[nodiscard]] auto ParseFrameHeader(std::span<const std::byte> Input, FrameHeader& Header)
        -> bool;

    /**
     * @brief 原地应用四字节循环掩码。
     * @param[in,out] Data 待处理的字节。
     * @param Key 使用的掩码。
     */
    auto ApplyMask(std::span<std::byte> Data, std::span<const std::uint8_t, MaskLen> Key)
        -> void;

    /**
     * @brief 复制字节并按指定相位应用循环掩码。
     * @param Input 源、目标和掩码；目标过小时不写入。源与目标可相同或互不重叠。
     */
    auto ApplyMaskCopy(MaskCopyInput Input)
        -> void;

    /**
     * @brief 构建未掩码的 WebSocket 帧。
     * @param FrameValue 帧操作码、标志和载荷。
     * @param[out] Output 接收帧的缓冲区。
     * @return 返回写入字节数；帧参数无效或缓冲区不足时返回零。
     */
    [[nodiscard]] auto EncodeFrame(const FrameInput& FrameValue, std::span<std::byte> Output)
        -> std::size_t;
} // namespace Prism::Ws::Detail
