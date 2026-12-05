/**
 * @file Frame.hpp
 * @brief HTTP/2 帧头和帧载荷编解码。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Http2/Types.hpp>

namespace Prism::Http2::Detail
{

    /** @brief HTTP/2 wire 帧类型。 */
    enum class FrameType : std::uint8_t
    {
        /** @brief 携带流数据的 DATA 帧。 */
        Data = 0x0,
        /** @brief 开始头字段块的 HEADERS 帧。 */
        Headers = 0x1,
        /** @brief 携带流优先级信息的 PRIORITY 帧。 */
        Priority = 0x2,
        /** @brief 终止流的 RST_STREAM 帧。 */
        RstStream = 0x3,
        /** @brief 交换连接参数的 SETTINGS 帧。 */
        Settings = 0x4,
        /** @brief 声明服务端推送的 PUSH_PROMISE 帧。 */
        PushPromise = 0x5,
        /** @brief 检测连接或确认往返的 PING 帧。 */
        Ping = 0x6,
        /** @brief 通知连接将停止接收新流的 GOAWAY 帧。 */
        Goaway = 0x7,
        /** @brief 增加流控窗口的 WINDOW_UPDATE 帧。 */
        WindowUpdate = 0x8,
        /** @brief 继续头字段块的 CONTINUATION 帧。 */
        Continuation = 0x9,
    };

    /**
     * @brief HTTP/2 帧编码参数。
     * @details 两段载荷均借用至编码调用结束。
     */
    struct FrameParameters
    {
        /** @brief 帧类型。 */
        FrameType Type;
        /** @brief 帧标志位。 */
        std::uint8_t Flags;
        /** @brief 流标识，编码时只保留低 31 位。 */
        std::uint32_t StreamId;
        /** @brief 第一段载荷。 */
        std::span<const std::byte> Payload;
        /** @brief 紧随第一段载荷写入的第二段载荷。 */
        std::span<const std::byte> Tail{};
    };

    /** @brief HTTP/2 帧标志位；相同位可随帧类型表示不同含义。 */
    enum FrameFlag : std::uint8_t
    {
        /** @brief 未设置标志位。 */
        FlagNone = 0x0,
        /** @brief 发送方结束该流的发送方向。 */
        FlagEndStream = 0x1,
        /** @brief 当前帧结束头字段块。 */
        FlagEndHeaders = 0x4,
        /** @brief 载荷包含填充长度，之后可有填充字节。 */
        FlagPadded = 0x8,
        /** @brief HEADERS 载荷包含优先级信息。 */
        FlagPriority = 0x20,
        /** @brief 帧是对同类请求的确认。 */
        FlagAck = 0x1,
        /** @brief SETTINGS 帧确认已收到的设置。 */
        FlagSettingsAck = 0x1,
    };

    /** @brief 保存 HTTP/2 九字节帧头的解析字段。 */
    struct FrameHeader
    {
        /** @brief 载荷长度，以字节计，wire 中为 24 位。 */
        std::uint32_t Length{0};
        /** @brief 帧类型。 */
        FrameType Type{FrameType::Data};
        /** @brief 与帧类型相关的标志位。 */
        std::uint8_t Flags{0};
        /** @brief wire 中的 31 位流标识。 */
        std::uint32_t StreamId{0};
    };


    /** @brief 保存 GOAWAY 的末流标识、错误码和调试数据。 */
    struct GoawayParams
    {
        /** @brief 最后处理的流标识。 */
        std::uint32_t LastStreamId{0};
        /** @brief GOAWAY 错误码。 */
        std::uint32_t ErrorCode{0};
        /** @brief 随帧发送的调试数据。 */
        std::vector<std::byte> Debug;
    };

    /** @brief 保存 WINDOW_UPDATE 的窗口增量。 */
    struct WindowUpdateParams
    {
        /** @brief wire 中的 31 位窗口增量。 */
        std::uint32_t Increment{0};
    };

    /** @brief 保存 RST_STREAM 的错误码。 */
    struct RstStreamParams
    {
        /** @brief RST_STREAM 错误码。 */
        std::uint32_t ErrorCode{0};
    };

    /// 帧头大小（固定 9 字节）
    constexpr std::size_t FrameHeaderSize = 9;

    /// 最大帧载荷（默认 16384）
    constexpr std::size_t DefaultFramePayload = 16384;

    /// 初始流窗口（65535）
    constexpr std::uint32_t DefaultInitialWindow = 65535;

    /// 连接流 ID（0）
    constexpr std::uint32_t ConnectionStreamId = 0;

    /**
     * @brief 校验仅凭 9 字节帧头即可确定的载荷长度约束。
     * @param Header 待检查的帧头。
     * @return 长度符合已知帧类型约束或帧类型未知时为 true，否则为 false。
     * @details 不检查流 ID 或载荷字段语义。
     */
    [[nodiscard]] constexpr auto HasValidFrameLength(const FrameHeader &Header) noexcept
        -> bool
    {
        switch (Header.Type)
        {
        case FrameType::Data:
            return (Header.Flags & FlagPadded) == 0 || Header.Length >= 1;
        case FrameType::Headers:
        {
            std::uint32_t Required = 0U;
            if ((Header.Flags & FlagPadded) != 0)
                Required += 1U;
            if ((Header.Flags & FlagPriority) != 0)
                Required += 5U;
            return Header.Length >= Required;
        }
        case FrameType::Priority:
            return Header.Length == 5;
        case FrameType::RstStream:
        case FrameType::WindowUpdate:
            return Header.Length == 4;
        case FrameType::Settings:
            if ((Header.Flags & FlagAck) != 0)
                return Header.Length == 0;
            return Header.Length % 6 == 0;
        case FrameType::PushPromise:
            if ((Header.Flags & FlagPadded) != 0)
                return Header.Length >= 5U;
            return Header.Length >= 4U;
        case FrameType::Ping:
            return Header.Length == 8;
        case FrameType::Goaway:
            return Header.Length >= 8;
        case FrameType::Continuation:
        default:
            return true;
        }
    }

    /**
     * @brief 编码 24 位长度
     * @param Length 长度值；只编码低 24 位。
     * @param Output 输出缓冲区（3 字节）
     */
    auto EncodeLen24(
        std::uint32_t Length,
        std::span<std::byte, 3> Output) noexcept
        -> void;

    /**
     * @brief 解码 24 位长度
     * @param Input 输入缓冲区（3 字节）
     * @return 长度值
     */
    [[nodiscard]] auto DecodeLen24(
        std::span<const std::byte, 3> Input) noexcept
        -> std::uint32_t;

    /**
     * @brief 编码 31 位流 ID / 窗口增量
     * @param Value 待编码值；只编码低 31 位。
     * @param Output 输出缓冲区（4 字节）
     */
    auto EncodeU31(
        std::uint32_t Value,
        std::span<std::byte, 4> Output) noexcept
        -> void;

    /**
     * @brief 编码 32 位错误码
     * @param ErrorCode 错误码
     * @param Output 输出缓冲区（4 字节）
     */
    auto EncodeU32(
        std::uint32_t ErrorCode,
        std::span<std::byte, 4> Output) noexcept
        -> void;

    /**
     * @brief 解码 31 位值
     * @param Input 输入缓冲区（至少 4 字节）
     * @return 低 31 位的值；不足四字节时为零。
     */
    [[nodiscard]] auto DecodeU31(
        std::span<const std::byte> Input) noexcept
        -> std::uint32_t;

    /**
     * @brief 解码 32 位错误码
     * @param Input 输入缓冲区（至少 4 字节）
     * @return 32 位值；不足返回 0
     */
    [[nodiscard]] auto DecodeU32(
        std::span<const std::byte> Input) noexcept
        -> std::uint32_t;

    /**
     * @brief 构建包含两段载荷的帧。
     * @param Params 帧类型、标志位、流 ID 与借用的载荷。
     * @return 完整帧字节；载荷总长度超过 24 位上限时为空。
     */
    [[nodiscard]] auto BuildFrame(const FrameParameters &Params)
        -> std::vector<std::byte>;

    /**
     * @brief 将帧追加到拥有型缓冲；超出 wire 长度限制时不修改缓冲。
     * @param[in,out] Output 接收追加帧的缓冲。
     * @param Params 帧参数；两段借用载荷均不得与 Output 的存储重叠。
     * @return 追加成功为 true；载荷总长超过 24 位上限时为 false。
     * @note 容量超限或分配失败时抛出异常，不修改原有字节。
     */
    [[nodiscard]] auto AppendFrame(std::vector<std::byte> &Output, const FrameParameters &Params)
        -> bool;

    /**
     * @brief 解析帧头
     * @param Data 输入（至少 9 字节）
     * @return 解析后的帧头；不足返回 std::nullopt
     */
    [[nodiscard]] auto ParseFrameHeader(
        std::span<const std::byte> Data)
        -> std::optional<FrameHeader>;

    /**
     * @brief 编码 SETTINGS 参数
     * @param Entries 参数列表
     * @return 按输入顺序编码的载荷字节。
     * @note 不校验设置项的编号或值。
     */
    [[nodiscard]] auto EncodeSettings(
        std::span<const SettingsEntry> Entries)
        -> std::vector<std::byte>;

    /**
     * @brief 解码 SETTINGS 载荷
     * @param Data 载荷字节
     * @return 参数列表；长度不是 6 的倍数时返回 std::nullopt。
     * @note 不校验设置项的编号或值。
     */
    [[nodiscard]] auto DecodeSettings(
        std::span<const std::byte> Data)
        -> std::optional<std::vector<SettingsEntry>>;

    /**
     * @brief 编码 WINDOW_UPDATE 载荷
     * @param Increment 窗口增量
     * @return 4 字节载荷
     */
    [[nodiscard]] auto EncodeWindowUpdate(std::uint32_t Increment)
        -> std::array<std::byte, 4>;

    /**
     * @brief 编码 RST_STREAM 载荷
     * @param ErrorCode 错误码
     * @return 4 字节载荷
     */
    [[nodiscard]] auto EncodeRstStream(std::uint32_t ErrorCode)
        -> std::array<std::byte, 4>;

    /**
     * @brief 编码 GOAWAY 载荷
     * @param Params GOAWAY 参数
     * @return 载荷字节
     * @details 当前实现将错误码按 31 位编码。
     */
    [[nodiscard]] auto EncodeGoaway(const GoawayParams &Params)
        -> std::vector<std::byte>;


} // namespace Prism::Http2::Detail
