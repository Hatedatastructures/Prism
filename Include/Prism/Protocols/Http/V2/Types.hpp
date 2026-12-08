/**
 * @file Types.hpp
 * @brief HTTP/2 会话使用的稳定类型和事件合同。
 * @details 帧与 HPACK 构建模型由实现侧持有。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace Prism::Http2
{

    /** @brief HTTP/2 头字段，分别保存字段名和字段值。 */
    struct Header final
    {
        /** @brief 头字段名称；此值类型不转换大小写。 */
        std::string Name;
        /** @brief 头字段值。 */
        std::string Value;
    };

    /** @brief 保留协议顺序的 HTTP/2 头列表。 */
    using HeaderList = std::vector<Header>;

    /** @brief 要发送的 HTTP/2 设置项；会话同步构建，不保留该对象。 */
    struct SettingsEntry final
    {
        /** @brief SETTINGS 参数编号。 */
        std::uint16_t Id{0};
        /** @brief SETTINGS 参数值。 */
        std::uint32_t Value{0};
    };

    /** @brief 头压缩表大小的 SETTINGS 参数编号。 */
    inline constexpr std::uint16_t SettingsHeaderTableSize = 0x1;
    /** @brief 是否启用服务端推送的 SETTINGS 参数编号。 */
    inline constexpr std::uint16_t SettingsEnablePush = 0x2;
    /** @brief 并发流数量上限的 SETTINGS 参数编号。 */
    inline constexpr std::uint16_t SettingsMaxConcurrentStreams = 0x3;
    /** @brief 初始流窗口大小的 SETTINGS 参数编号。 */
    inline constexpr std::uint16_t SettingsInitialWindowSize = 0x4;
    /** @brief 最大帧大小的 SETTINGS 参数编号。 */
    inline constexpr std::uint16_t SettingsMaxFrameSize = 0x5;
    /** @brief 头列表大小上限的 SETTINGS 参数编号。 */
    inline constexpr std::uint16_t SettingsMaxHeaderListSize = 0x6;

    /** @brief 大帧数据面广告的单帧载荷上限。 */
    inline constexpr std::uint32_t WideDataFrameBytes = 65'536U;
    /** @brief 大窗口配置通告的初始接收流窗口，以字节计。 */
    inline constexpr std::uint32_t WideReceiveStreamWindow = 4U * 1024U * 1024U;
    /** @brief 大帧/大窗口 SETTINGS 组合；TLS 承载的 h2 数据面统一广告。 */
    inline constexpr std::array<SettingsEntry, 2> WideDataSettings{
        SettingsEntry{SettingsMaxFrameSize, WideDataFrameBytes},
        SettingsEntry{SettingsInitialWindowSize, WideReceiveStreamWindow}};

    /** @brief 提交或装配 DATA 的结果。 */
    enum class SubmitDataStatus : std::uint8_t
    {
        /** @brief 完整数据已装配或入队，非空载荷已扣除发送窗口。 */
        Accepted,
        /** @brief 窗口不足，未排帧、扣窗口或保留数据；等待可写后重试。 */
        Blocked,
        /** @brief 流发送方向或连接写入方向已关闭。 */
        Closed,
        /** @brief 流标识、状态或载荷参数无效。 */
        Invalid
    };

    /** @brief 一帧待装配的 DATA，载荷只借用到同步装配返回。 */
    struct OutboundDataFrame final
    {
        /** @brief DATA 所属的流标识。 */
        std::int32_t StreamId{0};
        /** @brief 调用方持有的载荷，只借用到同步装配返回。 */
        std::span<const std::byte> Data;
        /** @brief 是否随 DATA 关闭本地发送半边。 */
        bool EndStream{false};
    };

    /** @brief DATA 接收额度的归还时机；Deferred 要求消费方在实际消费或丢弃后确认。 */
    enum class ReceiveCreditPolicy : std::uint8_t
    {
        /** @brief 接收 DATA 时自动归还接收额度。 */
        Automatic,
        /** @brief 由消费方在消费或丢弃 DATA 后确认额度。 */
        Deferred
    };

    /** @brief HTTP/2 无错误终止码。 */
    inline constexpr std::uint32_t ErrorNoError = 0x0;
    /** @brief HTTP/2 协议错误码。 */
    inline constexpr std::uint32_t ErrorProtocol = 0x1;
    /** @brief HTTP/2 内部错误码。 */
    inline constexpr std::uint32_t ErrorInternal = 0x2;
    /** @brief HTTP/2 流控错误码。 */
    inline constexpr std::uint32_t ErrorFlowControl = 0x3;
    /** @brief HTTP/2 流已关闭错误码。 */
    inline constexpr std::uint32_t ErrorStreamClosed = 0x5;
    /** @brief HTTP/2 帧大小错误码。 */
    inline constexpr std::uint32_t ErrorFrameSize = 0x6;
    /** @brief HTTP/2 拒绝流错误码。 */
    inline constexpr std::uint32_t ErrorRefusedStream = 0x7;
    /** @brief HTTP/2 取消错误码。 */
    inline constexpr std::uint32_t ErrorCancel = 0x8;
    /** @brief HTTP/2 头压缩错误码。 */
    inline constexpr std::uint32_t ErrorCompression = 0x9;

    /** @brief 远端关闭接收方向或重置 HTTP/2 stream 的事件种类。 */
    enum class StreamReceiveClosureKind : std::uint8_t
    {
        /** @brief 远端发送结束，只关闭接收半边。 */
        EndStream,
        /** @brief 远端发送了流重置。 */
        Reset
    };

    /**
     * @brief 远端 stream 接收关闭事件。
     * @details Reset 的错误码为零时仍表示重置。
     */
    struct StreamReceiveClosure final
    {
        /** @brief 已关闭接收方向的流标识。 */
        std::int32_t StreamId{0};
        /** @brief 远端结束或重置的事件类型。 */
        StreamReceiveClosureKind Kind{StreamReceiveClosureKind::EndStream};
        /** @brief 远端重置携带的错误码。 */
        std::uint32_t ErrorCode{0};
    };

} // namespace Prism::Http2
