/**
 * @file Wire.hpp
 * @brief smux 小端帧构建与解析。
 * @details 帧头含版本、命令、长度和流标识。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Multiplex/Framing.hpp>
#include <Prism/Protocols/Multiplex/Smux/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace Prism::Mux::Smux::Detail
{

    /**
     * @brief 拼接 smux 帧头和负载。
     * @param Header 原样构建的帧头；长度字段不会按负载重新计算。
     * @param Payload 调用期间借用的负载数据。
     * @return 拥有的帧头和负载字节；不校验两者长度是否一致。
     */
    [[nodiscard]] auto Build(const FrameHeader& Header, std::span<const std::uint8_t> Payload = {})
        -> std::vector<std::uint8_t>;

    /**
     * @brief 构造 SYN 帧
     * @param StreamId 流标识符
     * @return 8 字节帧
     */
    [[nodiscard]] auto BuildSyn(std::uint32_t StreamId)
        -> std::array<std::uint8_t, FrameHdrsize>;

    /**
     * @brief 构造 FIN 帧
     * @param StreamId 流标识符
     * @return 8 字节帧
     */
    [[nodiscard]] auto BuildFin(std::uint32_t StreamId)
        -> std::array<std::uint8_t, FrameHdrsize>;

    /**
     * @brief 构造 PSH（数据）帧
     * @param StreamId 流标识符
     * @param Payload 负载
     * @return 完整帧；负载超限时为空。
     */
    [[nodiscard]] auto BuildPush(std::uint32_t StreamId, std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 将 PSH（数据）帧写入可复用缓冲，避免逐帧堆分配。
     * @param StreamId 流标识符。
     * @param Payload 调用期间借用的负载。
     * @param[out] Output 接收完整帧的可复用缓冲；负载超限时清空。
     */
    auto BuildPushInto(std::uint32_t StreamId, std::span<const std::uint8_t> Payload,
        std::vector<std::uint8_t>& Output)
        -> void;

    /**
     * @brief 解析输入开头的 8 字节帧头。
     * @param Data 待解析的字节；不足帧头长度时返回 NeedMore。
     * @param[out] Output 接收帧头；失败时可能已部分更新。
     * @return 帧头不足返回 NeedMore，字段非法返回相应错误，成功返回 None。
     */
    [[nodiscard]] auto ParseHeader(std::span<const std::uint8_t> Data, FrameHeader& Output)
        -> Error;

    /**
     * @brief 校验负载长度（smux 无额外负载内容校验）
     * @param Frame 帧头
     * @param Data 负载数据
     * @return 长度不足返回 NeedMore，超报返回 BadLength，否则返回 None
     */
    [[nodiscard]] auto ParsePayload(FrameHeader& Frame, std::span<const std::uint8_t> Data)
        -> Error;

    /**
     * @brief 供共享会话使用的 smux 帧策略。
     * @details 无独立 RST，重置使用 FIN 帧。
     */
    struct Codec
    {
        /** @brief smux 帧头类型。 */
        using FrameType = FrameHeader;

        /** @brief 帧头长度，单位为字节。 */
        static inline constexpr std::size_t HeaderLen = FrameHdrsize;

        /** @brief 单帧负载长度上限，单位为字节。 */
        static inline constexpr std::size_t MaxPayloadLen = MaxFrameLength;

        /** @brief 是否允许在未收到 SYN 时隐式建立流；smux 不允许。 */
        static inline constexpr bool AllowsImplicitOpen = false;

        /**
         * @brief 由帧头计算负载长度
         * @param Frame 帧头
         * @return 负载长度
         */
        [[nodiscard]] static auto PayloadLen(const FrameType& Frame) noexcept
            -> std::size_t
        {
            return Frame.length;
        }

        /**
         * @brief 解析输入开头的 smux 帧头。
         * @param Data 待解析字节。
         * @param[out] Output 接收帧头；失败时可能已部分更新。
         * @return 不足帧头长度返回 NeedMore，版本或命令非法返回相应错误，成功返回 None。
         */
        static auto ParseHeader(std::span<const std::uint8_t> Data, FrameType& Output)
            -> Error
        {
            return Prism::Mux::Smux::Detail::ParseHeader(Data, Output);
        }

        /**
         * @brief 校验负载长度是否与帧头一致。
         * @param Frame 提供负载长度的帧头。
         * @param Data 待校验的负载字节。
         * @return 长度不足返回 NeedMore，超出返回 BadLength，相等返回 None。
         */
        static auto ParsePayload(FrameType& Frame, std::span<const std::uint8_t> Data)
            -> Error
        {
            return Prism::Mux::Smux::Detail::ParsePayload(Frame, Data);
        }

        /**
         * @brief 帧事件判定
         * @param Frame 帧头
         * @return 流事件（syn=开流 / fin=半关 / Push=数据 / 其余=rst）
         */
        [[nodiscard]] static auto FrameEvent(const FrameType& Frame) noexcept
            -> Mux::StreamEvent
        {
            switch (Frame.cmd)
            {
            case Command::Syn:
                return Mux::StreamEvent::Open;
            case Command::Fin:
                return Mux::StreamEvent::Fin;
            case Command::Push:
                return Mux::StreamEvent::Data;
            default:
                return Mux::StreamEvent::Rst; // nop 忽略
            }
        }

        /**
         * @brief 将 NOP 映射为会话控制动作。
         * @param Frame 帧头。
         * @return NOP 返回忽略动作，其他帧交给流状态机。
         */
        [[nodiscard]] static auto Control(const FrameType& Frame)
            -> Mux::ControlAction
        {
            if (Frame.cmd == Command::Nop)
            {
                return {Mux::ControlKind::Ignore, {}};
            }
            return {};
        }

        /**
         * @brief 取帧流标识
         * @param Frame 帧头
         * @return 流标识符
         */
        [[nodiscard]] static auto FrameStreamId(const FrameType& Frame) noexcept
            -> std::uint32_t
        {
            return Frame.StreamId;
        }

        /**
         * @brief 构造开流帧（SYN）
         * @param Id 流标识符
         * @return 完整帧
         */
        [[nodiscard]] static auto BuildOpen(std::uint32_t Id)
            -> std::vector<std::uint8_t>
        {
            const auto Frame = Prism::Mux::Smux::Detail::BuildSyn(Id);
            return {Frame.begin(), Frame.end()};
        }

        /**
         * @brief 将数据帧（PSH）写入可复用缓冲。
         * @param Id 流标识符。
         * @param Data 调用期间借用的负载。
         * @param[out] Output 接收完整帧的可复用缓冲。
         */
        static auto BuildDataInto(std::uint32_t Id, std::span<const std::uint8_t> Data,
            std::vector<std::uint8_t>& Output)
            -> void
        {
            Prism::Mux::Smux::Detail::BuildPushInto(Id, Data, Output);
        }

        /**
         * @brief 构造 FIN 帧（半关）
         * @param Id 流标识符
         * @return 完整帧
         */
        [[nodiscard]] static auto BuildFin(std::uint32_t Id)
            -> std::vector<std::uint8_t>
        {
            const auto Frame = Prism::Mux::Smux::Detail::BuildFin(Id);
            return {Frame.begin(), Frame.end()};
        }

        /**
         * @brief 构造用于近似重置的 FIN 帧。
         * @param Id 流标识符。
         * @return 拥有的完整 FIN 帧。
         * @warning smux 协议无 RST 帧，以 FIN 帧近似。语义差异：
         *          本端 Reset() 后丢弃流，但对端收到的是 FIN（半关），
         *          仍可继续向本端数据帧——上层必须按"半关"而非"重置"
         *          处理对端行为，测试断言需留意。
         */
        [[nodiscard]] static auto BuildRst(std::uint32_t Id)
            -> std::vector<std::uint8_t>
        {
            return BuildFin(Id);
        }
    };

    static_assert(Mux::FrameCodec<Codec>, "Smux::Codec 必须满足 FrameCodec");

} // namespace Prism::Mux::Smux::Detail
