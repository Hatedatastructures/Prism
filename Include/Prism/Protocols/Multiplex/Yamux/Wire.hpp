/**
 * @file Wire.hpp
 * @brief yamux 大端帧构建与解析。
 * @details 长度字段的含义取决于帧类型。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Multiplex/Framing.hpp>
#include <Prism/Protocols/Multiplex/Yamux/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace Prism::Mux::Yamux::Detail
{

    /**
     * @brief 构建帧头为 12 字节大端序数组
     * @param Header 帧头
     * @return 构建后的字节数组
     */
    [[nodiscard]] auto BuildHeader(const FrameHeader& Header) noexcept
        -> std::array<std::uint8_t, FrameHdrsize>;

    /**
     * @brief 构造完整帧（帧头 + 载荷）
     * @param Header 帧头（Data 的 length 自动填充）
     * @param Payload 载荷
     * @return 完整帧；负载长度超过 32 位上限时为空。
     */
    [[nodiscard]] auto Build(const FrameHeader& Header, std::span<const std::uint8_t> Payload = {})
        -> std::vector<std::uint8_t>;

    /**
     * @brief 构造 WindowUpdate 帧（SYN/ACK 打开/确认流）
     * @param FlagsValue 标志位
     * @param StreamId 流标识符
     * @param Delta 窗口增量
     * @return 12 字节帧
     */
    [[nodiscard]] auto BuildWinupd(Flags FlagsValue, std::uint32_t StreamId, std::uint32_t Delta) noexcept
        -> std::array<std::uint8_t, FrameHdrsize>;

    /**
     * @brief 构造普通窗口更新帧
     * @param StreamId 流标识符
     * @param Delta 已消费的窗口增量
     * @return 12 字节窗口更新帧
     */
    [[nodiscard]] auto BuildWindowUpdate(std::uint32_t StreamId, std::uint32_t Delta)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 构造 Ping 帧
     * @param FlagsValue 标志位（SYN 请求 / ACK 响应）
     * @param PingId 心跳标识
     * @return 12 字节帧
     */
    [[nodiscard]] auto BuildPing(Flags FlagsValue, std::uint32_t PingId) noexcept
        -> std::array<std::uint8_t, FrameHdrsize>;

    /**
     * @brief 构造 Data 帧
     * @param FlagsValue 标志位（none/SYN/FIN/RST）
     * @param StreamId 流标识符
     * @param Payload 载荷
     * @return 完整帧；负载长度超过 32 位上限时返回空缓冲。
     * @throws std::bad_alloc 分配帧缓冲失败。
     */
    [[nodiscard]] auto BuildData(Flags FlagsValue, std::uint32_t StreamId,
        std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 将完整帧写入可复用缓冲，避免逐帧堆分配。
     * @param Header 帧头（Data 的 length 自动填充）。
     * @param Payload 载荷。
     * @param[out] Output 接收完整帧的可复用缓冲；超限时清空。
     */
    auto BuildInto(const FrameHeader& Header, std::span<const std::uint8_t> Payload,
        std::vector<std::uint8_t>& Output)
        -> void;

    /**
     * @brief 构造 Data(FIN) 帧
     * @param StreamId 流标识符
     * @return 12 字节帧
     */
    [[nodiscard]] auto BuildFin(std::uint32_t StreamId) noexcept
        -> std::array<std::uint8_t, FrameHdrsize>;

    /**
     * @brief 解析 12 字节帧头
     * @param Data 待解析的字节，不足 12 字节时返回 NeedMore。
     * @param[out] Output 接收帧头；失败时可能已部分更新。
     * @return 成功返回 None；版本、类型或标志无效时返回相应错误。
     */
    [[nodiscard]] auto ParseHeader(std::span<const std::uint8_t> Data, FrameHeader& Output) noexcept
        -> Error;

    /**
     * @brief 校验负载（yamux 不执行额外负载内容校验）
     * @param 1 未使用的帧头。
     * @param 2 未使用的负载字节。
     * @return 始终返回 None；帧长度预算由共享会话帧循环处理
     */
    [[nodiscard]] auto ParsePayload(FrameHeader&, std::span<const std::uint8_t>)
        -> Error;

    /**
     * @brief 供共享会话使用的 yamux 帧策略。
     * @details 普通窗口更新作为会话控制帧。
     */
    struct Codec
    {
        /** @brief 解析与状态机共用的帧头类型。 */
        using FrameType = FrameHeader;

        /** @brief yamux 帧头长度，以字节计。 */
        static inline constexpr std::size_t HeaderLen = FrameHdrsize;

        /** @brief 共享帧循环允许的最大单帧负载，以字节计。 */
        static inline constexpr std::size_t MaxPayloadLen = 16 * 1024 * 1024;

        /** @brief 是否允许没有显式开流帧的隐式流。 */
        static inline constexpr bool AllowsImplicitOpen = false;

        /** @brief 数据发送是否受每流窗口约束。 */
        static inline constexpr bool UsesFlowControl = true;

        /** @brief 是否支持用 RST 拒绝单条入站流。 */
        static inline constexpr bool CanRejectIncomingStream = true;

        /** @brief Data 帧的 FIN 是否可与有效负载同时出现。 */
        static inline constexpr bool FinCanCarryPayload = true;

        /** @brief 每条新流的初始发送窗口，以字节计。 */
        static inline constexpr std::uint32_t InitialWindow = DefaultWindow;

        /** @brief 累计消费到该字节数时归还一次流级信用。 */
        static inline constexpr std::uint32_t ReceiveCreditBatch = 64 * 1024;

        /**
         * @brief 由帧头计算负载长度
         * @param Frame 帧头
         * @return 负载长度（非 Data 帧恒为 0）
         */
        [[nodiscard]] static auto PayloadLen(const FrameType& Frame) noexcept
            -> std::size_t
        {
            if (Frame.Type == MessageType::Data)
            {
                return Frame.length;
            }
            return 0;
        }

        /**
         * @brief 解析输入开头的 yamux 帧头。
         * @param Data 待解析字节；不足 FrameHdrsize 时返回 NeedMore。
         * @param[out] Output 接收帧头；失败时可能已部分更新。
         * @return 成功返回 None；版本、类型或标志无效时返回相应错误。
         */
        static auto ParseHeader(std::span<const std::uint8_t> Data, FrameType& Output)
            -> Error
        {
            return Prism::Mux::Yamux::Detail::ParseHeader(Data, Output);
        }

        /**
         * @brief 解析负载
         * @param Frame 帧头
         * @param Data 负载字节
         * @return 始终返回 None；帧长度预算由共享会话帧循环处理
         */
        static auto ParsePayload(FrameType& Frame, std::span<const std::uint8_t> Data)
            -> Error
        {
            return Prism::Mux::Yamux::Detail::ParsePayload(Frame, Data);
        }

        /**
         * @brief 帧事件判定
         * @param Frame 帧头
         * @return WindowUpdate 的 SYN、RST、FIN 依次映射开流、重置、半关；
         *         Data 的 SYN、FIN、RST 依次映射开流、半关、重置，普通 Data 为数据，其余为 Rst。
         */
        [[nodiscard]] static auto FrameEvent(const FrameType& Frame) noexcept
            -> Mux::StreamEvent
        {
            if (Frame.Type == MessageType::WindowUpdate && HasFlag(Frame.flag, Flags::Syn))
            {
                return Mux::StreamEvent::Open;
            }
            if (Frame.Type == MessageType::WindowUpdate && HasFlag(Frame.flag, Flags::Rst))
            {
                return Mux::StreamEvent::Rst;
            }
            if (Frame.Type == MessageType::WindowUpdate && HasFlag(Frame.flag, Flags::Fin))
            {
                return Mux::StreamEvent::Fin;
            }
            if (Frame.Type == MessageType::Data)
            {
                if (HasFlag(Frame.flag, Flags::Syn))
                {
                    return Mux::StreamEvent::Open;
                }
                if (HasFlag(Frame.flag, Flags::Fin))
                {
                    return Mux::StreamEvent::Fin;
                }
                if (HasFlag(Frame.flag, Flags::Rst))
                {
                    return Mux::StreamEvent::Rst;
                }
                return Mux::StreamEvent::Data;
            }
            return Mux::StreamEvent::Rst; // 控制帧由 Control 处理。
        }

        /**
         * @brief 将 Yamux 控制帧映射为会话动作。
         * @param Frame 已解析的帧头。
         * @return 普通窗口更新或 Ping ACK 返回忽略；带流标记的窗口更新交状态机；
         *         Ping SYN 返回应答；GoAway 映射停止开流或远端错误；非法控制帧返回协议错误。
         */
        [[nodiscard]] static auto Control(const FrameType& Frame)
            -> Mux::ControlAction
        {
            if (Frame.Type == MessageType::WindowUpdate)
            {
                if (!HasFlag(Frame.flag, Flags::Syn) && !HasFlag(Frame.flag, Flags::Fin) &&
                    !HasFlag(Frame.flag, Flags::Rst))
                {
                    return {Mux::ControlKind::Ignore, {}};
                }
                return {};
            }
            if (Frame.Type == MessageType::Ping)
            {
                if (Frame.StreamId != 0U)
                {
                    return {Mux::ControlKind::ProtocolError, {}};
                }
                if (HasFlag(Frame.flag, Flags::Syn))
                {
                    const auto Reply = BuildPing(Flags::Ack, Frame.length);
                    return {Mux::ControlKind::Reply, std::vector<std::uint8_t>(Reply.begin(), Reply.end())};
                }
                return {Mux::ControlKind::Ignore, {}};
            }
            if (Frame.Type == MessageType::GoAway)
            {
                if (Frame.StreamId != 0U)
                {
                    return {Mux::ControlKind::ProtocolError, {}};
                }
                if (Frame.length == 0U)
                {
                    return {Mux::ControlKind::StopOpening, {}};
                }
                if (Frame.length == 2U)
                {
                    return {Mux::ControlKind::RemoteError, {}};
                }
                return {Mux::ControlKind::ProtocolError, {}};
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
         * @brief 判断是否为窗口更新帧
         * @param Frame 待判断帧
         * @return 类型为 WindowUpdate 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsWindowUpdate(const FrameType& Frame) noexcept
            -> bool
        {
            return Frame.Type == MessageType::WindowUpdate;
        }

        /**
         * @brief 判断窗口更新是否同时终止流。
         * @param Frame 待判断帧。
         * @return 窗口更新带 FIN 或 RST 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsWindowTerminal(const FrameType& Frame) noexcept
            -> bool
        {
            return Frame.Type == MessageType::WindowUpdate &&
                (HasFlag(Frame.flag, Flags::Fin) || HasFlag(Frame.flag, Flags::Rst));
        }

        /**
         * @brief 判断是否为远端新流窗口声明
         * @param Frame 待判断帧
         * @return 窗口更新或数据帧带 SYN 且不带 ACK 时为 true，否则为 false。
         */
        [[nodiscard]] static auto IsOpenFrame(const FrameType& Frame) noexcept
            -> bool
        {
            if (Frame.Type == MessageType::WindowUpdate)
            {
                return HasFlag(Frame.flag, Flags::Syn) && !HasFlag(Frame.flag, Flags::Ack);
            }
            return Frame.Type == MessageType::Data && HasFlag(Frame.flag, Flags::Syn) &&
                !HasFlag(Frame.flag, Flags::Ack);
        }

        /**
         * @brief 判断是否为流打开确认
         * @param Frame 待判断帧
         * @return 窗口更新带 ACK 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsWindowAck(const FrameType& Frame) noexcept
            -> bool
        {
            return Frame.Type == MessageType::WindowUpdate && HasFlag(Frame.flag, Flags::Ack);
        }

        /**
         * @brief 读取窗口增量
         * @param Frame 待判断帧
         * @return Length 字段
         */
        [[nodiscard]] static auto WindowDelta(const FrameType& Frame) noexcept
            -> std::uint32_t
        {
            return Frame.length;
        }

        /**
         * @brief 取得远端为本端发送方向声明的窗口
         * @param Frame 远端开流帧
         * @return WindowUpdate 返回初始窗口加帧中增量；其他类型返回初始窗口。
         */
        [[nodiscard]] static auto OpenSendWindow(const FrameType& Frame) noexcept
            -> std::uint64_t
        {
            if (Frame.Type == MessageType::WindowUpdate)
            {
                return static_cast<std::uint64_t>(DefaultWindow) + Frame.length;
            }
            return DefaultWindow;
        }

        /**
         * @brief 构造开流帧（双方已拥有初始窗口，增量为零）
         * @param Id 流标识符
         * @return 完整帧
         */
        [[nodiscard]] static auto BuildOpen(std::uint32_t Id)
            -> std::vector<std::uint8_t>
        {
            const auto Frame = Prism::Mux::Yamux::Detail::BuildWinupd(Flags::Syn, Id, 0);
            return {Frame.begin(), Frame.end()};
        }

        /**
         * @brief 构造新流窗口确认帧
         * @param Id 流标识符
         * @return WindowUpdate(ACK) 帧
         */
        [[nodiscard]] static auto BuildOpenAck(std::uint32_t Id)
            -> std::vector<std::uint8_t>
        {
            const auto Frame = Prism::Mux::Yamux::Detail::BuildWinupd(Flags::Ack, Id, 0);
            return {Frame.begin(), Frame.end()};
        }

        /**
         * @brief 构造接收窗口归还帧
         * @param Id 流标识符
         * @param Delta 已消费的字节数
         * @return 完整窗口更新帧
         */
        [[nodiscard]] static auto BuildWindowUpdate(std::uint32_t Id, std::uint32_t Delta)
            -> std::vector<std::uint8_t>
        {
            return Prism::Mux::Yamux::Detail::BuildWindowUpdate(Id, Delta);
        }

        /**
         * @brief 将 Data 帧写入可复用缓冲。
         * @param Id 流标识符。
         * @param Data 载荷。
         * @param[out] Output 接收完整帧的可复用缓冲。
         */
        static auto BuildDataInto(std::uint32_t Id, std::span<const std::uint8_t> Data,
            std::vector<std::uint8_t>& Output)
            -> void
        {
            const FrameHeader Header{
                .Type = MessageType::Data,
                .flag = Flags::None,
                .StreamId = Id,
            };
            Prism::Mux::Yamux::Detail::BuildInto(Header, Data, Output);
        }

        /**
         * @brief 构造 FIN 帧（Data+FIN，半关）
         * @param Id 流标识符
         * @return 完整帧
         */
        [[nodiscard]] static auto BuildFin(std::uint32_t Id)
            -> std::vector<std::uint8_t>
        {
            const auto Frame = Prism::Mux::Yamux::Detail::BuildFin(Id);
            return {Frame.begin(), Frame.end()};
        }

        /**
         * @brief 构造 RST 帧（Data+RST，重置流）
         * @param Id 流标识符
         * @return 完整帧
         */
        [[nodiscard]] static auto BuildRst(std::uint32_t Id)
            -> std::vector<std::uint8_t>
        {
            return Prism::Mux::Yamux::Detail::BuildData(Flags::Rst, Id, {});
        }
    };

    static_assert(Mux::FrameCodec<Codec>, "Yamux::Codec 必须满足 FrameCodec");

} // namespace Prism::Mux::Yamux::Detail
