/**
 * @file FrameDispatch.hpp
 * @brief HTTP/2 输入帧分发和协议校验 owner。
 */

#pragma once

#include <Prism/Protocols/Http/V2/Detail/ConnectionState.hpp>
#include <Prism/Protocols/Http/V2/Detail/StreamControl.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Http2::Detail
{

    /** @brief 维护 HPACK 动态表与头字段构建与解析状态的协作者。 */
    class CodecState;

    /** @brief HTTP/2 内部使用的 SETTINGS 和 GOAWAY 事件回调。 */
    struct ControlCallbacks
    {
        /** @brief 处理非 ACK SETTINGS 时同步调用；参数仅在回调期间有效。 */
        std::function<void(const std::vector<SettingsEntry>&)> OnSettings;
        /** @brief 处理 GOAWAY 时同步调用；参数仅在回调期间有效。 */
        std::function<void(const GoawayParams&)> OnGoaway;
    };

    /** @brief 帧处理器借用的连接、构建与解析和事件状态。 */
    struct ProcessorState final
    {
        /** @brief 连接输入和输出状态。 */
        ConnState& Connection;
        /** @brief HPACK 构建与解析状态。 */
        CodecState& Codec;
        /** @brief 流管理状态。 */
        StreamCtrl& Streams;
        /** @brief 外层会话事件接收者。 */
        Session& Events;
        /** @brief 内部控制事件接收者。 */
        ControlCallbacks& Controls;
    };

    /** @brief 一个待解析的头块及其流信息。 */
    struct HeaderEvent final
    {
        /** @brief 头块所属流标识。 */
        std::uint32_t StreamId{0};
        /** @brief 头块是否结束远端发送方向。 */
        bool EndStream{false};
        /** @brief 借用的 HPACK 头块。 */
        std::span<const std::byte> Block;
    };

    /** @class FrameProc
     *  @brief 把完整帧转换为流事件、控制事件和状态变化。
     */
    class FrameProc final
    {
    public:
        /**
         * @brief 创建引用会话状态的帧处理器。
         * @param State 组成状态的引用，均须在处理器使用期间保持有效。
         */
        explicit FrameProc(ProcessorState State);

        /**
         * @brief 在读取载荷前校验 HEADERS 与 CONTINUATION 的帧序列。
         * @param Header 待检查的帧头。
         * @param[in,out] ErrorCode 序列无效时接收协议错误。
         * @return 序列有效返回 true，否则返回 false。
         */
        [[nodiscard]] auto ValidateHeaderSequence(const FrameHeader& Header, std::error_code& ErrorCode) const
            -> bool;

        /**
         * @brief 分发完整帧并更新相应协议状态。
         * @param Header 已解析的帧头。
         * @param Payload 帧载荷，仅在调用期间借用。
         * @param[in,out] ErrorCode 处理失败时接收错误。
         * @return 处理成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto Dispatch(const FrameHeader& Header, std::span<const std::byte> Payload,
            std::error_code& ErrorCode)
            -> bool;

    private:
        /** @brief 保存待 CONTINUATION 补全的头块及所属流。 */
        struct HeaderContinuation
        {
            /** @brief 待续接头块所属的流 ID。 */
            std::uint32_t StreamId{0};
            /** @brief 完整头块是否结束远端发送方向。 */
            bool EndStream{false};
            /** @brief 已复制的头块前缀，等待 CONTINUATION 补全。 */
            std::vector<std::byte> Block;
            /** @brief 已接收的 CONTINUATION 帧计数。 */
            std::size_t ContinuationCount{0};
        };

        /**
         * @brief 校验并处理 DATA 帧。
         * @param Header 已解析的帧头。
         * @param Payload 帧载荷，仅在调用期间借用。
         * @param[out] ErrorCode 失败时写入协议错误。
         * @return 帧有效并处理完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto OnDataFrame(const FrameHeader& Header, std::span<const std::byte> Payload,
            std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 校验 HEADERS 帧并开始或完成头块处理。
         * @param Header 已解析的帧头。
         * @param Payload 帧载荷，仅在调用期间借用。
         * @param[out] ErrorCode 失败时写入协议错误。
         * @return 接受帧或等待 CONTINUATION 时返回 true。
         */
        [[nodiscard]] auto OnHeadersFrame(const FrameHeader& Header, std::span<const std::byte> Payload,
            std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 续接当前头块并在 END_HEADERS 时完成解析。
         * @param Header 已解析的 CONTINUATION 帧头。
         * @param Payload 帧载荷，仅在调用期间借用。
         * @param[out] ErrorCode 失败时写入协议错误。
         * @return 续接顺序有效且处理成功时返回 true。
         */
        [[nodiscard]] auto OnContinuationFrame(const FrameHeader& Header, std::span<const std::byte> Payload,
            std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 解析完整头块并发布头字段事件。
         * @param Event 完整的头块、流 ID 和结束标记。
         * @param[out] ErrorCode 解析或流校验失败时写入错误。
         * @return 解析并分发成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto FinishHeaders(const HeaderEvent& Event, std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 校验并应用连接级或流级 WINDOW_UPDATE。
         * @param Header 已解析的帧头。
         * @param Payload 4 字节窗口增量，仅在调用期间借用。
         * @param[out] ErrorCode 失败时写入协议错误。
         * @return 更新成功或已关闭流可忽略时返回 true。
         */
        [[nodiscard]] auto OnWindowUpdate(const FrameHeader& Header, std::span<const std::byte> Payload,
            std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 校验 SETTINGS，应用对端设置并排队 ACK。
         * @param Header 已解析的帧头。
         * @param Payload 设置项字节，仅在调用期间借用。
         * @param[out] ErrorCode 失败时写入协议或长度错误。
         * @return 设置有效或 ACK 合法时返回 true。
         */
        [[nodiscard]] auto OnSettingsFrame(const FrameHeader& Header, std::span<const std::byte> Payload,
            std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 校验 PING，并在请求帧时排队 ACK。
         * @param Header 已解析的帧头。
         * @param Payload 8 字节不透明数据，仅在调用期间借用。
         * @param[out] ErrorCode 失败时写入协议或长度错误。
         * @return PING 合法时返回 true，否则返回 false。
         */
        [[nodiscard]] auto OnPingFrame(const FrameHeader& Header, std::span<const std::byte> Payload,
            std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 校验并处理对端 RST_STREAM 帧与快速重置限速。
         * @param Header 已解析的帧头。
         * @param Payload 4 字节错误码，仅在调用期间借用。
         * @param[out] ErrorCode 校验或限速失败时写入错误。
         * @return 处理成功或已关闭流可忽略时返回 true，否则返回 false。
         */
        [[nodiscard]] auto OnRstStreamFrame(const FrameHeader& Header, std::span<const std::byte> Payload,
            std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 记录一次对端 RST_STREAM 并检查单秒速率上限。
         * @param[out] ErrorCode 超过速率上限时写入协议错误。
         * @return 未超限时返回 true，超过上限返回 false。
         */
        [[nodiscard]] auto RecordPeerReset(std::error_code& ErrorCode)
            -> bool;

        /** @brief 提供帧输入、输出和流控状态的连接。 */
        ConnState& Connection_;
        /** @brief 维护 HPACK 状态的构建与解析器。 */
        CodecState& Codec_;
        /** @brief 提供流校验、窗口和关闭事件的流控制器。 */
        StreamCtrl& Streams_;
        /** @brief 接收头字段、数据和关闭事件的会话。 */
        Session& Events_;
        /** @brief 接收 SETTINGS 与 GOAWAY 的内部回调。 */
        ControlCallbacks& Controls_;
        /** @brief 等待 CONTINUATION 补全的头块。 */
        std::optional<HeaderContinuation> PendingHeaders_;
        /** @brief 当前对端 RST_STREAM 速率统计窗口的起点。 */
        std::chrono::steady_clock::time_point ResetWindowStart_{};
        /** @brief 当前 1 秒窗口内收到的对端 RST_STREAM 帧计数。 */
        std::size_t ResetWindowCount_{0U};
    };

} // namespace Prism::Http2::Detail
