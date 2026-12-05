/**
 * @file Codec.hpp
 * @brief 多路复用会话使用的帧事件和编解码策略约束。
 * @note 各协议策略负责具体的帧格式与错误判定。
 */

#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>

namespace Prism::Mux
{

    /** @brief 帧策略映射到共享 session 的流事件。 */
    enum class StreamEvent
    {
        /** @brief 新建流。 */
        Open,
        /** @brief 数据到达。 */
        Data,
        /** @brief 写方向半关。 */
        Fin,
        /** @brief 流重置。 */
        Rst,
    };

    /** @brief 帧策略交给会话处理的控制动作。 */
    enum class ControlKind
    {
        /** @brief 帧属于普通流事件。 */
        Stream,
        /** @brief 无需进一步处理的控制帧。 */
        Ignore,
        /** @brief 将拥有的回复帧提交给会话 writer。 */
        Reply,
        /** @brief 对端不再接受本端新建流。 */
        StopOpening,
        /** @brief 对端报告协议错误或控制帧非法。 */
        ProtocolError,
        /** @brief 对端因内部错误终止会话。 */
        RemoteError,
    };

    /** @brief 帧策略解析出的控制动作与可选回复。 */
    struct ControlAction
    {
        /** @brief 会话应执行的动作。 */
        ControlKind Kind{ControlKind::Stream};
        /** @brief Reply 动作拥有的完整 wire 帧。 */
        std::vector<std::uint8_t> Response;
    };

    /**
     * @brief 约束会话使用的帧编解码策略。
     * @tparam C 提供帧解析、事件判定和帧构造的策略类型。
     * @details 策略还需提供帧头长度和载荷上限。
     */
    template <typename C>
    concept FrameCodec = requires {
        typename C::FrameType;
        requires std::default_initializable<typename C::FrameType>;
        { C::HeaderLen } -> std::convertible_to<const std::size_t>;
        { C::MaxPayloadLen } -> std::convertible_to<const std::size_t>;
        {
            C::PayloadLen(std::declval<const typename C::FrameType &>())
        } -> std::convertible_to<std::size_t>;
        {
            C::ParseHeader(std::span<const std::uint8_t>{}, std::declval<typename C::FrameType &>())
        } -> std::same_as<Error>;
        {
            C::ParsePayload(
                std::declval<typename C::FrameType &>(),
                std::span<const std::uint8_t>{})
        } -> std::same_as<Error>;
        {
            C::FrameEvent(std::declval<const typename C::FrameType &>())
        } -> std::same_as<StreamEvent>;
        { C::Control(std::declval<const typename C::FrameType &>()) } -> std::same_as<ControlAction>;
        {
            C::FrameStreamId(std::declval<const typename C::FrameType &>())
        } -> std::convertible_to<std::uint32_t>;
        { C::BuildOpen(std::uint32_t{}) } -> std::convertible_to<std::vector<std::uint8_t>>;
        {
            C::BuildData(std::uint32_t{}, std::span<const std::uint8_t>{})
        } -> std::convertible_to<std::vector<std::uint8_t>>;
        { C::BuildFin(std::uint32_t{}) } -> std::convertible_to<std::vector<std::uint8_t>>;
        { C::BuildRst(std::uint32_t{}) } -> std::convertible_to<std::vector<std::uint8_t>>;
    };

} // namespace Prism::Mux
