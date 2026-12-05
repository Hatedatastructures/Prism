/**
 * @file Codec.hpp
 * @brief TUIC 帧与认证消息编解码。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Tuic/Types.hpp>

namespace Prism::Tuic
{

    /**
     * @brief 编码地址（ATYP + ADDR + PORT 2B BE，追加到缓冲）
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param Addr 目标地址。
     * @param[in,out] Output 接收追加字节的缓冲，可能发生分配。
     * @return 编码成功返回 true；地址无效时返回 false 且不追加字节。
     */
    template <typename Alloc>
    inline auto EncodeAddress(
        const Address& Addr,
        std::vector<std::uint8_t, Alloc>& Output)
        -> bool
    {
        return Prism::Protocol::Common::EncodeAddress(Addr, Output);
    }

    /**
     * @brief 编码地址（ATYP + ADDR + PORT 2B BE）。
     * @param Addr 目标地址。
     * @return 地址字节；地址无效时返回空数组。
     */
    [[nodiscard]] auto EncodeAddress(const Address& Addr)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析地址（增量）
     * @param Data 输入
     * @param[out] Output 输出地址；失败时可能已部分写入。
     * @param[out] Consumed 成功时写入消耗字节数，失败时为零。
     * @return 成功返回 None；数据不足或地址无效时返回对应错误。
     */
    [[nodiscard]] auto ParseAddress(
        std::span<const std::uint8_t> Data,
        Address& Output,
        std::size_t& Consumed)
        -> Error;

    namespace Detail
    {
        /** @brief 同步编码消息帧时借用的字段、载荷和预编码地址。 */
        struct FrameBuildInput final
        {
            /** @brief 待编码的消息字段。 */
            const Message& Value;
            /** @brief 数据报帧使用的载荷。 */
            std::span<const std::uint8_t> Payload;
            /** @brief 可选的预编码目标地址；空时现场编码。 */
            std::span<const std::uint8_t> EncodedDestination;
        };

        /**
         * @brief 使用可选预编码目标地址构造消息帧。
         * @tparam Alloc 输出缓冲的分配器类型。
         * @param Input 调用期间借用的消息字段和字节视图。
         * @param[out] Output 接收编码结果，调用时清空并复用容量。
         * @note 输入不得与 Output 重叠；预编码地址用于数据报首分片。
         */
        template <typename Alloc>
        inline auto BuildIntoImpl(const FrameBuildInput& Input, std::vector<std::uint8_t, Alloc>& Output)
            -> void
        {
            const auto& MessageValue = Input.Value;
            const auto Payload = Input.Payload;
            const auto EncodedDestination = Input.EncodedDestination;
            const auto DestinationSize = [&]() -> std::size_t
            {
                if (EncodedDestination.empty())
                {
                    return MessageValue.dst.Host.size() + 4U;
                }
                return EncodedDestination.size();
            }();
            auto ReserveSize = 11U + DestinationSize + Payload.size();
            if (MessageValue.Cmd == CmdPacket && !EncodedDestination.empty())
            {
                std::size_t AddressSize = 1U;
                if (MessageValue.FragId == 0)
                {
                    AddressSize = DestinationSize;
                }
                ReserveSize = 10U + AddressSize + Payload.size();
            }
            Output.clear();
            Output.reserve(ReserveSize);
            Output.push_back(ProtocolVersion);
            Output.push_back(MessageValue.Cmd);
            if (MessageValue.Cmd == CmdAuthenticate)
            {
                Output.clear();
                return;
            }
            if (MessageValue.Cmd == CmdConnect)
            {
                if (!EncodeAddress(MessageValue.dst, Output))
                {
                    Output.clear();
                    return;
                }
            }
            else if (MessageValue.Cmd == CmdPacket)
            {
                if (MessageValue.FragTotal == 0 || MessageValue.FragId >= MessageValue.FragTotal ||
                    Payload.size() > 0xFFFF)
                {
                    Output.clear();
                    return;
                }
                Output.push_back(static_cast<std::uint8_t>((MessageValue.AssocId >> 8) & 0xFF));
                Output.push_back(static_cast<std::uint8_t>(MessageValue.AssocId & 0xFF));
                Output.push_back(static_cast<std::uint8_t>((MessageValue.PktId >> 8) & 0xFF));
                Output.push_back(static_cast<std::uint8_t>(MessageValue.PktId & 0xFF));
                Output.push_back(MessageValue.FragTotal);
                Output.push_back(MessageValue.FragId);
                Output.push_back(static_cast<std::uint8_t>((Payload.size() >> 8) & 0xFF));
                Output.push_back(static_cast<std::uint8_t>(Payload.size() & 0xFF));
                if (MessageValue.FragId == 0)
                {
                    if (!EncodedDestination.empty())
                    {
                        Output.insert(
                            Output.end(), EncodedDestination.begin(), EncodedDestination.end());
                    }
                    else if (!EncodeAddress(MessageValue.dst, Output))
                    {
                        Output.clear();
                        return;
                    }
                }
                else
                {
                    Output.push_back(static_cast<std::uint8_t>(AddressType::None));
                }
                if (!Payload.empty())
                {
                    Output.insert(Output.end(), Payload.begin(), Payload.end());
                }
            }
            else if (MessageValue.Cmd == CmdDissociate)
            {
                Output.push_back(static_cast<std::uint8_t>((MessageValue.AssocId >> 8) & 0xFF));
                Output.push_back(static_cast<std::uint8_t>(MessageValue.AssocId & 0xFF));
            }
            else if (MessageValue.Cmd != CmdHeartbeat)
            {
                Output.clear();
            }
        }
    } // namespace Detail

    /**
     * @brief 构造消息帧并在返回前复制借用载荷。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param MessageValue 帧字段；CmdPacket 的载荷长度由 Payload 决定。
     * @param Payload CmdPacket 载荷；只借用至同步编码返回。
     * @param Output 拥有型 wire 输出缓冲，可复用其容量。
     * @details 输入不得与 Output 重叠；字段无效时清空输出。
     */
    template <typename Alloc>
    inline auto BuildInto(const Message& MessageValue, std::span<const std::uint8_t> Payload,
        std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Detail::BuildIntoImpl({MessageValue, Payload, {}}, Output);
    }

    /**
     * @brief 构造消息帧
     * @param MessageValue 消息
     * @return wire 字节；字段无效或命令为 Authenticate 时返回空数组。
     */
    [[nodiscard]] auto Build(const Message& MessageValue)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析消息帧（增量）
     * @param Data 输入
     * @param[out] Output 输出消息；失败时可能已部分写入。
     * @param[out] Consumed 成功时写入消耗字节数，失败时为零；Connect 使用全部输入长度。
     * @return 成功返回 None；数据不足、版本或内容无效时返回对应错误。
     */
    [[nodiscard]] auto Parse(
        std::span<const std::uint8_t> Data,
        Message& Output,
        std::size_t& Consumed)
        -> Error;

    /**
     * @brief 构造 TUIC v5 独立单向流认证帧。
     * @param Uuid 账户 UUID。
     * @param Token 认证 token。
     * @return 固定长度的认证帧字节。
     */
    [[nodiscard]] auto BuildAuthenticate(
        const std::array<std::uint8_t, UuidLen>& Uuid,
        const std::array<std::uint8_t, TokenLen>& Token)
        -> std::array<std::uint8_t, AuthenticateFrameLen>;

    /**
     * @brief 解析 TUIC v5 独立单向流认证帧。
     * @param Data 输入字节。
     * @param[out] Out 成功时接收认证字段。
     * @param[out] Consumed 成功时为帧长度，失败时为零。
     * @return 成功返回 None；数据不足或版本、命令无效时返回对应错误。
     */
    [[nodiscard]] auto ParseAuthenticate(
        std::span<const std::uint8_t> Data,
        AuthenticateFrame& Out,
        std::size_t& Consumed)
        -> Error;

} // namespace Prism::Tuic
