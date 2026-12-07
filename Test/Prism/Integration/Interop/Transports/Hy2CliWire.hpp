/**
 * @file Hy2CliWire.hpp
 * @brief Hysteria2 客户端互操作请求编码、响应解析与整流写入。
 */

#pragma once

#include <Prism/Protocols/Transport/Quic/StreamLink.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <system_error>
#include <vector>

namespace Prism::Testing::Integration::Hysteria2::Interop::ClientWire
{
    /**
     * @brief 追加 QUIC 变长整数编码。
     * @param[in,out] Output 接收编码的字节数组。
     * @param Value 待编码值；调用方须保证不超过 QUIC 的 62 位上限。
     */
    inline auto AppendVarint(std::vector<std::byte>& Output, const std::uint64_t Value)
        -> void
    {
        if (Value <= 63)
        {
            Output.push_back(static_cast<std::byte>(Value));
            return;
        }
        if (Value <= 16383)
        {
            Output.push_back(static_cast<std::byte>((Value >> 8U) | 0x40U));
            Output.push_back(static_cast<std::byte>(Value));
            return;
        }
        if (Value <= 1073741823)
        {
            Output.push_back(static_cast<std::byte>((Value >> 24U) | 0x80U));
            Output.push_back(static_cast<std::byte>(Value >> 16U));
            Output.push_back(static_cast<std::byte>(Value >> 8U));
            Output.push_back(static_cast<std::byte>(Value));
            return;
        }
        for (std::size_t Index = 0; Index < 8; ++Index)
        {
            const auto Shift = static_cast<unsigned>((7U - Index) * 8U);
            std::uint64_t Prefix = 0;
            if (Index == 0)
            {
                Prefix = 0xC0U;
            }
            Output.push_back(static_cast<std::byte>((Value >> Shift) | Prefix));
        }
    }

    /**
     * @brief 从指定位置读取 QUIC 变长整数。
     * @param Data 输入字节。
     * @param[in,out] Offset 读取位置；成功时推进，不足时保持不变。
     * @param[out] Value 成功时接收解码值；不足时保持不变。
     * @return 读取完整整数时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto ReadVarint(const std::vector<std::byte>& Data, std::size_t& Offset,
        std::uint64_t& Value)
        -> bool
    {
        if (Offset >= Data.size())
        {
            return false;
        }
        const auto First = std::to_integer<std::uint8_t>(Data[Offset]);
        const auto Length = std::size_t{1U} << (First >> 6U);
        if (Offset + Length > Data.size())
        {
            return false;
        }
        Value = First & 0x3FU;
        for (std::size_t Index = 1; Index < Length; ++Index)
        {
            Value = (Value << 8U) | std::to_integer<std::uint8_t>(Data[Offset + Index]);
        }
        Offset += Length;
        return true;
    }

    /**
     * @brief 构造含目标、64 字节填充和初始载荷的 TCP 请求。
     * @param Target 目标地址文本，调用期间借用。
     * @param Payload 初始载荷，调用期间借用。
     * @return 拥有请求字节的数组。
     */
    [[nodiscard]] inline auto MakeTcpRequest(std::string_view Target, std::span<const std::byte> Payload)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Output;
        AppendVarint(Output, 0x401);
        AppendVarint(Output, Target.size());
        for (const auto Character : Target)
        {
            Output.push_back(static_cast<std::byte>(static_cast<unsigned char>(Character)));
        }
        AppendVarint(Output, 64);
        Output.insert(Output.end(), 64, std::byte{'a'});
        Output.insert(Output.end(), Payload.begin(), Payload.end());
        return Output;
    }

    /**
     * @brief 解析响应状态和头部长度。
     * @param Data 响应字节。
     * @param[out] HeaderSize 成功时接收头部字节数；失败时保持不变。
     * @param[out] Status 输入非空时接收状态字节，即使后续解析失败也会更新。
     * @return 头部完整且长度未超限时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto ParseResponse(const std::vector<std::byte>& Data, std::size_t& HeaderSize,
        std::uint8_t& Status)
        -> bool
    {
        if (Data.empty())
        {
            return false;
        }
        Status = std::to_integer<std::uint8_t>(Data[0]);
        std::size_t Offset = 1;
        std::uint64_t MessageLength = 0;
        std::uint64_t PaddingLength = 0;
        if (!ReadVarint(Data, Offset, MessageLength) || MessageLength > 2048 ||
            MessageLength > Data.size() - Offset)
        {
            return false;
        }
        Offset += static_cast<std::size_t>(MessageLength);
        if (!ReadVarint(Data, Offset, PaddingLength) || PaddingLength > 4096 ||
            PaddingLength > Data.size() - Offset)
        {
            return false;
        }
        Offset += static_cast<std::size_t>(PaddingLength);
        HeaderSize = Offset;
        return true;
    }

    /**
     * @brief 循环写入数据直到写完或发生失败。
     * @param Provider 非空流提供者的共享指针，借用至协程结束。
     * @param Data 待写字节，借用至协程结束。
     * @return 等待写入结束；全部写完返回 true，错误、零进度或越界计数返回 false。
     * @details 返回 false 时可能已有部分写入。
     */
    inline auto WriteAll(const Prism::Quic::SharedStreamProvider& Provider, std::span<const std::byte> Data)
        -> boost::asio::awaitable<bool>
    {
        std::size_t Offset = 0;
        while (Offset < Data.size())
        {
            std::error_code Error;
            const auto Written = co_await Provider->Write(Data.subspan(Offset), Error);
            const auto Remaining = Data.size() - Offset;
            if (Written > Remaining)
            {
                co_return false;
            }
            Offset += Written;
            if (Error || Written == 0)
            {
                co_return false;
            }
        }
        co_return true;
    }
} // namespace Prism::Testing::Integration::Hysteria2::Interop::ClientWire
