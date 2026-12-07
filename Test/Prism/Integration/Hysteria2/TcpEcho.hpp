/**
 * @file TcpEcho.hpp
 * @brief Hysteria2 互操作夹具的请求帧组装与发送证据。
 * @details 解析结果拥有待写字节。
 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Stream/Hash.hpp>
#include <vector>

namespace Prism::Testing::Integration::Hysteria2
{
    /** @brief 互操作测试预期回显的 TCP 载荷。 */
    inline constexpr std::string_view ExpectedTcpPayload{"hello hysteria2 from go"};

    /** @brief 保存一个 TCP 请求流的分段解析状态。 */
    struct StreamState
    {
        /** @brief 请求头尚未解析完成时累积的输入字节。 */
        std::vector<std::byte> Pending;
        /** @brief 请求头是否已解析完成。 */
        bool RequestDone{false};
        /** @brief 从请求头提取的目标地址。 */
        std::string Target;
        /** @brief 与请求头一同收到的初始载荷。 */
        std::vector<std::byte> InitialPayload;
    };

    /** @brief 记录请求解析、响应写入和写半关闭的观察结果。 */
    struct TcpEchoEvidence final
    {
        /** @brief 是否已解析出完整请求头。 */
        bool RequestParsed{false};
        /** @brief 记录的载荷字节数是否达到预期长度。 */
        bool ResponseWriteCompleted{false};
        /** @brief 是否已进入写半关闭请求步骤。 */
        bool WriteFinRequested{false};
        /** @brief 保留写半关闭或等待回执时的错误，不把失败当作 FIN 成功。 */
        std::optional<Prism::Fault::Failure> WriteFinFailure{};
        /** @brief 记录的响应载荷字节数。 */
        std::size_t PayloadBytes{0};
        /** @brief 记录载荷的摘要。 */
        std::array<std::uint8_t, 32> PayloadHash{};
        /** @brief 保存用于记录的载荷字节。 */
        std::vector<std::byte> WrittenPayload;
    };

    /**
     * @brief 从指定偏移读取 QUIC 变长整数。
     * @param Data 输入字节。
     * @param[in,out] Offset 读取位置；成功时推进，数据不足时保持不变。
     * @param[out] Value 成功时接收解码值；数据不足时保持不变。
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
            auto Prefix = 0U;
            if (Index == 0)
            {
                Prefix = 0xC0U;
            }
            Output.push_back(static_cast<std::byte>((Value >> Shift) | Prefix));
        }
    }

    /**
     * @brief 构造成功响应头及其载荷。
     * @param Payload 要复制到响应中的字节，调用期间借用。
     * @return 拥有响应头和载荷的字节数组。
     */
    [[nodiscard]] inline auto MakeTcpResponse(std::span<const std::byte> Payload)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Output;
        Output.reserve(3U + Payload.size());
        Output.push_back(std::byte{0});
        AppendVarint(Output, 0);
        AppendVarint(Output, 0);
        Output.insert(Output.end(), Payload.begin(), Payload.end());
        return Output;
    }

    /** @brief 一次请求解析所需的输入和可更新状态。 */
    struct TcpDataInput
    {
        /** @brief 借用的流解析状态。 */
        StreamState& State;
        /** @brief 本次输入字节。 */
        std::span<const std::byte> Data;
        /** @brief 本次输入是否结束。 */
        bool Fin;
        /** @brief 借用的解析与写入证据。 */
        TcpEchoEvidence& Evidence;
    };

    /** @brief 解析后交由调用方处理的输出和结束标记。 */
    struct RawAction
    {
        /** @brief 拥有的输出字节。 */
        std::vector<std::byte> Data;
        /** @brief 输出中不计入载荷的响应头字节数。 */
        std::size_t ResponseHeaderBytes{0};
        /** @brief 输出是否带有输入结束标记。 */
        bool Fin{false};
        /** @brief 是否停止处理此流。 */
        bool Stop{false};
    };

    /**
     * @brief 计算载荷摘要。
     * @param Data 待计算的字节，调用期间借用。
     * @return 32 字节摘要。
     */
    [[nodiscard]] inline auto HashPayload(std::span<const std::byte> Data)
        -> std::array<std::uint8_t, 32>
    {
        return Prism::Testing::Blake3Hash(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Data.data()), Data.size()));
    }

    /**
     * @brief 组装分段请求，或转发请求头之后的输入。
     * @param Input 本次输入及状态和证据，均借用至调用返回。
     * @return 返回拥有型输出及 FIN、停止标志；未完成请求且收到 FIN 时请求停止。
     */
    [[nodiscard]] inline auto HandleTcpData(TcpDataInput Input)
        -> RawAction
    {
        RawAction Action;
        if (Input.State.RequestDone)
        {
            Action.Data.assign(Input.Data.begin(), Input.Data.end());
            Action.Fin = Input.Fin;
            Action.Stop = Input.Fin;
            return Action;
        }

        Input.State.Pending.insert(Input.State.Pending.end(), Input.Data.begin(), Input.Data.end());
        std::size_t Offset = 0;
        std::uint64_t FrameType = 0;
        std::uint64_t AddressLength = 0;
        std::uint64_t PaddingLength = 0;
        if (!ReadVarint(Input.State.Pending, Offset, FrameType) || FrameType != 0x401 ||
            !ReadVarint(Input.State.Pending, Offset, AddressLength) || AddressLength == 0 ||
            AddressLength > 2048 || Offset + AddressLength > Input.State.Pending.size())
        {
            if (Input.Fin)
            {
                Action.Stop = true;
            }
            return Action;
        }
        const auto AddressOffset = Offset;
        Offset += static_cast<std::size_t>(AddressLength);
        if (!ReadVarint(Input.State.Pending, Offset, PaddingLength) || PaddingLength > 4096 ||
            Offset + PaddingLength > Input.State.Pending.size())
        {
            if (Input.Fin)
            {
                Action.Stop = true;
            }
            return Action;
        }
        Offset += static_cast<std::size_t>(PaddingLength);
        Input.State.RequestDone = true;
        Input.Evidence.RequestParsed = true;
        Input.State.Target.assign(reinterpret_cast<const char*>(Input.State.Pending.data() + AddressOffset),
            static_cast<std::size_t>(AddressLength));
        Input.State.InitialPayload =
            std::vector<std::byte>(std::span<const std::byte>(Input.State.Pending).subspan(Offset).begin(),
                std::span<const std::byte>(Input.State.Pending).subspan(Offset).end());
        Input.State.Pending.clear();
        Action.Fin = Input.Fin;
        Action.Stop = Input.Fin;
        return Action;
    }

    /**
     * @brief 累计一次写入的载荷并更新字节数和哈希。
     * @param[in,out] Evidence 写入证据。
     * @param Action 调用方已完成写入的输出；响应头不计入载荷。
     * @return 头部和累计载荷长度有效时返回 true，否则返回 false。
     * @details 完成标志按长度判断，不比较内容。
     */
    [[nodiscard]] inline auto RecordWritten(TcpEchoEvidence& Evidence, const RawAction& Action)
        -> bool
    {
        if (Action.ResponseHeaderBytes > Action.Data.size())
            return false;
        const auto Payload = std::span<const std::byte>(Action.Data).subspan(Action.ResponseHeaderBytes);
        if (Evidence.WrittenPayload.size() > ExpectedTcpPayload.size() ||
            Payload.size() > ExpectedTcpPayload.size() - Evidence.WrittenPayload.size())
            return false;
        Evidence.WrittenPayload.insert(Evidence.WrittenPayload.end(), Payload.begin(), Payload.end());
        Evidence.PayloadBytes = Evidence.WrittenPayload.size();
        Evidence.PayloadHash = HashPayload(Evidence.WrittenPayload);
        Evidence.ResponseWriteCompleted = Evidence.PayloadBytes == ExpectedTcpPayload.size();
        return true;
    }

} // namespace Prism::Testing::Integration::Hysteria2
