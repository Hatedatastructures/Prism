/** @file Prefix.hpp @brief 实验识别流水线私有的有界前缀判断与回放。 */
#pragma once

#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <utility>

namespace Prism::Recognition::Experiment
{
    /** @brief 实验探测保留的最大前缀字节数。 */
    inline constexpr std::size_t MaxProbeSize = 24;

    /** @brief 实验探测结果与拥有型预读字节。 */
    struct ProbeResult
    {
        /** @brief 根据当前前缀得到的协议类型。 */
        Prism::Contract::ProtocolType Type{Prism::Contract::ProtocolType::Unknown};
        /** @brief 已复制的预读字节存储。 */
        std::array<std::byte, MaxProbeSize> PreRead{};
        /** @brief 预读存储中有效的字节数。 */
        std::size_t PreReadSize{0};
        /** @brief 探测是否成功完成。 */
        bool Success{false};
    };

    namespace Detail
    {
        inline constexpr std::array<std::string_view, 9> HttpMethods{
            "GET ", "POST ", "CONNECT ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "TRACE ", "PATCH "};
    }

    /**
     * @brief 按实验前缀规则判断协议。
     * @param Data 待判断的字节前缀。
     * @return 匹配的协议类型；无法根据前缀识别时返回 Unknown。
     */
    [[nodiscard]] inline auto Detect(const std::span<const std::uint8_t> Data) noexcept
        -> Prism::Contract::ProtocolType
    {
        if (Data.empty())
        {
            return Prism::Contract::ProtocolType::Unknown;
        }
        switch (Data[0])
        {
        case 0x05:
            // SOCKS5 Greeting 至少包含版本和 NMETHODS；限定方法数量范围，
            // 避免随机 SS2022 salt 仅因首字节为 0x05 被误判。
            if (Data.size() < 2)
            {
                return Prism::Contract::ProtocolType::Unknown;
            }
            if (Data[1] >= 1 && Data[1] <= 16)
            {
                return Prism::Contract::ProtocolType::Socks5;
            }
            return Prism::Contract::ProtocolType::Unknown;
        case 0x16:
            if (Data.size() >= 2 && Data[1] == 0x03)
            {
                return Prism::Contract::ProtocolType::Tls;
            }
            return Prism::Contract::ProtocolType::Unknown;
        default:
            break;
        }
        // VLESS 结构化识别（Xray 首字节为 version 0x00）：仅在预读窗口内有效——
        // 实验窗口最多预读 24 字节，固定头占 22 字节；超过窗口的 addons 保守不识别。
        if (Data.size() >= 18 && Data[0] == 0x00)
        {
            const std::size_t Addnl = Data[17];
            const std::size_t Need = 18 + Addnl + 4;
            if (Data.size() >= Need)
            {
                const auto Cmd = Data[18 + Addnl];
                const auto Atyp = Data[21 + Addnl];
                if ((Cmd == 0x01 || Cmd == 0x02) && (Atyp == 0x01 || Atyp == 0x02 || Atyp == 0x03))
                {
                    return Prism::Contract::ProtocolType::Vless;
                }
            }
        }
        // Trojan 首包以 SHA-224 凭据文本开始；没有配置密码时不能安全猜测。
        // VMess AuthID 首字节没有稳定魔数；任意 0x01 都可能是随机流量，
        // 不在无配置的实验探测路径中误判，MixedTrial 由候选认证确认。
        // HTTP 方法前缀；保持与生产 analyzer 的方法集合一致。
        for (const auto Method : Detail::HttpMethods)
        {
            if (Data.size() >= Method.size() &&
                std::string_view(reinterpret_cast<const char*>(Data.data()), Method.size()) == Method)
            {
                return Prism::Contract::ProtocolType::Http;
            }
        }
        return Prism::Contract::ProtocolType::Unknown;
    }

    /**
     * @brief 判断前缀是否符合实验探测的继续等待规则。
     * @param Data 已读入的字节前缀。
     * @return 符合等待规则返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto CouldBeProtocolPrefix(std::span<const std::uint8_t> Data) noexcept
        -> bool
    {
        if (Data.empty())
        {
            return false;
        }

        const auto StartsWith = [Data](const std::span<const std::uint8_t> Prefix)
        { return Data.size() <= Prefix.size() && std::equal(Data.begin(), Data.end(), Prefix.begin()); };

        // TLS 在出现不匹配字节后即可确定不是候选协议；Trojan 没有稳定首包魔数，
        // 必须由配置候选凭据校验，不能在实验探测中等待 CRLF 序列。
        constexpr std::array<std::uint8_t, 2> TlsPrefix{0x16, 0x03};
        if (StartsWith(TlsPrefix))
        {
            return true;
        }
        if (Data[0] == 0x16)
        {
            return false;
        }

        // SOCKS5 需要第二字节 NMETHODS 才能确认；非法方法数量立即停止等待。
        if (Data[0] == 0x05)
        {
            return Data.size() < 2;
        }

        // 结构化 VLESS 以版本 0 开始，需要固定头和受限附加字段才能校验。
        if (Data[0] == 0x00)
        {
            if (Data.size() < 18)
            {
                return true;
            }
            const auto AddonLength = static_cast<std::size_t>(Data[17]);
            const auto Need = 18 + AddonLength + 4;
            return Need <= MaxProbeSize && Data.size() < Need;
        }

        // HTTP 方法名是首包分片后仍可继续判定的文本前缀。
        for (const auto Method : Detail::HttpMethods)
        {
            if (Data.size() <= Method.size() && std::equal(Data.begin(), Data.end(), Method.begin()))
            {
                return true;
            }
        }
        return false;
    }

    /**
     * @brief 为传输添加预读字节回放。
     * @param Transport 待包装的传输。
     * @param Preread 同步复制到字节池的前缀。
     * @param Bytes 用于复制前缀的字节池；前缀为空时不使用。
     * @return 前缀为空时返回原传输；包装成功返回新传输，创建失败返回空指针。
     */
    [[nodiscard]] inline auto WrapPreread(SharedIoTransport Transport, std::span<const std::byte> Preread,
                                          std::shared_ptr<Prism::Memory::BytePool> Bytes)
        -> SharedIoTransport
    {
        if (Preread.empty())
        {
            return Transport;
        }
        const auto Created = Prism::Transport::PreviewIo::Create(
            Transport, Prism::Transport::PrefixInput{Preread, std::move(Bytes), {}});
        if (!Created)
        {
            return {};
        }
        return *Created;
    }
} // namespace Prism::Recognition::Experiment
