/**
 * @file Wire.cpp
 * @brief Hysteria2 帧构建与解析实现。
 */
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Wire.hpp>

#include <array>
#include <cstddef>
#include <span>
#include <vector>

namespace Prism::Hysteria2
{
    auto BuildTcp(const Address& Destination, std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        Output.push_back(static_cast<std::uint8_t>(Message::Kind::Tcp));
        if (!Prism::Protocol::Common::EncodeAddress(Destination, Output))
        {
            return {};
        }
        Output.insert(Output.end(), Payload.begin(), Payload.end());
        return Output;
    }

    auto MakeAuthRequest(std::string_view Password)
        -> std::string
    {
        std::array<std::uint8_t, 1024> Block{};
        const auto PrefixLength = Http3::Qpack::EncodePrefix(Block);
        if (PrefixLength == 0)
        {
            return {};
        }
        std::size_t BlockLength = PrefixLength;

        const auto MethodLength =
            Http3::Qpack::EncodeLiteral(":method", "POST", std::span(Block).subspan(BlockLength));
        if (MethodLength == 0)
        {
            return {};
        }
        BlockLength += MethodLength;

        const auto SchemeLength =
            Http3::Qpack::EncodeLiteral(":scheme", "https", std::span(Block).subspan(BlockLength));
        if (SchemeLength == 0)
        {
            return {};
        }
        BlockLength += SchemeLength;

        const auto AuthorityLength =
            Http3::Qpack::EncodeLiteral(":authority", "hysteria2", std::span(Block).subspan(BlockLength));
        if (AuthorityLength == 0)
        {
            return {};
        }
        BlockLength += AuthorityLength;

        const auto PathLength =
            Http3::Qpack::EncodeLiteral(":path", "/auth", std::span(Block).subspan(BlockLength));
        if (PathLength == 0)
        {
            return {};
        }
        BlockLength += PathLength;

        const auto AuthLength =
            Http3::Qpack::EncodeLiteral("hysteria-auth", Password, std::span(Block).subspan(BlockLength));
        if (AuthLength == 0)
        {
            return {};
        }
        BlockLength += AuthLength;

        const auto ReceiveRateLength =
            Http3::Qpack::EncodeLiteral("hysteria-cc-rx", "0", std::span(Block).subspan(BlockLength));
        if (ReceiveRateLength == 0)
        {
            return {};
        }
        BlockLength += ReceiveRateLength;

        std::array<std::byte, 1100> Frame{};
        std::size_t FrameLength = 0;
        if (!WriteAuthFrameVarint(Frame, FrameLength, AuthFrameHeaders) ||
            !WriteAuthFrameVarint(Frame, FrameLength, BlockLength) ||
            Frame.size() < FrameLength + BlockLength)
        {
            return {};
        }
        for (std::size_t I = 0; I < BlockLength; ++I)
        {
            Frame[FrameLength + I] = static_cast<std::byte>(Block[I]);
        }
        return std::string(reinterpret_cast<const char*>(Frame.data()), FrameLength + BlockLength);
    }

} // namespace Prism::Hysteria2
