/**
 * @file DgramIo.hpp
 * @brief Shadowsocks 2022 流连接上的 UDP 数据报 record owner。
 * @details 流式数据报使用四字节大端长度前缀。
 * @note 前缀不属于 SIP022 UDP wire，长度不含前缀自身。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/KeyDerive.hpp>
#include <Prism/Protocols/Shadowsocks2022/Parser.hpp>
#include <Prism/Protocols/Shadowsocks2022/ReqWire.hpp>
#include <Prism/Protocols/Shadowsocks2022/RespCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/Connection/ConnRecord.hpp>

namespace Prism::Shadowsocks2022::detail
{

    namespace Net = boost::asio;
    namespace ss = Prism::Shadowsocks2022;

    /**
     * @brief SS2022 流连接上的 UDP 数据报 owner。
     * @tparam Memory 会话内存策略
     * @details 内层数据报由 SIP022 AEAD 验证。
     * @note 读取保留后续帧字节及同次读取观察到的终态。
     */
    template <Prism::Memory::Restrict Memory>
    class DgramIo final
    {
    public:
        using Session = ConnSess<Memory>;
        using Record = ConnRecord<Memory>;

        /**
         * @brief 借用会话与记录 owner。
         * @param SessionValue 会话状态，须在本对象存活期间保持有效。
         * @param RecordValue 记录 owner，须在本对象存活期间保持有效。
         */
        DgramIo(Session& SessionValue, Record& RecordValue)
            : Session_(SessionValue), Record_(RecordValue)
        {
        }

        /**
         * @brief 加密并写出一条流式数据报。
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @param Payload 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待写入结束；成功返回 None，否则返回协议或 I/O 错误。
         */
        [[nodiscard]] auto AsyncSendDatagram(const ss::Address& Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Error>
        {
            if (!Session_.Handshaken_)
            {
                co_return Error::NotOpen;
            }
            const auto BuildInput =
                ss::UdpBuildInput{Session_.SessionKey_, ++Session_.UdpPktId_, &Target, Payload};
            if (Payload.size() > ss::MaxUdpPayload)
            {
                co_return Error::BadLength;
            }

            std::size_t AddressSize = 0;
            switch (Target.Type)
            {
            case ss::AddressType::Ipv4:
                AddressSize = 1U + 4U + 2U;
                break;
            case ss::AddressType::Ipv6:
                AddressSize = 1U + 16U + 2U;
                break;
            case ss::AddressType::Domain:
                AddressSize = 1U + 1U + (std::min)(Target.Host.size(), std::size_t{0xFF}) + 2U;
                break;
            default:
                break;
            }
            std::vector<std::uint8_t> Frame;
            Frame.reserve(StreamDatagramLengthPrefixSize + ss::SeparateHdrLen + 1U + ss::UdpTsLen + 2U +
                          AddressSize + Payload.size() + ss::AeadTagLen);
            if (!ss::BuildUdpPacket(BuildInput, Frame) || Frame.empty() ||
                Frame.size() > ss::MaxUdpPacketSize)
            {
                co_return Error::BadLength;
            }
            const auto PacketLength = static_cast<std::uint32_t>(Frame.size());
            Frame.insert(Frame.begin(), StreamDatagramLengthPrefixSize, 0);
            Frame[0] = static_cast<std::uint8_t>(PacketLength >> 24U);
            Frame[1] = static_cast<std::uint8_t>(PacketLength >> 16U);
            Frame[2] = static_cast<std::uint8_t>(PacketLength >> 8U);
            Frame[3] = static_cast<std::uint8_t>(PacketLength);
            const auto SendFailure = co_await Record_.SendBytes(Frame);
            if (SendFailure.Failed())
            {
                co_return Error::IoError;
            }
            co_return Error::None;
        }

        /**
         * @brief 读取并认证一条流式数据报。
         * @param[out] Target 借用的目标输出，须保持有效至协程结束。
         * @param[out] Payload 借用的载荷输出，须保持有效至协程结束。
         * @return 等待接收结束；成功返回 None，否则返回协议或 I/O 错误。
         * @note 目标和载荷仅在解析成功时更新。
         */
        [[nodiscard]] auto AsyncReceiveDatagram(ss::Address& Target, std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<Error>
        {
            if (!Session_.Handshaken_)
            {
                co_return Error::NotOpen;
            }
            std::array<std::uint8_t, StreamDatagramLengthPrefixSize> Prefix{};
            if (co_await UdpReadExact(Prefix))
            {
                co_return ReadFailureError();
            }
            const auto PacketLength = DecodePacketLength(Prefix);
            if (PacketLength < ss::MinUdpPacketSize || PacketLength > ss::MaxUdpPacketSize)
            {
                co_return Error::BadLength;
            }
            Session_.UdpRx_.resize(PacketLength);
            if (co_await UdpReadExact(Session_.UdpRx_))
            {
                Session_.UdpRx_.clear();
                co_return ReadFailureError();
            }

            ss::Address ParsedTarget;
            std::vector<std::uint8_t> ParsedPayload;
            const auto ParseError = ss::ParseUdpPacket(
                ss::UdpParseInput{Session_.SessionKey_, Session_.UdpRx_, &ParsedTarget, &ParsedPayload});
            if ((ParseError == Error::BadLength || ParseError == Error::BadAuth) && PendingReadFailure_)
            {
                co_return ReadFailureError();
            }
            if (ParseError != Error::None)
            {
                co_return ParseError;
            }
            Target = std::move(ParsedTarget);
            Payload = std::move(ParsedPayload);
            co_return Error::None;
        }

    private:
        /** @brief 流式数据报长度前缀的字节数。 */
        inline static constexpr std::size_t StreamDatagramLengthPrefixSize = 4U;

        /**
         * @brief 解码流式数据报的大端长度前缀。
         * @param Prefix 固定四字节的长度前缀。
         * @return 前缀表示的报文字节数。
         */
        [[nodiscard]] static auto
        DecodePacketLength(const std::array<std::uint8_t, StreamDatagramLengthPrefixSize>& Prefix) noexcept
            -> std::uint32_t
        {
            return static_cast<std::uint32_t>(Prefix[0]) << 24U |
                static_cast<std::uint32_t>(Prefix[1]) << 16U | static_cast<std::uint32_t>(Prefix[2]) << 8U |
                static_cast<std::uint32_t>(Prefix[3]);
        }

        /**
         * @brief 将保存的读取终态映射为协议错误。
         * @return EOF 或无终态返回 UnexpectedEof，取消和超时返回对应错误，其他失败返回 IoError。
         */
        [[nodiscard]] auto ReadFailureError() const noexcept
            -> Error
        {
            if (!PendingReadFailure_)
            {
                return Error::UnexpectedEof;
            }
            switch (PendingReadFailure_->Code)
            {
            case Prism::Fault::Code::Eof:
                return Error::UnexpectedEof;
            case Prism::Fault::Code::Canceled:
                return Error::Canceled;
            case Prism::Fault::Code::Timeout:
                return Error::Timeout;
            default:
                return Error::IoError;
            }
        }

        /**
         * @brief 补读指定长度并保留额外字节与读取终态。
         * @param Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束；读满返回 false，无法读满返回 true。
         */
        [[nodiscard]] auto UdpReadExact(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<bool>
        {
            if (!Session_.NextLayer_)
            {
                co_return true;
            }
            std::size_t Done = 0;
            while (Done < Buffer.size())
            {
                if (Session_.UdpUsed_ > 0)
                {
                    const auto Count = (std::min)(Buffer.size() - Done, Session_.UdpUsed_);
                    std::memcpy(Buffer.data() + Done, Session_.UdpBuf_.data(), Count);
                    if (Count < Session_.UdpUsed_)
                    {
                        std::memmove(Session_.UdpBuf_.data(), Session_.UdpBuf_.data() + Count,
                                     Session_.UdpUsed_ - Count);
                        Session_.UdpUsed_ -= Count;
                    }
                    else
                    {
                        Session_.UdpBuf_.clear();
                        Session_.UdpUsed_ = 0;
                    }
                    Done += Count;
                    continue;
                }

                if (PendingReadFailure_)
                {
                    co_return true;
                }
                std::array<std::uint8_t, 512> Chunk{};
                const auto Part =
                    co_await Session_.NextLayer_->ReadSome(Prism::AsBytes(std::span<std::uint8_t>(Chunk)));
                const auto Count = Part.Bytes;
                if (Count > Chunk.size())
                {
                    co_return true;
                }
                if (Count != 0U)
                {
                    Session_.UdpBuf_.insert(Session_.UdpBuf_.end(), Chunk.begin(),
                                            Chunk.begin() + static_cast<std::ptrdiff_t>(Count));
                    Session_.UdpUsed_ += Count;
                }
                if (Part.Failure.Failed())
                {
                    PendingReadFailure_ = Part.Failure;
                    continue;
                }
                if (Count == 0U)
                {
                    co_return true;
                }
            }
            co_return false;
        }

        /** @brief 借用的会话状态。 */
        Session& Session_;
        /** @brief 借用的记录 owner。 */
        Record& Record_;
        /** @brief 待消耗缓冲之后再交付的读取终态。 */
        std::optional<Prism::Fault::Failure> PendingReadFailure_{};
    };

} // namespace Prism::Shadowsocks2022::detail
