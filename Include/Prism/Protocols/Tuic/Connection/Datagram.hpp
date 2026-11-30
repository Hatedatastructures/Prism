/**
 * @file Datagram.hpp
 * @brief TUIC packet 命令和 UDP-only 数据面 owner。
 * @details 负责 packet frame 构造、解析、包序号推进和目标地址/载荷输出。
 *          它只在连接级 Connect 握手完成后工作，不参与独立 Dgram 的
 *          UDP socket 生命周期。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <span>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Connection/Io.hpp>
#include <Prism/Protocols/Tuic/Datagram/Packets.hpp>

namespace Prism::Tuic::detail
{

    namespace Net = boost::asio;

    /**
     * @class ConnDatagram
     * @brief TUIC 连接级 packet/UDP 数据面 owner。
     * @tparam Memory 会话内存策略
     */
    template <Prism::Memory::Restrict Memory>
    class ConnDatagram final
    {
    public:
        ConnDatagram(ConnSession<Memory> &Session, ConnIo<Memory> &Io) noexcept
            : Session_(Session), Io_(Io)
        {
        }

        ConnDatagram(const ConnDatagram &) = delete;
        auto operator=(const ConnDatagram &) -> ConnDatagram & = delete;

        /** @brief 按值接管 association、地址和载荷并发送一个 TUIC packet frame。 */
        [[nodiscard]] auto AsyncSendDatagram(DatagramSendRequest Request) -> Net::awaitable<Error>
        {
            co_await Io_.DispatchToExecutor();
            if (!Session_.IsHandshaken() || !Session_.Underlying())
            {
                co_return Error::NotOpen;
            }
            if (Request.Payload.size() > 0xFFFF)
            {
                co_return Error::BadLength;
            }
            Message MessageValue;
            MessageValue.Cmd = CmdPacket;
            MessageValue.AssocId = Request.AssocId;
            MessageValue.PktId = Session_.PacketId();
            MessageValue.dst = std::move(Request.Destination);
            std::vector<std::uint8_t> Wire;
            BuildInto(MessageValue, Request.Payload, Wire);
            if (Wire.empty())
            {
                co_return Error::BadAddress;
            }
            Session_.AdvancePacketId();
            if (co_await ConnIo<Memory>::SendBytes(
                    Session_.Underlying(), std::span<const std::uint8_t>(Wire)))
            {
                co_return Error::IoError;
            }
            co_return Error::None;
        }

        /** @brief 接收一个拥有型 packet；失败时不修改调用方结果。 */
        [[nodiscard]] auto AsyncReceiveDatagram(ReceivedDatagram &Output) -> Net::awaitable<Error>
        {
            co_await Io_.DispatchToExecutor();
            if (!Session_.IsHandshaken() || !Session_.Underlying())
            {
                co_return Error::NotOpen;
            }
            for (;;)
            {
                Message MessageValue;
                const auto FrameError = co_await Io_.ReadFrame(MessageValue);
                if (FrameError != Error::None)
                {
                    co_return FrameError;
                }
                auto Complete = Reassembler_.Accept(std::move(MessageValue));
                if (!Complete)
                {
                    co_return Complete.error();
                }
                if (!Complete->has_value())
                {
                    continue;
                }
                auto Packet = std::move(**Complete);
                ReceivedDatagram Received;
                Received.AssocId = Packet.AssocId;
                Received.Target = std::move(Packet.dst);
                Received.Payload.assign(Packet.payload.begin(), Packet.payload.end());
                Output = std::move(Received);
                co_return Error::None;
            }
        }

    private:
        ConnSession<Memory> &Session_;
        ConnIo<Memory> &Io_;
        Detail::DatagramReassembler Reassembler_;
    };

} // namespace Prism::Tuic::detail
