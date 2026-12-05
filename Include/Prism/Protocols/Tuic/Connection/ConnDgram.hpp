/**
 * @file ConnDgram.hpp
 * @brief TUIC packet 命令和 UDP-only 数据面 owner。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <span>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnIo.hpp>
#include <Prism/Protocols/Tuic/Datagram/Packets.hpp>

namespace Prism::Tuic::detail
{

    namespace Net = boost::asio;

    /**
     * @class ConnDgram
     * @brief TUIC 连接级 packet/UDP 数据面 owner。
     * @tparam Memory 会话内存策略
     */
    template <Prism::Memory::Restrict Memory>
    class ConnDgram final
    {
    public:
        /**
         * @brief 绑定会话状态和读写辅助对象。
         * @param Session 借用的会话，须比本对象存活更久。
         * @param Io 借用的读写辅助对象，须比本对象存活更久。
         */
        ConnDgram(ConnSess<Memory> &Session, ConnIo<Memory> &Io) noexcept
            : Session_(Session), Io_(Io)
        {
        }

        /**
         * @brief 禁止复制该会话组件。
         * @param 1 被禁止复制的组件。
         */
        ConnDgram(const ConnDgram &) = delete;

        /**
         * @brief 禁止复制赋值该会话组件。
         * @param 1 被禁止复制的组件。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const ConnDgram &)
            -> ConnDgram & = delete;

        /**
         * @brief 发送一个 TUIC packet 帧。
         * @param Request 按值接收的关联标识、目标和拥有型载荷。
         * @return 等待发送结束；成功返回 None，握手、长度、地址或 I/O 失败时返回错误。
         * @details 构帧成功后即推进包序号。
         */
        [[nodiscard]] auto AsyncSendDatagram(DatagramSendRequest Request)
            -> Net::awaitable<Error>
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

        /**
         * @brief 接收并重组一个拥有型 packet。
         * @param[out] Output 成功时接收结果，须保持有效至协程完成；失败时保持原值。
         * @return 等待接收结束；成功返回 None，握手、读取或重组失败时返回错误。
         */
        [[nodiscard]] auto AsyncReceiveDatagram(ReceivedDatagram &Output)
            -> Net::awaitable<Error>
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
        /** @brief 借用的会话状态。 */
        ConnSess<Memory> &Session_;
        /** @brief 借用的连接读写辅助对象。 */
        ConnIo<Memory> &Io_;
        /** @brief 跨接收调用保存的分片重组状态。 */
        Detail::DatagramReassembler Reassembler_;
    };

} // namespace Prism::Tuic::detail
