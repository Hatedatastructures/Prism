/**
 * @file ReceiveWindow.hpp
 * @brief UDP 接收槽拥有缓冲并按提交顺序退休。
 */
#pragma once

#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
// clang-format on
#ifndef UDP_RECV_MAX_COALESCED_SIZE
#define UDP_RECV_MAX_COALESCED_SIZE 3
#endif
#ifndef UDP_COALESCED_INFO
#define UDP_COALESCED_INFO 3
#endif
#endif

namespace Prism::Boundary::Detail
{
    /** @brief 固定容量的拥有型接收槽；仅由 socket strand 读写。 */
    class ReceiveWindow final
    {
    public:
        /** @brief 接收窗口中的固定槽位数。 */
        static constexpr std::size_t Depth{64U};
        /** @brief 每个槽位的接收缓冲容量，单位为字节。 */
        static constexpr std::size_t BufferSize{65536U};

        /** @brief 持有一次 UDP 接收的缓冲、来源、取消和完成状态。 */
        struct Slot final
        {
            /** @brief 本槽拥有并供接收操作写入的缓冲。 */
            std::array<std::byte, BufferSize> Buffer;
            /** @brief 本次接收获得的远端地址。 */
            boost::asio::ip::udp::endpoint Peer;
            /** @brief 用于取消该槽位在途接收的信号。 */
            boost::asio::cancellation_signal Cancellation;
            /** @brief 已完成接收的错误码。 */
            boost::system::error_code Error;
            /** @brief 已完成接收的字节数。 */
            std::size_t Size{0U};
            /** @brief URO/GRO 聚合接收的单段步长；零或大于等于 Size 时表示单包。 */
            std::size_t SegmentSize{0U};
            /** @brief 该槽位是否已记录接收完成。 */
            bool Completed{false};
            /** @brief 该槽位是否有尚未返回的接收操作。 */
            bool InFlight{false};
#ifdef _WIN32
            /** @brief Windows WSARecvMsg 使用的原始来源地址存储。 */
            sockaddr_storage RawAddress{};
            /** @brief Windows UDP_COALESCED_INFO 控制消息缓冲。 */
            std::array<std::uint8_t, WSA_CMSG_SPACE(sizeof(DWORD))> Control{};
            /** @brief WSARecvMsg 缓冲描述符。 */
            WSABUF WsaBuf{};
            /** @brief WSARecvMsg 请求体。 */
            WSAMSG Message{};

            /** @brief 初始化本槽的 Windows URO 接收描述符。 */
            auto PrepareWinUro() noexcept -> void
            {
                std::memset(&RawAddress, 0, sizeof(RawAddress));
                std::memset(Control.data(), 0, Control.size());
                WsaBuf.buf = reinterpret_cast<CHAR*>(Buffer.data());
                WsaBuf.len = static_cast<ULONG>(Buffer.size());
                Message = WSAMSG{};
                Message.name = reinterpret_cast<LPSOCKADDR>(&RawAddress);
                Message.namelen = sizeof(RawAddress);
                Message.lpBuffers = &WsaBuf;
                Message.dwBufferCount = 1;
                Message.Control.buf = reinterpret_cast<CHAR*>(Control.data());
                Message.Control.len = static_cast<ULONG>(Control.size());
                SegmentSize = 0U;
            }

            /** @brief 从已完成 WSARecvMsg 中解析远端地址与聚合步长。 */
            auto FinalizeWinUro(const std::size_t TotalBytes) noexcept -> void
            {
                if (RawAddress.ss_family == AF_INET)
                {
                    Peer.resize(sizeof(sockaddr_in));
                    std::memcpy(Peer.data(), &RawAddress, sizeof(sockaddr_in));
                }
                else if (RawAddress.ss_family == AF_INET6)
                {
                    Peer.resize(sizeof(sockaddr_in6));
                    std::memcpy(Peer.data(), &RawAddress, sizeof(sockaddr_in6));
                }
                SegmentSize = TotalBytes;
                for (auto* Header = WSA_CMSG_FIRSTHDR(&Message); Header != nullptr;
                     Header = WSA_CMSG_NXTHDR(&Message, Header))
                {
                    if (Header->cmsg_level == IPPROTO_UDP && Header->cmsg_type == UDP_COALESCED_INFO &&
                        Header->cmsg_len >= WSA_CMSG_LEN(sizeof(DWORD)))
                    {
                        DWORD Segment = 0;
                        std::memcpy(&Segment, WSA_CMSG_DATA(Header), sizeof(Segment));
                        if (Segment > 0U && Segment < TotalBytes)
                        {
                            SegmentSize = static_cast<std::size_t>(Segment);
                            break;
                        }
                    }
                }
            }
#endif
        };

        /**
         * @brief 借用指定接收槽。
         * @param Index 小于 Depth 的槽位索引。
         * @return 对槽位的引用，有效期不超过接收窗口；槽位复用时内容可被覆盖。
         */
        [[nodiscard]] auto At(const std::size_t Index) noexcept
            -> Slot&
        {
            return Slots_[Index];
        }

        /**
         * @brief 查询是否存在已完成待交付的槽位。
         * @return 就绪队列非空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasReady() const noexcept
            -> bool
        {
            return ReadyCount_ != 0U;
        }

        /**
         * @brief 查询按完成顺序位于队首的槽位索引。
         * @return 下一次交付的就绪槽位索引。
         */
        [[nodiscard]] auto NextIndex() const noexcept
            -> std::size_t
        {
            return ReadyQueue_[ReadyHead_];
        }

        /**
         * @brief 查询从就绪队首偏移指定位置的槽位索引。
         * @param Offset 小于 ReadyCount() 的偏移量。
         * @return 对应就绪槽位索引。
         */
        [[nodiscard]] auto ReadyIndexAt(const std::size_t Offset) const noexcept
            -> std::size_t
        {
            return ReadyQueue_[(ReadyHead_ + Offset) % Depth];
        }

        /**
         * @brief 查询当前就绪队列中的已完成槽位数。
         * @return 当前待交付槽位数。
         */
        [[nodiscard]] auto ReadyCount() const noexcept
            -> std::size_t
        {
            return ReadyCount_;
        }

        /**
         * @brief 保存指定槽位的接收结果并加入完成就绪队列。
         * @param Index 小于 Depth 的槽位索引。
         * @param Error 同次接收的错误码。
         * @param Size 同次接收的字节数。
         */
        auto Complete(const std::size_t Index, boost::system::error_code Error,
            const std::size_t Size) noexcept
            -> void
        {
            auto& Item = Slots_[Index];
            Item.Error = Error;
            Item.Size = Size;
            if (!Item.Completed && ReadyCount_ < Depth)
            {
                Item.Completed = true;
                ReadyQueue_[(ReadyHead_ + ReadyCount_) % Depth] = Index;
                ++ReadyCount_;
            }
        }

        /** @brief 退休当前就绪队首并推进就绪队列；调用方须先确认就绪队列非空。 */
        auto Retire() noexcept
            -> void
        {
            if (ReadyCount_ == 0U)
            {
                return;
            }
            const auto Index = ReadyQueue_[ReadyHead_];
            Slots_[Index].Completed = false;
            ReadyHead_ = (ReadyHead_ + 1U) % Depth;
            --ReadyCount_;
        }

    private:
        /** @brief 循环复用的拥有型接收槽位。 */
        std::array<Slot, Depth> Slots_;
        /** @brief 按实际完成顺序记录的就绪槽位环形队列，消除 IOCP 乱序队头阻塞。 */
        std::array<std::size_t, Depth> ReadyQueue_{};
        /** @brief 就绪队列队首下标。 */
        std::size_t ReadyHead_{0U};
        /** @brief 就绪队列当前元素数量。 */
        std::size_t ReadyCount_{0U};
    };
} // namespace Prism::Boundary::Detail
