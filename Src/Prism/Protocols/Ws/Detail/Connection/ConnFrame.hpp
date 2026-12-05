/**
 * @file ConnFrame.hpp
 * @brief WebSocket 帧编解码、分片重组和控制帧处理。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once

#include <openssl/rand.h>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Memory/OwnedBytes.hpp>
#include <Prism/Contract/Io/IoResult.hpp>
#include <Prism/Protocols/Ws/Detail/Codec.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/ConnClose.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/FrameValid.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/Session.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/Transport.hpp>

namespace Prism::Ws::Detail
{

    namespace Net = boost::asio;

    /**
     * @class ConnFrame
     * @brief WebSocket 帧处理与分片消息重组 owner。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnFrame final
    {
    private:
        /** @brief 保存待发送掩码帧的头部、负载视图和掩码。 */
        struct MaskedFrame final
        {
            /** @brief 保存完整帧头及客户端掩码键。 */
            std::array<std::byte, 14> Header;
            /** @brief Header 中有效帧头字节数。 */
            std::size_t HeaderLength;
            /** @brief 借用至 SendMaskedFrame 完成前的未掩码载荷。 */
            std::span<const std::byte> Payload;
            /** @brief 用于逐块生成客户端掩码载荷的四字节键。 */
            std::array<std::uint8_t, MaskLen> Mask;
            /** @brief 独占持有掩码发送使用的可扩容池化缓冲。 */
            Prism::Memory::OwnedBytes Scratch;
        };

    public:
        /**
         * @brief 单条 WebSocket 消息允许的最大载荷字节数。
         */
        static constexpr std::size_t MaxFramePayload = 16 * 1024 * 1024;

        /**
         * @brief 借用会话、传输和关闭状态建立帧处理 owner。
         * @param Session 会话状态，须比本对象存活更久。
         * @param Transport 底层读写状态，须比本对象存活更久。
         * @param Close 关闭状态，须比本对象存活更久。
         */
        ConnFrame(Session<Memory>& Session, Transport<Memory>& Transport, ConnClose<Memory>& Close)
            : Session_(Session), Transport_(Transport), Close_(Close)
        {
        }

        /**
         * @brief 禁止复制帧处理 owner 及其借用状态。
         * @param 1 不可复制的帧处理 owner。
         */
        ConnFrame(const ConnFrame&) = delete;

        /**
         * @brief 禁止复制赋值帧处理 owner 及其借用状态。
         * @param 1 不可复制的帧处理 owner。
         * @return 此赋值操作被禁用，不产生结果。
         */
        auto operator=(const ConnFrame&)
            -> ConnFrame& = delete;

        /**
         * @brief 清除尚未完成的分片消息状态。
         */
        auto Reset()
            -> void
        {
            FragmentOpcode_.reset();
            FragmentPayload_.clear();
        }

        /**
         * @brief 借用当前帧读取保存的底层终态。
         * @return 保存了终态时返回其指针，否则返回空指针；终态改变或对象销毁时指针失效。
         */
        [[nodiscard]] auto PendingReadFailure() const noexcept
            -> const Prism::Fault::Failure*
        {
            const auto& Failure = Transport_.PendingFailure();
            if (!Failure)
            {
                return nullptr;
            }
            return &*Failure;
        }

        /**
         * @brief 读取下一条可交付消息。
         * @param[out] Payload 接收完整消息的载荷，须保持有效至协程结束。
         * @param[out] ErrorCode 接收错误码，须保持有效至协程结束。
         * @return 等待读取结束；有可交付消息时返回 true，否则返回 false。
         * @details Ping 自动回 Pong，Close 转为读 EOF。
         * @note 对端 Close 不在读路径退休连接。
         */
        [[nodiscard]] auto ReadNextDataFrame(std::vector<std::byte>& Payload, std::error_code& ErrorCode)
            -> Net::awaitable<bool>
        {
            while (true)
            {
                FrameHeader Header;
                if (!co_await ReadFrame(Payload, Header, ErrorCode))
                {
                    co_return false;
                }

                const auto Op = static_cast<Opcode>(Header.Opcode);
                if (Op == Opcode::Close && !IsValidClosePayload(Payload))
                {
                    ErrorCode = make_error_code(Error::BadMessage);
                    Terminate(ErrorCode);
                    co_return false;
                }

                switch (Op)
                {
                case Opcode::Ping:
                    if (co_await SendFrame(Opcode::Pong, Payload, ErrorCode))
                    {
                        Terminate(ErrorCode);
                        co_return false;
                    }
                    continue;
                case Opcode::Pong:
                    continue;
                case Opcode::Close:
                    // 对端 close 帧只语义化为读方向 EOF，绝不在此回应 close 或 Terminate：
                    // 隧道代理的对端（mihomo 等）把 close 帧当半关闭信号，发出后仍期望收到
                    // 在途数据；在读路径立刻回 close 会让对端按 RFC 丢弃随后到达的数据帧，
                    // Terminate 更会直接拆毁底层连接的写方向，反向 ACK/数据永久丢失。
                    // 回应 close 帧由写半关闭传播（WsRelayByteStream::ShutdownWrite）在
                    // 上游 EOF、全部数据交付之后发出，天然满足 RFC 6455 的次序要求；
                    // 双向车道完成后由 relay/retirement 统一拆除底层连接，无需在此提前关闭。
                    if (!ErrorCode)
                    {
                        ErrorCode = make_error_code(Error::UnexpectedEof);
                    }
                    co_return false;
                case Opcode::Text:
                case Opcode::Binary:
                    if (FragmentOpcode_)
                    {
                        co_return ProtocolError(ErrorCode, Error::BadMessage);
                    }
                    if (!Header.Fin)
                    {
                        FragmentOpcode_ = Op;
                        FragmentPayload_ = std::move(Payload);
                        continue;
                    }
                    if (Op == Opcode::Text && !IsValidUtf8(Payload))
                    {
                        co_return ProtocolError(ErrorCode, Error::BadMessage);
                    }
                    if (Payload.empty())
                    {
                        continue;
                    }
                    co_return true;
                case Opcode::Continuation:
                    if (!FragmentOpcode_)
                    {
                        co_return ProtocolError(ErrorCode, Error::BadMessage);
                    }
                    if (Payload.size() > MaxFramePayload - FragmentPayload_.size())
                    {
                        co_return ProtocolError(ErrorCode, Error::BadLength);
                    }
                    FragmentPayload_.insert(FragmentPayload_.end(), Payload.begin(), Payload.end());
                    if (!Header.Fin)
                    {
                        continue;
                    }
                    {
                        const auto FragmentType = *FragmentOpcode_;
                        FragmentOpcode_.reset();
                        if (FragmentPayload_.empty())
                        {
                            continue;
                        }
                        if (FragmentType == Opcode::Text && !IsValidUtf8(FragmentPayload_))
                        {
                            co_return ProtocolError(ErrorCode, Error::BadMessage);
                        }
                        Payload = std::move(FragmentPayload_);
                        FragmentPayload_.clear();
                        co_return true;
                    }
                default:
                    co_return ProtocolError(ErrorCode, Error::BadMessage);
                }
            }
        }

        /**
         * @brief 编码并完整发送一帧。
         * @param Op 帧的操作码。
         * @param Payload 借用的帧载荷，须保持有效至协程结束。
         * @param[out] ErrorCode 接收发送错误，须保持有效至协程结束。
         * @return 等待发送结束；失败返回 true，成功返回 false。
         * @details 持有唯一帧写入许可至发送结束。
         */
        [[nodiscard]] auto SendFrame(Opcode Op, std::span<const std::byte> Payload,
                                     std::error_code& ErrorCode)
            -> Net::awaitable<bool>
        {
            ErrorCode.clear();
            const auto Length = Payload.size();
            const auto OpValue = static_cast<std::uint8_t>(Op);
            if (Length > MaxFramePayload || (OpValue >= 0x8U && (Length > 125 || Op == Opcode::Continuation)))
            {
                ErrorCode = make_error_code(Error::BadLength);
                co_return true;
            }
            if ((Op == Opcode::Text && !IsValidUtf8(Payload)) ||
                (Op == Opcode::Close && !IsValidClosePayload(Payload)))
            {
                ErrorCode = make_error_code(Error::BadMessage);
                co_return true;
            }

            auto Writer = co_await Session_.AcquireFrameWriter();
            if (!Writer)
            {
                ErrorCode = Prism::Fault::ToNative(Writer.error());
                co_return true;
            }
            auto Permit = std::move(*Writer);

            const bool Masked = Session_.IsClient();
            std::array<std::byte, 14> Header{};
            std::size_t HeaderLength = 2;
            Header[0] = static_cast<std::byte>(0x80U | OpValue);
            std::uint8_t MaskBit = 0;
            if (Masked)
            {
                MaskBit = 0x80U;
            }
            std::size_t Offset = 2;
            if (Length < 126)
            {
                Header[1] = static_cast<std::byte>(MaskBit | Length);
            }
            else if (Length <= 0xFFFF)
            {
                HeaderLength += 2;
                Header[1] = static_cast<std::byte>(MaskBit | 126U);
                Header[Offset++] = static_cast<std::byte>((Length >> 8) & 0xFFU);
                Header[Offset++] = static_cast<std::byte>(Length & 0xFFU);
            }
            else
            {
                HeaderLength += 8;
                Header[1] = static_cast<std::byte>(MaskBit | 127U);
                for (int Index = 7; Index >= 0; --Index)
                {
                    Header[Offset++] = static_cast<std::byte>((Length >> (8 * Index)) & 0xFFU);
                }
            }

            std::array<std::uint8_t, MaskLen> Mask{};
            if (Masked)
            {
                if (RAND_bytes(Mask.data(), static_cast<int>(Mask.size())) != 1)
                {
                    ErrorCode = make_error_code(Error::IoError);
                    co_return true;
                }
                std::memcpy(Header.data() + HeaderLength, Mask.data(), Mask.size());
                HeaderLength += MaskLen;
            }
            if (Length == 0)
            {
                const auto HeaderBytes = std::span<const std::byte>(Header.data(), HeaderLength);
                const auto Sent = co_await Transport_.SendBytes(AsU8(HeaderBytes));
                co_return SendFailed(Sent, ErrorCode);
            }
            if (!Masked)
            {
                // 单帧单写：帧头与载荷拼进同一块池化缓冲一次完整写出，
                // 每帧少一轮下层写完成往返；池不可用时退化为两次独立写。
                const auto& Bytes = Session_.Bytes();
                if (Bytes)
                {
                    auto LeaseResult = Bytes->TryAcquire(HeaderLength + Payload.size());
                    if (LeaseResult)
                    {
                        auto Lease = std::move(*LeaseResult);
                        const auto Resized = Lease.Resize(HeaderLength + Payload.size());
                        if (Resized)
                        {
                            auto Chunk = Lease.WritableBytes();
                            std::memcpy(Chunk.data(), Header.data(), HeaderLength);
                            std::memcpy(Chunk.data() + HeaderLength, Payload.data(), Payload.size());
                            const auto ChunkBytes = std::span<const std::byte>(Chunk.data(), Chunk.size());
                            const auto Sent = co_await Transport_.SendBytes(AsU8(ChunkBytes));
                            co_return SendFailed(Sent, ErrorCode);
                        }
                    }
                }
                const auto HeaderBytes = std::span<const std::byte>(Header.data(), HeaderLength);
                const auto HeaderResult = co_await Transport_.SendBytes(AsU8(HeaderBytes));
                if (SendFailed(HeaderResult, ErrorCode))
                {
                    co_return true;
                }
                const auto PayloadResult = co_await Transport_.SendBytes(AsU8(Payload));
                co_return SendFailed(PayloadResult, ErrorCode);
            }
            co_return co_await SendMaskedFrame(MaskedFrame{Header, HeaderLength, Payload, Mask, {}},
                                               ErrorCode);
        }

    private:
        /**
         * @brief 将写入结果转换为帧发送状态和错误码。
         * @param Result 含底层写入字节数和错误的结果。
         * @param[out] ErrorCode 成功时清除，失败时写入对应错误。
         * @return 发生写入失败时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto SendFailed(const Prism::IoResult& Result,
                                             std::error_code& ErrorCode) noexcept
            -> bool
        {
            if (!Result.Failure.Failed())
            {
                ErrorCode.clear();
                return false;
            }
            ErrorCode = Prism::Fault::ToNative(Result.Failure);
            return true;
        }

        /**
         * @brief 先取得唯一掩码缓冲，再分块发送，避免资源拒绝后遗留半帧。
         * @param Frame 按值持有帧头、借用载荷、掩码和独占 scratch 租约。
         * @param[out] ErrorCode 失败时接收原始池或传输错误。
         * @return 发送失败时返回 true，完整发送成功时返回 false。
         */
        [[nodiscard]] auto SendMaskedFrame(MaskedFrame Frame, std::error_code& ErrorCode)
            -> Net::awaitable<bool>
        {
            const auto& Bytes = Session_.Bytes();
            if (!Bytes)
            {
                ErrorCode = make_error_code(Error::NotOpen);
                co_return true;
            }
            const auto InitialSize = (std::min)(Frame.Payload.size(), Bytes->BlockSize());
            auto Lease = Bytes->TryAcquire(InitialSize);
            if (!Lease)
            {
                ErrorCode = Prism::Fault::ToNative(Lease.error());
                co_return true;
            }
            Frame.Scratch = std::move(*Lease);

            const auto HeaderBytes = std::span<const std::byte>(Frame.Header.data(), Frame.HeaderLength);
            const auto HeaderResult = co_await Transport_.SendBytes(AsU8(HeaderBytes));
            if (SendFailed(HeaderResult, ErrorCode))
            {
                co_return true;
            }
            std::size_t Offset = 0;
            while (Offset < Frame.Payload.size())
            {
                const auto Size = (std::min)(Frame.Payload.size() - Offset, Frame.Scratch.Capacity());
                const auto Resized = Frame.Scratch.Resize(Size);
                if (!Resized)
                {
                    ErrorCode = Prism::Fault::ToNative(Resized.error());
                    co_return true;
                }
                auto Chunk = Frame.Scratch.WritableBytes();
                ApplyMaskCopy(MaskCopyInput{Chunk, Frame.Payload.subspan(Offset, Size), Frame.Mask, Offset});
                const auto Sent = co_await Transport_.SendBytes(AsU8(Chunk));
                if (SendFailed(Sent, ErrorCode))
                {
                    co_return true;
                }
                Offset += Size;
            }
            co_return false;
        }

        /**
         * @brief 读取、解析并验证一个完整 WebSocket 帧。
         * @param[out] Payload 接收解除掩码后的帧载荷。
         * @param[out] Header 接收解析后的帧头。
         * @param[out] ErrorCode 接收传输或协议错误。
         * @return 完整有效帧读取结束时返回 true，否则返回 false。
         * @details 普通读取 EOF 只标记读方向结束。
         */
        [[nodiscard]] auto ReadFrame(std::vector<std::byte>& Payload, FrameHeader& Header,
                                     std::error_code& ErrorCode)
            -> Net::awaitable<bool>
        {
            Payload.clear();
            std::array<std::byte, 14> HeaderBytes{};
            if (!co_await Transport_.ReadExact(std::span<std::byte>(HeaderBytes).first(2), ErrorCode))
            {
                Close_.MarkClosed();
                co_return false;
            }

            const auto Head0 = std::to_integer<std::uint8_t>(HeaderBytes[0]);
            const auto Head1 = std::to_integer<std::uint8_t>(HeaderBytes[1]);
            const auto LengthCode = static_cast<std::uint8_t>(Head1 & 0x7FU);
            std::size_t HeaderLength = 2;
            if (LengthCode == 126)
            {
                HeaderLength += 2;
            }
            else if (LengthCode == 127)
            {
                HeaderLength += 8;
            }
            if ((Head1 & 0x80U) != 0)
            {
                HeaderLength += MaskLen;
            }
            if (!co_await Transport_.ReadExact(std::span<std::byte>(HeaderBytes).subspan(2, HeaderLength - 2),
                                               ErrorCode))
            {
                Close_.MarkClosed();
                co_return false;
            }
            if (!ParseFrameHeader(std::span<const std::byte>(HeaderBytes).first(HeaderLength), Header) ||
                !ValidFrame(Header, Head0))
            {
                ErrorCode = make_error_code(Error::BadMessage);
                Terminate(ErrorCode);
                co_return false;
            }

            Payload.resize(static_cast<std::size_t>(Header.PayloadLen));
            if (!Payload.empty() && !co_await Transport_.ReadExact(std::span<std::byte>(Payload), ErrorCode))
            {
                Close_.MarkClosed();
                co_return false;
            }
            if (Header.Masked)
            {
                ApplyMask(Payload, Header.MaskKey);
            }
            co_return true;
        }

        /**
         * @brief 检查帧头是否满足 WebSocket 与连接角色约束。
         * @param Header 本次解析的帧头；仅在调用期间借用。
         * @param Head0 原始首字节，用于验证保留位。
         * @return 帧头完全有效时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ValidFrame(const FrameHeader& Header, std::uint8_t Head0) const noexcept
            -> bool
        {
            if ((Head0 & 0x70U) != 0 || Header.PayloadLen > MaxFramePayload)
            {
                return false;
            }
            if (Header.Masked != !Session_.IsClient())
            {
                return false;
            }
            const bool IsControl = Header.Opcode >= 0x8U;
            if (IsControl && (!Header.Fin || Header.PayloadLen > 125))
            {
                return false;
            }
            if (Header.Opcode != 0x0U && Header.Opcode != 0x1U && Header.Opcode != 0x2U &&
                Header.Opcode != 0x8U && Header.Opcode != 0x9U && Header.Opcode != 0xAU)
            {
                return false;
            }
            return Header.Opcode != 0x8U || Header.PayloadLen != 1;
        }

        /**
         * @brief 记录协议错误并请求终止连接。
         * @param[out] ErrorCode 接收已映射的协议错误。
         * @param ErrorValue 要记录的 WebSocket 协议错误。
         * @return 始终返回 false，供协程直接结束读取。
         */
        [[nodiscard]] auto ProtocolError(std::error_code& ErrorCode, Error ErrorValue)
            -> bool
        {
            ErrorCode = make_error_code(ErrorValue);
            Terminate(ErrorCode);
            return false;
        }

        /**
         * @brief 请求终止连接并保留已有首因错误。
         * @param[in,out] ErrorCode 已有错误优先；无错误时接收关闭失败。
         */
        auto Terminate(std::error_code& ErrorCode)
            -> void
        {
            const auto Result = Close_.Terminate();
            if (!Result && !ErrorCode)
            {
                ErrorCode = Prism::Fault::ToNative(Result.error());
            }
        }

        /** @brief 借用且不拥有的 WebSocket 会话状态。 */
        Session<Memory>& Session_;
        /** @brief 借用且不拥有的底层读写状态。 */
        Transport<Memory>& Transport_;
        /** @brief 借用且不拥有的关闭控制状态。 */
        ConnClose<Memory>& Close_;
        /** @brief 正在重组的分片消息起始操作码；无分片时为空。 */
        std::optional<Opcode> FragmentOpcode_;
        /** @brief 已累积且尚未交付的分片消息载荷。 */
        std::vector<std::byte> FragmentPayload_;
    };

} // namespace Prism::Ws::Detail
