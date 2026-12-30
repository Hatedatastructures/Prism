/**
 * @file Transport.hpp
 * @brief WebSocket 底层读写与握手超读数据保留。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/WebSocket/Session/Session.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace Prism::Ws::Detail
{

    namespace Net = boost::asio;

    /**
     * @class Transport
     * @brief WebSocket 底层流传输 owner。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory>
    class Transport final
    {
    public:
        /**
         * @brief 借用 WebSocket 会话状态建立底层读写 owner。
         * @param Session 会话状态，须比本对象存活更久。
         */
        explicit Transport(Session<Memory>& Session) : Session_(Session)
        {
        }

        /**
         * @brief 禁止复制底层读写 owner 及其借用状态。
         * @param 1 不可复制的底层读写 owner。
         */
        Transport(const Transport&) = delete;

        /**
         * @brief 禁止复制赋值底层读写 owner 及其借用状态。
         * @param 1 不可复制的底层读写 owner。
         * @return 此赋值操作被禁用，不产生结果。
         */
        auto operator=(const Transport&) -> Transport& = delete;

        /**
         * @brief 清除握手超读字节、偏移和延迟终态。
         */
        auto Reset()
            -> void
        {
            std::vector<std::byte>{}.swap(PendingWire_);
            PendingOffset_ = 0;
            PendingEnd_ = 0;
            PendingFailure_.reset();
        }

        /**
         * @brief 保存握手读取后留下的未消费字节。
         * @param Data 仅在本次调用期间借用的完整握手缓冲。
         * @param Offset 保留数据的起始位置；超出末尾时不保留字节。
         */
        auto PreserveTail(const std::string& Data, std::size_t Offset)
            -> void
        {
            PendingOffset_ = 0;
            PendingEnd_ = 0;
            if (Offset >= Data.size())
            {
                return;
            }
            const auto TailSize = Data.size() - Offset;
            if (PendingWire_.size() < TailSize)
            {
                PendingWire_.resize(TailSize);
            }
            std::memcpy(PendingWire_.data(), Data.data() + Offset, TailSize);
            PendingEnd_ = TailSize;
        }

        /**
         * @brief 完整发送一段字节，并累计实际写出量及同次完整失败。
         * @param Data 借用的待写字节，须有效且保持不变至协程结束。
         * @return 等待写入循环结束；返回实际写出的字节数和失败。
         */
        [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data)
            -> Net::awaitable<Prism::IoResult>
        {
            auto Upstream = Session_.Underlying();
            if (!Upstream)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }

            auto* Plane = Session_.Plane();
            if (!Plane)
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            Prism::IoResult Result;
            std::size_t SyncWrites = 0U;
            while (Result.Bytes < Data.size())
            {
                const auto Slice = AsBytes(Data.subspan(Result.Bytes));
                Prism::IoResult Part;
                if (const auto Sync = TryWritePlaneSync(Plane, Slice, SyncWrites))
                    Part = *Sync;
                else
                    Part = co_await Plane->WriteSome(Slice);
                if (Part.Bytes > Data.size() - Result.Bytes)
                {
                    Result.Failure = Part.Failure;
                    if (!Result.Failure.Failed())
                    {
                        Result.Failure = {Prism::Fault::Code::InvalidArgument};
                    }
                    co_return Result;
                }
                Result.Bytes += Part.Bytes;
                Result.Failure = Part.Failure;
                if (Result.Failure.Failed())
                {
                    co_return Result;
                }
                if (Part.Bytes == 0)
                {
                    Result.Failure = {Prism::Fault::Code::WouldBlock};
                    co_return Result;
                }
            }
            co_return Result;
        }

        /**
         * @brief 将写半关闭请求交给当前数据面。
         * @return 等待请求结束；成功无值，缺少数据面或下层失败时返回错误。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<Prism::IoTransport::ControlResult>
        {
            auto* Plane = Session_.Plane();
            if (!Plane)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            co_return co_await Plane->ShutdownWrite();
        }

        /**
         * @brief 读取一段 Upgrade 字节并保留同次终态。
         * @param[out] Buffer 调用方读取缓冲，须保持有效至协程结束。
         * @return 等待本次读取结束；返回字节数和成功或延迟终态。
         */
        [[nodiscard]] auto ReadHandshakeChunk(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Buffer.empty())
            {
                co_return Prism::IoResult{};
            }
            if (PendingOffset_ < PendingEnd_)
            {
                const auto Count = (std::min)(Buffer.size(), PendingEnd_ - PendingOffset_);
                std::memcpy(Buffer.data(), PendingWire_.data() + PendingOffset_, Count);
                PendingOffset_ += Count;
                if (PendingOffset_ == PendingEnd_)
                {
                    PendingOffset_ = 0;
                    PendingEnd_ = 0;
                }
                co_return Prism::IoResult{Count, {}};
            }
            if (PendingFailure_)
            {
                co_return Prism::IoResult{0, *PendingFailure_};
            }

            auto Upstream = Session_.Underlying();
            if (!Upstream)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            auto* Plane = Session_.Plane();
            if (!Plane)
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            auto Result = co_await Plane->ReadSome(AsBytes(Buffer));
            if (Result.Bytes > Buffer.size())
            {
                PendingFailure_ =
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Result.Failure.Native};
                co_return Prism::IoResult{0, *PendingFailure_};
            }
            if (Result.Failure.Failed())
            {
                PendingFailure_ = Result.Failure;
                if (Result.Bytes != 0U)
                {
                    Result.Failure = {};
                }
            }
            co_return Result;
        }

        /**
         * @brief 借用尚未交付的读取终态。
         * @return 对延迟终态存储的只读引用；Reset 或后续读取更新后失效。
         */
        [[nodiscard]] auto PendingFailure() const noexcept
            -> const std::optional<Prism::Fault::Failure>&
        {
            return PendingFailure_;
        }

        /**
         * @brief 完整读取一段字节，优先消费握手回注数据。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @param[out] ErrorCode 接收读取错误；须保持有效至协程结束。
         * @return 等待读取结束；缓冲填满返回 true，否则返回 false。
         * @note 无进展时可能返回 false 而不设置 ErrorCode。
         */
        [[nodiscard]] auto ReadExact(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<bool>
        {
            auto Upstream = Session_.Underlying();
            if (!Upstream)
            {
                ErrorCode = make_error_code(Error::NotOpen);
                co_return false;
            }

            std::size_t Done = 0;
            std::size_t SyncReads = 0U;
            while (Done < Buffer.size())
            {
                if (PendingOffset_ < PendingEnd_)
                {
                    const auto Count = (std::min)(Buffer.size() - Done, PendingEnd_ - PendingOffset_);
                    std::memcpy(Buffer.data() + Done, PendingWire_.data() + PendingOffset_, Count);
                    PendingOffset_ += Count;
                    Done += Count;
                    if (PendingOffset_ == PendingEnd_)
                    {
                        PendingOffset_ = 0;
                        PendingEnd_ = 0;
                    }
                    continue;
                }
                if (PendingFailure_)
                {
                    ErrorCode = Prism::Fault::ToNative(*PendingFailure_);
                    co_return false;
                }

                auto* Plane = Session_.Plane();
                if (!Plane)
                {
                    ErrorCode = make_error_code(Error::NotOpen);
                    co_return false;
                }
                const auto Remaining = Buffer.size() - Done;
                // 小块读（帧头/掩码/短载荷）批量预读 68 KiB 至复用的 PendingWire_，消除每帧 68 KiB 清零与小读系统调用。
                if (Remaining < 4096U)
                {
                    constexpr std::size_t ReadAheadCapacity = 68U * 1024U;
                    if (PendingWire_.size() < ReadAheadCapacity)
                    {
                        PendingWire_.resize(ReadAheadCapacity);
                    }
                    PendingOffset_ = 0;
                    PendingEnd_ = 0;
                    const auto Target = std::span<std::byte>(PendingWire_.data(), ReadAheadCapacity);
                    Prism::IoResult Part;
                    if (const auto Sync = TryReadPlaneSync(Plane, Target, SyncReads))
                        Part = *Sync;
                    else
                        Part = co_await Plane->ReadSome(Target);
                    const auto Count = Part.Bytes;
                    if (Count > ReadAheadCapacity)
                    {
                        ErrorCode = make_error_code(Error::BrokenPipe);
                        co_return false;
                    }
                    PendingEnd_ = Count;
                    if (Part.Failure.Failed())
                    {
                        PendingFailure_ = Part.Failure;
                    }
                    if (Count == 0U)
                    {
                        if (Part.Failure.Failed())
                        {
                            ErrorCode = Prism::Fault::ToNative(Part.Failure);
                            co_return false;
                        }
                        if (Done != 0U)
                        {
                            ErrorCode = make_error_code(Error::UnexpectedEof);
                        }
                        co_return false;
                    }
                    continue;
                }
                const auto Target = Buffer.subspan(Done);
                Prism::IoResult Part;
                if (const auto Sync = TryReadPlaneSync(Plane, Target, SyncReads))
                    Part = *Sync;
                else
                    Part = co_await Plane->ReadSome(Target);
                const auto Count = Part.Bytes;
                if (Count > Buffer.size() - Done)
                {
                    ErrorCode = make_error_code(Error::BrokenPipe);
                    co_return false;
                }
                Done += Count;
                if (Part.Failure.Failed())
                {
                    PendingFailure_ = Part.Failure;
                    if (Done == Buffer.size())
                    {
                        ErrorCode.clear();
                        co_return true;
                    }
                    ErrorCode = Prism::Fault::ToNative(Part.Failure);
                    co_return false;
                }
                if (Count == 0)
                {
                    if (Done != 0)
                    {
                        ErrorCode = make_error_code(Error::UnexpectedEof);
                    }
                    co_return false;
                }
            }
            ErrorCode.clear();
            co_return true;
        }

    private:
        /** @brief 尝试有界同步读取底层数据面，免去就绪路径协程分配。 */
        [[nodiscard]] static auto TryReadPlaneSync(Prism::Transport::ByteStream* Plane,
            std::span<std::byte> Target, std::size_t& SyncReads) noexcept
            -> std::optional<Prism::IoResult>
        {
            if (SyncReads < 4U)
            {
                if (const auto Sync = Plane->TryReadSomeSync(Target))
                {
                    ++SyncReads;
                    return Sync;
                }
            }
            SyncReads = 0U;
            return std::nullopt;
        }

        /** @brief 尝试有界同步写入底层数据面，免去就绪路径协程分配。 */
        [[nodiscard]] static auto TryWritePlaneSync(Prism::Transport::ByteStream* Plane,
            std::span<const std::byte> Slice, std::size_t& SyncWrites) noexcept
            -> std::optional<Prism::IoResult>
        {
            if (SyncWrites < 4U)
            {
                if (const auto Sync = Plane->TryWriteSomeSync(Slice))
                {
                    ++SyncWrites;
                    return Sync;
                }
            }
            SyncWrites = 0U;
            return std::nullopt;
        }

        /** @brief 借用且不拥有的 WebSocket 会话状态。 */
        Session<Memory>& Session_;
        /** @brief 握手读取时超读并留待帧读取消费的字节。 */
        std::vector<std::byte> PendingWire_;
        /** @brief PendingWire_ 中下一次交付的起始偏移。 */
        std::size_t PendingOffset_{0};
        /** @brief PendingWire_ 中有效字节的结束偏移，避免每次预读清零 68 KiB。 */
        std::size_t PendingEnd_{0};
        /** @brief 与已交付握手字节同次观察到、留待后续交付的失败。 */
        std::optional<Prism::Fault::Failure> PendingFailure_;
    };

} // namespace Prism::Ws::Detail
