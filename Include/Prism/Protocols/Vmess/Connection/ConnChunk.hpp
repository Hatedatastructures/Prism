/**
 * @file ConnChunk.hpp
 * @brief VMess 连接 chunk 数据面和 UDP 包边界 owner。
 * @details 管理分块 AEAD 状态、缓冲和数据面 I/O。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <cstring>
#include <limits>
#include <memory>
#include <memory_resource>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <vector>
#include <utility>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Contract/Io/PktXferRes.hpp>
#include <Prism/Protocols/Vmess/ChunkCodec.hpp>
#include <Prism/Protocols/Vmess/Connection/ChunkMeta.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnIo.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnSess.hpp>

namespace Prism::Vmess::detail
{

    namespace Net = boost::asio;

    /** @brief 握手完成后交给 chunk owner 的双向 AEAD 密钥材料。 */
    struct ChunkKeys final
    {
        /** @brief 发送方向的 AEAD 密钥。 */
        std::array<std::uint8_t, 16> EncryptKey{};
        /** @brief 发送方向的初始 nonce。 */
        std::array<std::uint8_t, 16> EncryptNonce{};
        /** @brief 接收方向的 AEAD 密钥。 */
        std::array<std::uint8_t, 16> DecryptKey{};
        /** @brief 接收方向的初始 nonce。 */
        std::array<std::uint8_t, 16> DecryptNonce{};
        /** @brief 握手协商出的分块选项。 */
        std::uint8_t Options{static_cast<std::uint8_t>(Option::AuthenticatedLength)};
    };

    /**
     * @brief VMess chunk 编解码、缓冲和数据面 owner。
     * @tparam Memory 会话内存策略
     * @details 加密和解密方向分别推进 nonce。
     * @note 同方向操作须串行；会话和 I/O 须存活至操作结束。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnChunk final
    {
        /** @brief 数据报载荷、wire 进度和失败结果。 */
        using DatagramResult = Prism::Contract::Io::PktXferRes;

    public:
        /** @brief 所借用的会话状态类型。 */
        using Session = ConnSess<Memory>;

        /**
         * @brief 借用会话和 I/O 状态。
         * @param SessionValue 会话状态，须在本对象存活期间保持有效。
         * @param IoValue I/O owner，须在本对象存活期间保持有效。
         */
        explicit ConnChunk(Session& SessionValue, ConnIo<Memory>& IoValue)
            : Session_(SessionValue), Io_(IoValue), RxWire_(std::pmr::new_delete_resource()),
              StreamWire_(std::pmr::new_delete_resource()), PlainRx_(std::pmr::new_delete_resource())
        {
        }

        /** @brief 清除编解码器、缓冲和保存的读写终态。 */
        auto Reset()
            -> void
        {
            Enc_.reset();
            Dec_.reset();
            ChunkOptions_ = static_cast<std::uint8_t>(Option::AuthenticatedLength);
            RxWire_.clear();
            StreamWire_.clear();
            StreamBegin_ = 0;
            StreamEnd_ = 0;
            PlainRx_.clear();
            PlainOff_ = 0;
            Eof_ = false;
            ReadFailure_.reset();
            WriteFailure_.reset();
            DatagramFailure_.reset();
        }

        /**
         * @brief 使用握手得到的材料配置双向编解码器。
         * @param Keys 按值接收的密钥、nonce 和选项。
         */
        auto Configure(ChunkKeys Keys)
            -> void
        {
            Enc_.emplace(std::span<const std::uint8_t, 16>(Keys.EncryptKey),
                         std::span<const std::uint8_t, 16>(Keys.EncryptNonce), Keys.Options);
            Dec_.emplace(std::span<const std::uint8_t, 16>(Keys.DecryptKey),
                         std::span<const std::uint8_t, 16>(Keys.DecryptNonce), Keys.Options);
            ChunkOptions_ = Keys.Options;
        }

        /**
         * @brief 查询双向编解码器是否已配置。
         * @return 两个方向均已配置时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsConfigured() const noexcept
            -> bool
        {
            return Enc_.has_value() && Dec_.has_value();
        }

        /**
         * @brief 读取并解密部分流数据。
         * @param Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束，返回明文字节数和失败；结束标记以 Eof 交付。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (!Session_.NextLayer_ || !Session_.Handshaken_ || !Dec_)
            {
                co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))};
            }
            if (Buffer.empty())
            {
                co_return Prism::IoResult{};
            }
            if (Eof_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::Eof}};
            }
            while (PlainOff_ >= PlainRx_.size())
            {
                if (ReadFailure_)
                {
                    co_return Prism::IoResult{0, *ReadFailure_};
                }
                std::size_t DirectBytes = 0;
                const auto Failure = co_await ReadChunk(Buffer, DirectBytes);
                if (Failure.Failed())
                {
                    ReadFailure_ = Failure;
                    co_return Prism::IoResult{0, *ReadFailure_};
                }
                if (DirectBytes != 0U)
                {
                    co_return Prism::IoResult{DirectBytes, {}};
                }
                if (Eof_)
                {
                    co_return Prism::IoResult{0, {Prism::Fault::Code::Eof}};
                }
            }
            const auto Count = (std::min)(Buffer.size(), PlainRx_.size() - PlainOff_);
            std::memcpy(Buffer.data(), PlainRx_.data() + PlainOff_, Count);
            PlainOff_ += Count;
            co_return Prism::IoResult{Count, {}};
        }

        /**
         * @brief 加密并写出流数据。
         * @param Buffer 借用的明文，须保持有效且不变至协程结束。
         * @return 等待写入结束，返回完整写出的明文字节数及失败。
         * @note 部分写出的密文块不计入明文完成量。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (!Session_.NextLayer_ || !Session_.Handshaken_ || !Enc_)
            {
                co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))};
            }
            if (Buffer.empty())
            {
                co_return Prism::IoResult{0, {}};
            }
            if (WriteFailure_)
            {
                co_return Prism::IoResult{0, *WriteFailure_};
            }

            constexpr std::size_t BatchChunks = 3U;
            constexpr std::size_t BatchPlainBytes = BatchChunks * MaxWriteChunkLen;
            std::size_t Done = 0;
            const auto PlannedBytes = (std::min)(BatchPlainBytes, Buffer.size());
            const auto PlannedFrames = (PlannedBytes + MaxWriteChunkLen - 1U) / MaxWriteChunkLen;
            auto Output = Session_.Mem_.template MakeBuffer<std::uint8_t>(
                PlannedBytes + PlannedFrames * ChunkEncryptor::Overhead);
            try
            {
                while (Done < Buffer.size())
                {
                    std::array<std::size_t, BatchChunks> Ends{};
                    std::array<std::size_t, BatchChunks> PlainCounts{};
                    std::size_t Frames = 0;
                    std::size_t EncodedBytes = 0;
                    std::size_t PlainBytes = 0;
                    bool EncodeFailed = false;
                    while (Frames < BatchChunks && Done + PlainBytes < Buffer.size())
                    {
                        const auto Count = (std::min)(MaxWriteChunkLen, Buffer.size() - Done - PlainBytes);
                        const auto Encoded =
                            Enc_->Seal(Prism::AsU8(Buffer.subspan(Done + PlainBytes, Count)),
                                       std::span<std::uint8_t>(Output).subspan(EncodedBytes));
                        if (Encoded == 0)
                        {
                            EncodeFailed = true;
                            break;
                        }
                        EncodedBytes += Encoded;
                        PlainBytes += Count;
                        Ends[Frames] = EncodedBytes;
                        PlainCounts[Frames++] = Count;
                    }
                    if (Frames != 0U)
                    {
                        const auto Sent = co_await Io_.WriteAllIo(
                            std::span<const std::uint8_t>(Output.data(), EncodedBytes));
                        for (std::size_t Index = 0; Index < Frames && Sent.Bytes >= Ends[Index]; ++Index)
                            Done += PlainCounts[Index];
                        if (Sent.Failure.Failed() || Sent.Bytes != EncodedBytes)
                        {
                            if (Sent.Failure.Failed())
                            {
                                WriteFailure_ = Sent.Failure;
                            }
                            else
                            {
                                WriteFailure_ = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                            }
                            co_return Prism::IoResult{Done, *WriteFailure_};
                        }
                    }
                    if (EncodeFailed)
                    {
                        WriteFailure_ = Prism::Fault::FromNative(make_error_code(Error::BadLength));
                        co_return Prism::IoResult{Done, *WriteFailure_};
                    }
                }
            }
            catch (const std::bad_alloc&)
            {
                WriteFailure_ = Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
            }
            catch (const boost::system::system_error& Error)
            {
                WriteFailure_ = Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
            catch (const std::system_error& Error)
            {
                WriteFailure_ = Prism::Fault::FromNative(Error.code());
            }
            catch (...)
            {
                WriteFailure_ = Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
            if (WriteFailure_)
                co_return Prism::IoResult{Done, *WriteFailure_};
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        /**
         * @brief 编码并写出一个数据报块。
         * @param Payload 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待发送结束，返回载荷和 wire 进度及失败。
         */
        [[nodiscard]] auto AsyncSendDatagram(std::span<const std::uint8_t> Payload)
            -> Net::awaitable<DatagramResult>
        {
            if (!Session_.NextLayer_ || !Session_.Handshaken_ || !Enc_)
            {
                co_return DatagramResult{0, 0, FailureFor(Error::NotOpen)};
            }
            if (Payload.size() > MaxChunkLen ||
                Payload.size() > (std::numeric_limits<std::size_t>::max)() - ChunkEncryptor::Overhead)
            {
                co_return DatagramResult{0, 0, FailureFor(Error::BadLength)};
            }
            const auto OutputSize = Payload.size() + ChunkEncryptor::Overhead;
            auto Output = std::make_unique_for_overwrite<std::uint8_t[]>(OutputSize);
            const auto Encoded = Enc_->Seal(Payload, std::span<std::uint8_t>(Output.get(), OutputSize));
            if (Encoded == 0)
            {
                co_return DatagramResult{0, 0, FailureFor(Error::BadLength)};
            }
            const auto Sent =
                co_await Io_.SendDatagramBytes(std::span<const std::uint8_t>(Output.get(), Encoded));
            if (Sent.Failure.Failed())
                co_return DatagramResult{0, Sent.Bytes, Sent.Failure};
            co_return DatagramResult{Payload.size(), Sent.Bytes, {}};
        }

        /**
         * @brief 接收并解密一个数据报块。
         * @param[out] Payload 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待接收结束，返回载荷和 wire 进度及失败。
         * @note 失败时不更新输出。
         */
        [[nodiscard]] auto AsyncReceiveDatagram(std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<DatagramResult>
        {
            if (DatagramFailure_)
            {
                co_return DatagramResult{0, 0, *DatagramFailure_};
            }
            if (!Session_.NextLayer_ || !Session_.Handshaken_ || !Dec_)
            {
                co_return DatagramResult{0, 0, FailureFor(Error::NotOpen)};
            }
            if (Eof_)
            {
                co_return DatagramResult{0, 0, Prism::Fault::Failure{Prism::Fault::Code::Eof}};
            }
            const bool AuthenticatedLength = HasOption(ChunkOptions_, Option::AuthenticatedLength);
            const auto LengthHeaderSize = ChunkLengthBytes(AuthenticatedLength);
            std::array<std::uint8_t, 18> Header{};
            bool FrameStarted = false;
            const auto HeaderRead = co_await Io_.ReadDatagramBytes(
                std::span<std::uint8_t>(Header).first(LengthHeaderSize), FrameStarted);
            if (HeaderRead.Failure.Failed() && HeaderRead.Bytes != LengthHeaderSize)
            {
                auto Failure = HeaderRead.Failure;
                if (Failure.Code == Prism::Fault::Code::Eof)
                {
                    if (HeaderRead.Bytes == 0U)
                        Eof_ = true;
                    else
                        Failure.Code = Prism::Fault::Code::BadMessage;
                }
                if (!Eof_ && !IsTransientDatagramFailure(Failure))
                    DatagramFailure_ = Failure;
                co_return DatagramResult{0, HeaderRead.Bytes, std::move(Failure)};
            }
            if (HeaderRead.Bytes != LengthHeaderSize)
            {
                DatagramFailure_ = Prism::Fault::Failure{Prism::Fault::Code::BadMessage};
                co_return DatagramResult{0, HeaderRead.Bytes, *DatagramFailure_};
            }
            auto Length = Dec_->OpenLen(std::span<const std::uint8_t>(Header).first(LengthHeaderSize));
            if (!Length)
            {
                const auto Failure = FailureFor(Length.error());
                DatagramFailure_ = Failure;
                co_return DatagramResult{0, HeaderRead.Bytes, Failure};
            }
            const bool EndMarker = IsChunkEnd(AuthenticatedLength, *Length);
            if (EndMarker)
            {
                if (const auto& Terminal = Io_.ReadTerminal())
                {
                    if (Terminal->Code == Prism::Fault::Code::Eof)
                    {
                        Eof_ = true;
                    }
                    else if (!IsTransientDatagramFailure(*Terminal))
                    {
                        DatagramFailure_ = *Terminal;
                    }
                    co_return DatagramResult{0, HeaderRead.Bytes, *Terminal};
                }
                Eof_ = true;
                co_return DatagramResult{0, HeaderRead.Bytes, Prism::Fault::Failure{Prism::Fault::Code::Eof}};
            }
            auto EncodedLength = *Length;
            if (AuthenticatedLength)
                EncodedLength += 16;
            if (EncodedLength < 16)
            {
                DatagramFailure_ = FailureFor(Error::BadLength);
                co_return DatagramResult{0, HeaderRead.Bytes, *DatagramFailure_};
            }
            const auto PlainLength = EncodedLength - 16;
            RxWire_.resize(EncodedLength);
            const auto BodyRead = co_await Io_.ReadDatagramBytes(RxWire_, FrameStarted);
            const auto WireBytes = HeaderRead.Bytes + BodyRead.Bytes;
            if (BodyRead.Failure.Failed() && BodyRead.Bytes != EncodedLength)
            {
                auto Failure = BodyRead.Failure;
                if (Failure.Code == Prism::Fault::Code::Eof && FrameStarted)
                    Failure.Code = Prism::Fault::Code::BadMessage;
                if (!IsTransientDatagramFailure(Failure))
                    DatagramFailure_ = Failure;
                co_return DatagramResult{0, WireBytes, std::move(Failure)};
            }
            if (BodyRead.Bytes != EncodedLength)
            {
                DatagramFailure_ = Prism::Fault::Failure{Prism::Fault::Code::BadMessage};
                co_return DatagramResult{0, WireBytes, *DatagramFailure_};
            }
            PlainRx_.resize(PlainLength);
            const auto DecodeError =
                Dec_->OpenPayload(std::span<const std::uint8_t>(RxWire_.data(), RxWire_.size()),
                                  std::span<std::uint8_t>(PlainRx_.data(), PlainRx_.size()));
            if (DecodeError != Error::None)
            {
                DatagramFailure_ = FailureFor(DecodeError);
                co_return DatagramResult{0, WireBytes, *DatagramFailure_};
            }
            Payload.assign(PlainRx_.begin(), PlainRx_.end());
            PlainOff_ = 0;
            co_return DatagramResult{Payload.size(), WireBytes, {}};
        }

    private:
        /** @brief 为 16 字节 AEAD tag 留出空间，限制单个 stream 密文块至 16 KiB。 */
        static constexpr std::size_t MaxWriteChunkLen = MaxChunkLen - 16U;
        /** @brief 保留一个最大明文块、AEAD tag 和认证长度头的有界窗口。 */
        static constexpr std::size_t StreamWindowSize = MaxChunkLen + 16U + 18U;

        /**
         * @brief 判断数据报失败是否不保存为粘滞失败。
         * @param Failure 要判断的失败。
         * @return WouldBlock、Timeout 或 Canceled 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsTransientDatagramFailure(const Prism::Fault::Failure& Failure) noexcept
            -> bool
        {
            using Code = Prism::Fault::Code;
            return Failure.Code == Code::WouldBlock || Failure.Code == Code::Timeout ||
                Failure.Code == Code::Canceled;
        }

        /**
         * @brief 将 VMess 错误映射为通用失败。
         * @param Value 协议错误。
         * @return 映射后的通用失败。
         */
        [[nodiscard]] static auto FailureFor(Error Value) noexcept
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::ToCode(Prism::make_error_code(Value))};
        }

        /**
         * @brief 有界读取密文窗口，优先交付已满足要求的数据。
         * @param Required 需要的窗口字节数。
         * @return 等待读取结束，返回可用字节数和失败。
         */
        [[nodiscard]] auto FillStreamInput(const std::size_t Required)
            -> Net::awaitable<Prism::IoResult>
        {
            auto Available = StreamEnd_ - StreamBegin_;
            if (Available >= Required)
                co_return Prism::IoResult{Available, {}};
            if (const auto& Terminal = Io_.ReadTerminal())
                co_return Prism::IoResult{Available, *Terminal};
            if (!Session_.NextLayer_ || Required > StreamWindowSize)
                co_return Prism::IoResult{Available, {Prism::Fault::Code::IoError}};

            if (StreamWire_.size() != StreamWindowSize)
                StreamWire_.resize(StreamWindowSize);
            if (StreamBegin_ != 0U)
            {
                std::memmove(StreamWire_.data(), StreamWire_.data() + StreamBegin_, Available);
                StreamBegin_ = 0;
                StreamEnd_ = Available;
            }
            while (Available < Required)
            {
                auto Writable = std::span<std::uint8_t>(StreamWire_).subspan(StreamEnd_);
                const auto Part = Io_.RememberReadResult(
                    co_await Session_.NextLayer_->ReadSome(Prism::AsBytes(Writable)), Writable.size());
                StreamEnd_ += Part.Bytes;
                Available += Part.Bytes;
                if (Available >= Required)
                    co_return Prism::IoResult{Available, {}};
                if (Part.Failure.Failed())
                    co_return Prism::IoResult{Available, Part.Failure};
                if (Part.Bytes == 0U)
                    co_return Prism::IoResult{Available, {Prism::Fault::Code::WouldBlock}};
            }
            co_return Prism::IoResult{Available, {}};
        }

        /**
         * @brief 读取并解密一个流数据块。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @param[out] DirectBytes 直接写入 Buffer 时接收明文字节数，其他情形不更新。
         * @return 等待读取结束；返回成功状态或协议及 I/O 失败，结束标记保存到 EOF 状态。
         */
        [[nodiscard]] auto ReadChunk(std::span<std::byte> Buffer, std::size_t& DirectBytes)
            -> Net::awaitable<Prism::Fault::Failure>;

        /** @brief 借用的会话状态，须比本对象存活更久。 */
        Session& Session_;
        /** @brief 借用的 I/O 状态，须比本对象存活更久。 */
        ConnIo<Memory>& Io_;
        /** @brief 发送方向的加密器；未配置时为空。 */
        std::optional<ChunkEncryptor> Enc_{};
        /** @brief 接收方向的解密器；未配置时为空。 */
        std::optional<ChunkDecryptor> Dec_{};
        /** @brief 当前分块选项。 */
        std::uint8_t ChunkOptions_{static_cast<std::uint8_t>(Option::AuthenticatedLength)};
        /** @brief 接收数据报时保存密文块的缓冲。 */
        typename Memory::template Buffer<std::uint8_t> RxWire_;
        /** @brief 流读取使用的有界密文窗口。 */
        typename Memory::template Buffer<std::uint8_t> StreamWire_;
        /** @brief 暂存解密后的明文。 */
        typename Memory::template Buffer<std::uint8_t> PlainRx_;
        /** @brief 密文窗口未消费部分的起始偏移。 */
        std::size_t StreamBegin_{0};
        /** @brief 密文窗口已填充部分的末尾偏移。 */
        std::size_t StreamEnd_{0};
        /** @brief 暂存明文已交付的字节数。 */
        std::size_t PlainOff_{0};
        /** @brief 是否已观察到读取结束。 */
        bool Eof_{false};
        /** @brief 流读取保存的首个失败。 */
        std::optional<Prism::Fault::Failure> ReadFailure_{};
        /** @brief 流写入保存的首个失败。 */
        std::optional<Prism::Fault::Failure> WriteFailure_{};
        /** @brief 首个不可恢复数据报帧失败。 */
        std::optional<Prism::Fault::Failure> DatagramFailure_{};
    };

} // namespace Prism::Vmess::detail

#include <Prism/Protocols/Vmess/Connection/ChunkRead.hpp>
