/**
 * @file CarrierStream.hpp
 * @brief Reality carrier 的 TLS 1.3 record Transmission wrapper。
 * @details 负责应用数据的 TLS record 加解密，并把关闭、取消、半关闭、
 *          超时和底层导航委托给被包装的 Transmission。
 */
#pragma once
#include <Prism/Protocols/Reality/Detail/CarrierRecord.hpp>
#include <Prism/Protocols/Reality/Detail/Tls13.hpp>
#include <Prism/Protocols/Reality/Detail/KeyMaterial.hpp>
#include <Prism/Protocols/Reality/Detail/SessionId.hpp>
#include <Prism/Protocols/Reality/CarrierTypes.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Reality::Detail
{

    /**
     * @brief 对应用数据执行 TLS 1.3 record 加解密的传输装饰器。
     * @details 读方向使用 client application key，写方向使用 server
     *          application key；底层的 Close/Cancel/Shutdown 仍由 owner
     *          传输执行，保持半关闭语义。
     */
    class TlsRecordStream final : public Prism::Transmission
    {
    public:
        TlsRecordStream(
            Prism::SharedTransmission Transport,
            Tls13Keys Keys,
            std::optional<Prism::Fault::Failure> PendingTerminal = {});

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return NextLayer_ ? NextLayer_->Executor() : Net::any_io_executor{};
        }

        /** @brief 读取一部分明文；结果与借用沿正式前门交付一次。 */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            Initiate<ReadWork>(RecordRead{std::static_pointer_cast<TlsRecordStream>(Transmission::shared_from_this()), Buffer},
                     std::move(Handler));
        }

        /** @brief 写入一部分明文并封装为 application record。 */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Initiate<WriteWork>(RecordWrite{std::static_pointer_cast<TlsRecordStream>(Transmission::shared_from_this()), Buffer},
                     std::move(Handler));
        }

        /** @brief 真实写半关闭转交底层载体；反向读取仍然可用。 */
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            if (!NextLayer_)
            {
                Prism::Transmission::PostResult(
                    Executor(),
                    std::move(Handler), Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /** @brief 封止并交付底层关闭；实际退出由 Activity()->Drain() 另行等待。 */
        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Close();
        }

        /** @brief 可重复取消底层挂起操作；成功只表示命令已接管。 */
        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Cancel();
        }

        auto SetTimeout(const std::chrono::milliseconds Timeout) -> void override
        {
            if (NextLayer_)
            {
                NextLayer_->SetTimeout(Timeout);
            }
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return NextLayer_ && NextLayer_->IsOpen();
        }

        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission * override
        {
            return NextLayer_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission * override
        {
            return NextLayer_.get();
        }

        [[nodiscard]] auto Release() -> Prism::SharedTransmission override
        {
            return std::move(NextLayer_);
        }

    private:
        /** @brief 从 socket 视图中解密一条完整 record；失败返回错误类别，成功给出明文视图。 */
        [[nodiscard]] auto OpenRecord(std::span<const std::uint8_t> RecordView,
                                      std::span<std::uint8_t> PlaintextOut)
            -> std::pair<Prism::Error, Tls13PlaintextView>
        {
            const auto Result = DecryptTlsRecordInto(
                Tls13RecordOpenInput{RecordView, Keys_.ClientApplicationKey,
                    std::span<const std::uint8_t, 12>(Keys_.ClientApplicationIv), ReadSequence_},
                PlaintextOut);
            if (Result.first == Prism::Error::None)
            {
                ++ReadSequence_;
            }
            return Result;
        }

        /** @brief 原协程体：批量读取密文进偏移环 carry，按序解密直交调用方缓冲，
         *         保留干净 EOF、padding/inner type 与 record 边界语义。 */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer,
                                       Prism::Transport::IByteStream *Fast = nullptr)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Buffer.empty())
            {
                co_return Prism::IoResult{};
            }
            while (true)
            {
                if (PendingOffset_ < Pending_.size())
                {
                    const auto Count = (std::min)(Buffer.size(), Pending_.size() - PendingOffset_);
                    std::memcpy(Buffer.data(), Pending_.data() + PendingOffset_, Count);
                    PendingOffset_ += Count;
                    if (PendingOffset_ == Pending_.size())
                    {
                        Pending_.clear();
                        PendingOffset_ = 0;
                    }
                    co_return Prism::IoResult{Count, {}};
                }
                // 与 ShadowTLS 同构的批量 record 泵：一次读吃尽内核密文，按序逐条解密，
                // 残卷以偏移标记留在 carry，仅容量不足时压实，消除逐帧前门往返与整体搬移。
                while (true)
                {
                    const auto CarryAvail = [&]() -> std::size_t
                    { return ReadCarry_.size() - ReadCarryOffset_; };
                    const auto CarryData = [&]() -> const std::uint8_t *
                    { return ReadCarry_.data() + ReadCarryOffset_; };
                    const auto ConsumeCarry = [&](std::size_t Count)
                    {
                        ReadCarryOffset_ += Count;
                        if (ReadCarryOffset_ == ReadCarry_.size())
                        {
                            ReadCarry_.clear();
                            ReadCarryOffset_ = 0;
                        }
                    };

                    std::size_t Filled = 0;
                    while (CarryAvail() >= 5U + 16U)
                    {
                        const auto *WireBytes = CarryData();
                        const auto Length =
                            (static_cast<std::size_t>(WireBytes[3]) << 8) | WireBytes[4];
                        if (Length < 16U || Length > 16U + MaxTlsContentLength + 1U)
                        {
                            co_return Prism::IoResult{Filled, Prism::Fault::FromNative(
                                Prism::make_error_code(Prism::Error::BadLength))};
                        }
                        const auto Total = 5U + Length;
                        if (CarryAvail() < Total)
                        {
                            break;
                        }
                        const auto RecordView =
                            std::span<const std::uint8_t>(WireBytes, Total);
                        const auto PlaintextBytes = Length - 16U;
                        const auto FitsDirect = PlaintextBytes <= Buffer.size() - Filled;
                        std::span<std::uint8_t> PlaintextTarget;
                        if (FitsDirect)
                        {
                            PlaintextTarget = std::span<std::uint8_t>(
                                reinterpret_cast<std::uint8_t *>(Buffer.data()) + Filled,
                                Buffer.size() - Filled);
                        }
                        else
                        {
                            if (ReadPlaintext_.size() < PlaintextBytes)
                            {
                                ReadPlaintext_.resize(PlaintextBytes);
                            }
                            PlaintextTarget = std::span<std::uint8_t>(ReadPlaintext_);
                        }
                        auto [DecryptError, Plaintext] = OpenRecord(RecordView, PlaintextTarget);
                        ConsumeCarry(Total);
                        if (DecryptError != Prism::Error::None)
                        {
                            co_return Prism::IoResult{Filled, Prism::Fault::FromNative(
                                Prism::make_error_code(DecryptError))};
                        }
                        if (Plaintext.ContentType != 0x17)
                        {
                            auto Code = Prism::Fault::Code::ProtocolError;
                            if (Plaintext.ContentType == 0x15)
                            {
                                Code = Prism::Fault::Code::Eof;
                            }
                            else if (Plaintext.ContentType == 0x16)
                            {
                                Code = Prism::Fault::Code::TlsHsfail;
                            }
                            co_return Prism::IoResult{Filled, {Code}};
                        }
                        if (FitsDirect)
                        {
                            Filled += Plaintext.Data.size();
                            continue;
                        }
                        // 调用方缓冲放不下整条 record：明文已在 scratch，交给分段交付。
                        Pending_.assign(ReadPlaintext_.data(),
                            ReadPlaintext_.data() + static_cast<std::ptrdiff_t>(Plaintext.Data.size()));
                        PendingOffset_ = 0;
                        break;
                    }
                    if (Filled != 0U)
                    {
                        co_return Prism::IoResult{Filled, {}};
                    }
                    if (PendingOffset_ < Pending_.size())
                    {
                        break;
                    }
                    if (PendingTerminal_)
                    {
                        co_return Prism::IoResult{0, *PendingTerminal_};
                    }

                    // carry 不足一条完整 record：压实后追加读取，容量按四张最大 record。
                    constexpr std::size_t BatchCapacity =
                        4U * (5U + 16U + MaxTlsContentLength + 1U);
                    if (ReadCarryOffset_ != 0U)
                    {
                        const auto Remaining = CarryAvail();
                        std::memmove(ReadCarry_.data(), CarryData(), Remaining);
                        ReadCarry_.resize(Remaining);
                        ReadCarryOffset_ = 0;
                    }
                    const auto Room = BatchCapacity - ReadCarry_.size();
                    if (Room == 0U)
                    {
                        co_return Prism::IoResult{0, Prism::Fault::FromNative(
                            Prism::make_error_code(Prism::Error::BadLength))};
                    }
                    const auto WriteBase = ReadCarry_.size();
                    ReadCarry_.resize(WriteBase + Room);
                    const auto SocketView = std::span<std::byte>(
                        reinterpret_cast<std::byte *>(ReadCarry_.data() + WriteBase), Room);
                    IoResult Chunk;
                    if (Fast)
                    {
                        Chunk = co_await Fast->ReadSome(SocketView);
                    }
                    else
                    {
                        Chunk = co_await NextLayer_->ReadSome(SocketView);
                    }
                    if (Chunk.Bytes > Room)
                    {
                        co_return Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}};
                    }
                    ReadCarry_.resize(WriteBase + Chunk.Bytes);
                    if (Chunk.Failure.Failed())
                    {
                        PendingTerminal_ = Chunk.Failure;
                        continue;
                    }
                    if (Chunk.Bytes == 0)
                    {
                        if (ReadCarry_.empty())
                        {
                            co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
                        }
                        continue;
                    }
                }
            }
        }

        /** @brief 原协程体：加密并完整写出 application record。 */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer,
                                        Prism::Transport::IByteStream *Fast = nullptr)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Buffer.empty()) co_return Prism::IoResult{0, {}};
            if (WriteFailure_) co_return Prism::IoResult{0, *WriteFailure_};
            const auto Count = (std::min)(Buffer.size(), MaxTlsContentLength);
            const auto Data = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t *>(Buffer.data()), Count);
            // 两段式流式密封：payload 与 inner content type 分次进 EVP，密文直落复用 record 缓冲，
            // 消除旧的 plaintext 拼接拷贝；nonce/AAD/tag 语义与 EncryptTlsRecordInto 完全一致。
            if (WriteRecord_.size() < Count + 22U)
            {
                WriteRecord_.resize(Count + 22U);
            }
            const auto RecordSize = SealRecordParts(Keys_.ServerApplicationKey,
                std::span<const std::uint8_t, 12>(Keys_.ServerApplicationIv), WriteSequence_, 0x17,
                Data, WriteRecord_);
            ++WriteSequence_;
            const auto EncryptError = RecordSize == 0U ? Prism::Error::CryptoError : Prism::Error::None;
            if (EncryptError != Prism::Error::None)
            {
                WriteFailure_ = Prism::Fault::FromNative(Prism::make_error_code(EncryptError));
                co_return Prism::IoResult{0, *WriteFailure_};
            }
            if (!Fast)
            {
                const auto WriteResult = co_await WriteAll(NextLayer_,
                    std::as_bytes(std::span<const std::uint8_t>(WriteRecord_.data(), RecordSize)));
                if (WriteResult.Failure.Failed())
                {
                    WriteFailure_ = WriteResult.Failure;
                    co_return Prism::IoResult{0, *WriteFailure_};
                }
                co_return Prism::IoResult{Count, {}};
            }
            // 叶子借用路径：write-all 语义与前门 WriteAllIo 一致。
            std::size_t Written = 0;
            while (Written < RecordSize)
            {
                const auto Piece = co_await Fast->WriteSome(
                    std::span<const std::byte>(
                        reinterpret_cast<const std::byte *>(WriteRecord_.data()) + Written,
                        RecordSize - Written));
                Written += Piece.Bytes;
                if (Piece.Failure.Failed() || Piece.Bytes == 0)
                {
                    auto Cause = Piece.Failure.Failed() ? Piece.Failure
                                                        : Prism::Fault::Failure{Prism::Fault::Code::IoError};
                    WriteFailure_ = Cause;
                    co_return Prism::IoResult{0, *WriteFailure_};
                }
            }
            co_return Prism::IoResult{Count, {}};
        }

        /** @brief 分两段 EVP_EncryptUpdate 密封 record：payload 与 inner content type 不拼接，
         *         密文直写 Record 输出缓冲；返回完整 record 长度，失败为 0。 */
        [[nodiscard]] static auto SealRecordParts(std::span<const std::uint8_t> Key,
            std::span<const std::uint8_t, 12> Iv, std::uint64_t Sequence, std::uint8_t ContentType,
            std::span<const std::uint8_t> Data, std::span<std::uint8_t> Record) -> std::size_t
        {
            const auto PlaintextLength = Data.size() + 1U;
            const auto CiphertextLength = PlaintextLength + 16U;
            const auto RecordLength = 5U + CiphertextLength;
            if (Record.size() < RecordLength || Key.size() != 16U)
            {
                return 0U;
            }
            const auto Nonce = TlsDetail::Tls13Nonce(Iv, Sequence);
            std::array<std::uint8_t, 5> Header{0x17, 0x03, 0x03, 0, 0};
            Header[3] = static_cast<std::uint8_t>(CiphertextLength >> 8);
            Header[4] = static_cast<std::uint8_t>(CiphertextLength);
            thread_local EVP_CIPHER_CTX *CachedPartsContext = nullptr;
            if (!CachedPartsContext)
            {
                CachedPartsContext = EVP_CIPHER_CTX_new();
                if (!CachedPartsContext)
                {
                    return 0U;
                }
            }
            auto *Context = CachedPartsContext;
            int Length = 0;
            int Written = 0;
            bool Ok = EVP_EncryptInit_ex(Context, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1;
            if (Ok)
            {
                Ok = EVP_CIPHER_CTX_ctrl(Context, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1;
            }
            if (Ok)
            {
                Ok = EVP_EncryptInit_ex(Context, nullptr, nullptr, Key.data(), Nonce.data()) == 1;
            }
            if (Ok)
            {
                Ok = EVP_EncryptUpdate(Context, nullptr, &Length, Header.data(),
                                       static_cast<int>(Header.size())) == 1;
            }
            auto *Out = Record.data() + 5U;
            if (Ok && !Data.empty())
            {
                Ok = EVP_EncryptUpdate(Context, Out, &Written, Data.data(),
                                       static_cast<int>(Data.size())) == 1;
            }
            if (Ok)
            {
                int TypeWritten = 0;
                Ok = EVP_EncryptUpdate(Context, Out + Written, &TypeWritten, &ContentType, 1) == 1;
                Written += TypeWritten;
            }
            if (Ok)
            {
                Ok = EVP_EncryptFinal_ex(Context, Out + Written, &Length) == 1;
                Written += Length;
            }
            if (Ok && Written == static_cast<int>(PlaintextLength))
            {
                Ok = EVP_CIPHER_CTX_ctrl(Context, EVP_CTRL_GCM_GET_TAG, 16,
                                         Out + PlaintextLength) == 1;
            }
            if (!Ok)
            {
                return 0U;
            }
            std::copy(Header.begin(), Header.end(), Record.begin());
            return RecordLength;
        }

        struct RecordRead final { std::shared_ptr<TlsRecordStream> Owner; std::span<std::byte> Buffer; };
        struct RecordWrite final { std::shared_ptr<TlsRecordStream> Owner; std::span<const std::byte> Buffer; };
        struct ReadWork final
        {
            template<class State>
            auto operator()(State Operation, RecordRead Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                if (!Input.Owner) co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };
        struct WriteWork final
        {
            template<class State>
            auto operator()(State Operation, RecordWrite Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                if (!Input.Owner) co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };
        template<class Work, class Input>
        auto Initiate(Input Value, Completion Handler) -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

    public:
        /**
         * @brief 稳态 relay 直通流；读写绕过 Transmission 前门直接驱动 record 编解码协程。
         * @details 与 ShadowTLS 快车道同构：叶子 socket 数据面经 Conn 唯一借用缓存，
         *          借不到时自动回退 Transmission 前门，wire/密钥/序列号语义不变。
         */
        class RealityRelayByteStream final : public Prism::Transport::IByteStream
        {
        public:
            explicit RealityRelayByteStream(std::shared_ptr<TlsRecordStream> Owner) noexcept
                : Owner_(std::move(Owner))
            {
            }

            [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                co_return co_await Owner_->ReadPartial(Buffer, Owner_->RelayInner_.get());
            }

            [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                co_return co_await Owner_->WritePartial(Buffer, Owner_->RelayInner_.get());
            }

            [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override
            {
                co_return co_await Owner_->WriteShutdown();
            }

            [[nodiscard]] auto Executor() const -> Net::any_io_executor override
            {
                return Owner_->Executor();
            }

        private:
            std::shared_ptr<TlsRecordStream> Owner_;
        };

        /** @brief 稳态接管入口：递归借用叶子 socket 数据面并交付直通流；失败回退前门。 */
        [[nodiscard]] auto AcquireRelayStream() -> std::unique_ptr<Prism::Transport::IByteStream> override
        {
            try
            {
                if (!NextLayer_ || !NextLayer_->IsOpen())
                {
                    return {};
                }
                if (!RelayInner_)
                {
                    RelayInner_ = NextLayer_->AcquireRelayStream();
                    if (RelayInner_ && RelayInner_->Executor() != Executor())
                    {
                        RelayInner_.reset();
                    }
                }
                auto Owner = std::static_pointer_cast<TlsRecordStream>(
                    Transmission::shared_from_this());
                return std::make_unique<RealityRelayByteStream>(std::move(Owner));
            }
            catch (...)
            {
                return {};
            }
        }

    private:
        Prism::SharedTransmission NextLayer_;
        Tls13Keys Keys_;
        std::unique_ptr<Prism::Transport::IByteStream> RelayInner_;
        std::uint64_t ReadSequence_{0};
        std::uint64_t WriteSequence_{0};
        Bytes ReadRecord_;
        Bytes ReadPlaintext_;
        Bytes WritePlaintext_;
        Bytes WriteRecord_;
        Bytes Pending_;
        Bytes ReadCarry_;
        Bytes ReadBatch_;
        std::size_t ReadCarryOffset_{0};
        std::size_t PendingOffset_{0};
        std::optional<Prism::Fault::Failure> PendingTerminal_;
        std::optional<Prism::Fault::Failure> WriteFailure_;
    };

} // namespace Prism::Reality::Detail
