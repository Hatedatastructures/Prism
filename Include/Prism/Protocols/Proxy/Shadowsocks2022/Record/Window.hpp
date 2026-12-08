/**
 * @file Window.hpp
 * @brief Shadowsocks 2022 有界密文预读窗口。
 */
#pragma once

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Session/State.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <span>

namespace Prism::Shadowsocks2022::detail
{

    namespace Net = boost::asio;
    namespace ss = Prism::Shadowsocks2022;

    /**
     * @brief ConnRecord 独占的密文接收窗。
     * @tparam Memory 会话内存策略。
     * @tparam WindowRecordCount 窗口可容纳的最大 record 数。
     * @details 调用方须串行读取，预读字节先于终止错误交付。
     */
    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount = 2>
    class RecWindow final
    {
        static_assert(WindowRecordCount != 0);

    public:
        using Session = ConnSess<Memory>;
        using CipherBuffer = typename Memory::template Buffer<std::uint8_t>;

        /** @brief 精确读取的正常结果。 */
        enum class Status : std::uint8_t
        {
            /** @brief 已填满请求缓冲。 */
            Complete,
            /** @brief 未消费任何字节即遇到 EOF。 */
            CleanEof,
        };

        /** @brief 精确读取失败及已消费的字节数。 */
        struct ExactFailure final
        {
            /** @brief 底层或窗口错误。 */
            Prism::Fault::Failure Cause;
            /** @brief 失败前已写入的字节数。 */
            std::size_t Consumed{0};
        };

        /**
         * @brief 绑定会话的内存和下层载体。
         * @param SessionValue 借用的会话，须比窗口存活更久。
         */
        explicit RecWindow(Session& SessionValue)
            : Session_(SessionValue), Encoded_(SessionValue.Mem_.template MakeBuffer<std::uint8_t>(0))
        {
        }

        /**
         * @brief 绑定优先使用的借用字节流。
         * @param Stream 字节流；解除绑定前须保持有效。
         */
        auto Attach(Prism::Transport::ByteStream* Stream) noexcept
            -> void
        {
            RelayStream_ = Stream;
        }

        /**
         * @brief 解除匹配的字节流绑定。
         * @param Stream 要解除的字节流指针。
         */
        auto Detach(const Prism::Transport::ByteStream* Stream) noexcept
            -> void
        {
            if (RelayStream_ == Stream)
            {
                RelayStream_ = nullptr;
            }
        }

        /**
         * @brief 先消费预读字节，再按需补齐精确读取。
         * @param Buffer 输出缓冲，须保持有效至协程完成。
         * @return 等待读取结束；返回完成或干净 EOF，失败时返回原因及已消费字节数。
         */
        [[nodiscard]] auto ReceiveExact(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<std::expected<Status, ExactFailure>>
        {
            if (!HasLower())
            {
                co_return std::unexpected(ExactFailure{WireFailure(Error::NotOpen), 0});
            }
            std::size_t Done = 0;
            while (Done < Buffer.size())
            {
                const auto Staged = Available();
                const auto Count = (std::min)(Buffer.size() - Done, Staged);
                if (Count != 0U)
                {
                    std::memcpy(Buffer.data() + Done, Encoded_.data() + EncodedBegin_, Count);
                    EncodedBegin_ += Count;
                    Done += Count;
                }
                if (Done == Buffer.size())
                {
                    co_return Status::Complete;
                }
                if (PendingFailure_)
                {
                    co_return FailureAt(*PendingFailure_, Done);
                }
                co_await Fill();
            }
            co_return Status::Complete;
        }

        /**
         * @brief 确保指定长度的密文连续驻留窗口。
         * @param Required 所需字节数，不得超过窗口容量。
         * @return 等待补齐结束；成功返回空失败，截断或其他失败时返回原因。
         */
        [[nodiscard]] auto Ensure(const std::size_t Required)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            if (!HasLower())
            {
                co_return WireFailure(Error::NotOpen);
            }
            if (Required > ReceiveWindowSize)
            {
                co_return WireFailure(Error::BadLength);
            }
            while (Available() < Required)
            {
                if (PendingFailure_)
                {
                    if (PendingFailure_->Code == Prism::Fault::Code::Eof)
                    {
                        co_return TruncatedFailure(*PendingFailure_);
                    }
                    co_return *PendingFailure_;
                }
                co_await Fill();
            }
            co_return Prism::Fault::Failure{};
        }

        /**
         * @brief 借出并消费已驻留的密文。
         * @param Count 要消费的字节数，须不超过已确保的长度。
         * @return 内部存储视图；下次可能填充或压缩窗口的操作前使用完毕。
         */
        [[nodiscard]] auto Take(const std::size_t Count)
            -> std::span<const std::uint8_t>
        {
            const auto Result = std::span<const std::uint8_t>(Encoded_.data() + EncodedBegin_, Count);
            EncodedBegin_ += Count;
            return Result;
        }

        /**
         * @brief 查询预读窗口中尚未消费的密文量。
         * @return 窗口内可用字节数。
         */
        [[nodiscard]] auto Available() const noexcept
            -> std::size_t
        {
            return EncodedEnd_ - EncodedBegin_;
        }

        /**
         * @brief 只读窥视窗口起始处的连续密文，不推进消费偏移。
         * @param Count 所需字节数，须不超过 Available()。
         * @return 内部存储只读视图。
         */
        [[nodiscard]] auto Peek(const std::size_t Count) const noexcept
            -> std::span<const std::uint8_t>
        {
            return std::span<const std::uint8_t>(Encoded_.data() + EncodedBegin_, Count);
        }

        /**
         * @brief 查询窗口当前是否持有待交付的底层终态。
         * @return 存在挂起终态时返回只读引用，否则返回 std::nullopt。
         */
        [[nodiscard]] auto PendingFailure() const noexcept
            -> const std::optional<Prism::Fault::Failure>&
        {
            return PendingFailure_;
        }

        /**
         * @brief 准备底层读取写入区间，必要时才压缩未消费前缀或扩容窗口。
         * @param MinBytes 本次希望窗口至少容纳的总字节数。
         * @return 可写入的密文尾部跨度；窗口无可用空间时返回空并记录 BadLength。
         */
        [[nodiscard]] auto PrepareFillSpace(const std::size_t MinBytes = 0U)
            -> std::span<std::byte>
        {
            if (EncodedBegin_ == EncodedEnd_)
            {
                EncodedBegin_ = 0U;
                EncodedEnd_ = 0U;
            }
            EnsureWindowCapacity(MinBytes);
            const auto MinFree = (std::max)(MinBytes > Available() ? (MinBytes - Available()) : std::size_t{0U},
                std::size_t{32768U});
            if (EncodedBegin_ != 0U && Encoded_.size() - EncodedEnd_ < MinFree)
            {
                Compact();
            }
            const auto Free = Encoded_.size() - EncodedEnd_;
            if (Free == 0U)
            {
                PendingFailure_ = WireFailure(Error::BadLength);
                return {};
            }
            return Prism::AsBytes(std::span<std::uint8_t>(Encoded_.data() + EncodedEnd_, Free));
        }

        /**
         * @brief 提交一次底层读取结果并更新扩容标志与挂起终态。
         * @param Part 底层流返回的读取字节数和失败状态。
         * @param Free 本次读取提供的可写容量。
         */
        auto CommitFillResult(const Prism::IoResult& Part, const std::size_t Free) noexcept
            -> void
        {
            if (Part.Bytes > Free)
            {
                PendingFailure_ =
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                return;
            }
            EncodedEnd_ += Part.Bytes;
            if ((Part.Bytes == Free || Part.Bytes >= 4096U) && Encoded_.size() < ReceiveWindowSize)
            {
                // 进入大流量阶段后快速扩容至 ReceiveWindowSize 减少系统调用与内存拷贝。
                GrowNext_ = true;
            }
            if (Part.Bytes == 0U || Part.Failure.Failed())
            {
                PendingFailure_ = TerminalFailure(Part.Failure);
            }
        }

        /**
         * @brief 尝试通过中继流的同步非阻塞快路径填充窗口，免去协程帧分配。
         * @param MinBytes 本次期望的最小可用字节数。
         * @return 同步取得字节或记录终态时返回 true；需要异步等待时返回 false。
         */
        [[nodiscard]] auto TryFillSync(const std::size_t MinBytes = 0U)
            -> bool
        {
            if (!RelayStream_ || PendingFailure_)
                return false;
            const auto Dest = PrepareFillSpace(MinBytes);
            if (Dest.empty())
                return true;
            const auto SyncPart = RelayStream_->TryReadSomeSync(Dest);
            if (!SyncPart)
                return false;
            CommitFillResult(*SyncPart, Dest.size());
            return true;
        }

        /**
         * @brief 压缩窗口并执行一次底层读取填充（直接调用下层，避免多余嵌套协程帧）。
         * @param MinBytes 本次希望窗口容纳的最小字节数。
         * @return 等待一次底层读取结束。
         */
        [[nodiscard]] auto FillOnce(const std::size_t MinBytes = 0U)
            -> Net::awaitable<void>
        {
            const auto Dest = PrepareFillSpace(MinBytes);
            if (Dest.empty())
                co_return;
            Prism::IoResult Part;
            if (RelayStream_)
                Part = co_await RelayStream_->ReadSome(Dest);
            else
                Part = co_await Session_.NextLayer_->ReadSome(Dest);
            CommitFillResult(Part, Dest.size());
        }

        /** @brief 获取当前绑定的中继字节流指针（供上层扁平化直接 await）。 */
        [[nodiscard]] auto RelayStream() const noexcept
            -> Prism::Transport::ByteStream*
        {
            return RelayStream_;
        }

        /** @brief 获取会话底层载体共享句柄。 */
        [[nodiscard]] auto NextLayer() const noexcept
            -> Prism::IoTransport*
        {
            return Session_.NextLayer_.get();
        }

        /** @brief 查询当前是否已绑定有效下层流或载体。 */
        [[nodiscard]] auto IsLowerReady() const noexcept
            -> bool
        {
            return HasLower();
        }

    private:
        /** @brief 密文预读窗口的总容量，单位为字节。 */
        static constexpr auto ReceiveWindowSize =
            (static_cast<std::size_t>(ss::MaxChunkSize) + ss::LenBlockSize + ss::AeadTagLen) *
            WindowRecordCount;
        /** @brief 短连接按需起始窗口大小，避免每连接立即分配 128 KiB。 */
        static constexpr auto InitialWindowSize =
            ReceiveWindowSize < 4096U ? ReceiveWindowSize : std::size_t{4096U};

        auto EnsureWindowCapacity(const std::size_t MinBytes)
            -> void
        {
            std::size_t Desired = Encoded_.size();
            if (Desired == 0U)
            {
                Desired = InitialWindowSize;
            }
            else if (GrowNext_ && Desired < ReceiveWindowSize)
            {
                // 两步直达大流量窗口：4 KiB -> 64 KiB -> ReceiveWindowSize (128 KiB)，消除多次重分配与拷贝。
                constexpr std::size_t MidWindowSize = 65536U;
                Desired = (Desired < MidWindowSize)
                    ? (std::min)(ReceiveWindowSize, MidWindowSize)
                    : ReceiveWindowSize;
            }
            GrowNext_ = false;
            const auto Needed = (std::min)(ReceiveWindowSize, MinBytes);
            if (Desired < Needed)
            {
                Desired = Needed;
            }
            if (Desired <= EncodedEnd_ && Desired < ReceiveWindowSize)
            {
                Desired = (std::min)(ReceiveWindowSize, (std::max)(Desired * 2U, EncodedEnd_ + 4096U));
            }
            if (Encoded_.size() < Desired)
            {
                Encoded_.resize(Desired);
            }
        }

        /**
         * @brief 将协议错误映射为窗口失败结果。
         * @param Value 要映射的协议错误。
         * @return 对应的类型化失败，不携带原生错误。
         */
        [[nodiscard]] static auto WireFailure(const Error Value) noexcept
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::Detail::MapProtocolCategoryValue(static_cast<int>(Value)), {}};
        }

        /**
         * @brief 将不足完整记录的终态映射为协议截断。
         * @param Cause 底层终态。
         * @return BadMessage 及原生错误原因。
         */
        [[nodiscard]] static auto TruncatedFailure(Prism::Fault::Failure Cause) noexcept
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::Code::BadMessage, Cause.Native};
        }

        /**
         * @brief 规范化底层零字节读取或失败终态。
         * @param Cause 底层读取返回的失败事实。
         * @return 无失败或无原生原因的 EOF 转为 EOF，其他失败原样返回。
         */
        [[nodiscard]] static auto TerminalFailure(Prism::Fault::Failure Cause)
            -> Prism::Fault::Failure
        {
            if (!Cause.Failed() || (Cause.Code == Prism::Fault::Code::Eof && !Cause.Native))
            {
                return {Prism::Fault::Code::Eof};
            }
            return Cause;
        }

        /**
         * @brief 按消费进度区分干净 EOF 和精确读取失败。
         * @param Cause 保存的底层终态。
         * @param Consumed 失败前已消费的字节数。
         * @return 零进度 EOF 返回 CleanEof，否则返回原因和消费进度。
         */
        [[nodiscard]] static auto FailureAt(const Prism::Fault::Failure Cause, const std::size_t Consumed)
            -> std::expected<Status, ExactFailure>
        {
            if (Cause.Code == Prism::Fault::Code::Eof && Consumed == 0U)
            {
                return Status::CleanEof;
            }
            return std::unexpected(ExactFailure{Cause, Consumed});
        }

        /**
         * @brief 查询是否存在可读取的下层流或载体。
         * @return 有任一已绑定下层时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasLower() const noexcept
            -> bool
        {
            return RelayStream_ != nullptr || Session_.NextLayer_ != nullptr;
        }

        /** @brief 将未消费的密文移至窗口起点并更新偏移。 */
        auto Compact() noexcept
            -> void
        {
            if (EncodedBegin_ == 0U)
            {
                return;
            }
            const auto Remaining = Available();
            if (Remaining != 0U)
            {
                std::memmove(Encoded_.data(), Encoded_.data() + EncodedBegin_, Remaining);
            }
            EncodedBegin_ = 0;
            EncodedEnd_ = Remaining;
        }

        /**
         * @brief 优先从 relay 流读取，否则从会话载体读取。
         * @param[out] Buffer 借用至读取协程完成的输出缓冲。
         * @return 等待读取结束，交付字节数和失败事实。
         */
        [[nodiscard]] auto ReadLower(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (RelayStream_)
            {
                co_return co_await RelayStream_->ReadSome(Prism::AsBytes(Buffer));
            }
            co_return co_await Session_.NextLayer_->ReadSome(Prism::AsBytes(Buffer));
        }

        /**
         * @brief 压缩并填充预读窗口，保存随数据到达的终态。
         * @return 等待一次底层读取或窗口容量检查结束。
         */
        [[nodiscard]] auto Fill()
            -> Net::awaitable<void>
        {
            co_await FillOnce(ReceiveWindowSize);
        }

        /** @brief 借用的会话及其底层载体。 */
        Session& Session_;
        /** @brief 优先读取的借用 relay 流，可为空。 */
        Prism::Transport::ByteStream* RelayStream_{nullptr};
        /** @brief 持有预读密文的有界缓冲。 */
        CipherBuffer Encoded_;
        /** @brief 窗口中尚未消费数据的起始偏移。 */
        std::size_t EncodedBegin_{0};
        /** @brief 窗口中已接收数据末尾的偏移。 */
        std::size_t EncodedEnd_{0};
        /** @brief 上次填充打满窗口，下次按倍增扩容至 ReceiveWindowSize。 */
        bool GrowNext_{false};
        /** @brief 待已预读字节消费后交付的底层终态。 */
        std::optional<Prism::Fault::Failure> PendingFailure_{};
    };

} // namespace Prism::Shadowsocks2022::detail
