/**
 * @file TlsStream.hpp
 * @brief Reality 传输 的 TLS 1.3 record IoTransport wrapper。
 * @details 加解密应用数据，控制委托底层。
 */
#pragma once
#include <Prism/Network/Transport/IoAdapter.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Reality.hpp>
#include <Prism/Protocols/Reality/Crypto/KeyMaterial.hpp>
#include <Prism/Protocols/Reality/Crypto/Record.hpp>
#include <Prism/Protocols/Reality/Crypto/SessionId.hpp>
#include <Prism/Protocols/Reality/Crypto/Tls13.hpp>

#include <openssl/aead.h>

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
     * @brief 使用客户端读密钥和服务端写密钥处理 TLS 1.3 record。
     * @details 加解密应用数据，控制委托底层。
     * @note 读序列仅认证成功后推进；写序列每记录推进，写失败后保持失败。
     */
    class TlsStream final : public Prism::Transport::LayeredTransport
    {
    public:
        /**
         * @brief 接收底层承载和握手后的应用密钥。
         * @param Transport 包装的底层共享载体；可为空。
         * @param Keys 按值接收的 TLS 密钥材料。
         * @param PendingTerminal 已保存的读取终态，可为空。
         */
        TlsStream(Prism::SharedIoTransport Transport, Tls13Keys Keys,
            std::optional<Prism::Fault::Failure> PendingTerminal = {});

        /** @brief 释放持久化 AEAD 上下文。 */
        ~TlsStream() override;

        /**
         * @brief 解密并读取一部分明文。
         * @param[out] Buffer 接收明文，须保持有效至 Handler 执行结束。
         * @param Handler 接收字节数和失败状态的完成回调。
         * @details 结果与取消由组合操作统一交付。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 写入一部分明文并封装为 application record。
         * @param Buffer 待写明文，须保持有效且不变至 Handler 执行结束。
         * @param Handler 接收字节数和失败状态的完成回调。
         * @details 单次最多聚合四条 record，直接驱动回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 设置底层载体的操作超时。
         * @param Timeout 要转发给底层的期限。
         * @details 无底层时不执行操作。
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void override
        {
            if (NextLayer_)
            {
                NextLayer_->SetTimeout(Timeout);
            }
        }

        /**
         * @brief 查询底层载体是否打开。
         * @return 底层存在且打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return NextLayer_ && NextLayer_->IsOpen();
        }

        /**
         * @brief 借用下层载体。
         * @return 不转移所有权的下层指针；对象存活期间可用。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读的下层载体。
         * @return 不转移所有权的下层指针；对象存活期间可用。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移交下层载体的共享句柄。
         * @return 当前持有的下层共享句柄。
         * @details 移交后本层不再持有底层。
         */
        [[nodiscard]] auto Release()
            -> Prism::SharedIoTransport override
        {
            return std::move(NextLayer_);
        }

    private:
        /**
         * @brief 解密一条完整 TLS record。
         * @param RecordView 借用的完整 record 视图。
         * @param[out] PlaintextOut 接收明文的缓冲，必须足够容纳明文。
         * @return 成功返回 None 和借用明文的视图，失败返回错误和空视图。
         * @details 认证成功后才推进读序列。
         */
        [[nodiscard]] auto OpenRecord(std::span<const std::uint8_t> RecordView,
            std::span<std::uint8_t> PlaintextOut)
            -> std::pair<Prism::Error, Tls13PlaintextView>;

        /**
         * @brief 使用持久化写 AEAD 上下文密封单条 TLS 1.3 应用记录。
         * @param Data 待加密明文分片（长度不超过 MaxTlsContentLength）。
         * @param[out] Record 接收完整密文 record 的目标缓冲。
         * @return 成功返回 record 字节数，失败返回零。
         */
        [[nodiscard]] auto SealRecord(std::span<const std::uint8_t> Data,
            std::span<std::uint8_t> Record) noexcept
            -> std::size_t;

        /**
         * @brief 同步解密 carry 中的完整记录。
         * @param[out] Buffer 接收可直接交付的明文。
         * @return 有可交付结果时返回结果；需要暂存或补读时返回空值。
         */
        [[nodiscard]] auto DecodeAvailableRecords(std::span<std::byte> Buffer)
            -> std::optional<Prism::IoResult>;

        /**
         * @brief 尝试无挂起同步解密已有明文或底层立即可读密文。
         * @param[out] Buffer 接收明文。
         * @param Fast 可选的底层直通流。
         * @return 命中同步读取或终态时返回结果，否则返回 std::nullopt。
         */
        [[nodiscard]] auto TryReadPartialSync(std::span<std::byte> Buffer,
            Prism::Transport::ByteStream* Fast = nullptr) noexcept
            -> std::optional<Prism::IoResult>;

        /**
         * @brief 批量读取并解密 record，向调用方交付部分明文。
         * @param[out] Buffer 接收明文，须保持有效至协程结束。
         * @param Fast 可选的底层直通流，非空时须保持有效至协程结束。
         * @return 等待读取结束，交付明文字节数和失败信息。
         * @details 完整明文先于终态交付，部分结果可共存。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer,
            Prism::Transport::ByteStream* Fast = nullptr)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 加密一部分明文并完整写出 application record。
         * @param Buffer 待写明文，须保持有效且不变至协程结束。
         * @param Fast 可选的底层直通流，非空时须保持有效至协程结束。
         * @return 等待写入结束，交付消费的明文字节数和失败信息。
         * @details 单次最多写一条 record；失败后保持失败。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer,
            Prism::Transport::ByteStream* Fast = nullptr)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 压实读密文暂存区并返回尾部空闲接收窗口，避免重复清零扩展。
         * @return 可写入的密文窗口；暂存区已满时返回空视图。
         */
        [[nodiscard]] auto PrepareReadCarrySlot()
            -> std::span<std::byte>;

        /** @brief 密文读取目标与本次可接收密文字节上限。 */
        struct ReadSpan final
        {
            std::span<std::byte> Buffer;
            std::size_t Room{0};
        };

        /** @brief 密文写出进度与对应的明文字节数。 */
        struct WriteProgress final
        {
            std::size_t PlainBytes{0};
            std::size_t WireOffset{0};
            std::size_t WireTotal{0};
        };

        /** @brief 推进无协程回调驱动的密文读与解密步骤。 */
        auto DriveRead(std::shared_ptr<TlsStream> Owner, std::span<std::byte> Buffer, Completion Handler)
            -> void;

        /** @brief 推进无协程回调驱动的密文写出步骤。 */
        auto DriveWrite(std::shared_ptr<TlsStream> Owner, WriteProgress Progress, Completion Handler)
            -> void;

        /** @brief 透传调用方 executor/allocator/cancellation_slot 的轻量回调基类。 */
        struct ForwardHandler
        {
            using executor_type = boost::asio::associated_executor_t<Completion>;
            using allocator_type = boost::asio::associated_allocator_t<Completion>;
            using cancellation_slot_type = boost::asio::associated_cancellation_slot_t<Completion>;

            Completion Handler_;

            explicit ForwardHandler(Completion Handler) : Handler_(std::move(Handler))
            {
            }

            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return boost::asio::get_associated_executor(Handler_);
            }

            [[nodiscard]] auto get_allocator() const noexcept
                -> allocator_type
            {
                return boost::asio::get_associated_allocator(Handler_);
            }

            [[nodiscard]] auto get_cancellation_slot() const noexcept
                -> cancellation_slot_type
            {
                return boost::asio::get_associated_cancellation_slot(Handler_);
            }
        };

        /** @brief 接收底层 ReadSome 完成并继续解密或补读。 */
        struct ReadCallback final : ForwardHandler
        {
            std::shared_ptr<TlsStream> Owner_;
            std::span<std::byte> Buffer_;
            std::size_t Room_{0};

            ReadCallback(std::shared_ptr<TlsStream> Owner, ReadSpan Target, Completion Handler)
                : ForwardHandler(std::move(Handler)), Owner_(std::move(Owner)), Buffer_(Target.Buffer),
                  Room_(Target.Room)
            {
            }

            auto operator()(Prism::IoResult Chunk)
                -> void;
        };

        /** @brief 接收底层 WriteSome 完成并继续写余量或交付完成。 */
        struct WriteCallback final : ForwardHandler
        {
            std::shared_ptr<TlsStream> Owner_;
            std::size_t PlainBytes_{0};
            std::size_t WireOffset_{0};
            std::size_t WireTotal_{0};

            WriteCallback(std::shared_ptr<TlsStream> Owner, WriteProgress Progress, Completion Handler)
                : ForwardHandler(std::move(Handler)), Owner_(std::move(Owner)),
                  PlainBytes_(Progress.PlainBytes), WireOffset_(Progress.WireOffset),
                  WireTotal_(Progress.WireTotal)
            {
            }

            auto operator()(Prism::IoResult Piece)
                -> void;
        };

    public:
        /**
         * @brief 直接驱动 TLS record 构建与解析的中继字节流。
         * @details 可借用直通流，否则经承载前门。
         */
        class RealityRelayByteStream final : public Prism::Transport::ByteStream
        {
        public:
            /**
             * @brief 创建受 TlsStream 约束的中继字节流。
             * @param Owner 借约期间持有 TLS 前门的共享 owner。
             * @param Inner 可选的底层直通流。
             */
            RealityRelayByteStream(std::shared_ptr<TlsStream> Owner,
                std::unique_ptr<Prism::Transport::ByteStream> Inner) noexcept
                : Owner_(std::move(Owner)), Inner_(std::move(Inner))
            {
            }

            /** @brief 释放直通流并归还 TlsStream 借约。 */
            ~RealityRelayByteStream() override
            {
                Inner_.reset();
                Owner_->RelayBorrowed_ = false;
            }

            /**
             * @brief 尝试同步非阻塞读取已缓冲或立即可读的解密明文。
             * @param[out] Buffer 接收明文。
             * @return 同步取得明文或终态时返回结果，否则返回 std::nullopt。
             */
            [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
                -> std::optional<Prism::IoResult> override
            {
                return Owner_->TryReadPartialSync(Buffer, Inner_.get());
            }

            /**
             * @brief 读取一批解密后的明文。
             * @param[out] Buffer 接收明文，须保持有效至操作完成。
             * @return 等待读取结束，交付明文字节数和失败信息。
             */
            [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                co_return co_await Owner_->ReadPartial(Buffer, Inner_.get());
            }

            /**
             * @brief 封装一批明文并写入 record。
             * @param Buffer 待写明文，须保持有效且不变至操作完成。
             * @return 等待写入结束，交付消费的明文字节数和失败信息。
             */
            [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                co_return co_await Owner_->WritePartial(Buffer, Inner_.get());
            }

            /**
             * @brief 半关闭写方向并保留读取能力。
             * @return 等待半关闭结束；失败时返回原因。
             * @details 直通流存在时直接使用它。
             */
            [[nodiscard]] auto ShutdownWrite()
                -> Net::awaitable<ControlResult> override
            {
                if (Inner_)
                    co_return co_await Inner_->ShutdownWrite();
                co_return co_await Owner_->WriteShutdown();
            }

            /**
             * @brief 获取 TLS 前门绑定的执行器。
             * @return 所属 TlsStream 的执行器。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override
            {
                return Owner_->Executor();
            }

        private:
            /** @brief 借约期间持有 TLS 前门。 */
            std::shared_ptr<TlsStream> Owner_;
            /** @brief 可选的底层直通流。 */
            std::unique_ptr<Prism::Transport::ByteStream> Inner_;
        };

        /**
         * @brief 尝试取得独占的中继直通流。
         * @return 成功返回持有本承载的直通流；已借出、未连接或构造失败时为空。
         * @details 借约独占至流销毁；无直通时走前门。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            try
            {
                if (RelayBorrowed_ || !NextLayer_ || !NextLayer_->IsOpen())
                {
                    return {};
                }
                auto Inner = NextLayer_->AcquireRelayStream();
                if (Inner && Inner->Executor() != Executor())
                    Inner.reset();
                auto Owner = std::static_pointer_cast<TlsStream>(IoTransport::shared_from_this());
                auto Stream = std::make_unique<RealityRelayByteStream>(std::move(Owner), std::move(Inner));
                RelayBorrowed_ = true;
                return Stream;
            }
            catch (...)
            {
                return {};
            }
        }

    private:
        /** @brief TLS 1.3 应用流量密钥材料。 */
        Tls13Keys Keys_;
        /** @brief 持久化的读向 AES-128-GCM AEAD 上下文（免每 record 密钥展开）。 */
        EVP_AEAD_CTX ReadAead_{};
        /** @brief 持久化的写向 AES-128-GCM AEAD 上下文（免每 record 密钥展开）。 */
        EVP_AEAD_CTX WriteAead_{};
        /** @brief 读向 AEAD 上下文是否已完成初始化。 */
        bool ReadAeadReady_{false};
        /** @brief 写向 AEAD 上下文是否已完成初始化。 */
        bool WriteAeadReady_{false};
        /** @brief 中继字节流是否已借出。 */
        bool RelayBorrowed_{false};
        /** @brief 下一条待解密 record 的序列号。 */
        std::uint64_t ReadSequence_{0};
        /** @brief 下一条待密封 record 的序列号。 */
        std::uint64_t WriteSequence_{0};
        /** @brief 接收放不进调用方缓冲的明文。 */
        Bytes ReadPlaintext_;
        /** @brief 保存待写出的完整 TLS record（支持多记录写聚合）。 */
        Bytes WriteRecord_;
        /** @brief 保存尚未交付的明文分段。 */
        Bytes Pending_;
        /** @brief 密文补读暂存区的固定容量。 */
        static constexpr std::size_t ReadBatchCapacity = 4U * (5U + 16U + MaxTlsContentLength + 1U);
        /** @brief 保存尚未解密的底层密文。 */
        Bytes ReadCarry_;
        /** @brief ReadCarry_ 中首个未消费密文字节位置。 */
        std::size_t ReadCarryOffset_{0};
        /** @brief ReadCarry_ 中有效密文字节的末尾位置。 */
        std::size_t ReadCarryEnd_{0};
        /** @brief Pending_ 中首个未交付明文字节位置。 */
        std::size_t PendingOffset_{0};
        /** @brief 在已有明文之后交付的读取终态。 */
        std::optional<Prism::Fault::Failure> PendingTerminal_;
        /** @brief 首次写入失败后持续返回的失败原因。 */
        std::optional<Prism::Fault::Failure> WriteFailure_;
    };

} // namespace Prism::Reality::Detail

#include <Prism/Protocols/Reality/Session/TlsReadWrite.hpp>
