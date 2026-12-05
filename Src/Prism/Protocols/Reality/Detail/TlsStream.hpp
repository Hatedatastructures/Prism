/**
 * @file TlsStream.hpp
 * @brief Reality carrier 的 TLS 1.3 record IoCarrier wrapper。
 * @details 加解密应用数据，控制委托底层。
 */
#pragma once
#include <Prism/Protocols/Reality/Detail/CarrRecord.hpp>
#include <Prism/Protocols/Reality/Detail/Tls13.hpp>
#include <Prism/Protocols/Reality/Detail/TlsSeal.hpp>
#include <Prism/Protocols/Reality/Detail/KeyMat.hpp>
#include <Prism/Protocols/Reality/Detail/SessionId.hpp>
#include <Prism/Protocols/Reality/CarrTypes.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>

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
    class TlsStream final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 接收底层承载和握手后的应用密钥。
         * @param Transport 包装的底层共享载体；可为空。
         * @param Keys 按值接收的 TLS 密钥材料。
         * @param PendingTerminal 已保存的读取终态，可为空。
         */
        TlsStream(Prism::SharedIoCarrier Transport, Tls13Keys Keys,
                   std::optional<Prism::Fault::Failure> PendingTerminal = {});

        /**
         * @brief 获取底层传输的执行器。
         * @return 有底层传输时返回其执行器，否则返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 解密并读取一部分明文。
         * @param[out] Buffer 接收明文，须保持有效至 Handler 执行结束。
         * @param Handler 接收字节数和失败状态的完成回调。
         * @details 结果与取消由组合操作统一交付。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ReadWork>(
                RecordRead{std::static_pointer_cast<TlsStream>(IoCarrier::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 写入一部分明文并封装为 application record。
         * @param Buffer 待写明文，须保持有效且不变至 Handler 执行结束。
         * @param Handler 接收字节数和失败状态的完成回调。
         * @details 单次最多写一条 record。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(
                RecordWrite{std::static_pointer_cast<TlsStream>(IoCarrier::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 将写半关闭转交底层载体。
         * @param Handler 接收半关闭结果的完成回调。
         * @details 无底层时报告 IoError；读取仍可用。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                                             Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 提交底层最终关闭。
         * @return 成功表示关闭已受理或已处理，失败时返回原因。
         * @details 实际退出须另行等待 Drain。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Close();
        }

        /**
         * @brief 请求取消底层挂起的 I/O 和控制操作。
         * @return 成功表示命令已受理或无需再派发，失败时返回原因。
         * @details 可重复调用；成功不代表操作已退出。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Cancel();
        }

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
            -> Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读的下层载体。
         * @return 不转移所有权的下层指针；对象存活期间可用。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移交下层载体的共享句柄。
         * @return 当前持有的下层共享句柄。
         * @details 移交后本层不再持有底层。
         */
        [[nodiscard]] auto Release()
            -> Prism::SharedIoCarrier override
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
            -> std::pair<Prism::Error, Tls13PlaintextView>
        {
            const auto Result = DecryptTlsRecordInto(
                Tls13RecordOpenInput{RecordView, Keys_.ClientApplicationKey,
                                     std::span<const std::uint8_t, 12>(Keys_.ClientApplicationIv),
                                     ReadSequence_},
                PlaintextOut);
            if (Result.first == Prism::Error::None)
            {
                ++ReadSequence_;
            }
            return Result;
        }

        /**
         * @brief 同步解密 carry 中的完整记录。
         * @param[out] Buffer 接收可直接交付的明文。
         * @return 有可交付结果时返回结果；需要暂存或补读时返回空值。
         */
        [[nodiscard]] auto DecodeAvailableRecords(std::span<std::byte> Buffer)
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

        /** @brief 保存一次前门读取的 owner 和缓冲借用。 */
        struct RecordRead final
        {
            /** @brief 操作期间持有 TLS 前门的共享 owner。 */
            std::shared_ptr<TlsStream> Owner;
            /** @brief 借用至组合操作完成的明文缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存一次前门写入的 owner 和缓冲借用。 */
        struct RecordWrite final
        {
            /** @brief 操作期间持有 TLS 前门的共享 owner。 */
            std::shared_ptr<TlsStream> Owner;
            /** @brief 借用至组合操作完成的只读明文缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在承载执行器上执行 TLS record 读取。 */
        struct ReadWork final
        {
            /**
             * @brief 启动读取并交付一次完成结果。
             * @tparam State 组合操作的协程状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 按值保存的读取 owner 和缓冲。
             */
            template <class State>
            auto operator()(State Operation, RecordRead Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在承载执行器上执行 TLS record 写入。 */
        struct WriteWork final
        {
            /**
             * @brief 启动写入并交付一次完成结果。
             * @tparam State 组合操作的协程状态类型。
             * @param Operation 当前组合操作状态。
             * @param Input 按值保存的写入 owner 和缓冲。
             */
            template <class State>
            auto operator()(State Operation, RecordWrite Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /**
         * @brief 在承载执行器上发起组合 I/O 操作。
         * @tparam Work 执行具体 I/O 的组合工作类型。
         * @tparam Input 按值保存的组合操作输入类型。
         * @param Value 传给 Work 的输入；操作完成前保持有效。
         * @param Handler 接收 I/O 结果的完成回调。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

    public:
        /**
         * @brief 直接驱动 TLS record 编解码的中继字节流。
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
                auto Owner = std::static_pointer_cast<TlsStream>(IoCarrier::shared_from_this());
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
        /** @brief 包装并关闭的底层共享载体。 */
        Prism::SharedIoCarrier NextLayer_;
        /** @brief TLS 1.3 应用流量密钥材料。 */
        Tls13Keys Keys_;
        /** @brief 中继字节流是否已借出。 */
        bool RelayBorrowed_{false};
        /** @brief 下一条待解密 record 的序列号。 */
        std::uint64_t ReadSequence_{0};
        /** @brief 下一条待密封 record 的序列号。 */
        std::uint64_t WriteSequence_{0};
        /** @brief 当前未使用的 record 读取缓冲。 */
        Bytes ReadRecord_;
        /** @brief 接收放不进调用方缓冲的明文。 */
        Bytes ReadPlaintext_;
        /** @brief 当前未使用的明文写入缓冲。 */
        Bytes WritePlaintext_;
        /** @brief 保存待写出的完整 TLS record。 */
        Bytes WriteRecord_;
        /** @brief 保存尚未交付的明文分段。 */
        Bytes Pending_;
        /** @brief 保存尚未解密的底层密文。 */
        Bytes ReadCarry_;
        /** @brief 当前未使用的批量读取缓冲。 */
        Bytes ReadBatch_;
        /** @brief ReadCarry_ 中首个未消费密文字节位置。 */
        std::size_t ReadCarryOffset_{0};
        /** @brief Pending_ 中首个未交付明文字节位置。 */
        std::size_t PendingOffset_{0};
        /** @brief 在已有明文之后交付的读取终态。 */
        std::optional<Prism::Fault::Failure> PendingTerminal_;
        /** @brief 首次写入失败后持续返回的失败原因。 */
        std::optional<Prism::Fault::Failure> WriteFailure_;
    };

} // namespace Prism::Reality::Detail

#include <Prism/Protocols/Reality/Detail/TlsOps.hpp>
