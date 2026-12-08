/**
 * @file Session.hpp
 * @brief Shadowsocks 2022 流 record 构建与解析与 partial I/O owner。
 */
#pragma once

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Record/Window.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Session/State.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Chunk.hpp>

#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <expected>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Shadowsocks2022::detail
{

    namespace Net = boost::asio;
    namespace ss = Prism::Shadowsocks2022;

    /**
     * @brief SS2022 流 record owner。
     * @tparam Memory 会话内存策略
     * @tparam WindowRecordCount 内部接收窗容量；生产路径默认预读最多 2 个最大 record（约 128 KiB）
     * @details 长度和载荷分别处理，终止错误保留供后续读取。
     */
    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount = 2>
    class ConnRecord final
    {
    public:
        /** @brief 保存连接状态和内存资源的会话类型。 */
        using Session = ConnSess<Memory>;
        /** @brief 记录 I/O 的异步完成令牌类型。 */
        using Completion = Prism::IoTransport::Completion;
        /** @brief 复用密文记录的会话内存缓冲类型。 */
        using CipherBuffer = typename Memory::template Buffer<std::uint8_t>;

        /**
         * @brief 借用会话并创建密文读取窗口。
         * @param SessionValue 须在记录操作期间保持有效的会话。
         */
        explicit ConnRecord(Session& SessionValue)
            : Session_(SessionValue), ReadWindow_(SessionValue),
              WriteEncoded_(SessionValue.Mem_.template MakeBuffer<std::uint8_t>(0))
        {
        }

        /**
         * @brief 设置写入记录使用的分块构建器。
         * @param Codec 按值移交的构建器。
         */
        auto ConfigureEncoder(ChunkCodec Codec)
            -> void
        {
            Encoder_.emplace(std::move(Codec));
        }

        /**
         * @brief 设置读取记录使用的分块解析器。
         * @param Codec 按值移交的解析器。
         */
        auto ConfigureDecoder(ChunkCodec Codec)
            -> void
        {
            Decoder_.emplace(std::move(Codec));
        }

        /**
         * @brief 获取会话的当前执行器。
         * @return 已绑定载体的执行器，或会话配置的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Session_.Executor();
        }

        /**
         * @brief 查询记录构建与解析器是否均已设置。
         * @return 构建器和解析器均存在返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsConfigured() const noexcept
            -> bool
        {
            return Encoder_.has_value() && Decoder_.has_value();
        }

        /**
         * @brief 绑定中继适配器借用的字节流；调用前不得已有绑定。
         * @param Stream 借用的字节流；解除绑定前须保持有效。
         */
        auto AttachRelayStream(Prism::Transport::ByteStream* Stream) noexcept
            -> void
        {
            RelayStream_ = Stream;
            ReadWindow_.Attach(Stream);
        }

        /**
         * @brief 仅解除匹配的借用绑定，适配器销毁后恢复原下层前门。
         * @param Stream 要解除的字节流指针。
         */
        auto DetachRelayStream(const Prism::Transport::ByteStream* Stream) noexcept
            -> void
        {
            if (RelayStream_ == Stream)
            {
                RelayStream_ = nullptr;
                ReadWindow_.Detach(Stream);
            }
        }

        /**
         * @brief 部分读取：先补齐并解密一个或多个 chunk，再交付缓冲中的明文。
         * @param[out] Buffer 借用至协程完成的接收缓冲。
         * @return 等待读取结束，交付字节数与终态或错误。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            return ReadPartial(Buffer);
        }

        /**
         * @brief 从接收窗解密并读取部分明文。
         * @param[out] Buffer 输出缓冲，须保持有效至协程完成。
         * @param Encoded 借用的密文工作区；本重载当前不使用。
         * @return 等待读取结束，交付字节数与失败状态。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer, CipherBuffer& Encoded)
            -> Net::awaitable<Prism::IoResult>
        {
            static_cast<void>(Encoded);
            return ReadPartial(Buffer);
        }

        /**
         * @brief 尝试同步非阻塞解密已缓冲或立即可读的明文，免去协程帧分配。
         * @param[out] Buffer 借用的输出缓冲。
         * @return 同步取得明文、EOF 或终态错误时返回结果；需异步等待时返回 std::nullopt。
         */
        [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer)
            -> std::optional<Prism::IoResult>;

        /**
         * @brief token 形式：经 co_composed 恰好交付一次结果，不复制 buffer。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数和错误的完成处理器。
         */
        auto ReadSome(std::span<std::byte> Buffer, Completion Handler)
            -> void
        {
            Net::co_spawn(Executor(), ReadSome(Buffer), RecordIoCompletion{std::move(Handler)});
        }

        /**
         * @brief 按 chunk 加密并在成功时写完输入；密文提交失败后保留首因并拒绝续写。
         * @param Buffer 借用至协程完成且保持不变的输入缓冲。
         * @return 等待写入结束，交付明文字节进度与错误。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            return WritePartial(Buffer, WriteEncoded_);
        }

        /**
         * @brief 使用调用方复用的密文工作区写出输入。
         * @param Buffer 借用至协程完成且保持不变的输入缓冲。
         * @param[in,out] Encoded 借用至协程完成的密文工作区。
         * @return 等待写入结束，交付明文字节进度与错误。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer, CipherBuffer& Encoded)
            -> Net::awaitable<Prism::IoResult>
        {
            return WritePartial(Buffer, Encoded);
        }

        /**
         * @brief 尝试同步非阻塞加密并写出输入，免去协程帧分配。
         * @param Buffer 借用的只读输入缓冲。
         * @return 同步完成写入或出错时返回结果；需异步等待时返回 std::nullopt。
         */
        [[nodiscard]] auto TryWriteSomeSync(std::span<const std::byte> Buffer)
            -> std::optional<Prism::IoResult>;

        /**
         * @brief token 形式：直连 co_spawn 恰好交付一次结果，不复制 buffer。
         * @param Buffer 借用的待写数据，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数和错误的完成处理器。
         */
        auto WriteSome(std::span<const std::byte> Buffer, Completion Handler)
            -> void
        {
            Net::co_spawn(Executor(), WriteSome(Buffer), RecordIoCompletion{std::move(Handler)});
        }

        /**
         * @brief 通过会话下层载体请求写半关闭；relay 借用期间由 Conn 拒绝入口。
         * @param Handler 接收关闭结果的回调。
         */
        auto WriteShutdown(Completion Handler)
            -> void
        {
            if (!RelayStream_ && !Session_.NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            Session_.NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief awaitable 写半关闭；失败成为本方向粘滞首因。
         * @return 等待请求处理；成功无值，失败返回保留的错误。
         * @note 成功不代表对端已经收到关闭。
         */
        [[nodiscard]] auto WriteShutdown()
            -> Net::awaitable<Prism::IoTransport::ControlResult>
        {
            if (WriteFailure_)
            {
                co_return std::unexpected(*WriteFailure_);
            }
            if (!RelayStream_ && !Session_.NextLayer_)
            {
                co_return std::unexpected(WireFailure(Error::NotOpen));
            }
            if (PendingWriteOff_ < PendingWriteEnd_)
            {
                const auto FlushErr = co_await DrainPendingWrite();
                if (FlushErr.Failed())
                {
                    WriteFailure_ = FlushErr;
                    co_return std::unexpected(*WriteFailure_);
                }
            }
            const auto Result = co_await ShutdownLower();
            if (!Result)
            {
                WriteFailure_ = Result.error();
            }
            co_return Result;
        }

        /**
         * @brief 封止并交付底层关闭；实际退出由底层 Activity()->Drain() 另行等待。
         * @return 底层关闭请求结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoTransport::ControlResult
        {
            return Session_.Close();
        }

        /**
         * @brief 可重复取消底层挂起操作；成功只表示命令已接管。
         * @return 底层取消请求结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoTransport::ControlResult
        {
            return Session_.Cancel();
        }

        /**
         * @brief 从密文窗口精确读取指定数量的字节。
         * @param[out] Buffer 借用至协程完成的输出缓冲。
         * @return 等待读取结束，交付已消费字节数及错误或 EOF。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (ReadFailure_)
            {
                co_return Prism::IoResult{0, *ReadFailure_};
            }
            const auto Result = co_await ReadWindow_.ReceiveExact(Buffer);
            if (!Result)
            {
                co_return Prism::IoResult{Result.error().Consumed, Result.error().Cause};
            }
            if (*Result != RecWindow<Memory, WindowRecordCount>::Status::Complete)
            {
                co_return Prism::IoResult{0, Prism::Fault::Failure{Prism::Fault::Code::Eof}};
            }
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        /**
         * @brief 循环向下层写出全部密文字节，直到完成或遇到失败。
         * @param Data 借用至协程结束且保持不变的字节。
         * @return 等待循环结束；成功返回空失败，否则返回下层错误或零进度。
         */
        [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<Prism::Fault::Failure>;

    private:
        /**
         * @brief 原协程体：握手与解析器判定、批量 chunk 解密，EOF 显式以 Eof 交付。
         * @param[out] Buffer 借用至协程完成的明文输出缓冲。
         * @return 等待读取结束，返回交付的明文字节数与终态或错误。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 按 chunk 加密并提交完整输入；失败时保留已完成明文前缀。
         * @param Buffer 借用至协程完成且保持不变的明文。
         * @param[in,out] Output 借用至协程完成的密文工作区。
         * @return 等待写入结束；成功返回输入长度，失败返回已完成前缀与错误。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, CipherBuffer& Output)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 冲刷同步快路径遗留在 WriteEncoded_ 中的密文尾段。
         * @return 等待冲刷结束；成功返回空失败，否则返回下层错误。
         */
        [[nodiscard]] auto DrainPendingWrite()
            -> Net::awaitable<Prism::Fault::Failure>;

        /** @brief 转发完成回调关联属性的直连记录完成处理器。 */
        struct RecordIoCompletion final
        {
            using executor_type = Net::associated_executor_t<Completion>;
            using allocator_type = Net::associated_allocator_t<Completion>;
            using cancellation_slot_type = Net::associated_cancellation_slot_t<Completion>;

            Completion Handler;

            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Net::get_associated_executor(Handler);
            }

            [[nodiscard]] auto get_allocator() const noexcept
                -> allocator_type
            {
                return Net::get_associated_allocator(Handler);
            }

            [[nodiscard]] auto get_cancellation_slot() const noexcept
                -> cancellation_slot_type
            {
                return Net::get_associated_cancellation_slot(Handler);
            }

            auto operator()(std::exception_ptr Failure, Prism::IoResult Result)
                -> void
            {
                if (Failure)
                {
                    try
                    {
                        std::rethrow_exception(Failure);
                    }
                    catch (const boost::system::system_error& Error)
                    {
                        Result = Prism::IoResult{0,
                            Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()))};
                    }
                    catch (...)
                    {
                        Result = Prism::IoResult{0, {Prism::Fault::Code::IoError}};
                    }
                }
                if (Handler)
                {
                    std::move(Handler)(Result);
                }
            }
        };

        /**
         * @brief 将协议错误值映射为失败值。
         * @param Value 要映射的 SS2022 协议错误。
         * @return 使用协议类别映射后的失败。
         */
        [[nodiscard]] static auto WireFailure(const Error Value) noexcept
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::Detail::MapProtocolCategoryValue(static_cast<int>(Value)), {}};
        }

        /**
         * @brief 将截断终态转换为协议坏消息。
         * @param Cause 原始读取终态。
         * @return 代码为 BadMessage 且保留原始错误码的失败。
         */
        [[nodiscard]] static auto TruncatedFailure(Prism::Fault::Failure Cause) noexcept
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::Code::BadMessage, Cause.Native};
        }

        /**
         * @brief 记录并返回读取首因。
         * @param Cause 本次读取产生的失败。
         * @return 已保存的首因；后续非 EOF 失败可替换 EOF。
         */
        [[nodiscard]] auto RememberReadFailure(Prism::Fault::Failure Cause)
            -> Prism::Fault::Failure
        {
            if (!ReadFailure_ ||
                (ReadFailure_->Code == Prism::Fault::Code::Eof && Cause.Code != Prism::Fault::Code::Eof))
            {
                ReadFailure_ = Cause;
            }
            return *ReadFailure_;
        }

        /**
         * @brief 将密文优先写入中继流，否则写入会话下层。
         * @param Buffer 借用的密文，须保持有效且不变至协程完成。
         * @return 等待一次下层写入；交付字节数和失败。
         */
        [[nodiscard]] auto WriteLower(std::span<const std::byte> Buffer) const
            -> Net::awaitable<Prism::IoResult>
        {
            if (RelayStream_)
            {
                co_return co_await RelayStream_->WriteSome(Buffer);
            }
            if (!Session_.NextLayer_)
            {
                co_return Prism::IoResult{0, WireFailure(Error::NotOpen)};
            }
            co_return co_await Session_.NextLayer_->WriteSome(Buffer);
        }

        /**
         * @brief 请求中继流或会话下层半关闭写方向。
         * @return 等待关闭请求结束；成功无值，失败返回协议或载体错误。
         */
        [[nodiscard]] auto ShutdownLower()
            -> Net::awaitable<Prism::IoTransport::ControlResult>
        {
            if (RelayStream_)
            {
                co_return co_await RelayStream_->ShutdownWrite();
            }
            if (!Session_.NextLayer_)
            {
                co_return std::unexpected(WireFailure(Error::NotOpen));
            }
            co_return co_await Session_.NextLayer_->WriteShutdown();
        }

        /** @brief 借用并持有状态与内存资源的会话。 */
        Session& Session_;
        /** @brief 接收密文记录和可选中继流的读取窗口。 */
        RecWindow<Memory, WindowRecordCount> ReadWindow_;
        /** @brief 复用的密文写入工作区，避免逐次 WriteSome 堆分配。 */
        CipherBuffer WriteEncoded_;
        /** @brief 可选中继适配器借用的字节流。 */
        Prism::Transport::ByteStream* RelayStream_{nullptr};
        /** @brief 已配置的写入 record 分块构建器。 */
        std::optional<ChunkCodec> Encoder_{};
        /** @brief 已配置的读取 record 分块解析器。 */
        std::optional<ChunkCodec> Decoder_{};
        /** @brief 读取方向保存的粘滞首因。 */
        std::optional<Prism::Fault::Failure> ReadFailure_{};
        /** @brief 写入方向保存的粘滞首因。 */
        std::optional<Prism::Fault::Failure> WriteFailure_{};
        /** @brief 已解开长度头、待载荷补齐或交付的下一个 chunk 载荷长度。 */
        std::optional<std::size_t> PendingChunkLen_{};
        /** @brief 同步写快路径遇阻后在 WriteEncoded_ 中尚未发出的密文起点。 */
        std::size_t PendingWriteOff_{0U};
        /** @brief 同步写快路径遇阻后在 WriteEncoded_ 中尚未发出的密文终点。 */
        std::size_t PendingWriteEnd_{0U};
        /** @brief 同步写快路径已加密入 WriteEncoded_ 对应的明文字节数。 */
        std::size_t PendingWritePlain_{0U};
    };

} // namespace Prism::Shadowsocks2022::detail

#include <Prism/Protocols/Proxy/Shadowsocks2022/Record/Methods.hpp>
