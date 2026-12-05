/**
 * @file ConnRecord.hpp
 * @brief Shadowsocks 2022 流 record 编解码与 partial I/O owner。
 */
#pragma once

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Category.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/Connection/RecWindow.hpp>
#include <Prism/Protocols/Shadowsocks2022/Connection/ConnSess.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Shadowsocks2022::detail
{

    namespace Net = boost::asio;
    namespace ss = Prism::Shadowsocks2022;

    /**
     * @brief SS2022 流 record owner。
     * @tparam Memory 会话内存策略
     * @tparam WindowRecordCount 内部接收窗容量；生产路径使用一个最大 record
     * @details 长度和载荷分别处理，终止错误保留供后续读取。
     */
    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount = 1>
    class ConnRecord final
    {
    public:
        /** @brief 保存连接状态和内存资源的会话类型。 */
        using Session = ConnSess<Memory>;
        /** @brief 记录 I/O 的异步完成令牌类型。 */
        using Completion = Prism::IoCarrier::Completion;
        /** @brief 复用密文记录的会话内存缓冲类型。 */
        using CipherBuffer = typename Memory::template Buffer<std::uint8_t>;

        /**
         * @brief 借用会话并创建密文读取窗口。
         * @param SessionValue 须在记录操作期间保持有效的会话。
         */
        explicit ConnRecord(Session& SessionValue) : Session_(SessionValue), ReadWindow_(SessionValue)
        {
        }

        /**
         * @brief 设置写入记录使用的分块编码器。
         * @param Codec 按值移交的编码器。
         */
        auto ConfigureEncoder(ChunkCodec Codec)
            -> void
        {
            Encoder_.emplace(std::move(Codec));
        }

        /**
         * @brief 设置读取记录使用的分块解码器。
         * @param Codec 按值移交的解码器。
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
         * @brief 查询记录编解码器是否均已设置。
         * @return 编码器和解码器均存在返回 true，否则返回 false。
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
         * @brief 部分读取：先补齐并解密一个 chunk，再交付缓冲中的明文。
         * @param[out] Buffer 借用至协程完成的接收缓冲。
         * @return 等待读取结束，交付字节数与终态或错误。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            CipherBuffer Encoded = Session_.Mem_.template MakeBuffer<std::uint8_t>(0);
            co_return co_await ReadSome(Buffer, Encoded);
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
            Prism::Fault::Failure Failure;
            const auto Count = co_await ReadPartial(Buffer, Failure);
            co_return Prism::IoResult{Count, Failure};
        }

        /**
         * @brief token 形式：经 co_composed 恰好交付一次结果，不复制 buffer。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数和错误的完成处理器。
         */
        auto ReadSome(std::span<std::byte> Buffer, Completion Handler)
            -> void
        {
            Initiate<ReadWork>(std::move(Handler), Buffer);
        }

        /**
         * @brief 按 chunk 加密并在成功时写完输入；密文提交失败后保留首因并拒绝续写。
         * @param Buffer 借用至协程完成且保持不变的输入缓冲。
         * @return 等待写入结束，交付明文字节进度与错误。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            CipherBuffer Encoded = Session_.Mem_.template MakeBuffer<std::uint8_t>(0);
            co_return co_await WriteSome(Buffer, Encoded);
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
            Prism::Fault::Failure Failure;
            const auto Count = co_await WritePartial(Buffer, Encoded, Failure);
            co_return Prism::IoResult{Count, Failure};
        }

        /**
         * @brief token 形式：经 co_composed 恰好交付一次结果，不复制 buffer。
         * @param Buffer 借用的待写数据，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数和错误的完成处理器。
         */
        auto WriteSome(std::span<const std::byte> Buffer, Completion Handler)
            -> void
        {
            Initiate<WriteWork>(std::move(Handler), Buffer);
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
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler),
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
            -> Net::awaitable<Prism::IoCarrier::ControlResult>
        {
            if (WriteFailure_)
            {
                co_return std::unexpected(*WriteFailure_);
            }
            if (!RelayStream_ && !Session_.NextLayer_)
            {
                co_return std::unexpected(WireFailure(Error::NotOpen));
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
            -> Prism::IoCarrier::ControlResult
        {
            return Session_.Close();
        }

        /**
         * @brief 可重复取消底层挂起操作；成功只表示命令已接管。
         * @return 底层取消请求结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoCarrier::ControlResult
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
         * @brief 原协程体：握手与解码器判定、chunk 解密，EOF 显式以 Eof 交付。
         * @param[out] Buffer 借用至协程完成的明文输出缓冲。
         * @param[out] Failure 接收读取终态或错误。
         * @return 等待读取结束，返回交付的明文字节数。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, Prism::Fault::Failure& Failure)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 按 chunk 加密并提交完整输入；失败时保留已完成明文前缀。
         * @param Buffer 借用至协程完成且保持不变的明文。
         * @param[in,out] Output 借用至协程完成的密文工作区。
         * @param[out] Failure 接收写入失败或成功状态。
         * @return 等待写入结束；成功返回输入长度，失败返回已完成前缀。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, CipherBuffer& Output,
                                        Prism::Fault::Failure& Failure)
            -> Net::awaitable<std::size_t>;

        /** @brief 在连接执行器上启动一次加密记录读取。 */
        struct ReadWork final
        {
            /** @brief 借用的记录 owner；须保持有效至操作结束。 */
            ConnRecord* Owner;

            /**
             * @brief 将组合操作转发到连接执行器上的读取协程。
             * @tparam State 组合操作的按值状态类型。
             * @param Operation 本次组合操作的按值状态。
             * @param[out] Buffer 借用的输出缓冲，须保持有效至操作完成。
             */
            template <class State>
            auto operator()(State Operation, std::span<std::byte> Buffer) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                co_return std::tuple{
                    co_await Net::co_spawn(Owner->Executor(), Owner->ReadSome(Buffer), Net::deferred)};
            }
        };

        /** @brief 在连接执行器上启动一次加密记录写入。 */
        struct WriteWork final
        {
            /** @brief 借用的记录 owner；须保持有效至操作结束。 */
            ConnRecord* Owner;

            /**
             * @brief 将组合操作转发到连接执行器上的写入协程。
             * @tparam State 组合操作的按值状态类型。
             * @param Operation 本次组合操作的按值状态。
             * @param Buffer 借用的输入缓冲，须保持有效且不变至操作完成。
             */
            template <class State>
            auto operator()(State Operation, std::span<const std::byte> Buffer) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                co_return std::tuple{
                    co_await Net::co_spawn(Owner->Executor(), Owner->WriteSome(Buffer), Net::deferred)};
            }
        };

        /**
         * @brief 在连接执行器上启动记录 I/O 组合操作。
         * @tparam Work 实现组合操作的嵌套工作类型。
         * @tparam Input 按值传给工作类型的参数类型包。
         * @param Handler 接收最终结果并恰好完成一次的令牌。
         * @param Values 按值转交给工作类型的输入。
         */
        template <class Work, class... Input>
        auto Initiate(Completion Handler, Input... Values)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{this}, Executor()), Handler, Values...);
        }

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
         * @brief 从接收窗读取并认证一个密文记录。
         * @param[out] Buffer 借用的明文输出缓冲，须保持有效至协程完成。
         * @param[out] DirectBytes 直接解入 Buffer 时接收明文字节数。
         * @return 等待记录读取结束；成功返回空失败，否则返回粘滞错误。
         */
        [[nodiscard]] auto ReadChunk(std::span<std::byte> Buffer, std::size_t& DirectBytes)
            -> Net::awaitable<Prism::Fault::Failure>;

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
            -> Net::awaitable<Prism::IoCarrier::ControlResult>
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
        /** @brief 可选中继适配器借用的字节流。 */
        Prism::Transport::ByteStream* RelayStream_{nullptr};
        /** @brief 已配置的写入 record 分块编码器。 */
        std::optional<ChunkCodec> Encoder_{};
        /** @brief 已配置的读取 record 分块解码器。 */
        std::optional<ChunkCodec> Decoder_{};
        /** @brief 读取方向保存的粘滞首因。 */
        std::optional<Prism::Fault::Failure> ReadFailure_{};
        /** @brief 写入方向保存的粘滞首因。 */
        std::optional<Prism::Fault::Failure> WriteFailure_{};
    };

} // namespace Prism::Shadowsocks2022::detail

#include <Prism/Protocols/Shadowsocks2022/Connection/RecOps.hpp>
