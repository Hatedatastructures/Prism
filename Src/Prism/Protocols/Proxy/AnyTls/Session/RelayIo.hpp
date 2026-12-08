/**
 * @file RelayIo.hpp
 * @brief AnyTLS 子流载体借用的字节流中继适配器。
 */
#pragma once

#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/StreamIo.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <span>

namespace Prism::Anytls::Detail
{
    /**
     * @brief 将 AnyTLS 子流接入字节流中继接口。
     * @note 借用的载体须存活至适配器及其操作结束。
     */
    class RelayIo final : public Prism::Transport::ByteStream
    {
    public:
        /**
         * @brief 创建借用指定载体的中继适配器。
         * @param Owner 非空载体；须存活至适配器及其操作结束。
         */
        explicit RelayIo(StreamIo* Owner) noexcept;

        /**
         * @brief 读取一段拥有型子流数据。
         * @param[out] Buffer 接收字节的缓冲，须保持有效至等待结束。
         * @return 等待一次部分读取结束并交付字节数及 EOF 或其他失败。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 按 65535 字节上限拆帧并排入写入批次。
         * @param Buffer 输入缓冲，须保持有效且不变至等待结束。
         * @return 等待本次写入尝试结束，交付已接纳字节数与失败；成功不保证物理写出。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 等待已接纳写入并发送子流 FIN。
         * @return 等待 FIN 写出结束；失败时返回首因，已发送时共享首次结果。
         * @note 启动等待后禁用调用方取消。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<Prism::Transport::ByteStream::ControlResult> override;

        /**
         * @brief 获取所借用载体的执行器。
         * @return 根会话执行器；载体须在调用期间存活。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

    private:
        /** @brief 不拥有但须保活至适配器操作结束的载体。 */
        StreamIo* Owner_;
    };

    inline auto StreamIo::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        return std::make_unique<RelayIo>(this);
    }

    inline RelayIo::RelayIo(StreamIo* Owner) noexcept : Owner_(Owner)
    {
    }

    inline auto RelayIo::ReadSome(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Owner_->ReadRelay(Buffer);
    }

    inline auto RelayIo::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Owner_->WriteRelay(Buffer);
    }

    inline auto RelayIo::ShutdownWrite()
        -> Net::awaitable<Prism::Transport::ByteStream::ControlResult>
    {
        co_return co_await Owner_->ShutdownWriteRelay();
    }

    inline auto RelayIo::Executor() const
        -> Net::any_io_executor
    {
        return Owner_->Executor();
    }
} // namespace Prism::Anytls::Detail
