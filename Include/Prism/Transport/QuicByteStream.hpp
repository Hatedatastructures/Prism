/** @file QuicByteStream.hpp @brief QUIC stream/datagram 到 IByteStream 的隔离适配层。 */
#pragma once

#include <Prism/Transport/IByteStream.hpp>

#include <cstdint>
#include <memory>
#include <span>

namespace Prism::Quic
{
    class StreamProvider;
    class DatagramProvider;
} // namespace Prism::Quic

namespace Prism::Transport
{
    /**
     * @brief 将已建立的 QUIC 双向 stream provider 适配为 IByteStream。
     * @details provider 保有 QUIC connection/stream 状态；本对象只保有一个强引用并固定使用
     *          provider 的 executor。ReadSome/WriteSome 的 span 借用到 provider completion 返回，
     *          Bytes 与 Failure 同时保留，EOF、Canceled 和 native cause 不折叠。调用方取消当前
     *          coroutine 时，provider 的 awaitable 接收同一 cancellation slot；取消后仍等待真实
     *          provider I/O 退栈。ShutdownWrite 只提交 QUIC FIN，最终 stream reset/connection close
     *          由 provider owner 执行；本适配器析构前必须已完成 RelayLane drain。
     */
    class QuicByteStream final : public IByteStream
    {
    public:
        explicit QuicByteStream(std::shared_ptr<Prism::Quic::StreamProvider> Provider);
        ~QuicByteStream() noexcept override;

        QuicByteStream(const QuicByteStream&) = delete;
        auto operator=(const QuicByteStream&) -> QuicByteStream& = delete;
        QuicByteStream(QuicByteStream&&) = delete;
        auto operator=(QuicByteStream&&) -> QuicByteStream& = delete;

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override;
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override;

        /** @brief 等待 provider 已提交 FIN 获得 transport acknowledgement。 */
        [[nodiscard]] auto WaitForWriteAcknowledgement() -> Net::awaitable<ControlResult>;
        /** @brief 请求 stream reset；调用方仍须等待 provider activity drain。 */
        [[nodiscard]] auto Close() noexcept -> ControlResult;
        [[nodiscard]] auto IsClosed() const noexcept -> bool;
        [[nodiscard]] auto StreamId() const noexcept -> std::int64_t;
        [[nodiscard]] auto Provider() const noexcept -> std::shared_ptr<Prism::Quic::StreamProvider>
        {
            return Provider_;
        }

    private:
        std::shared_ptr<Prism::Quic::StreamProvider> Provider_;
    };

    /**
     * @brief 将 QUIC DATAGRAM provider 适配为 IByteStream 形状的有界消息流。
     * @details 每次 ReadSome/WriteSome 对应一个 QUIC datagram；WriteSome 短写保留已发送字节并
     *          返回 IoError，禁止把剩余 payload 拆成第二个 datagram。ShutdownWrite 是本地 no-op，
     *          不宣称对端收到半关闭；Cancel 只取消挂起数据报，不关闭共享 QUIC connection。
     *          provider executor 固定于构造时返回的 worker，最终关闭由 provider owner 执行。
     */
    class QuicDatagramStream final : public IByteStream
    {
    public:
        explicit QuicDatagramStream(std::shared_ptr<Prism::Quic::DatagramProvider> Provider);
        ~QuicDatagramStream() noexcept override;

        QuicDatagramStream(const QuicDatagramStream&) = delete;
        auto operator=(const QuicDatagramStream&) -> QuicDatagramStream& = delete;
        QuicDatagramStream(QuicDatagramStream&&) = delete;
        auto operator=(QuicDatagramStream&&) -> QuicDatagramStream& = delete;

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override;
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override;

        /** @brief 仅取消挂起的 receive/send，不关闭共享 QUIC connection。 */
        auto Cancel() noexcept -> void;
        /** @brief 关闭该 provider；调用方仍须等待真实 I/O drain。 */
        auto Close() noexcept -> void;
        [[nodiscard]] auto IsClosed() const noexcept -> bool;
        [[nodiscard]] auto Provider() const noexcept -> std::shared_ptr<Prism::Quic::DatagramProvider>
        {
            return Provider_;
        }

    private:
        std::shared_ptr<Prism::Quic::DatagramProvider> Provider_;
    };
} // namespace Prism::Transport
