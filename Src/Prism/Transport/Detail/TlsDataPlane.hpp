/** @file TlsDataPlane.hpp @brief relay 独占期 TLS 密文 I/O 的同步驱动 owner。 */
#pragma once

#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/ssl/detail/engine.hpp>

#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Transport
{
    class TlsStream;
}

namespace Prism::Transport::Detail
{
    class TlsInput;
    class DirectTlsByteStream;
    struct TlsDataPlaneTestAccess;
    /**
     * @brief 接管已握手 TLS engine 稳态密文 I/O 的同步数据面；单 owner 串行域，异步只留在叶 socket 边界。
     * @details 输入所有权：构造借用 engine 引用（对象仍属 TlsStream，由调用方 shared_ptr 保活整个 relay 期）、
     *          Reliable 叶载体（不拥有 socket，不接管关闭权）和接管点 engine 未消费的密文输入（按值复制
     *          到内部 staging）。ReadSome/WriteSome 的 span 只借用到各自 awaitable 返回。
     *          输出与错误：写完成语义为全部明文加密入缓冲并交付内核（写不尽才挂起等可写）；
     *          读完成语义为先交付正字节明文再交付 sticky 终态，沿用 TlsInput 的终态契约。
     *          取消：只在入口和挂起点生效，已加密进聚合缓冲的字节不回撤；挂起取消为 leaf wait 的
     *          operation_aborted，映射 Canceled。
     *          半关闭：ShutdownWrite 只发本端 close_notify 并把密文写进内核，不等对端 notify；
     *          读方向独立继续。
     *          最终关闭者：本类不是 socket 关闭者；RelaySession 按既有顺序在流销毁后关闭叶 socket。
     *          executor：全部操作只在构造时校验过的叶 socket strand 域内串行执行；engine 不经 strand 锁，
     *          依赖同一串行域单线程语义。
     */
    class TlsDataPlane final : public IByteStream
    {
    public:
        /** @brief 构造输入：engine 借用、叶载体、接管点残留密文、执行域。 */
        struct Input final
        {
            boost::asio::ssl::detail::engine& Engine;
            std::shared_ptr<Reliable> Leaf;
            std::span<const std::byte> PendingInput;
            boost::asio::any_io_executor Executor;
            /** @brief 可选借用；TlsStream 持有 engine，生命周期覆盖数据面。 */
            TlsInput* Diagnostics;
            /** @brief 接管完整密文链的可撤销双向租约。 */
            std::unique_ptr<IByteStream> Lease;
            /** @brief 借用旧 stream_core 的两个空闲缓冲，仅在独占期使用。 */
            std::array<boost::asio::mutable_buffer, 2> Scratch;
        };

        explicit TlsDataPlane(Input Value);
        ~TlsDataPlane() override = default;
        TlsDataPlane(const TlsDataPlane&) = delete;
        auto operator=(const TlsDataPlane&) -> TlsDataPlane& = delete;

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> boost::asio::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> boost::asio::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto ShutdownWrite() -> boost::asio::awaitable<ControlResult> override;
        [[nodiscard]] auto Executor() const -> boost::asio::any_io_executor override;

    private:
        friend struct TlsDataPlaneTestAccess;
        static constexpr std::size_t RecordLimit{16U * 1024U};
        static constexpr std::size_t AggregateSize{68U * 1024U};
        static constexpr std::size_t SmallAggregateSize{1024U};
        static constexpr std::size_t RecordOverheadAllowance{256U};
        static constexpr std::size_t ReadCapacity{4U * 16640U};

        /** @brief 同步把聚合缓冲完整写入叶 socket；仅在 would_block 时挂起等可写。 */
        [[nodiscard]] auto FlushAggregate() -> boost::asio::awaitable<Prism::IoResult>;
        /** @brief 把 engine 密文输出 drain 进聚合缓冲；聚合满时先冲刷。返回冲刷错误（无错误为空）。 */
        [[nodiscard]] auto DrainEngineOutput() -> boost::asio::awaitable<Prism::IoResult>;
        /** @brief 同步非阻塞填充密文 staging；无数据返回 0 字节无错误。 */
        [[nodiscard]] auto FillInput() -> Prism::IoResult;
        /** @brief 挂起等叶 socket 可读后填充 staging。 */
        [[nodiscard]] auto WaitAndFillInput() -> boost::asio::awaitable<Prism::IoResult>;
        /** @brief 首次实际 I/O 时惰性取得 direct operation token；成功后持有到数据面销毁。 */
        [[nodiscard]] auto EnsureToken() -> bool;
        /** @brief 按需申请或在空闲时扩大聚合存储；扩容失败时可继续使用已有容量。 */
        [[nodiscard]] auto EnsureAggregate(std::size_t Required) noexcept -> bool;
        /** @brief 返回当前尚未送入引擎的第一段连续密文。 */
        [[nodiscard]] auto StagedInput() const noexcept -> boost::asio::const_buffer;

        boost::asio::ssl::detail::engine& Engine_;
        std::shared_ptr<Reliable> Leaf_;
        boost::asio::any_io_executor Executor_;
        TlsInput* Diagnostics_{nullptr};
        std::unique_ptr<IByteStream> Lease_;
        DirectTlsByteStream* DirectView_{nullptr};
        std::unique_ptr<std::byte[]> Aggregate_;
        std::size_t AggregateCapacity_{0};
        std::size_t AggregateUsed_{0};
        std::array<boost::asio::mutable_buffer, 2> Scratch_;
        std::size_t InputOffset_{0};
        std::size_t InputEnd_{0};
        std::size_t InputTailCapacity_{0};
        bool PendingInput_{false};
        /** @brief 与两个 core 缓冲拼成原来的四 record 读批量；余量直接保留在原位置。 */
        std::vector<std::byte> InputStage_;
        Prism::Fault::Failure ReadTerminal_{};
        bool WriteShutdown_{false};
        bool Failed_{false};
        /** @brief 冲刷串行化：同一时刻只允许一个协程执行 FlushAggregate 的索引变更与写循环。 */
        bool FlushActive_{false};
        /** @brief direct operation token 最后销毁：close 全程等待数据面真实退出后才允许最终关闭。 */
        std::shared_ptr<void> DirectToken_;
    };
} // namespace Prism::Transport::Detail
