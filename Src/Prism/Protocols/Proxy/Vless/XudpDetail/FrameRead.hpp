/** @file FrameRead.hpp @brief XUDP 根读取循环拥有的有界预读缓存。 */
#pragma once

#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Protocols/Proxy/Vless/Packet/Xudp.hpp>

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>

namespace Prism::Vless::Xudp
{
    /** @brief 单读者串行使用；载体、缓冲及粘滞终态保活到读帧循环退栈。 */
    class FrameRead final
    {
    public:
        /**
         * @brief 创建单读者缓冲输入。
         * @param Inbound 按值持有的入站载体共享句柄。
         * @param Borrowed 可选的借用中继会话；使用期间须保持有效。
         */
        explicit FrameRead(Prism::SharedIoTransport Inbound,
            Prism::Transport::RelaySession* Borrowed = nullptr);

        /**
         * @brief 消费缓存并读取指定字节。
         * @param Buffer 借用的输出缓冲，须保持有效至操作完成。
         * @return 等待读取结束，返回已读字节数和传输终态。
         * @details 缓存字节先于随附终态交付。
         * @note 调用方须保持本对象存活至操作完成。
         */
        [[nodiscard]] auto ReadExact(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 查询是否仍有预读字节。
         * @return 缓存非空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasBuffered() const noexcept
            -> bool
        {
            return Begin_ != End_;
        }

        /** @brief 停止后续超出当前请求长度的预读，保留已有缓存。 */
        auto DisableReadAhead() noexcept
            -> void
        {
            ReadAhead_ = false;
        }

    private:
        /** @brief 入站载体共享句柄。 */
        Prism::SharedIoTransport Inbound_;
        /** @brief 可选的借用中继会话。 */
        Prism::Transport::RelaySession* Borrowed_{nullptr};
        /** @brief 保存预读字节的缓冲区。 */
        std::array<std::byte, 4096> Buffer_{};
        /** @brief 未消费字节的起始偏移。 */
        std::size_t Begin_{0U};
        /** @brief 有效预读字节的结束偏移。 */
        std::size_t End_{0U};
        /** @brief 读取过程中记录的粘滞终态。 */
        std::optional<Prism::Fault::Failure> Terminal_;
        /** @brief 是否允许预读超出当前字段的字节。 */
        bool ReadAhead_{true};
    };

    /**
     * @brief 从缓冲输入读取一条完整帧。
     * @param Input 借用的单读者输入，须保持有效至操作完成。
     * @return 等待读取完成；成功返回帧，失败返回解析或传输错误。
     * @note 剩余预读字节和输入记录的终态保留在 Input 中。
     */
    [[nodiscard]] auto ReadBufferedFrame(FrameRead& Input)
        -> Net::awaitable<std::expected<Frame, Prism::Fault::Failure>>;
} // namespace Prism::Vless::Xudp
