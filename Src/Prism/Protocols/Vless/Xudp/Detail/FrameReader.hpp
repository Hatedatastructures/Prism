/** @file FrameReader.hpp @brief XUDP 根读取循环拥有的有界预读缓存。 */
#pragma once

#include <Prism/Protocols/Vless/Xudp/VlessXudp.hpp>
#include <Prism/Transport/RelaySession.hpp>

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>

namespace Prism::Vless::Xudp
{
    /** @brief 单读者串行使用；载体、缓冲及粘滞终态保活到读帧循环退栈。 */
    class BufferedFrameInput final
    {
    public:
        explicit BufferedFrameInput(Prism::SharedTransmission Inbound,
            Prism::Transport::RelaySession* Borrowed = nullptr);
        /** @brief 消费已缓存字节后再传递终态；调用方保活 Buffer 直至完成。 */
        [[nodiscard]] auto ReadExact(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>;
        [[nodiscard]] auto HasBuffered() const noexcept -> bool { return Begin_ != End_; }
        auto DisableReadAhead() noexcept -> void { ReadAhead_ = false; }

    private:
        Prism::SharedTransmission Inbound_;
        Prism::Transport::RelaySession* Borrowed_{nullptr};
        std::array<std::byte, 4096> Buffer_{};
        std::size_t Begin_{0U};
        std::size_t End_{0U};
        std::optional<Prism::Fault::Failure> Terminal_;
        bool ReadAhead_{true};
    };

    /** @brief 读取一条完整帧，后续帧和终态留给同一个 input。 */
    [[nodiscard]] auto ReadBufferedFrame(BufferedFrameInput& Input)
        -> Net::awaitable<std::expected<Frame, Prism::Fault::Failure>>;
}
