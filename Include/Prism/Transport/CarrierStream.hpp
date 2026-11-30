/** @file CarrierStream.hpp @brief 明确选定普通 Transmission 的有主字节流。 */
#pragma once

#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <memory>

namespace Prism::Transport
{
    /**
     * @brief 将显式选定的普通载体提供为字节流，不执行类型探测或取得最终关闭权。
     * @details 按值持有载体，缓冲借用至异步返回；取消和错误由载体原样交付，写半关闭不影响读。
     *          创建者负责在所有操作退栈后关闭并排空载体；成员在载体 executor 的串行域上调用。
     */
    class CarrierStream final : public IByteStream
    {
    public:
        explicit CarrierStream(SharedTransmission Owner);
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override;
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override;
    private:
        SharedTransmission Owner_;
    };
}
