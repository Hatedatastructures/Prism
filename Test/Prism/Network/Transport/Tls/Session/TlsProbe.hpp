/** @file TlsProbe.hpp @brief TLS 测试的不透明转发装饰器。 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <utility>

namespace
{
    /** @brief 具备 relay 能力的不透明装饰器；TLS 直连白名单必须在探测前拒绝它。 */
    class TlsProbe final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装下层载体并沿用其执行器。
         * @param Inner 非空的下层载体，由装饰器共享持有。
         */
        explicit TlsProbe(Prism::SharedIoTransport Inner)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        /**
         * @brief 借用下层载体。
         * @return 下层载体指针，装饰器持有该载体期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 借用只读的下层载体。
         * @return 下层载体指针，装饰器持有该载体期间有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 查询转发的读取启动次数。
         * @return 已转发的读取次数。
         */
        [[nodiscard]] auto Reads() const noexcept
            -> std::size_t
        {
            return Reads_;
        }

        /**
         * @brief 查询转发的写入启动次数。
         * @return 已转发的写入次数。
         */
        [[nodiscard]] auto Writes() const noexcept
            -> std::size_t
        {
            return Writes_;
        }

        /**
         * @brief 查询请求下层中继流的次数。
         * @return 已转发的中继流获取请求次数。
         */
        [[nodiscard]] auto RelayAcquisitions() const noexcept
            -> std::size_t
        {
            return RelayAcquisitions_;
        }

        /**
         * @brief 记录请求并向下层获取中继流。
         * @return 下层返回的中继流；不支持或获取失败时为空。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            ++RelayAcquisitions_;
            return Inner_->AcquireRelayStream();
        }

    protected:
        /**
         * @brief 记录并向下层转发部分读取。
         * @param[out] Buffer 读取缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数及错误的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Reads_;
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 记录并向下层转发部分写入。
         * @param Buffer 写入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数及错误的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Writes_;
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向下层转发写半关闭。
         * @param Handler 接收关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 向下层转发关闭动作。
         * @return 下层的关闭结果；失败时包含错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 向下层转发取消动作。
         * @return 下层的取消结果；失败时包含错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 被包装并共享持有的下层载体。 */
        Prism::SharedIoTransport Inner_;

        /** @brief 已转发的读取启动次数。 */
        std::size_t Reads_{0};

        /** @brief 已转发的写入启动次数。 */
        std::size_t Writes_{0};

        /** @brief 已转发的中继流获取请求次数。 */
        std::size_t RelayAcquisitions_{0};
    };
} // namespace
