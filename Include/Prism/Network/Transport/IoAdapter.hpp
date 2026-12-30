/**
 * @file IoAdapter.hpp
 * @brief 明确选定普通 IoTransport 的有主字节流。
 */
#pragma once

#include <Prism/Network/Transport/Io/Traits.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <memory>
#include <utility>

namespace Prism::Transport
{
    /**
     * @brief 将选定的普通载体提供为字节流。
     * @details 适配器共享持有载体。
     * @note 成员在载体 executor 的串行域上调用；调用方保持适配器至操作结束。
     *       创建者在操作退栈后负责关闭并排空载体。
     */
    class IoAdapter final : public ByteStream
    {
    public:
        /**
         * @brief 使用非空载体创建适配器。
         * @param Owner 共享持有的载体；为空时抛出参数异常。
         */
        explicit IoAdapter(SharedIoTransport Owner);

        /**
         * @brief 从载体读取部分字节。
         * @param Buffer 借用的接收缓冲；保持有效至等待结束。
         * @return 等待读取结果，交付已读字节数及可能同时出现的错误。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 向载体写入部分字节。
         * @param Buffer 借用的输入缓冲；保持有效且不变至等待结束。
         * @return 等待写入结果，交付已写字节数及可能同时出现的错误。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 请求载体的写半关闭，保留反向读取。
         * @return 等待半关闭结果；成功表示写半关闭完成，失败时返回错误。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override;

        /**
         * @brief 查询载体的执行器。
         * @return 载体执行器的副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

    private:
        /** @brief 共享持有的底层载体。 */
        SharedIoTransport Owner_;
    };

    /**
     * @brief 为包装下层载体的协议与传输装饰器提供公共控制与执行器转发底座。
     * @details 控制与执行器查询默认转发下层载体。
     * @note 下层载体为空时，写半关闭经原执行器交付 IoError，关闭与取消返回成功，真实排空仍由上层负责。
     */
    class LayeredTransport : public Prism::IoTransport
    {
    public:
        /**
         * @brief 接管下层共享载体并继承其执行器。
         * @param Upstream 共享持有的下层载体；为空时回退默认构造执行器。
         */
        explicit LayeredTransport(SharedIoTransport Upstream)
            : Prism::IoTransport(ResolveExecutor(Upstream)), NextLayer_(std::move(Upstream))
        {
        }

        /**
         * @brief 获取当前载体使用的执行器。
         * @return 存在下层载体时返回其执行器，否则返回基类保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (NextLayer_)
            {
                return NextLayer_->Executor();
            }
            return Prism::IoTransport::Executor();
        }

        /**
         * @brief 将写半关闭请求转交底层载体。
         * @param Handler 接收写半关闭完成状态的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 将关闭请求转发至底层载体。
         * @return 成功表示已转发或无下层载体，失败返回下层错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 将取消请求转发至底层载体。
         * @return 成功表示已转发或无下层载体，失败返回下层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /**
         * @brief 获取下层载体的可变非拥有指针。
         * @return 下层共享载体的裸指针，有效期与 NextLayer_ 一致。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取下层载体的只读非拥有指针。
         * @return 下层共享载体的裸指针，有效期与 NextLayer_ 一致。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

    protected:
        /** @brief 共享持有的下层载体。 */
        SharedIoTransport NextLayer_{};

    private:
        /**
         * @brief 提取下层载体的执行器。
         * @param Upstream 调用期间借用的下层载体指针。
         * @return 下层非空时返回其执行器，否则返回默认构造执行器。
         */
        [[nodiscard]] static auto ResolveExecutor(const SharedIoTransport& Upstream)
            -> Net::any_io_executor
        {
            if (Upstream)
            {
                return Upstream->Executor();
            }
            return Net::any_io_executor{};
        }
    };
} // namespace Prism::Transport
