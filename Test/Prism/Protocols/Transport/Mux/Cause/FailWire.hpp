/** @file FailWire.hpp @brief 模拟 Mux 协议包络读取失败的测试载体。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <cstddef>
#include <span>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /** @brief 首次读取交付一个字节，后续读取返回指定错误的测试载体。 */
    class FailWire : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建按读取次数注入失败的测试载体。
         * @param Executor 接收完成回调的执行器。
         * @param Failure 第二次及后续读取交付的失败。
         */
        FailWire(Net::any_io_executor Executor, Prism::Fault::Failure Failure)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), Failure_(Failure)
        {
        }

        /**
         * @brief 获取测试载体保存的执行器。
         * @return 创建时保存的执行器。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 首次读取一个字节，后续读取交付注入的失败。
         * @param[out] Buffer 首次读取使用的非空缓冲。
         * @param Handler 接收读取结果的完成回调。
         * @note 首次读取要求 Buffer 非空。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (Reads_++ == 0)
            {
                Buffer.front() = std::byte{0};
                Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{1U, {}});
                return;
            }
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{0U, Failure_});
        }

        /**
         * @brief 报告完整写入指定缓冲。
         * @param Buffer 不实际写入的只读缓冲。
         * @param Handler 接收完成回调，报告 Buffer.size()。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{Buffer.size(), {}});
        }

        /**
         * @brief 异步报告写半关闭成功。
         * @param Handler 接收默认成功结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{});
        }

        /**
         * @brief 接受测试关闭请求。
         * @return 默认成功结果。
         */
        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 接受测试取消请求。
         * @return 默认成功结果。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        /** @brief 已启动的读取次数。 */
        std::size_t Reads_{0};

    private:
        /** @brief 接收完成回调的执行器。 */
        Net::any_io_executor Executor_;

        /** @brief 第二次及后续读取交付的失败。 */
        Prism::Fault::Failure Failure_;
    };

} // namespace
