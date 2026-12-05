/** @file FailWire.hpp @brief 以原生错误结束读写的 gRPC 测试载体。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <cstddef>
#include <span>
#include <system_error>
#include <utility>

namespace
{
    /** @brief 读写均交付指定原生错误的测试载体。 */
    class FailWire final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建交付指定原生错误的测试载体。
         * @param Executor 投递完成结果的执行器。
         * @param Native 读写结果中携带的原生错误。
         */
        FailWire(ExecutorType Executor, std::error_code Native)
            : IoCarrier(std::move(Executor)), Native_(Native)
        {
        }

    protected:
        /**
         * @brief 投递零字节读取和预设错误。
         * @param 1 未使用的读取缓冲。
         * @param Handler 接收零字节、IoError 和原生错误的回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::IoError, Native_}});
        }

        /**
         * @brief 投递零字节写入和预设错误。
         * @param 1 未使用的写入缓冲。
         * @param Handler 接收零字节、IoError 和原生错误的回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::IoError, Native_}});
        }

        /**
         * @brief 投递成功的写半关闭结果。
         * @param Handler 接收成功结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {});
        }

        /**
         * @brief 处理关闭请求。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 处理取消请求。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 读写失败时附带的原生错误。 */
        std::error_code Native_;
    };

} // namespace
