/** @file FragIo.hpp @brief Mux 基准的固定分片传输和计数。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/async_result.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/deferred.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

namespace Net = boost::asio;

namespace TransferPerfMux
{
    /** @brief 分片包装器持有的共享载体句柄类型。 */
    using SharedIoCarrier = Prism::SharedIoCarrier;

    /** @brief 记录分片传输中的短读和短写次数。 */
    struct FragmentMetrics final
    {
        /** @brief 正字节数且小于原请求缓冲的读取次数。 */
        std::size_t ReadPartials{0};
        /** @brief 正字节数且小于原请求缓冲的写入次数。 */
        std::size_t WritePartials{0};
    };
    /**
     * @brief 限制每次传输的分片大小并记录短读写。
     * @note 计数器没有内部同步；使用者须避免并发数据竞争。
     */
    class FragIo final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 包装下层载体并保存分片上限和计数器。
         * @param Inner 共享持有的非空下层载体。
         * @param Fragment 每次下层读写使用的最大缓冲长度。
         * @param Metrics 共享持有的非空计数器。
         * @note 本对象须由共享指针管理，以保活异步读写。
         */
        FragIo(
            SharedIoCarrier Inner,
            const std::size_t Fragment,
            std::shared_ptr<FragmentMetrics> Metrics)
            : Prism::IoCarrier(Inner->Executor()), Inner_(std::move(Inner)), Fragment_(Fragment),
              Metrics_(std::move(Metrics))
        {
        }

        /**
         * @brief 获取下层载体的执行器。
         * @return 下层载体的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 限制读取窗口并将下层结果交给回调。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数和错误的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{
                    std::static_pointer_cast<FragIo>(Prism::IoCarrier::shared_from_this()),
                    Buffer});
        }

        /**
         * @brief 限制写入窗口并将下层结果交给回调。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数和错误的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{
                    std::static_pointer_cast<FragIo>(Prism::IoCarrier::shared_from_this()),
                    Buffer});
        }

        /**
         * @brief 将写半关闭交给下层；无下层时投递成功结果。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto *Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 请求关闭下层载体。
         * @return 始终返回成功；下层关闭结果被忽略，不表示活动已排空。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            (void)Inner_->Close();
            return {};
        }

        /**
         * @brief 请求取消下层载体。
         * @return 始终返回成功；下层取消结果被忽略。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            (void)Inner_->Cancel();
            return {};
        }

        /**
         * @brief 查询下层是否打开。
         * @return 下层报告打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        /**
         * @brief 借用下层载体。
         * @return 下层指针；不转移所有权，有效期不超过本对象对下层的持有期。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier * override
        {
            return Inner_.get();
        }

    private:
        /** @brief 持有分片载体并借用读取缓冲。 */
        struct ReadInput final
        {
        /** @brief 读取期间保活的分片包装器。 */
            std::shared_ptr<FragIo> Owner;
        /** @brief 借用的读取缓冲，须保持至完成处理返回。 */
            std::span<std::byte> Buffer;
        };
        /** @brief 持有分片载体并借用写入缓冲。 */
        struct WriteInput final
        {
        /** @brief 写入期间保活的分片包装器。 */
            std::shared_ptr<FragIo> Owner;
        /** @brief 借用的写入缓冲，须保持有效且不变至完成处理返回。 */
            std::span<const std::byte> Buffer;
        };
        /** @brief 按分片上限读取并记录短读次数。 */
        struct ReadWork final
        {
            /**
             * @brief 配置取消状态，读取受限窗口并记录短读。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 按值接收的包装器和借用缓冲。
             */
            template<class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                const auto Window =
                    Input.Buffer.first((std::min)(Input.Owner->Fragment_, Input.Buffer.size()));
                const auto Result = co_await Input.Owner->Inner_->ReadSome(Window, Net::deferred);
                if (Result.Bytes > 0 && Result.Bytes < Input.Buffer.size())
                    ++Input.Owner->Metrics_->ReadPartials;
                co_return std::tuple{Result};
            }
        };
        /** @brief 按分片上限写入并记录短写次数。 */
        struct WriteWork final
        {
            /**
             * @brief 配置取消状态，写入受限窗口并记录短写。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 按值接收的包装器和借用缓冲。
             */
            template<class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                const auto Window =
                    Input.Buffer.first((std::min)(Input.Owner->Fragment_, Input.Buffer.size()));
                const auto Result = co_await Input.Owner->Inner_->WriteSome(Window, Net::deferred);
                if (Result.Bytes > 0 && Result.Bytes < Input.Buffer.size())
                    ++Input.Owner->Metrics_->WritePartials;
                co_return std::tuple{Result};
            }
        };
        /**
         * @brief 读取受限窗口并转换下层错误。
         * @param[out] Buffer 借用的接收缓冲，须保持至协程结束。
         * @param[out] ErrorCode 接收原生错误的引用，须保持至协程结束。
         * @return 下层读取报告的字节数；对象须保持至协程结束。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code &ErrorCode)
            -> Net::awaitable<std::size_t>
        {
            const auto Window = Buffer.first((std::min)(Fragment_, Buffer.size()));
            const auto Part = co_await Inner_->ReadSome(Window);
            ErrorCode = Prism::Fault::ToNative(Part.Failure);
            if (Part.Bytes > 0 && Part.Bytes < Buffer.size())
            {
                ++Metrics_->ReadPartials;
            }
            co_return Part.Bytes;
        }

        /**
         * @brief 写入受限窗口并转换下层错误。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至协程结束。
         * @param[out] ErrorCode 接收原生错误的引用，须保持至协程结束。
         * @return 下层写入报告的字节数；对象须保持至协程结束。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code &ErrorCode)
            -> Net::awaitable<std::size_t>
        {
            const auto Window = Buffer.first((std::min)(Fragment_, Buffer.size()));
            const auto Part = co_await Inner_->WriteSome(Window);
            ErrorCode = Prism::Fault::ToNative(Part.Failure);
            if (Part.Bytes > 0 && Part.Bytes < Buffer.size())
            {
                ++Metrics_->WritePartials;
            }
            co_return Part.Bytes;
        }
        /** @brief 共享持有的下层载体。 */
        SharedIoCarrier Inner_;
        /** @brief 每次下层读写使用的最大缓冲长度。 */
        std::size_t Fragment_;
        /** @brief 共享持有的短读写计数。 */
        std::shared_ptr<FragmentMetrics> Metrics_;
    };
} // namespace TransferPerfMux
