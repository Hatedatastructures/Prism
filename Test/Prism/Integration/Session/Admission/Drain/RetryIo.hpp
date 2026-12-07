/** @file RetryIo.hpp @brief 拨号后应答测试的原生关闭失败载体。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    /** @brief 载体测试辅助使用的 Prism 错误码类型。 */
    using FaultCode = Prism::Fault::Code;

    /** @brief 持有测试原生关闭的首错与唯一一次物理关闭状态。 */
    struct NativeCloseRetryState final
    {
        /**
         * @brief 保存首次物理关闭要返回的 native 错误。
         * @param Failure 按值接收并保存的 native 错误。
         */
        explicit NativeCloseRetryState(std::error_code Failure) : NativeFailure(std::move(Failure))
        {
        }

        /** @brief 首次关闭尝试使用的不可变 native 错误。 */
        const std::error_code NativeFailure;
        /** @brief OnClose 被调用的累计次数。 */
        std::atomic<std::size_t> CloseAttempts{0};
        /** @brief 重试关闭是否已标记底层资源关闭。 */
        std::atomic<bool> NativeClosed{false};
    };

    /** @brief 首次 OnClose 返回 native cause，显式同域重试后才确认物理关闭。 */
    class NativeCloseRetryTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建使用给定执行器和重试状态的测试载体。
         * @param Executor 完成读写和关闭回调时使用的执行器。
         * @param State 按值持有的非空重试状态共享句柄。
         */
        NativeCloseRetryTransmission(Net::any_io_executor Executor,
            std::shared_ptr<NativeCloseRetryState> State)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        /**
         * @brief 获取测试载体绑定的执行器。
         * @return 返回保存的执行器句柄副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 查询重试状态是否已标记底层关闭。
         * @return 尚未标记关闭时返回 true。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !State_->NativeClosed.load(std::memory_order_acquire);
        }

    protected:
        /**
         * @brief 投递模拟读取完成，并返回 EOF。
         * @param 1 接口要求的可写缓冲；模拟读取不访问其内容。
         * @param Handler 接收零字节 EOF 结果的完成处理器。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0, {FaultCode::Eof}});
        }

        /**
         * @brief 投递模拟写入完成结果。
         * @param 1 接口要求的只读缓冲；模拟写入不访问其内容。
         * @param Handler 接收默认零字节成功结果的完成处理器。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 投递模拟写半关闭成功结果。
         * @param Handler 接收成功结果的完成处理器。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 首次报告保存的 native 错误，重试时标记物理关闭。
         * @return 首次调用返回映射后的 native 错误；后续调用标记关闭并成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            const auto Attempt = State_->CloseAttempts.fetch_add(1, std::memory_order_acq_rel) + 1U;
            if (Attempt == 1U)
                return std::unexpected(Prism::Fault::FromNative(State_->NativeFailure));
            State_->NativeClosed.store(true, std::memory_order_release);
            return {};
        }

        /**
         * @brief 接受测试载体的取消请求。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 供 PostResult 投递回调使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 共享保存 native 错误和物理关闭重试状态。 */
        std::shared_ptr<NativeCloseRetryState> State_;
    };
} // namespace
