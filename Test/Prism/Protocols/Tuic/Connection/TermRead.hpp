/**
 * @file TermRead.hpp
 * @brief TUIC 终态读取测试共享的脚本传输与生命周期驱动。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Test::TuicTerminalRead
{
    namespace Net = boost::asio;

    /** @brief 单次脚本读取的数据和终态。 */
    struct ReadStep final
    {
        /** @brief 要分段交付的字节。 */
        std::vector<std::uint8_t> Bytes{};
        /** @brief 该步字节交付完毕时报告的状态。 */
        Prism::Fault::Failure Failure{};
    };

    /** @brief 回放 ReadSome 字节；只在完整消费脚本步后交付其 terminal。 */
    class ScriptedTransport final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建按顺序回放读取步骤的测试载体。
         * @param Executor 投递操作结果的执行器。
         * @param Transport 对外报告的载体类型。
         * @param ReadSteps 移交的读取步骤。
         */
        ScriptedTransport(
            Net::any_io_executor Executor,
            const Type Transport,
            std::deque<ReadStep> ReadSteps)
            : IoCarrier(Executor),
              Executor_(std::move(Executor)),
              Transport_(Transport),
              ReadSteps_(std::move(ReadSteps))
        {
        }

        /**
         * @brief 获取测试载体执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 获取测试载体类型。
         * @return 构造时指定的类型。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Transport_;
        }

        /** @brief 已发起的读取次数。 */
        std::size_t ReadsDone{0};
        /** @brief 写入时复制保存的字节。 */
        std::vector<std::uint8_t> Written;

    protected:
        /**
         * @brief 发起一次按脚本步骤推进的读取。
         * @param[out] Buffer 接收缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收本步字节数和终态的完成回调。
         * @note 只在当前步骤全部字节消费后交付该步骤终态。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadsDone;
            Prism::IoResult Result{};
            if (ReadSteps_.empty())
            {
                Result.Failure = {Prism::Fault::Code::Eof};
            }
            else
            {
                const auto &Step = ReadSteps_.front();
                const auto Remaining = Step.Bytes.size() - ReadOffset_;
                Result.Bytes = (std::min)(Buffer.size(), Remaining);
                if (Result.Bytes != 0U)
                {
                    std::memcpy(
                        Buffer.data(), Step.Bytes.data() + ReadOffset_, Result.Bytes);
                }
                ReadOffset_ += Result.Bytes;
                if (ReadOffset_ == Step.Bytes.size())
                {
                    Result.Failure = Step.Failure;
                    ReadSteps_.pop_front();
                    ReadOffset_ = 0;
                }
            }
            Prism::IoCarrier::PostResult(
                Executor_, std::move(Handler), Result);
        }

        /**
         * @brief 保存一次写入并异步交付完整长度。
         * @param Buffer 输入字节，须保持有效且不变至 Handler 返回。
         * @param Handler 接收写入字节数的完成回调。
         */
        auto StartWrite(
            std::span<const std::byte> Buffer,
            Completion Handler)
            -> void override
        {
            Written.reserve(Written.size() + Buffer.size());
            for (const auto Byte : Buffer)
            {
                Written.push_back(std::to_integer<std::uint8_t>(Byte));
            }
            Prism::IoCarrier::PostResult(
                Executor_, std::move(Handler), Prism::IoResult{Buffer.size(), {}});
        }

        /**
         * @brief 异步交付写半关闭成功。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 接受关闭请求且不改变脚本读取步骤。
         * @return 固定返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 接受取消请求且不改变脚本读取步骤。
         * @return 固定返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 操作结果使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 对外报告的载体类型。 */
        Type Transport_;
        /** @brief 尚未消费的读取步骤。 */
        std::deque<ReadStep> ReadSteps_;
        /** @brief 当前步骤已消费的字节数。 */
        std::size_t ReadOffset_{0};
    };

    /**
     * @brief 驱动测试协程并重新抛出异常。
     * @param IoContext 驱动协程的事件循环。
     * @param Coroutine 按值接收的测试协程。
     */
    inline auto RunCoroutine(
        Net::io_context &IoContext,
        Net::awaitable<void> Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(
            IoContext,
            std::move(Coroutine),
            [&Exception](std::exception_ptr ErrorValue)
            {
                Exception = std::move(ErrorValue);
            });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 等待载体活动排空。
     * @param Carrier 借用的载体，须保持有效至协程完成。
     * @return 排空成功且活动已退休时为 true，否则为 false。
     */
    inline auto DrainActivity(Prism::IoCarrier &Carrier)
        -> Net::awaitable<bool>
    {
        const auto Activity = Carrier.Activity();
        if (!Activity)
        {
            co_return false;
        }
        const auto Drained = co_await Activity->Drain();
        co_return Drained.has_value() && Activity->IsRetired();
    }

    /**
     * @brief 关闭并排空载体。
     * @param Carrier 借用的载体，须保持有效至协程完成。
     * @return 关闭及排空均成功且活动已退休时为 true，否则为 false。
     */
    inline auto CloseAndDrain(Prism::IoCarrier &Carrier)
        -> Net::awaitable<bool>
    {
        const auto Closed = Carrier.Close();
        if (!Closed)
        {
            co_return false;
        }
        co_return co_await DrainActivity(Carrier);
    }
} // namespace Prism::Test::TuicTerminalRead
