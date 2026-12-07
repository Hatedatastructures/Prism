/** @file ScriptIo.hpp @brief TUIC 准入测试的脚本化传输替身。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/IoBridge.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstddef>
#include <functional>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 按预设输入和等待方式模拟测试传输。 */
    class ScriptIo final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建具有预设读取内容的测试载体。
         * @param Executor 执行读取、写入和完成回调的执行器。
         * @param Input 按值移交的预设读取字节。
         * @param WaitAtEnd 输入耗尽后是否等待取消或关闭。
         */
        ScriptIo(Net::any_io_executor Executor, std::vector<std::byte> Input = {}, bool WaitAtEnd = false)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), Input_(std::move(Input)),
              WaitAtEnd_(WaitAtEnd), ReadCancelled_(Executor_, 1)
        {
        }

        /**
         * @brief 获取测试载体保存的执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 发起预设内容的部分读取。
         * @param[out] Buffer 接收缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收读取字节数和失败结果的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialRead(
                Prism::Protocols::PartialReadInput<ScriptIo>{
                    std::static_pointer_cast<ScriptIo>(Prism::IoTransport::shared_from_this()), Buffer,
                    Executor_},
                std::move(Handler));
        }

        /**
         * @brief 发起写入并保存输入字节。
         * @param Buffer 输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收写入字节数和失败结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialWrite(
                Prism::Protocols::PartialWriteInput<ScriptIo>{
                    std::static_pointer_cast<ScriptIo>(Prism::IoTransport::shared_from_this()), Buffer,
                    Executor_},
                std::move(Handler));
        }

        /**
         * @brief 转交或完成测试载体的写半关闭。
         * @param Handler 接收写半关闭结果的完成回调。
         * @note 有内层载体时转交给内层，否则异步交付成功。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 从预设输入读取一部分字节。
         * @param[out] Buffer 接收缓冲，须保持有效至协程完成。
         * @return 等待读取结束，交付字节数及原生失败；已关闭或等待被唤醒时报告取消。
         * @note 输入耗尽时按构造选项返回零字节或等待关闭。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            ++ReadCalls_;
            if (ReadStarted_)
            {
                auto Callback = std::move(ReadStarted_);
                ReadStarted_ = {};
                Callback();
            }
            if (Closed_)
            {
                co_return Prism::IoResult{0,
                    Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))};
            }
            if (ReadOffset_ < Input_.size())
            {
                const auto Count = (std::min)(Buffer.size(), Input_.size() - ReadOffset_);
                std::copy_n(Input_.begin() + static_cast<std::ptrdiff_t>(ReadOffset_), Count, Buffer.begin());
                ReadOffset_ += Count;
                co_return Prism::IoResult{Count, {}};
            }
            if (!WaitAtEnd_)
            {
                co_return Prism::IoResult{};
            }
            co_await ReadCancelled_.async_receive(Net::use_awaitable);
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))};
        }

        /**
         * @brief 保存输入缓冲中的全部字节。
         * @param Buffer 待保存字节，须保持有效且不变至协程完成。
         * @return 等待写入结束，交付字节数；已关闭时报告 broken pipe。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Closed_)
            {
                co_return Prism::IoResult{0,
                    Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe))};
            }
            Written_.insert(Written_.end(), Buffer.begin(), Buffer.end());
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        /**
         * @brief 记录关闭并唤醒等待中的读取。
         * @return 返回成功；等待中的读取随后观察取消。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++CloseCalls_;
            Closed_ = true;
            (void)ReadCancelled_.try_send(boost::system::error_code{});
            return {};
        }

        /**
         * @brief 记录取消并唤醒等待中的读取。
         * @return 返回成功；等待中的读取随后观察取消。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            ++CancelCalls_;
            Closed_ = true;
            (void)ReadCancelled_.try_send(boost::system::error_code{});
            return {};
        }

        /**
         * @brief 检查测试载体是否仍打开。
         * @return 尚未关闭或取消时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

        /**
         * @brief 设置下一次读取开始时调用的回调。
         * @param Callback 按值移交的一次性回调；空值表示不通知。
         */
        auto SetReadStarted(std::function<void()> Callback)
            -> void
        {
            ReadStarted_ = std::move(Callback);
        }

        /**
         * @brief 查询已开始的读取次数。
         * @return ReadPartial 已开始执行的次数。
         */
        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

        /**
         * @brief 查询已收到的取消次数。
         * @return OnCancel 已执行的次数。
         */
        [[nodiscard]] auto CancelCalls() const noexcept
            -> std::size_t
        {
            return CancelCalls_;
        }

    private:
        /** @brief 测试载体使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 预设的读取字节。 */
        std::vector<std::byte> Input_;
        /** @brief 已保存的写入字节。 */
        std::vector<std::byte> Written_{};
        /** @brief 输入耗尽时是否等待取消或关闭。 */
        bool WaitAtEnd_{false};
        /** @brief 是否已收到关闭或取消请求。 */
        bool Closed_{false};
        /** @brief 预设输入中已消费的字节数。 */
        std::size_t ReadOffset_{0};
        /** @brief 已开始的部分读取次数。 */
        std::size_t ReadCalls_{0};
        /** @brief 已执行的关闭次数。 */
        std::size_t CloseCalls_{0};
        /** @brief 已执行的取消次数。 */
        std::size_t CancelCalls_{0};
        /** @brief 下一次读取开始时执行的一次性回调。 */
        std::function<void()> ReadStarted_{};
        /** @brief 唤醒输入耗尽后等待中的读取。 */
        Net::experimental::channel<void(boost::system::error_code)> ReadCancelled_;
    };

} // namespace
