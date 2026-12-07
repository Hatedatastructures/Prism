/** @file NativeFail.hpp @brief VMess 数据报错误测试的故障注入载体。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace
{
    /** @brief 可在握手后注入收发错误或超报字节数的测试传输。 */
    class NativeFail final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装指定载体并复用其执行器。
         * @param Inner 由该夹具持有的内层共享载体。
         */
        explicit NativeFail(Prism::SharedIoTransport Inner)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        /**
         * @brief 设置一次读取的原生故障和部分字节数。
         * @param Native 要转换并保存的原生错误。
         * @param PartialBytes 读取故障时报告的部分字节数。
         */
        auto SetReadFailure(std::error_code Native, std::size_t PartialBytes = 0)
            -> void
        {
            SetReadFault(Prism::Fault::FromNative(std::move(Native)), PartialBytes);
        }

        /**
         * @brief 设置一次读取的故障值和部分字节数。
         * @param Failure 要保存的读取故障。
         * @param PartialBytes 读取故障时报告的部分字节数。
         */
        auto SetReadFault(Prism::Fault::Failure Failure, std::size_t PartialBytes = 0)
            -> void
        {
            ReadFailure_ = std::move(Failure);
            ReadFailureBytes_ = PartialBytes;
        }

        /**
         * @brief 设置一次写入的原生错误和部分字节数。
         * @param Native 要保存的原生错误。
         * @param PartialBytes 写入故障时报告的部分字节数。
         */
        auto SetWriteFailure(std::error_code Native, std::size_t PartialBytes = 0)
            -> void
        {
            WriteFailure_ = std::move(Native);
            WriteFailureBytes_ = PartialBytes;
        }

        /**
         * @brief 设置读取超报触发前的确认字节数。
         * @param ConfirmedBytes 触发超报前允许确认的读取字节数。
         */
        auto SetReadOverreportAfter(std::size_t ConfirmedBytes)
            -> void
        {
            ReadOverreportAfter_ = ConfirmedBytes;
            ReadBytesConfirmed_ = 0;
        }

        /**
         * @brief 设置写入超报触发前的确认字节数。
         * @param ConfirmedBytes 触发超报前允许确认的写入字节数。
         */
        auto SetWriteOverreportAfter(std::size_t ConfirmedBytes)
            -> void
        {
            WriteOverreportAfter_ = ConfirmedBytes;
            WriteBytesConfirmed_ = 0;
        }

        /**
         * @brief 取得最近一次注入写入故障时报告的字节数。
         * @return 最近一次写入故障报告的部分字节数。
         */
        [[nodiscard]] auto WriteFailureBytesReported() const noexcept
            -> std::size_t
        {
            return WriteFailureBytesReported_;
        }

        /**
         * @brief 取得实际启动的内层读取次数。
         * @return 调用内层读取载体的累计次数。
         */
        [[nodiscard]] auto ReadUnderlyingCalls() const noexcept
            -> std::size_t
        {
            return ReadUnderlyingCalls_;
        }

        /**
         * @brief 取得超报模式下累计确认的读取字节数。
         * @return 已从内层读取并确认的累计字节数。
         */
        [[nodiscard]] auto ReadBytesConfirmed() const noexcept
            -> std::size_t
        {
            return ReadBytesConfirmed_;
        }

        /**
         * @brief 取得超报模式下累计确认的写入字节数。
         * @return 已由内层写入并确认的累计字节数。
         */
        [[nodiscard]] auto WriteBytesConfirmed() const noexcept
            -> std::size_t
        {
            return WriteBytesConfirmed_;
        }

        /**
         * @brief 取得内层载体的执行器。
         * @return 内层载体当前返回的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 取得内层载体的传输类型。
         * @return 内层载体当前报告的传输类型。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Inner_->TransportType();
        }

        /**
         * @brief 按已设置的读取模式启动一次读取。
         * @param Buffer 接收读取数据的输出缓冲。
         * @param Handler 接收读取字节数和故障的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (ReadOverreportAfter_)
            {
                if (ReadBytesConfirmed_ >= *ReadOverreportAfter_)
                {
                    ReadOverreportAfter_.reset();
                    const auto Reported = Buffer.size() + 1U;
                    Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                        Prism::IoResult{Reported, {}});
                    return;
                }
                const auto Count = (std::min)(*ReadOverreportAfter_ - ReadBytesConfirmed_, Buffer.size());
                ++ReadUnderlyingCalls_;
                Inner_->ReadSome(Buffer.first(Count),
                    [this, Handler = std::move(Handler)](Prism::IoResult Result) mutable
                    {
                        ReadBytesConfirmed_ += Result.Bytes;
                        Handler(std::move(Result));
                    });
                return;
            }
            if (ReadFailure_)
            {
                const auto Bytes = (std::min)(ReadFailureBytes_, Buffer.size());
                if (Bytes != 0)
                    Buffer.front() = std::byte{0x11};
                const auto Failure = *ReadFailure_;
                ReadFailure_.reset();
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{Bytes, Failure});
                return;
            }
            ++ReadUnderlyingCalls_;
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 按已设置的写入模式启动一次写入。
         * @param Buffer 要交给内层写入的只读缓冲。
         * @param Handler 接收写入字节数和故障的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (WriteOverreportAfter_)
            {
                if (WriteBytesConfirmed_ >= *WriteOverreportAfter_)
                {
                    WriteOverreportAfter_.reset();
                    const auto Reported = Buffer.size() + 1U;
                    Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                        Prism::IoResult{Reported, {}});
                    return;
                }
                const auto Count = (std::min)(*WriteOverreportAfter_ - WriteBytesConfirmed_, Buffer.size());
                Inner_->WriteSome(Buffer.first(Count),
                    [this, Handler = std::move(Handler)](Prism::IoResult Result) mutable
                    {
                        WriteBytesConfirmed_ += Result.Bytes;
                        Handler(std::move(Result));
                    });
                return;
            }
            if (WriteFailure_)
            {
                WriteFailureBytesReported_ = (std::min)(WriteFailureBytes_, Buffer.size());
                const auto Failure = Prism::Fault::FromNative(*WriteFailure_);
                WriteFailure_.reset();
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{WriteFailureBytesReported_, Failure});
                return;
            }
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写入关闭请求转交内层载体。
         * @param Handler 接收内层关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 将关闭请求转交内层载体。
         * @return 内层载体返回的控制结果。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 将取消请求转交内层载体。
         * @return 内层载体返回的控制结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

        /**
         * @brief 取得内层载体的可变指针。
         * @return 指向内层载体的非空可变指针。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 取得内层载体的只读指针。
         * @return 指向内层载体的非空只读指针。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 移出并返回夹具持有的内层载体。
         * @return 原夹具持有的共享内层载体。
         */
        [[nodiscard]] auto Release()
            -> Prism::SharedIoTransport override
        {
            return std::move(Inner_);
        }

    private:
        /** @brief 被包装并转交 I/O 的内层共享载体。 */
        Prism::SharedIoTransport Inner_;
        /** @brief 待注入的一次读取故障。 */
        std::optional<Prism::Fault::Failure> ReadFailure_;
        /** @brief 待注入的一次写入原生错误。 */
        std::optional<std::error_code> WriteFailure_;
        /** @brief 读取故障时报告的部分字节数。 */
        std::size_t ReadFailureBytes_{0};
        /** @brief 写入故障时报告的部分字节数。 */
        std::size_t WriteFailureBytes_{0};
        /** @brief 最近一次写入故障实际报告的字节数。 */
        std::size_t WriteFailureBytesReported_{0};
        /** @brief 读取超报触发前的确认字节阈值。 */
        std::optional<std::size_t> ReadOverreportAfter_;
        /** @brief 写入超报触发前的确认字节阈值。 */
        std::optional<std::size_t> WriteOverreportAfter_;
        /** @brief 超报模式下累计确认的读取字节数。 */
        std::size_t ReadBytesConfirmed_{0};
        /** @brief 超报模式下累计确认的写入字节数。 */
        std::size_t WriteBytesConfirmed_{0};
        /** @brief 实际启动内层读取的累计调用次数。 */
        std::size_t ReadUnderlyingCalls_{0};
    };
} // namespace
