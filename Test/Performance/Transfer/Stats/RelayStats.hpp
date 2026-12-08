/**
 * @file RelayStats.hpp
 * @brief 观察中继的读写量并通知测量阶段完成。
 */

#pragma once

#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <future>
#include <memory>
#include <span>
#include <string>
#include <utility>

#include <windows.h>

namespace Prism::Testing::TlsRelay
{
    namespace Net = boost::asio;

    /** @brief 汇总一个方向上每次非空读写的大小。 */
    struct Sizes final
    {
        /** @brief 非空读写的次数。 */
        std::uint64_t Calls_{0};

        /** @brief 已传输的总字节数。 */
        std::uint64_t Bytes_{0};

        /** @brief 单次读写的最少字节数，尚无数据时为零。 */
        std::uint64_t Minimum_{0};

        /** @brief 单次读写的最多字节数。 */
        std::uint64_t Maximum_{0};

        /** @brief 按 4、16、32、64 KiB 和更大的完成量分组计数。 */
        std::array<std::uint64_t, 5> Buckets_{};

        /**
         * @brief 记录一次实际完成的读写。
         * @param Value 本次读写的字节数，为零时跳过。
         */
        auto Record(const std::size_t Value) noexcept
            -> void
        {
            if (Value == 0)
            {
                return;
            }
            ++Calls_;
            Bytes_ += Value;
            const auto Count = static_cast<std::uint64_t>(Value);
            if (Minimum_ == 0)
            {
                Minimum_ = Count;
            }
            else
            {
                Minimum_ = (std::min)(Minimum_, Count);
            }
            Maximum_ = (std::max)(Maximum_, Count);

            std::size_t Bucket = 4U;
            if (Value <= 4096U)
            {
                Bucket = 0U;
            }
            else if (Value <= 16384U)
            {
                Bucket = 1U;
            }
            else if (Value <= 32768U)
            {
                Bucket = 2U;
            }
            else if (Value <= 65536U)
            {
                Bucket = 3U;
            }
            ++Buckets_[Bucket];
        }
    };

    /** @brief 分别记录中继流的读取和写入大小。 */
    struct Statistics final
    {
        /** @brief 中继从本端读取的统计。 */
        Sizes Read_;

        /** @brief 中继向本端写入的统计。 */
        Sizes Write_;
    };

    /** @brief 保存正式传输窗口中的测量结果。 */
    struct TransferReport final
    {
        /** @brief 服务端占用的 CPU 时间，单位为秒。 */
        double ServerCpuSeconds_;

        /** @brief 客户端占用的 CPU 时间，单位为秒。 */
        double ClientCpuSeconds_;

        /** @brief 目标端占用的 CPU 时间，单位为秒。 */
        double TargetCpuSeconds_;

        /** @brief 进程占用的 CPU 时间，单位为秒。 */
        double ProcessCpuSeconds_;

        /** @brief 正式传输经过的单调时钟时间，单位为秒。 */
        double WallSeconds_;

        /** @brief 服务端系统线程 ID。 */
        std::uint32_t ServerThreadId_;

        /** @brief 客户端系统线程 ID。 */
        std::uint32_t ClientThreadId_;

        /** @brief 目标端系统线程 ID。 */
        std::uint32_t TargetThreadId_;

        /** @brief 正式传输结束时的读写统计。 */
        Statistics Io_;
    };

    /** @brief 设置通知测量进度的方向和门槛。 */
    struct Observation final
    {
        /** @brief 达到预热字节数时通知主线程。 */
        std::promise<void>& Warm_;

        /** @brief 达到正式测量字节数时通知主线程。 */
        std::promise<void>& Measured_;

        /** @brief 为真时以写入计数判断阶段，否则以读取计数判断。 */
        bool TrackWrite_;

        /** @brief 通知预热完成的字节数。 */
        std::size_t WarmBytes_;

        /** @brief 清空预热统计后需传输的字节数。 */
        std::size_t MeasuredBytes_;
    };

    /** @brief 在转发读写的同时记录实际传输的字节。 */
    class ObservedStream final : public Transport::ByteStream
    {
    public:
        /**
         * @brief 接管待观察的流。
         * @param Inner 按值接管的非空底层流。
         * @param Stats 非空共享统计，由流的执行器更新。
         * @param Observe 借用的通知和阈值，通知须活到读写任务退出。
         */
        ObservedStream(std::unique_ptr<Transport::ByteStream> Inner, std::shared_ptr<Statistics> Stats,
            Observation Observe)
            : Inner_(std::move(Inner)), Stats_(std::move(Stats)), Observe_(Observe)
        {
        }

        /**
         * @brief 从底层读取并记录读取大小。
         * @param[out] Buffer 底层写入结果的缓冲，保持有效直至读取结束。
         * @return 等待底层读取并记录后，返回底层字节数和错误。
         * @note 须保活本对象及通知至等待结束；阶段通知异常会在字节计数后传播。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            const auto Result = co_await Inner_->ReadSome(Buffer);
            Stats_->Read_.Record(Result.Bytes);
            CheckBoundary(false);
            co_return Result;
        }

        /**
         * @brief 向底层写入并记录写入大小。
         * @param Buffer 要发送的数据，保持有效且不变，直到写入结束。
         * @return 等待底层写入并记录后，返回底层字节数和错误。
         * @note 须保活本对象及通知至等待结束；阶段通知异常会在字节计数后传播。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            const auto Result = co_await Inner_->WriteSome(Buffer);
            Stats_->Write_.Record(Result.Bytes);
            CheckBoundary(true);
            co_return Result;
        }

        /**
         * @brief 关闭底层流的写入端。
         * @return 等待底层写入端关闭，失败时返回底层错误。
         * @note 调用方须保活本对象至等待结束；此操作不执行最终关闭。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_return co_await Inner_->ShutdownWrite();
        }

        /**
         * @brief 查询底层流使用的执行器。
         * @return 底层流的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

    private:
        /**
         * @brief 达到目标时通知主线程进入下一阶段。
         * @param Write 本次统计来自写入时为真，来自读取时为假。
         * @note 本次首次达到预热门槛时只通知预热；正式测量在后续匹配操作中检查。
         *       promise 已满足等情况的通知异常向调用方传播，阶段标记在通知前设置。
         */
        auto CheckBoundary(const bool Write)
            -> void
        {
            if (Write != Observe_.TrackWrite_)
            {
                return;
            }
            std::uint64_t Bytes = 0;
            if (Write)
            {
                Bytes = Stats_->Write_.Bytes_;
            }
            else
            {
                Bytes = Stats_->Read_.Bytes_;
            }
            const bool HasWarmBytes = !WarmReported_ && Bytes >= Observe_.WarmBytes_;
            if (HasWarmBytes)
            {
                WarmReported_ = true;
                Observe_.Warm_.set_value();
                return;
            }
            const bool HasMeasuredBytes =
                WarmReported_ && !MeasuredReported_ && Bytes >= Observe_.MeasuredBytes_;
            if (HasMeasuredBytes)
            {
                MeasuredReported_ = true;
                Observe_.Measured_.set_value();
            }
        }

        /** @brief 本对象拥有并转发读写的底层流。 */
        std::unique_ptr<Transport::ByteStream> Inner_;

        /** @brief 与测量流程共用的读写计数。 */
        std::shared_ptr<Statistics> Stats_;

        /** @brief 测量门槛与借用的完成通知。 */
        Observation Observe_;

        /** @brief 已报告预热完成时为真。 */
        bool WarmReported_{false};

        /** @brief 已报告正式传输完成时为真。 */
        bool MeasuredReported_{false};
    };

    /** @brief 配置中继基准的传输方向、载荷规模和观察选项。 */
    struct RelayOptions final
    {
        bool Tls{false};
        bool Download{false};
        std::size_t Bytes{0};
        bool Observe{true};
    };

    /** @brief 同步基准双端的就绪、预热和测量阶段。 */
    struct RelaySignals final
    {
        std::promise<void> Ready;
        std::promise<void> ClientReady;
        std::promise<void> WarmSent;
        std::promise<void> WarmReceived;
        std::promise<void> WarmObserved;
        std::promise<void> Sent;
        std::promise<void> Received;
        std::promise<void> MeasuredObserved;
        std::promise<HANDLE> ServerHandle_;
        std::promise<HANDLE> ClientHandle;
        std::promise<HANDLE> TargetHandle;
        std::promise<std::exception_ptr> ServerDone_;
        std::promise<void> WarmGate;
        std::promise<void> MeasureGate;
        std::promise<void> FinishGate;
        std::shared_future<void> Warm{WarmGate.get_future().share()};
        std::shared_future<void> Measure{MeasureGate.get_future().share()};
        std::shared_future<void> Finish{FinishGate.get_future().share()};
        std::atomic_bool ServerReady{false};
        std::exception_ptr ClientFailure;
        std::exception_ptr TargetFailure;
        std::string Cipher;
    };

    template <typename Value>
    inline auto SetFailure(std::promise<Value>& Signal, std::exception_ptr Error) noexcept
        -> void
    {
        try
        {
            Signal.set_exception(Error);
        }
        catch (...)
        {
        }
    }

    inline auto Send(std::promise<void>& Signal)
        -> void
    {
        Signal.set_value();
    }
} // namespace Prism::Testing::TlsRelay
