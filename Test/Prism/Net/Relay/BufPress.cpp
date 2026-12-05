/** @file BufPress.cpp @brief 中继缓冲在内存压力变化时的收缩与恢复。 */
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 模拟读写并按读取次数调整字节池占用的测试承载。 */
    class PressureStream final : public Prism::IoCarrier
    {
    public:
        PressureStream(ExecutorType Executor, std::shared_ptr<Prism::Memory::BytePool> Bytes,
                       std::vector<std::byte> Input)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)), Bytes_(std::move(Bytes)),
              Input_(std::move(Input))
        {
        }

        /**
         * @brief 查看每次读取提供的缓冲容量。
         * @return 指向内部记录的引用，须在本对象存活期间使用。
         */
        [[nodiscard]] auto Capacities() const noexcept
            -> const std::vector<std::size_t>&
        {
            return Capacities_;
        }

        /**
         * @brief 查看累计写入的字节。
         * @return 指向内部记录的引用，须在本对象存活期间使用。
         */
        [[nodiscard]] auto Written() const noexcept
            -> const std::vector<std::byte>&
        {
            return Written_;
        }

        [[nodiscard]] auto PressureAllocated() const noexcept
            -> bool
        {
            return PressureAllocated_;
        }

        /** @brief 释放本替身持有的压力字节块。 */
        auto ReleasePressure()
            -> void
        {
            Reservations_.clear();
        }

    protected:
        /**
         * @brief 同步填充缓冲，再投递读取完成结果。
         * @param Buffer 本次读取的输出缓冲。
         * @param Handler 接收字节数和失败值的完成回调；最后一批字节可与 EOF 同时交付。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Capacities_.push_back(Buffer.size());
            AdjustPressure();
            const auto Count = (std::min)(Buffer.size(), Input_.size() - Offset_);
            std::copy_n(Input_.begin() + static_cast<std::ptrdiff_t>(Offset_), Count, Buffer.begin());
            Offset_ += Count;
            Prism::Fault::Failure Failure;
            if (Offset_ == Input_.size())
            {
                Failure.Code = Prism::Fault::Code::Eof;
            }
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {Count, Failure});
        }

        /**
         * @brief 同步复制写入字节，再投递完成结果。
         * @param Buffer 本次写入的输入缓冲。
         * @param Handler 接收已复制字节数和成功结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Written_.insert(Written_.end(), Buffer.begin(), Buffer.end());
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        auto AdjustPressure()
            -> void
        {
            if (Input_.empty())
                return;
            if (Capacities_.size() == 7U)
            {
                for (std::size_t Index = 0; Index < 320U; ++Index)
                {
                    auto Lease = Bytes_->TryAcquire(64U * 1024U);
                    if (!Lease)
                        return;
                    Reservations_.push_back(std::move(*Lease));
                }
                PressureAllocated_ = true;
            }
            else if (Capacities_.size() == 10U)
                Reservations_.resize(288U);
            else if (Capacities_.size() == 16U)
                Reservations_.resize(240U);
        }

        ExecutorType Executor_;
        std::shared_ptr<Prism::Memory::BytePool> Bytes_;
        std::vector<std::byte> Input_;
        std::vector<std::byte> Written_;
        std::vector<std::size_t> Capacities_;
        std::vector<Prism::Memory::OwnedBytes> Reservations_;
        std::size_t Offset_{0};
        bool PressureAllocated_{false};
    };

    TEST(StreamRelayBufferPressure, ShrinksAndRestoresAfterPressureWithHysteresis)
    {
        Net::io_context Io;
        auto Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 512U});
        const std::vector<std::byte> Payload(512U * 1024U, std::byte{0x5a});
        auto Source = std::make_shared<PressureStream>(Io.get_executor(), Bytes, Payload);
        auto Target = std::make_shared<PressureStream>(Io.get_executor(), Bytes, std::vector<std::byte>{});
        Prism::Network::Relay::Result Result;
        std::exception_ptr Error;
        bool Completed{false};
        Net::co_spawn(Io,
                      Prism::Network::Relay::Run(
                          {.Inbound = Source, .Outbound = Target, .BufferSize = 32U * 1024U, .Bytes = Bytes}),
                      [&](std::exception_ptr Failure, Prism::Network::Relay::Result Value)
                      {
                          Error = std::move(Failure);
                          Result = std::move(Value);
                          Completed = true;
                      });
        Io.run();
        ASSERT_TRUE(Completed);
        ASSERT_FALSE(Error);
        ASSERT_FALSE(Result.Failure.Failed());
        ASSERT_TRUE(Source->PressureAllocated());
        ASSERT_GE(Source->Capacities().size(), 18U);
        EXPECT_EQ(Source->Capacities()[6], 32U * 1024U);
        for (std::size_t Index = 7U; Index < 17U; ++Index)
            EXPECT_EQ(Source->Capacities()[Index], 16U * 1024U) << Index;
        EXPECT_EQ(Source->Capacities()[17], 32U * 1024U);
        EXPECT_EQ(Target->Written(), Payload);
        EXPECT_TRUE(Source->Activity()->IsRetired());
        EXPECT_TRUE(Target->Activity()->IsRetired());
        Source->ReleasePressure();
        EXPECT_EQ(Bytes->UsedBytes(), 0U);
    }
} // namespace
