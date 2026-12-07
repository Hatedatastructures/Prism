/** @file TlsAccess.hpp @brief TLS 数据面测试使用的私有状态入口。 */
#pragma once

#include <Prism/Network/Transport/Detail/TlsPlane.hpp>

#include <boost/asio.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>
#include <new>
#include <span>
#include <stdexcept>
#include <vector>

namespace Prism::Transport::Detail
{
    /** @brief 提供 TLS 数据面内部状态及操作的测试入口。 */
    struct TlsAccess final
    {
        /**
         * @brief 检查输入暂存和聚合缓冲是否均已释放。
         * @param Plane 借用的 TLS 数据面。
         * @return 两类保留容量均为零时为 true，否则为 false。
         */
        static auto IdleBuffersReleased(const TlsPlane& Plane)
            -> bool
        {
            return Plane.InputStage_.capacity() == 0 && Plane.RetainedAggregateCapacity() == 0;
        }

        /**
         * @brief 查询保留的聚合缓冲容量。
         * @param Plane 借用的 TLS 数据面。
         * @return 保留容量，单位为字节。
         */
        static auto AggregateCapacity(const TlsPlane& Plane)
            -> std::size_t
        {
            return Plane.RetainedAggregateCapacity();
        }

        /**
         * @brief 查询输入暂存缓冲的已分配容量。
         * @param Plane 借用的 TLS 数据面。
         * @return 输入暂存容量，单位为字节。
         */
        static auto InputTailCapacity(const TlsPlane& Plane)
            -> std::size_t
        {
            return Plane.InputStage_.capacity();
        }

        /**
         * @brief 取得空闲聚合状态的共享所有权。
         * @param Plane 借用的 TLS 数据面。
         * @return 已创建的状态；尚未创建时为空。
         */
        static auto HoldIdleState(const TlsPlane& Plane)
            -> std::shared_ptr<void>
        {
            return Plane.IdleAggregate_;
        }

        /**
         * @brief 等待数据面活动的完成回调返回。
         * @param Plane 借用的数据面，须保持有效直至任务完成。
         * @return 等待结束后交付活动对象报告的回调返回状态。
         */
        static auto WaitReturned(TlsPlane& Plane)
            -> boost::asio::awaitable<bool>
        {
            return Plane.Activity_->WaitReturned();
        }

        /**
         * @brief 模拟无法创建空闲聚合状态。
         * @param 1 预期用于状态计时器的执行器，本替身不使用。
         * @return 不返回；始终抛出 std::bad_alloc。
         */
        static auto RejectIdleAggregate(boost::asio::any_io_executor)
            -> std::shared_ptr<TlsPlane::IdleAggregateState>
        {
            throw std::bad_alloc();
        }

        /**
         * @brief 在读取等待期间安排空闲聚合状态分配失败。
         * @param Plane 要注入失败的数据面。
         * @return 满足等待条件并执行安排时为 true，否则为 false。
         */
        static auto InjectIdleAllocationFailure(TlsPlane& Plane)
            -> bool
        {
            if (Plane.IdleAggregate_ || !Plane.InputWaiting_ || !Plane.EnsureAggregate(68U * 1024U))
                return false;
            Plane.ScheduleIdleAggregate(&RejectIdleAggregate);
            return true;
        }

        /**
         * @brief 检查是否仍有待消费的暂存密文。
         * @param Plane 借用的 TLS 数据面。
         * @return 暂存输入未消费完时为 true，否则为 false。
         */
        static auto HasStagedInput(const TlsPlane& Plane)
            -> bool
        {
            return Plane.InputOffset_ < Plane.InputEnd_;
        }

        /**
         * @brief 请求释放数据面的空闲缓冲。
         * @param Plane 要释放空闲缓冲的数据面。
         */
        static auto ReleaseIdle(TlsPlane& Plane)
            -> void
        {
            Plane.ReleaseIdleBuffers();
        }

        /**
         * @brief 检查聚合缓冲是否仍有未发送密文。
         * @param Plane 借用的 TLS 数据面。
         * @return 存在未发送密文时为 true，否则为 false。
         */
        static auto HasPendingOutput(const TlsPlane& Plane)
            -> bool
        {
            return Plane.Aggregate_ && Plane.AggregateSent_ < Plane.AggregateUsed_;
        }

        /**
         * @brief 生成 TLS 关闭记录并检查写半关闭状态。
         * @param Plane 要生成关闭记录的数据面。
         * @return 生成成功且尚未标记写半关闭时为 true，否则为 false。
         */
        static auto GenerateShutdown(TlsPlane& Plane)
            -> bool
        {
            const auto Result = Plane.GenerateShutdown();
            return Result.has_value() && Plane.ShutdownGenerated_ && !Plane.WriteShutdown_;
        }

        /**
         * @brief 将密文输入测试数据面的 TLS 引擎。
         * @param Plane 接收输入的数据面。
         * @param Bytes 调用期间借用的密文字节。
         * @return 输入全部被引擎接收时为 true，否则为 false。
         */
        static auto FeedInput(TlsPlane& Plane, std::span<const std::byte> Bytes)
            -> bool
        {
            return Plane.Engine_.put_input(boost::asio::buffer(Bytes.data(), Bytes.size())).size() == 0;
        }

        /**
         * @brief 为聚合缓冲设置测试数据和已发送前缀。
         * @param Plane 要设置聚合缓冲的数据面。
         * @param Bytes 调用期间复制的测试字节。
         * @param Sent 已发送的前缀字节数，不能超过 Bytes 长度。
         */
        static auto SeedAggregate(TlsPlane& Plane, std::span<const std::byte> Bytes, std::size_t Sent)
            -> void
        {
            Plane.Aggregate_ = std::make_unique<std::byte[]>(Bytes.size());
            std::memcpy(Plane.Aggregate_.get(), Bytes.data(), Bytes.size());
            Plane.AggregateCapacity_ = Bytes.size();
            Plane.AggregateUsed_ = Bytes.size();
            Plane.AggregateSent_ = Sent;
        }

        /**
         * @brief 使用数据面的底层套接字冲刷聚合密文。
         * @param Plane 借用的数据面，须保持有效直至任务完成。
         * @return 等待结束后交付本次发送字节数及错误。
         */
        static auto Flush(TlsPlane& Plane)
            -> boost::asio::awaitable<Prism::IoResult>
        {
            co_return co_await Plane.FlushAggregateWith(Plane.Leaf_->NativeSocket());
        }

        /**
         * @brief 使用指定套接字替身冲刷聚合密文。
         * @tparam Socket 支持写入和异步等待的套接字类型。
         * @param Plane 借用的数据面，须保持有效直至任务完成。
         * @param SocketValue 借用的套接字，须保持有效直至任务完成。
         * @return 等待结束后交付本次发送字节数及错误。
         */
        template <typename Socket>
        static auto FlushWith(TlsPlane& Plane, Socket& SocketValue)
            -> boost::asio::awaitable<Prism::IoResult>
        {
            co_await boost::asio::this_coro::throw_if_cancelled(false);
            co_return co_await Plane.FlushAggregateWith(SocketValue);
        }

        /**
         * @brief 将明文编码为测试用聚合密文。
         * @param Plane 提供 TLS 引擎和聚合缓冲的数据面。
         * @param Bytes 调用期间借用的明文字节。
         * @return 产生的密文字节数；分配或编码失败时抛出异常。
         */
        static auto Encode(TlsPlane& Plane, std::span<const std::byte> Bytes)
            -> std::size_t
        {
            if (!Plane.EnsureAggregate(68U * 1024U))
            {
                throw std::bad_alloc();
            }
            boost::system::error_code Error;
            std::size_t Encrypted = 0;
            Plane.Engine_.write(boost::asio::buffer(Bytes.data(), Bytes.size()), Error, Encrypted);
            if (Error || Encrypted != Bytes.size())
            {
                throw std::runtime_error("TLS fixture encoding failed");
            }
            const auto Output = Plane.Engine_.get_output(
                boost::asio::buffer(Plane.Aggregate_.get(), Plane.AggregateCapacity_));
            Plane.AggregateUsed_ = Output.size();
            return Output.size();
        }

        /**
         * @brief 将密文分段写入测试暂存缓冲。
         * @param Plane 接收暂存密文的数据面。
         * @param Ciphertext 调用期间复制的密文。
         * @note 尚有未消费输入或容量不足时抛出异常。
         */
        static auto Stage(TlsPlane& Plane, const std::vector<std::byte>& Ciphertext)
            -> void
        {
            std::size_t Offset = 0;
            for (const auto Buffer : Plane.Scratch_)
            {
                const auto Count = (std::min)(Buffer.size(), Ciphertext.size() - Offset);
                std::memcpy(Buffer.data(), Ciphertext.data() + Offset, Count);
                Offset += Count;
                if (Offset == Ciphertext.size())
                    break;
            }
            if (Plane.InputOffset_ != Plane.InputEnd_ ||
                Ciphertext.size() - Offset > Plane.InputTailCapacity_)
                throw std::runtime_error("TLS staging fixture cannot hold ciphertext");
            Plane.InputStage_.assign(Ciphertext.begin() + static_cast<std::ptrdiff_t>(Offset),
                Ciphertext.end());
            Plane.InputOffset_ = 0;
            Plane.InputEnd_ = Ciphertext.size();
            Plane.PendingInput_ = false;
        }
    };
} // namespace Prism::Transport::Detail
