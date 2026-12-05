/** @file CloseWire.hpp @brief gRPC 关闭测试的脚本载体和读取结果。 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/awaitable.hpp>

#include <boost/asio/co_spawn.hpp>

#include <boost/asio/detached.hpp>

#include <boost/asio/dispatch.hpp>

#include <boost/asio/experimental/channel.hpp>

#include <boost/asio/io_context.hpp>

#include <boost/asio/post.hpp>

#include <boost/asio/redirect_error.hpp>

#include <boost/asio/strand.hpp>

#include <boost/asio/use_awaitable.hpp>

#include <boost/system/error_code.hpp>

#include <Prism/Contract/Io/CarrAct.hpp>

#include <Prism/Contract/Io/IoResult.hpp>

#include <Prism/Foundation/Fault/Failure.hpp>

#include <Prism/Protocols/Gun/GrpcStream.hpp>

#include <Prism/Protocols/Http2/Session.hpp>

#include <Prism/Protocols/Http2/Detail/Frame.hpp>

#include <Prism/Protocols/Http2/Types.hpp>

#include <Prism/Transport/IoCarrier.hpp>

#include <algorithm>

#include <array>

#include <cstddef>

#include <cstdint>

#include <exception>

#include <memory>

#include <optional>

#include <span>

#include <string>

#include <string_view>

#include <system_error>

#include <utility>

#include <vector>


namespace
{
    /** @brief Gun 关闭测试使用的 HTTP/2 命名别名。 */
    namespace H2 = Prism::Http2;
    /** @brief Gun 关闭测试使用的 gRPC 命名别名。 */
    namespace Grpc = Prism::Gun::Grpc;
    /** @brief Gun 关闭测试使用的 Boost.Asio 命名别名。 */
    namespace Net = boost::asio;

    /** @brief 唤醒读取观察者的一次性通知通道。 */
    using ReadNotifyChannel = Net::experimental::channel<void(boost::system::error_code)>;
    /** @brief 保存异步读取的结果、字节和通知通道。 */
    struct ReadCompletion final
    {
        /** @brief 接收异步读取结果。 */
        std::shared_ptr<Prism::IoResult> Result;
        /** @brief 接收测试载体交付的字节。 */
        std::shared_ptr<std::vector<std::byte>> Bytes;
        /** @brief 读取完成后通知测试的通道。 */
        std::shared_ptr<ReadNotifyChannel> Notify;
    };
    /** @brief 配置测试载体的输入及读写门控。 */
    struct ScriptedInput final
    {
        /** @brief 首次读取向流交付的完整 wire。 */
        std::vector<std::byte> Wire;
        /** @brief 为 true 时首次输入后保持读取挂起。 */
        bool HoldOpenAfterInput{false};
        /** @brief 为 true 时挂起包含 DATA frame 的写入。 */
        bool HoldDataWrites{false};
    };

    /** @brief 按预设输入和门控运行的测试载体。 */
    class CloseWire final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 使用脚本输入和读写门控创建测试载体。
         * @param Executor 所有异步回执、channel 与 strand 使用的执行器。
         * @param Input 首次输入和读写挂起配置，wire 会被移入本对象。
         */
        CloseWire(ExecutorType Executor, ScriptedInput Input)
            : IoCarrier(std::move(Executor)), Input_(std::move(Input.Wire)),
              HoldOpenAfterInput_(Input.HoldOpenAfterInput),
              HoldDataWrites_(Input.HoldDataWrites), PendingReadNotify_(this->Executor(), 1),
              PendingWriteNotify_(this->Executor(), 1)
        {
        }

        /**
         * @brief 返回已发起的读取次数。
         * @return StartRead 被调用的累计次数。
         */
        [[nodiscard]] auto ReadCount() const noexcept
            -> std::size_t
        {
            return ReadCount_;
        }

        /**
         * @brief 返回关闭次数。
         * @return OnClose 被调用的累计次数。
         */
        [[nodiscard]] auto CloseCount() const noexcept
            -> std::size_t
        {
            return CloseCount_;
        }

        /**
         * @brief 借用已写入并完成交付的字节。
         * @return 对 Written_ 的 const 引用；后续写入或对象销毁后失效。
         */
        [[nodiscard]] auto Written() const noexcept
            -> const std::vector<std::byte> &
        {
            return Written_;
        }

        /**
         * @brief 等待读取操作进入挂起状态。
         * @return 观察到挂起读取时返回 true，通知等待失败时返回 false。
         */
        [[nodiscard]] auto WaitForPendingRead()
            -> Net::awaitable<bool>
        {
            co_await Net::dispatch(Executor(), Net::use_awaitable);
            while (!PendingRead_)
            {
                boost::system::error_code Error;
                co_await PendingReadNotify_.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    co_return false;
                }
            }
            co_return true;
        }

        /**
         * @brief 完成当前挂起读取并把输入复制到其借用缓冲。
         * @param Input 本次读取应交付的字节。
         * @return 存在挂起读取且 Input 能放入其缓冲时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CompletePendingInput(std::vector<std::byte> Input)
            -> Net::awaitable<bool>
        {
            co_await Net::dispatch(Executor(), Net::use_awaitable);
            if (!PendingRead_ || Input.size() > PendingReadBuffer_.size())
            {
                co_return false;
            }
            std::copy(Input.begin(), Input.end(), PendingReadBuffer_.begin());
            auto Handler = std::move(*PendingRead_);
            PendingRead_.reset();
            PendingReadBuffer_ = {};
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Input.size(), {}});
            co_return true;
        }

        /**
         * @brief 等待 DATA 写入进入挂起状态。
         * @return 观察到挂起写入时返回 true，通知等待失败时返回 false。
         */
        [[nodiscard]] auto WaitForPendingDataWrite()
            -> Net::awaitable<bool>
        {
            co_await Net::dispatch(Executor(), Net::use_awaitable);
            while (!PendingWriteHandler_)
            {
                boost::system::error_code Error;
                co_await PendingWriteNotify_.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    co_return false;
                }
            }
            co_return true;
        }

        /**
         * @brief 释放挂起 DATA 写入并记录其拥有型字节。
         * @return 存在挂起写入并已提交完成回执时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReleasePendingDataWrite()
            -> Net::awaitable<bool>
        {
            co_await Net::dispatch(Executor(), Net::use_awaitable);
            if (!PendingWriteHandler_)
            {
                co_return false;
            }
            HoldDataWrites_ = false;
            Written_.insert(
                Written_.end(), PendingWriteBytes_.begin(), PendingWriteBytes_.end());
            auto Handler = std::move(*PendingWriteHandler_);
            PendingWriteHandler_.reset();
            const auto Count = PendingWriteBytes_.size();
            PendingWriteBytes_.clear();
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Count, {}});
            co_return true;
        }

        /**
         * @brief 查询脚本载体是否仍未关闭。
         * @return OnClose 尚未执行时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

    protected:
        /**
         * @brief 交付首次脚本输入或建立可显式完成的挂起读取。
         * @param Buffer 借用读取缓冲；挂起读取时保持到完成或 OnClose。
         * @param Handler 接收读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCount_;
            if (ReadDelivered_ && HoldOpenAfterInput_)
            {
                PendingReadBuffer_ = Buffer;
                PendingRead_.emplace(std::move(Handler));
                (void)PendingReadNotify_.try_send(boost::system::error_code{});
                return;
            }
            std::size_t Count{0U};
            if (!ReadDelivered_)
            {
                Count = (std::min)(Buffer.size(), Input_.size());
            }
            if (!ReadDelivered_)
            {
                std::copy_n(Input_.begin(), Count, Buffer.begin());
                ReadDelivered_ = true;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Count, {}});
        }

        /**
         * @brief 立即记录普通写入或复制并挂起 DATA 写入。
         * @param Buffer 本次借用写入字节；挂起路径会在返回前复制。
         * @param Handler 接收写入结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (HoldDataWrites_ && ContainsFrameType(Buffer, 0U))
            {
                PendingWriteBytes_.assign(Buffer.begin(), Buffer.end());
                PendingWriteHandler_.emplace(std::move(Handler));
                (void)PendingWriteNotify_.try_send(boost::system::error_code{});
                return;
            }
            Written_.insert(Written_.end(), Buffer.begin(), Buffer.end());
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 立即异步完成测试写半关闭。
         * @param Handler 接收半关闭完成结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 标记关闭、记录次数并取消所有挂起读写。
         * @return 默认成功；脚本载体不会产生额外关闭错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            ++CloseCount_;
            CompletePendingRead({Prism::Fault::Code::Canceled});
            CompletePendingWrite({Prism::Fault::Code::Canceled});
            PendingReadNotify_.close();
            PendingWriteNotify_.close();
            return {};
        }

        /**
         * @brief 接受取消请求但不改变关闭状态或挂起操作。
         * @return 默认成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /**
         * @brief 检查完整 HTTP/2 frame 中是否存在指定类型。
         * @param Wire 借用待扫描 wire，调用期间有效。
         * @param Type 要查找的 frame type。
         * @return 在第一个截断 frame 前找到 Type 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto ContainsFrameType(
            std::span<const std::byte> Wire,
            const std::uint8_t Type) noexcept
            -> bool
        {
            std::size_t Offset = 0;
            while (Wire.size() - Offset >= 9U)
            {
                const auto Length =
                    (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset])) << 16U) |
                    (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 1U])) << 8U) |
                    static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 2U]));
                if (Length > Wire.size() - Offset - 9U)
                {
                    return false;
                }
                if (std::to_integer<std::uint8_t>(Wire[Offset + 3U]) == Type)
                {
                    return true;
                }
                Offset += 9U + Length;
            }
            return false;
        }

        /**
         * @brief 以指定失败完成当前挂起读取。
         * @param Failure 交付给读取 handler 的失败。
         */
        auto CompletePendingRead(const Prism::Fault::Failure Failure)
            -> void
        {
            if (!PendingRead_)
            {
                return;
            }
            auto Handler = std::move(*PendingRead_);
            PendingRead_.reset();
            PendingReadBuffer_ = {};
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {0, Failure});
        }

        /**
         * @brief 以指定失败完成当前挂起写入。
         * @param Failure 交付给写入 handler 的失败。
         */
        auto CompletePendingWrite(const Prism::Fault::Failure Failure)
            -> void
        {
            if (!PendingWriteHandler_)
            {
                return;
            }
            auto Handler = std::move(*PendingWriteHandler_);
            PendingWriteHandler_.reset();
            PendingWriteBytes_.clear();
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {0, Failure});
        }

        /** @brief 首次读取要交付的脚本 wire。 */
        std::vector<std::byte> Input_;
        /** @brief 已向流交付并记录的所有写入字节。 */
        std::vector<std::byte> Written_;
        /** @brief 首次输入交付后是否保持空读取挂起。 */
        bool HoldOpenAfterInput_{false};
        /** @brief 是否复制并挂起包含 DATA frame 的写入。 */
        bool HoldDataWrites_{false};
        /** @brief 唤醒挂起读取观察者的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> PendingReadNotify_;
        /** @brief 唤醒挂起写入观察者的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> PendingWriteNotify_;
        /** @brief 当前挂起读取的完成 handler。 */
        std::optional<Completion> PendingRead_;
        /** @brief 当前挂起读取的借用缓冲，须保持到完成或关闭。 */
        std::span<std::byte> PendingReadBuffer_;
        /** @brief 当前挂起 DATA 写入的完成 handler。 */
        std::optional<Completion> PendingWriteHandler_;
        /** @brief 挂起 DATA 写入在内部持有的字节副本。 */
        std::vector<std::byte> PendingWriteBytes_;
        /** @brief 首次脚本输入是否已经交付。 */
        bool ReadDelivered_{false};
        /** @brief OnClose 是否已经执行。 */
        bool Closed_{false};
        /** @brief StartRead 被调用的累计次数。 */
        std::size_t ReadCount_{0};
        /** @brief OnClose 被调用的累计次数。 */
        std::size_t CloseCount_{0};
    };
} // namespace
