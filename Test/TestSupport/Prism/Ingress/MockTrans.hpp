/**
 * @file MockTrans.hpp
 * @brief 保留原注入行为、真实值 I/O 与 peer EOF 的传输 fixture。
 */
#pragma once
#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/experimental/channel.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism
{
    /** @brief 简化测试 fixture 对 Boost.Asio 类型的引用。 */
    namespace net = boost::asio;

    /** @brief 仅测试编排使用；状态在原 executor，正式基类预约保活到 completion 返回。 */
    class MockTrans final : public IoTransport
    {
    public:
        /**
         * @brief 创建运行在指定执行器上的可注入传输替身。
         * @param Executor 驱动读取等待和完成交付的执行器。
         */
        explicit MockTrans(net::any_io_executor Executor)
            : IoTransport(Executor), Ex_(std::move(Executor)), Events_(Ex_, 1)
        {
        }

        /**
         * @brief 返回该替身使用的执行器。
         * @return 读取操作和完成通知所用的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> net::any_io_executor override
        {
            return Ex_;
        }

        /**
         * @brief 查询替身是否尚未关闭。
         * @return 尚未调用关闭时为 true。
         */
        [[nodiscard]] auto IsOpen() const noexcept
            -> bool override
        {
            return !Closed_;
        }

        /**
         * @brief 返回测试配置的传输类型。
         * @return 当前 TransportKind 的值。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return TransportKind;
        }

        /**
         * @brief 注入 peer 写半关闭，保留本端发送。
         * @details 普通读取可能先报 EOF，跳过注入字节。
         */
        auto InjectPeerEof()
            -> void
        {
            PeerEof_ = true;
            Notify();
        }

        /**
         * @brief 查询是否已注入 peer 写半关闭。
         * @return 已注入且尚未重置时为 true。
         */
        [[nodiscard]] auto PeerEof() const noexcept
            -> bool
        {
            return PeerEof_;
        }

        /**
         * @brief 将输入字节追加到待读流并唤醒读取。
         * @param Data 按值提供并在本次调用中复制的字节。
         */
        auto InjectRead(std::vector<std::uint8_t> Data)
            -> void
        {
            ToRead.insert(ToRead.end(), Data.begin(), Data.end());
            Notify();
        }

        /**
         * @brief 令前缀排空后的下一次读取交付终态，并在其后保持粘滞。
         * @param Error 前缀读尽后转换并持续交付的原生错误。
         */
        auto DeliverReadTerminal(std::error_code Error)
            -> void
        {
            DeliverError_ = Error;
            Notify();
        }

        /**
         * @brief 精确保存外部注入的 category/value，包括同次 partial 字节。
         * @param Error 下次读取交付并保留类别和值的原生错误。
         */
        auto SetReadError(std::error_code Error)
            -> void
        {
            ReadError_ = Error;
            Notify();
        }

        /**
         * @brief 设置下一次写入要交付的原生错误。
         * @param Error 下一次写入转换并交付的错误码。
         */
        auto SetWriteError(std::error_code Error)
            -> void
        {
            WriteError_ = Error;
        }

        /**
         * @brief 查询是否已执行关闭。
         * @return 已调用关闭处理时为 true。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool
        {
            return Closed_;
        }

        /**
         * @brief 查询取消标志是否仍置位。
         * @return OnCancel 已置位且尚未由读取消费时为 true。
         */
        [[nodiscard]] auto IsCancelled() const noexcept
            -> bool
        {
            return Cancelled_;
        }

        /** @brief 按顺序供读取交付的注入字节。 */
        std::vector<std::uint8_t> ToRead;

        /** @brief 已由模拟写入接受的累计字节。 */
        std::vector<std::uint8_t> Written;

        /** @brief 下一次读取返回 IoError 并自动复位。 */
        bool FailNextRead{false};

        /** @brief 下一次写入返回 IoError 并自动复位。 */
        bool FailNextWrite{false};

        /** @brief 指定从 1 起算的读取次数返回 IoError；SIZE_MAX 禁用。 */
        std::size_t ReadFailAt{std::numeric_limits<std::size_t>::max()};

        /** @brief 指定从 1 起算的写入次数返回 IoError；SIZE_MAX 禁用。 */
        std::size_t WriteFailAt{std::numeric_limits<std::size_t>::max()};

        /** @brief 单次写入的字节上限；零表示不限制。 */
        std::size_t MaxWrite{0};

        /** @brief 单次读取的字节上限；零表示不限制。 */
        std::size_t MaxRead{0};

        /** @brief 按调用次序循环使用的写入上限；非空时覆盖 MaxWrite。 */
        std::vector<std::size_t> WriteLimitSequence;

        /** @brief 写入成功返回零字节以模拟无进展。 */
        bool ZeroWrite{false};

        /** @brief 写入返回超过输入长度以触发防御检查。 */
        bool OverreportWrite{false};

        /** @brief 读取返回超过缓冲长度以触发防御检查。 */
        bool OverreportRead{false};

        /** @brief 下一次读取故障同时报告的有效前缀字节数。 */
        std::size_t ReadErrorBytes{0};

        /** @brief 下一次写入故障同时报告的有效前缀字节数。 */
        std::size_t WriteErrorBytes{0};

        /** @brief TransportType 返回的测试传输类别。 */
        Type TransportKind{Type::Tcp};

        /** @brief 注入流耗尽后是否立即返回 EOF。 */
        bool EofOnDrain{false};

        /** @brief 已执行的读取操作次数。 */
        std::size_t ReadsDone{0};

        /**
         * @brief 已从注入流实际交付给上层的字节数。
         * @return 已复制到读取缓冲的累计字节数。
         */
        [[nodiscard]] auto BytesRead() const noexcept
            -> std::size_t
        {
            return ReadPos_;
        }

        /** @brief 读取操作开始后用于注入取消或输入的回调。 */
        std::function<void()> OnReadStarted;

        /** @brief 已执行的写入操作次数。 */
        std::size_t WritesDone{0};

    protected:
        /**
         * @brief 提交注入字节流的异步读取。
         * @param Buffer 借用的输出缓冲；等待期间保持有效至 Handler 返回。
         * @param Handler 在原执行器接收一次字节数和结果。
         * @details 取消、EOF 和注入故障均通过结果交付。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            net::async_initiate<Completion, void(IoResult)>(
                net::co_composed<void(IoResult)>(ReadOperation{}, Ex_), Handler,
                ReadInput{std::static_pointer_cast<MockTrans>(weak_from_this().lock()), Buffer});
        }

        /**
         * @brief 同步模拟一次写入并异步交付结果。
         * @param Buffer 在本函数返回前读取的输入视图；写入数据会复制到 Written。
         * @param Handler 在原执行器接收一次模拟写入的字节数和结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            IoTransport::PostResult(Ex_, std::move(Handler), Write(Buffer));
        }

        /**
         * @brief 关闭本端写方向并异步交付成功结果。
         * @param Handler 在原执行器接收半关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            WriteClosed_ = true;
            IoTransport::PostResult(Ex_, std::move(Handler), {});
        }

        /**
         * @brief 标记本端关闭并唤醒等待读取。
         * @return 成功表示关闭标志已置位且等待者已收到通知。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            Notify();
            return {};
        }

        /**
         * @brief 标记取消并唤醒等待读取。
         * @return 成功表示取消标志已置位且等待者已收到通知。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            Cancelled_ = true;
            Notify();
            return {};
        }

    private:
        /** @brief 持有模拟读取的传输 owner 和借用缓冲。 */
        struct ReadInput final
        {
            /** @brief 使传输对象存活到异步读取完成。 */
            std::shared_ptr<MockTrans> Owner;
            /** @brief 读取数据写入的位置，等待期间保持借用。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 驱动模拟传输的异步读取完成。 */
        struct ReadOperation final
        {
            /**
             * @brief 执行组合读取并通过 Asio 完成通道交付结果。
             * @tparam State Asio 组合操作的内部状态类型。
             * @param Operation 提供 executor 和取消状态的组合操作。
             * @param Input 保活传输并提供借用读取缓冲的输入。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                IoTransport::ConfigureIo(Operation);
                ++Input.Owner->ReadsDone;
                if (Input.Owner->OnReadStarted)
                    Input.Owner->OnReadStarted();
                for (;;)
                {
                    if (!!Operation.cancelled())
                        co_return std::tuple{IoResult{0, {Fault::Code::Canceled}}};
                    if (auto Result = Input.Owner->TryRead(Input.Buffer))
                        co_return std::tuple{*Result};
                    const auto [Error] =
                        co_await Input.Owner->Events_.async_receive(net::as_tuple(net::deferred));
                    if (Error)
                        co_return std::tuple{
                            IoResult{0, Fault::FromNative(static_cast<std::error_code>(Error))}};
                }
            }
        };

        /**
         * @brief 尝试立即从注入流交付一次读取结果。
         * @param Buffer 借用的输出缓冲。
         * @return 已就绪时返回字节数和结果，含 EOF、取消或注入故障；否则返回空值以等待通知。
         */
        [[nodiscard]] auto TryRead(std::span<std::byte> Buffer)
            -> std::optional<IoResult>
        {
            if (ReadTerminal_)
            {
                return IoResult{0, *ReadTerminal_};
            }
            if (FailNextRead || ReadsDone == ReadFailAt)
            {
                FailNextRead = false;
                return IoResult{0, {Fault::Code::IoError}};
            }
            if (Closed_)
                return IoResult{0, {Fault::Code::Eof}};
            if (Cancelled_)
            {
                Cancelled_ = false;
                return IoResult{0, {Fault::Code::Canceled}};
            }
            if (DeliverError_ && ReadPos_ >= ToRead.size())
            {
                const auto Failure = Fault::FromNative(*DeliverError_);
                DeliverError_.reset();
                ReadTerminal_ = Failure;
                return IoResult{0, Failure};
            }
            if (ReadError_)
            {
                const auto Count = (std::min)(ReadErrorBytes, Buffer.size());
                const auto Available = (std::min)(Count, ToRead.size() - ReadPos_);
                if (Available != 0)
                    std::memcpy(Buffer.data(), ToRead.data() + ReadPos_, Available);
                ReadPos_ += Available;
                const auto Failure = Fault::FromNative(*ReadError_);
                ReadError_.reset();
                return IoResult{Available, Failure};
            }
            if (PeerEof_)
                return IoResult{0, {Fault::Code::Eof}};
            if (OverreportRead)
                return IoResult{Buffer.size() + 1, {}};
            if (ReadPos_ < ToRead.size())
            {
                auto Count = (std::min)(Buffer.size(), ToRead.size() - ReadPos_);
                if (MaxRead != 0)
                    Count = (std::min)(Count, MaxRead);
                if (Count != 0)
                    std::memcpy(Buffer.data(), ToRead.data() + ReadPos_, Count);
                ReadPos_ += Count;
                if (DeliverError_ && ReadPos_ >= ToRead.size())
                {
                    ReadTerminal_ = Fault::FromNative(*DeliverError_);
                    DeliverError_.reset();
                }
                return IoResult{Count, {}};
            }
            if (EofOnDrain)
                return IoResult{0, {Fault::Code::Eof}};
            return std::nullopt;
        }

        /**
         * @brief 按注入的错误和长度限制模拟一次写入。
         * @param Buffer 本次调用中读取并复制其写入前缀的输入缓冲。
         * @return 模拟的字节数和结果；注入错误可同时报告已写入的部分字节。
         */
        [[nodiscard]] auto Write(std::span<const std::byte> Buffer)
            -> IoResult
        {
            if (WriteError_)
            {
                const auto Count = (std::min)(WriteErrorBytes, Buffer.size());
                const auto* Source = reinterpret_cast<const std::uint8_t*>(Buffer.data());
                Written.insert(Written.end(), Source, Source + Count);
                const auto Failure = Fault::FromNative(*WriteError_);
                WriteError_.reset();
                return {Count, Failure};
            }
            ++WritesDone;
            if (FailNextWrite || WritesDone == WriteFailAt || Closed_ || WriteClosed_)
            {
                FailNextWrite = false;
                return {0, {Fault::Code::IoError}};
            }
            if (OverreportWrite)
                return {Buffer.size() + 1, {}};
            if (ZeroWrite)
                return {};
            auto Limit = MaxWrite;
            if (!WriteLimitSequence.empty())
                Limit = WriteLimitSequence[(WritesDone - 1) % WriteLimitSequence.size()];
            auto Count = Buffer.size();
            if (Limit != 0)
                Count = (std::min)(Buffer.size(), Limit);
            const auto* Source = reinterpret_cast<const std::uint8_t*>(Buffer.data());
            Written.insert(Written.end(), Source, Source + Count);
            return {Count, {}};
        }

        /** @brief 唤醒等待注入数据或状态变化的读取。 */
        auto Notify()
            -> void
        {
            (void)Events_.try_send(boost::system::error_code{});
        }

        /** @brief 驱动组合读取和完成通知的执行器。 */
        net::any_io_executor Ex_;
        /** @brief 注入数据、半关闭、取消和关闭时唤醒读取的通道。 */
        net::experimental::channel<void(boost::system::error_code)> Events_;
        /** @brief ToRead 中下一次交付的字节下标。 */
        std::size_t ReadPos_{0};
        /** @brief 本端是否已关闭。 */
        bool Closed_{false};
        /** @brief 是否已注入 peer 写半关闭。 */
        bool PeerEof_{false};
        /** @brief 本端写方向是否已半关闭。 */
        bool WriteClosed_{false};
        /** @brief 是否有尚待读取消费的取消标志。 */
        bool Cancelled_{false};
        /** @brief 下一次读取要交付的原生错误。 */
        std::optional<std::error_code> ReadError_;
        /** @brief 下一次写入要交付的原生错误。 */
        std::optional<std::error_code> WriteError_;
        /** @brief 注入流前缀读尽后待交付的原生终态错误。 */
        std::optional<std::error_code> DeliverError_;
        /** @brief 已交付后持续返回的读取终态故障。 */
        std::optional<Fault::Failure> ReadTerminal_;
    };

} // namespace Prism
