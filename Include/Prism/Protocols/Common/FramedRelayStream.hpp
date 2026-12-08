/**
 * @file FramedRelayStream.hpp
 * @brief 分帧协议共用的独占中继流适配器模板。
 */
#pragma once

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <cstddef>
#include <expected>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Protocols::Common
{
    namespace Net = boost::asio;

    /** @brief 在操作作用域退出时清除借用的活动标志。 */
    struct RelayActiveReset final
    {
        /** @brief 借用的同方向 I/O 活动标志。 */
        bool& Active;

        /** @brief 操作退出时清除借用的活动标志。 */
        ~RelayActiveReset()
        {
            Active = false;
        }
    };

    /**
     * @brief 将当前异常处理中的异常映射为通用失败。
     * @return 按异常类别映射的通用失败。
     * @note 必须在异常处理期间调用。
     */
    [[nodiscard]] inline auto CurrentRelayFailure() noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            throw;
        }
        catch (const std::bad_alloc&)
        {
            return {Prism::Fault::Code::ResourceUnavailable};
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
    }

    /**
     * @brief 分帧协议共用的独占中继流适配器。
     * @tparam Adapter 原地构造并持有连接与分帧操作状态的适配器类型。
     */
    template <typename Adapter>
    class FramedRelayStream final : public Prism::Transport::ByteStream
    {
    public:
        /**
         * @brief 原地构造协议中继适配器。
         * @tparam Args 适配器构造参数类型。
         * @param Arguments 转发给适配器的构造参数。
         */
        template <typename... Args>
        explicit FramedRelayStream(std::in_place_t, Args&&... Arguments)
            : State_(std::forward<Args>(Arguments)...)
        {
        }

        /**
         * @brief 读取并解密部分中继数据。
         * @param[out] Buffer 借用至协程完成的输出缓冲。
         * @return 等待读取结束；取消或关闭后返回 Canceled，同向重叠返回 WouldBlock。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (State_.IsCanceled() || !!Cancellation.cancelled())
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            }
            if (ReadFailure_)
            {
                co_return Prism::IoResult{0, *ReadFailure_};
            }
            if (ReadActive_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
            }
            ReadActive_ = true;
            RelayActiveReset Reset{ReadActive_};
            try
            {
                auto Result = co_await State_.ReadSome(Buffer);
                if (Result.Failure.Failed())
                {
                    ReadFailure_ = Result.Failure;
                }
                co_return Result;
            }
            catch (...)
            {
                ReadFailure_ = CurrentRelayFailure();
            }
            co_return Prism::IoResult{0, *ReadFailure_};
        }

        /**
         * @brief 加密并写出部分中继数据。
         * @param Buffer 借用至协程完成且保持不变的输入缓冲。
         * @return 等待写入结束；取消或关闭后返回 Canceled，同向重叠或已半关闭返回 WouldBlock。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (State_.IsCanceled() || !!Cancellation.cancelled())
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            }
            if (WriteFailure_)
            {
                co_return Prism::IoResult{0, *WriteFailure_};
            }
            if (WriteActive_ || WriteClosed_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
            }
            WriteActive_ = true;
            RelayActiveReset Reset{WriteActive_};
            try
            {
                auto Result = co_await State_.WriteSome(Buffer);
                if (Result.Failure.Failed())
                {
                    WriteFailure_ = Result.Failure;
                }
                co_return Result;
            }
            catch (...)
            {
                WriteFailure_ = CurrentRelayFailure();
            }
            co_return Prism::IoResult{0, *WriteFailure_};
        }

        /**
         * @brief 请求中继流写方向半关闭。
         * @return 等待请求处理；取消或关闭后返回 Canceled，同向重叠返回 WouldBlock。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (State_.IsCanceled() || !!Cancellation.cancelled())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            if (WriteFailure_)
            {
                co_return std::unexpected(*WriteFailure_);
            }
            if (WriteClosed_)
            {
                co_return ControlResult{};
            }
            if (WriteActive_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            WriteActive_ = true;
            RelayActiveReset Reset{WriteActive_};
            try
            {
                const auto Result = co_await State_.ShutdownWrite();
                if (Result)
                {
                    WriteClosed_ = true;
                }
                else
                {
                    WriteFailure_ = Result.error();
                }
                co_return Result;
            }
            catch (...)
            {
                WriteFailure_ = CurrentRelayFailure();
            }
            co_return std::unexpected(*WriteFailure_);
        }

        /**
         * @brief 获取中继流绑定连接的执行器。
         * @return 连接保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return State_.Executor();
        }

        /**
         * @brief 尝试同步非阻塞读取并解密已就绪帧，免去协程帧分配。
         * @param[out] Buffer 借用的输出缓冲。
         * @return 同步取得数据、EOF 或错误时返回结果；需异步等待时返回 std::nullopt。
         */
        [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            if constexpr (requires(Adapter& Target) { Target.TryReadSomeSync(Buffer); })
            {
                if (State_.IsCanceled())
                    return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
                if (ReadFailure_)
                    return Prism::IoResult{0, *ReadFailure_};
                if (ReadActive_)
                    return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
                ReadActive_ = true;
                RelayActiveReset Reset{ReadActive_};
                try
                {
                    auto Result = State_.TryReadSomeSync(Buffer);
                    if (Result && Result->Failure.Failed())
                        ReadFailure_ = Result->Failure;
                    return Result;
                }
                catch (...)
                {
                    ReadFailure_ = CurrentRelayFailure();
                    return Prism::IoResult{0, *ReadFailure_};
                }
            }
            return std::nullopt;
        }

        /**
         * @brief 尝试同步非阻塞加密并写出输入，免去协程帧分配。
         * @param Buffer 借用的输入缓冲。
         * @return 同步完成写入或出错时返回结果；需异步等待时返回 std::nullopt。
         */
        [[nodiscard]] auto TryWriteSomeSync(std::span<const std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            if constexpr (requires(Adapter& Target) { Target.TryWriteSomeSync(Buffer); })
            {
                if (State_.IsCanceled())
                    return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
                if (WriteFailure_)
                    return Prism::IoResult{0, *WriteFailure_};
                if (WriteActive_ || WriteClosed_)
                    return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
                WriteActive_ = true;
                RelayActiveReset Reset{WriteActive_};
                try
                {
                    auto Result = State_.TryWriteSomeSync(Buffer);
                    if (Result && Result->Failure.Failed())
                        WriteFailure_ = Result->Failure;
                    return Result;
                }
                catch (...)
                {
                    WriteFailure_ = CurrentRelayFailure();
                    return Prism::IoResult{0, *WriteFailure_};
                }
            }
            return std::nullopt;
        }

    private:
        /** @brief 持有连接与协议分帧状态的操作适配器。 */
        Adapter State_;
        /** @brief 读取方向保存的粘滞失败。 */
        std::optional<Prism::Fault::Failure> ReadFailure_;
        /** @brief 写入或半关闭保存的粘滞失败。 */
        std::optional<Prism::Fault::Failure> WriteFailure_;
        /** @brief 读取方向是否有操作在途。 */
        bool ReadActive_{false};
        /** @brief 写入或半关闭是否有操作在途。 */
        bool WriteActive_{false};
        /** @brief 写方向是否已成功半关闭。 */
        bool WriteClosed_{false};
    };
} // namespace Prism::Protocols::Common
