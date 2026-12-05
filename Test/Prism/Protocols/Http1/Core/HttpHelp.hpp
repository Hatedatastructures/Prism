/**
 * @file HttpHelp.hpp
 * @brief HTTP/1 测试共享的有界资源、typed I/O 与生命周期 owner。
 * @details 测试 I/O 先记录已完成字节，再处理失败。
 */
#pragma once

#include <Prism/Foundation/Memory/BytePool.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

namespace Prism::Testing::Http11
{
    /** @brief HTTP 测试使用的 Boost.Asio 命名空间。 */
    namespace Net = boost::asio;
    /** @brief 共享持有的 I/O 载体类型。 */
    using SharedIoCarrier = Prism::SharedIoCarrier;
    /** @brief HTTP 测试使用的项目故障类型。 */
    using IoFailure = Prism::Fault::Failure;
    /** @brief 通知测试协程完成的通道类型。 */
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 两个真正共享拥有的 MemStream 端点。 */
    struct MemoryPair final
    {
        /** @brief 第一端内存传输。 */
        std::shared_ptr<Prism::MemStream> First;
        /** @brief 与第一端相连的另一端内存传输。 */
        std::shared_ptr<Prism::MemStream> Second;
    };

    /** @brief 一项 co_spawn 子任务及其单次完成通知。 */
    struct TaskState final
    {
        /** @brief 交付子任务完成通知的通道。 */
        std::shared_ptr<CompletionChannel> Done;
        /** @brief 完成回调收到的异常。 */
        std::shared_ptr<std::exception_ptr> Exception;
        /** @brief 完成通知是否已被通道接纳。 */
        std::shared_ptr<bool> CompletionAccepted;
    };

    /** @brief 一次关闭尝试的三个独立真实结果。 */
    struct TransmissionCloseResult final
    {
        /** @brief 取消请求的结果。 */
        Prism::IoCarrier::ControlResult Cancel;
        /** @brief 关闭请求的结果。 */
        Prism::IoCarrier::ControlResult Close;
        /** @brief 活动排空的结果。 */
        Prism::IoCarrier::ControlResult Drain;
    };

    /** @brief 完整读取的真实字节与本次终止 typed failure；EOF 不折叠成成功。 */
    struct ReadUntilEofResult final
    {
        /** @brief 终止前累计读取的字节。 */
        std::string Bytes;
        /** @brief 本次读取的终态或失败。 */
        IoFailure Failure;
    };

    /** @brief exact 写入的已完成字节数及唯一终态。 */
    struct WriteCheckResult final
    {
        /** @brief 实际完成写入的字节数。 */
        std::size_t Bytes{0};
        /** @brief 检查或写入返回的原生错误。 */
        std::error_code Error;
    };

    /** @brief ReadSome 结果已完成字节数及对应终态。 */
    struct ReadCheckResult final
    {
        /** @brief 读取结果报告的字节数。 */
        std::size_t Bytes{0};
        /** @brief 检查或读取返回的原生错误。 */
        std::error_code Error;
    };

    /**
     * @brief 为一个 HTTP fixture 创建有界字节池。
     * @return 新字节池的共享句柄。
     */
    [[nodiscard]] inline auto MakeBytePool()
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        return std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
    }

    /**
     * @brief 创建共享持有的配对内存传输。
     * @param Executor 两个端点使用的执行器。
     * @return 分别持有两个端点的对象。
     */
    [[nodiscard]] inline auto MakeOwnedMemoryPair(Net::any_io_executor Executor)
        -> MemoryPair
    {
        auto [FirstValue, SecondValue] = Prism::MakeMemoryPair(std::move(Executor));
        return {std::make_shared<Prism::MemStream>(std::move(FirstValue)),
                std::make_shared<Prism::MemStream>(std::move(SecondValue))};
    }

    /**
     * @brief 启动一项由共享完成通道观测的协程任务。
     * @tparam Awaitable 待启动的协程操作类型。
     * @param Executor 驱动任务的执行器。
     * @param Operation 按值移交的协程操作。
     * @return 与完成回调共享的通知及异常状态。
     */
    template <typename Awaitable>
    [[nodiscard]] auto SpawnTask(Net::any_io_executor Executor, Awaitable Operation)
        -> TaskState
    {
        TaskState State;
        State.Done = std::make_shared<CompletionChannel>(Executor, 1U);
        State.Exception = std::make_shared<std::exception_ptr>();
        State.CompletionAccepted = std::make_shared<bool>(false);
        auto Completion = [State](std::exception_ptr ErrorValue) -> void
        {
            *State.Exception = std::move(ErrorValue);
            *State.CompletionAccepted = static_cast<bool>(
                State.Done->try_send(boost::system::error_code{}));
        };
        Net::co_spawn(std::move(Executor), std::move(Operation), std::move(Completion));
        return State;
    }

    /**
     * @brief 等待子任务的完成通知。
     * @param State 按值持有的通知和异常状态。
     * @return 等待通知或通道错误；子任务异常向上传播。
     */
    inline auto WaitForTask(TaskState State)
        -> Net::awaitable<void>
    {
        boost::system::error_code WaitError;
        (void)co_await State.Done->async_receive(
            Net::redirect_error(Net::use_awaitable, WaitError));
        if (WaitError)
        {
            ADD_FAILURE() << "HTTP fixture completion channel failed: " << WaitError.message();
            co_return;
        }
        EXPECT_TRUE(*State.CompletionAccepted) << "HTTP fixture completion was not queued";
        if (*State.Exception)
        {
            std::rethrow_exception(*State.Exception);
        }
    }

    /**
     * @brief 将完整写入结果拆成已完成字节和原生错误。
     * @param Result 本次写入结果。
     * @param ExpectedBytes 预期写入的字节数。
     * @return 实际字节数及错误；字节数超限或不足时返回对应错误。
     */
    [[nodiscard]] inline auto InspectExactWrite(
        const Prism::IoResult &Result,
        const std::size_t ExpectedBytes)
        -> WriteCheckResult
    {
        WriteCheckResult Checked{Result.Bytes, {}};
        if (Result.Bytes > ExpectedBytes)
        {
            Checked.Error = std::make_error_code(std::errc::protocol_error);
            return Checked;
        }
        if (Result.Failure.Failed())
        {
            Checked.Error = Prism::Fault::ToNative(Result.Failure);
            return Checked;
        }
        if (Result.Bytes != ExpectedBytes)
        {
            Checked.Error = std::make_error_code(std::errc::io_error);
        }
        return Checked;
    }

    /**
     * @brief 将控制结果转换为原生错误值。
     * @param Result 待转换的控制结果。
     * @return 成功时返回空错误，否则返回转换后的错误。
     */
    [[nodiscard]] inline auto InspectControl(
        const Prism::IoCarrier::ControlResult &Result)
        -> std::error_code
    {
        if (Result)
        {
            return {};
        }
        return Prism::Fault::ToNative(Result.error());
    }

    /**
     * @brief 保存一次读取的有效字节和终态。
     * @param[in,out] Capture 接收字节和终态的结果。
     * @param Result 本次读取结果。
     * @param Buffer 调用期间借用的读取缓冲。
     * @note 报告字节数超出缓冲时记录协议错误，不追加字节。
     */
    inline auto CaptureRead(
        ReadUntilEofResult &Capture,
        const Prism::IoResult &Result,
        std::span<const std::byte> Buffer)
        -> void
    {
        if (Result.Bytes > Buffer.size())
        {
            Capture.Failure = Prism::Fault::FromNative(
                std::make_error_code(std::errc::protocol_error));
            return;
        }
        if (Result.Bytes != 0U)
        {
            Capture.Bytes.append(
                reinterpret_cast<const char *>(Buffer.data()), Result.Bytes);
        }
        Capture.Failure = Result.Failure;
    }

    /**
     * @brief 将读取的有效字节追加到输出。
     * @param[in,out] Output 接收读取字节的字符串。
     * @param Result 本次读取结果。
     * @param Buffer 调用期间借用的读取缓冲。
     * @return 本次字节数和转换后的错误；报告字节数超出缓冲时返回协议错误。
     */
    [[nodiscard]] inline auto AppendRead(
        std::string &Output,
        const Prism::IoResult &Result,
        std::span<const std::byte> Buffer)
        -> ReadCheckResult
    {
        if (Result.Bytes > Buffer.size())
        {
            return {Result.Bytes, std::make_error_code(std::errc::protocol_error)};
        }
        if (Result.Bytes != 0U)
        {
            Output.append(reinterpret_cast<const char *>(Buffer.data()), Result.Bytes);
        }
        return {Result.Bytes, Prism::Fault::ToNative(Result.Failure)};
    }

    /**
     * @brief 顺序读取，先累计已完成字节再处理同次终态。
     * @param Transport 共享持有的传输；空指针返回错误。
     * @return 等待读取结束后返回累计字节及 EOF 或其他终态；无进度时返回 WouldBlock。
     */
    [[nodiscard]] inline auto ReadUntilEof(SharedIoCarrier Transport)
        -> Net::awaitable<ReadUntilEofResult>
    {
        ReadUntilEofResult Result;
        if (!Transport)
        {
            Result.Failure = Prism::Fault::FromNative(
                std::make_error_code(std::errc::bad_file_descriptor));
            co_return Result;
        }
        std::array<std::byte, 64> Buffer{};
        while (true)
        {
            const auto Part = co_await Transport->ReadSome(Buffer);
            CaptureRead(Result, Part, Buffer);
            if (Part.Bytes > Buffer.size())
            {
                co_return Result;
            }
            if (Part.Bytes == 0U && !Part.Failure.Failed())
            {
                Result.Failure = IoFailure{Prism::Fault::Code::WouldBlock};
                co_return Result;
            }
            if (Part.Failure.Failed())
            {
                Result.Failure = Part.Failure;
                co_return Result;
            }
        }
    }

    /**
     * @brief 请求取消、关闭并等待传输活动排空。
     * @param Transport 共享持有的传输；空指针使三项结果均为 InvalidArgument。
     * @return 等待排空操作结束后分别返回取消、关闭和排空的结果。
     */
    [[nodiscard]] inline auto CloseTransmission(SharedIoCarrier Transport)
        -> Net::awaitable<TransmissionCloseResult>
    {
        if (!Transport)
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::InvalidArgument};
            co_return TransmissionCloseResult{
                std::unexpected(Failure), std::unexpected(Failure), std::unexpected(Failure)};
        }
        auto CancelResult = Transport->Cancel();
        auto CloseResult = Transport->Close();
        auto DrainResult = co_await Transport->Activity()->Drain();
        co_return TransmissionCloseResult{
            std::move(CancelResult), std::move(CloseResult), std::move(DrainResult)};
    }

    /**
     * @brief 将控制拒绝和排空失败分别转成测试断言。
     * @param Result 待检查的取消、关闭和排空结果。
     */
    inline auto CheckTransmissionClose(const TransmissionCloseResult &Result)
        -> void
    {
        if (!Result.Cancel)
        {
            ADD_FAILURE() << "Cancel rejected: "
                          << Prism::Fault::ToNative(Result.Cancel.error()).message();
        }
        if (!Result.Close)
        {
            ADD_FAILURE() << "Close rejected: "
                          << Prism::Fault::ToNative(Result.Close.error()).message();
        }
        if (!Result.Drain)
        {
            ADD_FAILURE() << "Activity Drain failed: "
                          << Prism::Fault::ToNative(Result.Drain.error()).message();
        }
    }

    /**
     * @brief 在事件循环中驱动一次传输取消、关闭和排空。
     * @param Context 驱动关闭协程的事件循环。
     * @param Transport 按值持有的待关闭传输。
     * @return 分别返回取消、关闭和排空结果；协程异常向上传播。
     */
    [[nodiscard]] inline auto DriveCloseTransmission(
        Net::io_context &Context,
        SharedIoCarrier Transport)
        -> TransmissionCloseResult
    {
        if (Context.stopped())
        {
            Context.restart();
        }
        std::exception_ptr Fatal;
        bool Completed = false;
        TransmissionCloseResult Result;
        auto Completion = [&Fatal, &Completed, &Result](
                              std::exception_ptr ErrorValue,
                              TransmissionCloseResult Value) -> void
        {
            Fatal = std::move(ErrorValue);
            Result = std::move(Value);
            Completed = true;
        };
        Net::co_spawn(Context, CloseTransmission(std::move(Transport)), std::move(Completion));
        Context.run();
        if (Fatal)
        {
            std::rethrow_exception(Fatal);
        }
        EXPECT_TRUE(Completed) << "HTTP fixture close coroutine did not complete";
        return Result;
    }

    /**
     * @brief 运行测试协程并驱动事件循环中的工作。
     * @tparam Awaitable 待运行的协程操作类型。
     * @param Context 驱动协程的事件循环。
     * @param Operation 按值移交的协程操作；异常在运行结束后传播。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context &Context, Awaitable Operation)
        -> void
    {
        std::exception_ptr Fatal;
        auto Completion = [&Fatal](std::exception_ptr ErrorValue) -> void
        {
            Fatal = std::move(ErrorValue);
        };
        Net::co_spawn(Context, std::move(Operation), std::move(Completion));
        Context.run();
        if (Fatal)
        {
            std::rethrow_exception(Fatal);
        }
    }

    /**
     * @brief 运行测试协程，再关闭并排空列出的共享传输。
     * @tparam Awaitable 待运行的协程操作类型。
     * @param Operation 按值移交的协程操作。
     * @param Transports 按值持有的待关闭传输。
     * @param Fatal 接收运行或收口中首个异常的共享状态。
     * @return 等待操作和收口尝试结束；记录到的异常向上传播。
     */
    template <typename Awaitable>
    auto RunOwnedCaseRoot(
        Awaitable Operation,
        std::vector<SharedIoCarrier> Transports,
        std::shared_ptr<std::exception_ptr> Fatal)
        -> Net::awaitable<void>
    {
        try
        {
            co_await std::move(Operation);
        }
        catch (...)
        {
            *Fatal = std::current_exception();
        }
        std::exception_ptr CleanupFatal;
        for (const auto &Transport : Transports)
        {
            try
            {
                CheckTransmissionClose(co_await CloseTransmission(Transport));
            }
            catch (...)
            {
                if (!CleanupFatal)
                {
                    CleanupFatal = std::current_exception();
                }
            }
        }
        if (!*Fatal && CleanupFatal)
        {
            *Fatal = std::move(CleanupFatal);
        }
        if (*Fatal)
        {
            std::rethrow_exception(*Fatal);
        }
    }

    /**
     * @brief 驱动测试协程并在结束后关闭、排空传输。
     * @tparam Awaitable 待运行的协程操作类型。
     * @param Context 驱动用例的事件循环。
     * @param Transports 按值持有的待关闭传输。
     * @param Operation 按值移交的协程操作；异常在运行结束后传播。
     */
    template <typename Awaitable>
    auto RunOwnedCase(
        Net::io_context &Context,
        std::vector<SharedIoCarrier> Transports,
        Awaitable Operation)
        -> void
    {
        auto Fatal = std::make_shared<std::exception_ptr>();
        auto Completion = [Fatal](std::exception_ptr ErrorValue) -> void
        {
            if (ErrorValue && !*Fatal)
            {
                *Fatal = std::move(ErrorValue);
            }
        };
        Net::co_spawn(Context,
            RunOwnedCaseRoot(std::move(Operation), std::move(Transports), Fatal),
            std::move(Completion));
        Context.run();
        if (*Fatal)
        {
            std::rethrow_exception(*Fatal);
        }
    }

    /**
     * @brief 使用共享内存端点运行用例并关闭双方。
     * @tparam Awaitable 待运行的协程操作类型。
     * @param Context 驱动用例的事件循环。
     * @param Pair 调用期间借用的两个内存端点。
     * @param Operation 按值移交的协程操作。
     */
    template <typename Awaitable>
    auto RunMemoryCase(
        Net::io_context &Context,
        const MemoryPair &Pair,
        Awaitable Operation)
        -> void
    {
        RunOwnedCase(Context, {Pair.First, Pair.Second}, std::move(Operation));
    }
}
