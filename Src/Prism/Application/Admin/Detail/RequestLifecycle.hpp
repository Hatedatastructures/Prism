/**
 * @file RequestLifecycle.hpp
 * @brief Operations HTTP 请求读取、分派与响应生命周期实现。
 * @details 保留每连接请求处理模板及测试使用的状态替身边界。
 */

#pragma once

#include <Prism/Application/Admin/Detail/HttpRoute.hpp>
#include <Prism/Application/Admin/Http/Detail/Lifecycle.hpp>
#include <Prism/Application/Admin/Http/Detail/ReadResult.hpp>
#include <Prism/Application/Admin/Http/Detail/ReadTimer.hpp>
#include <Prism/Application/Admin/Http/Detail/TimerOwn.hpp>
#include <Prism/Application/Admin/Http/Limits.hpp>
#include <Prism/Application/Admin/Http/ReplyDone.hpp>
#include <Prism/Application/Admin/Http/Request.hpp>
#include <Prism/Application/Admin/RequestBudget.hpp>
#include <Prism/Application/Admin/Routes/RequestParser.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>
#include <openssl/mem.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>

namespace Prism::Operations::HttpConnection
{

    /** @brief 作用域结束时擦除可能含凭据或令牌的字符串缓冲区。 */
    struct ScopedStringWiper final
    {
        /** @brief 绑定待擦除的字符串指针。 */
        explicit ScopedStringWiper(std::string& TargetValue) noexcept
            : Target(&TargetValue)
        {
        }

        /** @brief 离开作用域时清零并释放敏感内容。 */
        ~ScopedStringWiper() noexcept
        {
            if (Target != nullptr && !Target->empty())
            {
                OPENSSL_cleanse(Target->data(), Target->size());
                Target->clear();
            }
        }

        ScopedStringWiper(const ScopedStringWiper&) = delete;
        auto operator=(const ScopedStringWiper&)
            -> ScopedStringWiper& = delete;

        /** @brief 待擦除的字符串指针。 */
        std::string* Target{nullptr};
    };

    /** @brief 作用域结束时擦除固定大小的字符接收缓冲区。 */
    template <std::size_t Size>
    struct ScopedChunkWiper final
    {
        /** @brief 绑定待擦除的栈上字符接收缓冲区。 */
        explicit ScopedChunkWiper(std::array<char, Size>& TargetValue) noexcept
            : Target(&TargetValue)
        {
        }

        /** @brief 离开作用域时用 OPENSSL_cleanse 覆写目标缓冲区。 */
        ~ScopedChunkWiper() noexcept
        {
            if (Target != nullptr)
            {
                OPENSSL_cleanse(Target->data(), Target->size());
            }
        }

        ScopedChunkWiper(const ScopedChunkWiper&) = delete;
        auto operator=(const ScopedChunkWiper&)
            -> ScopedChunkWiper& = delete;

        /** @brief 待擦除的栈上接收缓冲区指针。 */
        std::array<char, Size>* Target{nullptr};
    };

    /**
     * @brief 取消读取期限任务并确保失败由服务 owner 收口。
     * @tparam StateValue 持有服务状态 strand 和失败标志的类型。
     * @param State 调用期间借用的服务状态。
     * @param Connection 调用期间借用的连接状态。
     * @param Task 调用期间借用的读取期限任务。
     * @return 期限任务无失败或为空时返回 true，否则返回 false。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto CancelReadDeadline(const std::shared_ptr<StateValue>& State,
        const std::shared_ptr<ConnectionState>& Connection, const std::shared_ptr<Detail::ReadTimer>& Task)
        -> Net::awaitable<bool>
    {
        const auto Retired = co_await Detail::CancelReadDeadline(Task);
        if (!Retired && Task && Task->Failure && !Task->FailureOwnerPublished.load(std::memory_order_acquire))
        {
            co_await Net::post(State->StateStrand, Net::use_awaitable);
            FailReadDeadlineOnStateStrand(State, Task, *Task->Failure);
            co_await Net::post(Connection->Strand, Net::use_awaitable);
        }
        co_return Retired;
    }

    /**
     * @brief 在连接关闭或期限到期时幂等取消套接字操作。
     * @param Socket 调用期间借用的连接套接字。
     * @param Connection 调用期间借用的连接状态。
     * @return 已关闭、已请求关闭或非连接状态返回空错误，其余返回原生错误码。
     */
    [[nodiscard]] inline auto CancelSocketIdempotent(const std::shared_ptr<Net::ip::tcp::socket>& Socket,
        const std::shared_ptr<ConnectionState>& Connection) noexcept
        -> boost::system::error_code
    {
        boost::system::error_code CancelError;
        if (!Socket || !Socket->is_open() ||
            Connection->CloseRequested.load(std::memory_order_acquire))
        {
            return CancelError;
        }
        Socket->cancel(CancelError);
        if (CancelError == Net::error::bad_descriptor || CancelError == Net::error::not_connected ||
            CancelError == Net::error::operation_aborted)
        {
            return {};
        }
        return CancelError;
    }

    /**
     * @brief 在连接期限内写出完整响应缓冲，防止对端零窗口永久占槽。
     * @tparam StateValue 持有读写期限与失败状态的服务类型。
     * @param State 调用期间借用的服务状态。
     * @param Connection 调用期间借用的连接状态。
     * @param Data 调用期间借用的响应字节视图。
     * @return 写出字节数及原生错误码；超时时取消套接字并返回错误。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto WriteResponseBounded(const std::shared_ptr<StateValue>& State,
        const std::shared_ptr<ConnectionState>& Connection, const std::string_view Data)
        -> Net::awaitable<std::pair<std::size_t, boost::system::error_code>>
    {
        const auto Socket = Connection->Socket;
        Detail::ReadDeadlineActions Actions{
            .CancelSocket = [Socket, Connection] { return CancelSocketIdempotent(Socket, Connection); },
            .ReportFailure = [State](const std::shared_ptr<Detail::ReadTimer>& Task,
                                 const boost::system::error_code& Failure)
            { NotifyReadDeadlineFailure(State, Task, Failure); }};
        const auto WriteDeadline = Detail::StartReadDeadline(Socket, State->ReadDeadline, std::move(Actions));
        boost::system::error_code Error;
        std::size_t Written{0U};
        std::exception_ptr WriteException;
        try
        {
            Written = co_await Net::async_write(*Socket, Net::buffer(Data),
                Net::redirect_error(Net::use_awaitable, Error));
        }
        catch (...)
        {
            WriteException = std::current_exception();
        }
        (void)co_await CancelReadDeadline(State, Connection, WriteDeadline);
        if (WriteException)
        {
            std::rethrow_exception(WriteException);
        }
        co_return std::pair<std::size_t, boost::system::error_code>{Written, Error};
    }

    /**
     * @brief 读取并解析一个完整 HTTP 请求。
     * @tparam StateValue 持有请求预算、期限和失败状态的服务类型。
     * @param State 调用期间借用的服务状态。
     * @param Connection 调用期间借用的连接状态。
     * @return 完整或无效请求返回就绪结果；关闭、超限或 I/O 失败返回空结果。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto ReadRequest(const std::shared_ptr<StateValue>& State,
        const std::shared_ptr<ConnectionState>& Connection)
        -> Net::awaitable<ReadResult>
    {
        const auto Socket = Connection->Socket;
        if (Connection->CloseRequested.load(std::memory_order_acquire))
        {
            CloseSocketOnConnectionStrand(Connection);
            co_return ReadResult{};
        }
        const auto Budget = State->RequestBudget;
        if (!Budget || !Budget->TryReserve(MaxRequestBytes))
        {
            const auto Response = HttpDetail::MakeErrorResponse(503, "request_budget_exhausted");
            (void)co_await WriteResponseBounded(State, Connection, Response);
            CloseSocketOnConnectionStrand(Connection);
            co_return ReadResult{};
        }
        RequestLease Lease{Budget, MaxRequestBytes};
        std::array<char, 4096> Chunk{};
        ScopedChunkWiper ChunkWiper{Chunk};
        Detail::RequestReadState ReadState;
        try
        {
            ReadState.Bytes.reserve(MaxRequestBytes);
        }
        catch (...)
        {
            State->StateOperationFailed.store(true, std::memory_order_release);
            CloseSocketOnConnectionStrand(Connection);
            co_return ReadResult{};
        }
        std::shared_ptr<Detail::ReadTimer> ReadDeadline;
        try
        {
            Detail::ReadDeadlineActions Actions{
                .CancelSocket = [Socket, Connection] { return CancelSocketIdempotent(Socket, Connection); },
                .ReportFailure = [State](const std::shared_ptr<Detail::ReadTimer>& Task,
                                     const boost::system::error_code& Failure)
                { NotifyReadDeadlineFailure(State, Task, Failure); }};
            ReadDeadline = Detail::StartReadDeadline(Socket, State->ReadDeadline, std::move(Actions));
        }
        catch (...)
        {
            State->StateOperationFailed.store(true, std::memory_order_release);
            CloseSocketOnConnectionStrand(Connection);
            co_return ReadResult{};
        }
        boost::system::error_code CompletionTerminal;
        ReadResult Result;
        std::exception_ptr ReadFailure;
        try
        {
            while (ReadState.Status == RequestParserDetail::ParseStatus::Incomplete)
            {
                boost::system::error_code Error;
                const auto Count = co_await Socket->async_read_some(Net::buffer(Chunk),
                    Net::redirect_error(Net::use_awaitable, Error));
                const auto Completion = Detail::ApplyReadCompletion(ReadState,
                    Detail::ReadDone{std::span<const char>(Chunk.data(), Count), Error});
                CompletionTerminal = Completion.Terminal;
                if (Connection->CloseRequested.load(std::memory_order_acquire) ||
                    Completion.Terminal == Net::error::operation_aborted)
                {
                    (void)co_await CancelReadDeadline(State, Connection, ReadDeadline);
                    CloseSocketOnConnectionStrand(Connection);
                    co_return ReadResult{};
                }
                if (Completion.Action == Detail::ReadAction::Oversized)
                {
                    const auto Response = HttpDetail::MakeErrorResponse(413, "request_too_large");
                    const auto DeadlineRetired = co_await CancelReadDeadline(State, Connection, ReadDeadline);
                    if (!DeadlineRetired)
                    {
                        CloseSocketOnConnectionStrand(Connection);
                        co_return ReadResult{};
                    }
                    (void)co_await WriteResponseBounded(State, Connection, Response);
                    CloseSocketOnConnectionStrand(Connection);
                    co_return ReadResult{};
                }
                if (Completion.Action == Detail::ReadAction::Terminal ||
                    Completion.Action == Detail::ReadAction::NoProgress)
                {
                    (void)co_await CancelReadDeadline(State, Connection, ReadDeadline);
                    CloseSocketOnConnectionStrand(Connection);
                    co_return ReadResult{};
                }
            }
            const auto DeadlineRetired = co_await CancelReadDeadline(State, Connection, ReadDeadline);
            if (!DeadlineRetired || Connection->CloseRequested.load(std::memory_order_acquire))
            {
                CloseSocketOnConnectionStrand(Connection);
                co_return ReadResult{};
            }
            Result = MakeRequestReadResult(std::move(ReadState), std::move(Lease), CompletionTerminal);
        }
        catch (...)
        {
            ReadFailure = std::current_exception();
        }
        if (ReadFailure)
        {
            (void)co_await CancelReadDeadline(State, Connection, ReadDeadline);
            CloseSocketOnConnectionStrand(Connection);
            std::rethrow_exception(ReadFailure);
        }
        co_return Result;
    }

    /** @brief 保存管理请求的响应正文、交付回执和终态。 */
    struct RequestResponse final
    {
        /** @brief 待写出的响应正文。 */
        std::string Body;
        /** @brief 路由阶段创建、用于等待写出结果的回执。 */
        std::optional<ReplyDone> Delivery;
        /** @brief 与请求同次读取交付的原生终态。 */
        boost::system::error_code Terminal;
        /** @brief 分派阶段是否因关闭请求提前结束。 */
        bool Closed{false};
    };

    /**
     * @brief 解析请求、路由处理并保留响应回执。
     * @tparam StateValue 调用路由所需的管理服务状态类型。
     * @param State 调用期间借用的服务状态。
     * @param Connection 调用期间借用的连接状态。
     * @param Input 按值接收的请求读取结果。
     * @return 等待路由结束后返回响应正文和交付状态。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto DispatchRequest(const std::shared_ptr<StateValue>& State,
        const std::shared_ptr<ConnectionState>& Connection, ReadResult Input)
        -> Net::awaitable<RequestResponse>
    {
        RequestResponse Result;
        ScopedStringWiper RawBytesWiper{Input.Bytes};
        Result.Terminal = Input.Terminal;
        if (Connection->CloseRequested.load(std::memory_order_acquire))
        {
            CloseSocketOnConnectionStrand(Connection);
            Result.Closed = true;
            co_return Result;
        }
        HttpReq Request;
        const auto Status = RequestParserDetail::ParseRequest(Input.Bytes, Request);
        if (Status == RequestParserDetail::ParseStatus::Oversized)
        {
            Result.Body = HttpDetail::MakeErrorResponse(413, "request_too_large");
            co_return Result;
        }
        if (Status != RequestParserDetail::ParseStatus::Complete)
        {
            Result.Body = HttpDetail::MakeErrorResponse(400, "bad_request");
            co_return Result;
        }
        // 请求已转为拥有型值；及时归还未解析字节额度，避免后续请求误触容量上限。
        Input.Budget = RequestLease{};
        Result.Delivery.emplace(ReplyDone::Create(Connection->Strand));
        Connection->ResponseOutstanding.store(true, std::memory_order_release);
        Connection->HandlerActive.store(true, std::memory_order_release);
        try
        {
            Result.Body = co_await Prism::Operations::Detail::RouteHttpDispatch::Dispatch(State, Request,
                {*Result.Delivery, Connection->RemoteAddress});
        }
        catch (...)
        {
            Result.Body = HttpDetail::MakeErrorResponse(500, "handler_failed");
        }
        Connection->HandlerActive.store(false, std::memory_order_release);
        if (Connection->CloseRequested.load(std::memory_order_acquire))
        {
            const auto Acknowledged = co_await Result.Delivery->CompleteAsync(
                std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
            if (!Acknowledged || !*Acknowledged)
            {
                State->StateOperationFailed.store(true, std::memory_order_release);
            }
            Connection->ResponseOutstanding.store(false, std::memory_order_release);
            CloseSocketOnConnectionStrand(Connection);
            Result.Closed = true;
        }
        co_return Result;
    }

    /**
     * @brief 写出响应、关闭连接并发布交付回执。
     * @tparam StateValue 持有状态操作失败标志的服务类型。
     * @param State 按值共享持有的服务状态。
     * @param Connection 按值共享持有的连接状态。
     * @param Routed 按值接收的路由响应状态。
     * @return 写出、关闭与回执发布结束后完成；写出异常在收尾后重抛。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto FinishRoutedRequest(std::shared_ptr<StateValue> State,
        std::shared_ptr<ConnectionState> Connection, RequestResponse Routed)
        -> Net::awaitable<void>
    {
        if (Routed.Closed)
            co_return;
        if (Routed.Terminal && Routed.Terminal != Net::error::eof)
        {
            if (Routed.Delivery)
            {
                const auto Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Routed.Terminal));
                const auto Acknowledged = co_await Routed.Delivery->CompleteAsync(std::unexpected(Failure));
                if (!Acknowledged || !*Acknowledged)
                {
                    State->StateOperationFailed.store(true, std::memory_order_release);
                }
                Connection->ResponseOutstanding.store(false, std::memory_order_release);
            }
            CloseSocketOnConnectionStrand(Connection);
            co_return;
        }
        boost::system::error_code Error;
        /** @brief 写完响应后先关闭 socket，再发布回执；避免观察者推进 Drain 时连接仍为 OPEN。 */
        auto Response = std::move(Routed.Body);
        ScopedStringWiper ResponseWiper{Response};
        auto Delivery = std::move(Routed.Delivery);
        std::size_t Written{};
        std::exception_ptr WriteException;
        std::optional<Prism::Fault::Failure> WriteFailure;
        auto Outcome = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            const auto WriteResult = co_await WriteResponseBounded(State, Connection, Response);
            Written = WriteResult.first;
            Error = WriteResult.second;
        }
        catch (const std::system_error& Failure)
        {
            WriteFailure = Prism::Fault::FromNative(Failure.code());
            WriteException = std::current_exception();
        }
        catch (...)
        {
            WriteFailure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
            WriteException = std::current_exception();
        }
        if (Delivery)
        {
            if (Error)
            {
                Outcome = std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
            else if (WriteFailure)
            {
                Outcome = std::unexpected(*WriteFailure);
            }
            else if (Written != Response.size())
            {
                Outcome =
                    std::unexpected(Prism::Fault::FromNative(std::make_error_code(std::errc::io_error)));
            }
        }
        if (Error || WriteFailure || Written != Response.size())
        {
            CloseSocketOnConnectionStrand(Connection);
        }
        else
        {
            CloseCompletedResponseOnConnectionStrand(Connection);
        }
        if (Delivery)
        {
            const auto Acknowledged = co_await Delivery->CompleteAsync(std::move(Outcome));
            if (!Acknowledged || !*Acknowledged)
            {
                State->StateOperationFailed.store(true, std::memory_order_release);
            }
        }
        Connection->ResponseOutstanding.store(false, std::memory_order_release);
        if (WriteException)
        {
            std::rethrow_exception(WriteException);
        }
    }

    /**
     * @brief 处理连接上的一个 HTTP 请求。
     * @tparam StateValue 管理 HTTP 服务及路由状态的类型。
     * @param State 按值共享持有的服务状态。
     * @param Connection 按值共享持有的连接状态。
     * @return 请求读取、分派和响应收尾全部结束后完成。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto ServeRequest(std::shared_ptr<StateValue> State,
        std::shared_ptr<ConnectionState> Connection)
        -> Net::awaitable<void>
    {
        auto Input = co_await ReadRequest(State, Connection);
        if (!Input.Ready)
            co_return;
        auto Routed = co_await DispatchRequest(State, Connection, std::move(Input));
        co_await FinishRoutedRequest(std::move(State), std::move(Connection), std::move(Routed));
    }

    /**
     * @brief 守护连接登记并处理请求异常。
     * @tparam StateValue 管理 HTTP 服务和连接登记的类型。
     * @param State 按值共享持有的服务状态。
     * @param Connection 按值共享持有的连接状态。
     * @return 请求处理及登记移除请求发出后完成，异常会被转换为连接收尾。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto Serve(std::shared_ptr<StateValue> State,
        std::shared_ptr<ConnectionState> Connection)
        -> Net::awaitable<void>
    {
        ConnectionGuard Guard(State, Connection);
        try
        {
            co_await ServeRequest(State, Connection);
        }
        catch (...)
        {
            State->StateOperationFailed.store(true, std::memory_order_release);
            Connection->HandlerActive.store(false, std::memory_order_release);
            Connection->ResponseOutstanding.store(false, std::memory_order_release);
            CloseSocketOnConnectionStrand(Connection);
        }
    }

} // namespace Prism::Operations::HttpConnection
