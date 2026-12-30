/**
 * @file Lifecycle.cpp
 * @brief HTTP 连接状态与 socket 关闭实现。
 */
#include <Prism/Application/Admin/Http/Detail/Lifecycle.hpp>
#include <Prism/Application/Admin/Http/Detail/ReadResult.hpp>

#include <algorithm>
#include <utility>

namespace Prism::Operations::HttpConnection
{
    ConnectionState::ConnectionState(Net::any_io_executor Executor)
        : Strand(Net::make_strand(std::move(Executor))), Socket(std::make_shared<Tcp::socket>(Strand))
    {
    }

    auto CloseSocketOnConnectionStrand(const std::shared_ptr<ConnectionState>& Connection) noexcept
        -> void
    {
        if (Connection->HandlerActive.load(std::memory_order_acquire))
        {
            Connection->CloseRequested.store(true, std::memory_order_release);
            return;
        }
        boost::system::error_code Error;
        Connection->Socket->cancel(Error);
        Connection->Socket->shutdown(Tcp::socket::shutdown_both, Error);
        Connection->Socket->close(Error);
    }

    auto CloseCompletedResponseOnConnectionStrand(const std::shared_ptr<ConnectionState>& Connection) noexcept
        -> void
    {
        if (Connection->HandlerActive.load(std::memory_order_acquire))
        {
            Connection->CloseRequested.store(true, std::memory_order_release);
            return;
        }
        boost::system::error_code Error;
        Connection->Socket->shutdown(Tcp::socket::shutdown_send, Error);
        Error.clear();
        Connection->Socket->close(Error);
    }
} // namespace Prism::Operations::HttpConnection

namespace Prism::Operations::HttpConnection::Detail
{

    auto ApplyReadCompletion(RequestReadState& State, ReadDone Completion)
        -> ReadDoneResult
    {
        if (Completion.Bytes.size() > MaxRequestBytes - std::min(State.Bytes.size(), MaxRequestBytes))
        {
            State.Status = RequestParserDetail::ParseStatus::Oversized;
            return {ReadAction::Oversized, State.Status, std::move(Completion.Error)};
        }
        if (!Completion.Bytes.empty())
        {
            State.Bytes.append(Completion.Bytes.data(), Completion.Bytes.size());
        }

        State.Parsed = HttpReq{};
        State.Status = RequestParserDetail::ParseRequest(State.Bytes, State.Parsed);
        if (State.Status == RequestParserDetail::ParseStatus::Oversized)
        {
            return {ReadAction::Oversized, State.Status, std::move(Completion.Error)};
        }
        if (State.Status != RequestParserDetail::ParseStatus::Incomplete)
        {
            return {ReadAction::Parsed, State.Status, std::move(Completion.Error)};
        }
        if (Completion.Error)
        {
            return {ReadAction::Terminal, State.Status, std::move(Completion.Error)};
        }
        if (Completion.Bytes.empty())
        {
            return {ReadAction::NoProgress, State.Status, {}};
        }
        return {ReadAction::Continue, State.Status, {}};
    }

} // namespace Prism::Operations::HttpConnection::Detail
