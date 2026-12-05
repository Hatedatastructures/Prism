/**
 * @file HttpClient.hpp
 * @brief HTTP 入口客户端与 Operations inline 封装。
 */
#pragma once
#include "HttpApp.hpp"
#include <glaze/glaze.hpp>
#include <array>
#include <charconv>
#include <cstdint>
#include <string>
#include <system_error>
#include <utility>

namespace Prism::Testing::HttpForward
{

    /**
     * @brief 连接本机 HTTP 入口并切换为非阻塞模式。
     * @param Socket 由调用方关闭的目标套接字。
     * @param Port 本机监听的端口。
     * @param[out] Failure 可选接收首个底层错误；成功时不修改。
     * @return 连接和非阻塞切换都成功时返回 true，否则返回 false。
     */
    inline auto Connect(Tcp::socket& Socket, const std::uint16_t Port, boost::system::error_code* Failure)
        -> bool
    {
        boost::system::error_code Error;
        Socket.connect(Tcp::endpoint(Net::ip::address_v4::loopback(), Port), Error);
        if (Error)
        {
            if (Failure != nullptr)
            {
                *Failure = Error;
            }
            return false;
        }
        Socket.non_blocking(true, Error);
        if (Error && Failure != nullptr)
        {
            *Failure = Error;
        }
        return !Error;
    }

    /**
     * @brief 在测试超时内写完一段字节。
     * @param Socket 由调用方关闭的已连接套接字。
     * @param Bytes 写调用期间借用的完整字节序列。
     * @return 截止前写完整个序列时返回 true，否则返回 false。
     */
    inline auto WriteAll(Tcp::socket& Socket, const std::string_view Bytes)
        -> bool
    {
        std::size_t Offset = 0;
        const auto Deadline = std::chrono::steady_clock::now() + IoTimeout;
        while (Offset < Bytes.size() && std::chrono::steady_clock::now() < Deadline)
        {
            boost::system::error_code Error;
            const auto Count =
                Socket.write_some(Net::buffer(Bytes.data() + Offset, Bytes.size() - Offset), Error);
            if (!Error)
            {
                Offset += Count;
                continue;
            }
            if (Error == Net::error::would_block || Error == Net::error::try_again)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
            return false;
        }
        return Offset == Bytes.size();
    }

    auto ReadObservation::Description() const
        -> std::string
    {
        std::string Result;
        if (Closed)
        {
            Result = "closed";
        }
        else if (TimedOut)
        {
            Result = "timeout";
        }
        else if (Error)
        {
            Result = "read error: " + Error.message();
        }
        else
        {
            Result = "incomplete";
        }
        Result.append(" bytes=").append(std::to_string(Bytes.size()));
        if (!Bytes.empty())
        {
            Result.append(" prefix=").append(Bytes.substr(0, 256));
        }
        return Result;
    }

    /**
     * @brief 持续读取套接字直至关闭、失败或超时。
     * @param Socket 由调用方关闭的已连接套接字。
     * @param Timeout 等待停止的最长时间。
     * @return 含读取字节、结束原因和底层错误的观察结果。
     */
    inline auto ReadUntilClose(Tcp::socket& Socket, const std::chrono::milliseconds Timeout)
        -> ReadObservation
    {
        ReadObservation Result;
        std::array<char, 4096> Buffer{};
        const auto Deadline = std::chrono::steady_clock::now() + Timeout;
        while (std::chrono::steady_clock::now() < Deadline)
        {
            boost::system::error_code Error;
            const auto Count = Socket.read_some(Net::buffer(Buffer), Error);
            if (!Error)
            {
                Result.Bytes.append(Buffer.data(), Count);
                continue;
            }
            if (Error == Net::error::eof)
            {
                Result.Closed = true;
                return Result;
            }
            if (Error == Net::error::would_block || Error == Net::error::try_again)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
            Result.Error = Error;
            return Result;
        }
        Result.TimedOut = true;
        return Result;
    }

    /**
     * @brief 尽力关闭套接字的两个方向。
     * @param Socket 由调用方拥有的目标套接字。
     */
    inline auto CloseSocket(Tcp::socket& Socket)
        -> void
    {
        boost::system::error_code Error;
        Socket.shutdown(Tcp::socket::shutdown_both, Error);
        Socket.close(Error);
    }

    /**
     * @brief 生成本机 HTTP 入口的来源地址文本。
     * @param Port 本机监听的端口。
     * @return 形如 127.0.0.1:端口 的地址文本。
     */
    inline auto MakeOriginHost(const std::uint16_t Port)
        -> std::string
    {
        return "127.0.0.1:" + std::to_string(Port);
    }

    namespace
    {

        /**
         * @brief 查找 JSON 对象中的指定成员。
         * @param Document 借用的 JSON 值。
         * @param Key 要查找的成员名。
         * @return 找到时返回借用的成员指针；非对象或缺失时返回空指针。
         * @note 使用指针期间原文档须保持有效且不发生使其失效的修改。
         */
        [[nodiscard]] auto FindJsonValue(const glz::generic& Document, const std::string_view Key)
            -> const glz::generic*
        {
            if (!Document.is_object())
            {
                return nullptr;
            }
            const auto& Object = Document.get_object();
            const auto Found = Object.find(Key);
            if (Found == Object.end())
            {
                return nullptr;
            }
            return &Found->second;
        }

        /**
         * @brief 从 HTTP 分隔符之后解析 JSON 正文。
         * @param Response 借用的响应文本。
         * @return 解析成功时返回 JSON 值；缺少分隔符或解析失败时返回空值。
         */
        [[nodiscard]] auto ParseOperationsBody(const std::string_view Response)
            -> std::optional<glz::generic>
        {
            const auto HeaderEnd = Response.find("\r\n\r\n");
            if (HeaderEnd == std::string_view::npos)
            {
                return std::nullopt;
            }
            glz::generic Document;
            if (glz::read_json(Document, Response.substr(HeaderEnd + 4U)))
            {
                return std::nullopt;
            }
            return Document;
        }

        /**
         * @brief 查找成功响应中的 items 数组并记录结构状态。
         * @param Document 借用的 JSON 文档。
         * @param[out] State 接收成功或结构不匹配的说明。
         * @return 匹配时返回借用的数组指针，否则返回空指针。
         * @note 使用指针期间原文档须保持有效且不发生使其失效的修改。
         */
        [[nodiscard]] auto FindOperationsItems(const glz::generic& Document, std::string& State)
            -> const glz::generic*
        {
            if (!Document.is_object())
            {
                State = "root not object";
                return nullptr;
            }
            const auto* Status = FindJsonValue(Document, "status");
            if (Status == nullptr)
            {
                State = "missing status";
                return nullptr;
            }
            if (!Status->is_string())
            {
                State = "status not string";
                return nullptr;
            }
            const auto StatusText = std::string_view(Status->get<std::string>());
            if (StatusText != "ok")
            {
                State = "status=" + std::string(StatusText);
                return nullptr;
            }
            const auto* Value = FindJsonValue(Document, "value");
            if (Value == nullptr)
            {
                State = "missing value";
                return nullptr;
            }
            if (!Value->is_object())
            {
                State = "value not object";
                return nullptr;
            }
            const auto* Items = FindJsonValue(*Value, "items");
            if (Items == nullptr)
            {
                State = "missing items";
                return nullptr;
            }
            if (!Items->is_array())
            {
                State = "items not array";
                return nullptr;
            }
            State = "ok";
            return Items;
        }

        /**
         * @brief 从会话和账户响应中判断资源是否排空。
         * @param Sessions 借用的会话 HTTP 响应。
         * @param Accounts 借用的账户 HTTP 响应。
         * @param[in,out] Observation 接收解析状态和各账户活动计数。
         * @return 两份响应有效、会话为空且账户非空并全部无活动会话时返回 true，否则返回 false。
         */
        [[nodiscard]] auto OperationsResourcesEmpty(const std::string_view Sessions,
                                                    const std::string_view Accounts,
                                                    OperationsDrainObservation& Observation)
            -> bool
        {
            Observation.SessionItemCount.reset();
            Observation.SessionItemsState = "unknown";
            Observation.AccountsItemsParsed = false;
            Observation.AccountItemsState = "unknown";
            Observation.AccountActiveSessions.clear();
            const auto SessionsDocument = ParseOperationsBody(Sessions);
            const auto AccountsDocument = ParseOperationsBody(Accounts);
            bool Empty = true;
            if (!SessionsDocument)
            {
                Observation.SessionItemsState = "parse failed";
                Empty = false;
            }
            else
            {
                const auto* SessionItems =
                    FindOperationsItems(*SessionsDocument, Observation.SessionItemsState);
                if (SessionItems == nullptr)
                {
                    Empty = false;
                }
                else
                {
                    Observation.SessionItemCount = SessionItems->get_array().size();
                    Empty = Empty && SessionItems->get_array().empty();
                }
            }
            if (!AccountsDocument)
            {
                Observation.AccountItemsState = "parse failed";
                Empty = false;
            }
            else
            {
                const auto* AccountItems =
                    FindOperationsItems(*AccountsDocument, Observation.AccountItemsState);
                if (AccountItems == nullptr)
                {
                    Empty = false;
                }
                else
                {
                    Observation.AccountsItemsParsed = true;
                    Empty = Empty && !AccountItems->get_array().empty();
                    for (const auto& Account : AccountItems->get_array())
                    {
                        const auto* ActiveSessions = FindJsonValue(Account, "active_sessions");
                        if (ActiveSessions == nullptr)
                        {
                            Observation.AccountActiveSessions.emplace_back("missing");
                            Empty = false;
                            continue;
                        }
                        if (ActiveSessions->is_string())
                        {
                            const auto& Decimal = ActiveSessions->get<std::string>();
                            std::uint64_t Count = 0U;
                            const auto [End, ParseError] =
                                std::from_chars(Decimal.data(), Decimal.data() + Decimal.size(), Count);
                            if (ParseError != std::errc{} || End != Decimal.data() + Decimal.size())
                            {
                                Observation.AccountActiveSessions.emplace_back("invalid decimal");
                                Empty = false;
                                continue;
                            }
                            Observation.AccountActiveSessions.push_back(std::to_string(Count));
                            Empty = Empty && Count == 0U;
                            continue;
                        }
                        if (!ActiveSessions->is_number())
                        {
                            Observation.AccountActiveSessions.emplace_back("non-number");
                            Empty = false;
                            continue;
                        }
                        Observation.AccountActiveSessions.push_back(
                            std::to_string(ActiveSessions->get_number()));
                        Empty = Empty && ActiveSessions->get_number() == 0.0;
                    }
                }
            }
            return Empty;
        }

        /**
         * @brief 向本机 Operations 服务发送一次 GET 查询。
         * @param Port 本机监听端口。
         * @param Target 借用的查询目标。
         * @return 保存连接、请求写入和响应读取状态的观察结果。
         * @note 同步连接不受读取轮询超时中断。
         */
        [[nodiscard]] auto ReadOperationsQuery(const std::uint16_t Port, const std::string_view Target)
            -> OperationsQuery
        {
            OperationsQuery Result;
            Result.Target = Target;
            Net::io_context Io;
            Tcp::socket Socket(Io);
            if (!Connect(Socket, Port, &Result.Error))
            {
                return Result;
            }
            Result.Connected = true;
            const auto Request = "GET " + std::string(Target) +
                "?correlation=1 HTTP/1.1\r\n"
                "Host: 127.0.0.1:" +
                std::to_string(Port) +
                "\r\n"
                "Connection: close\r\n\r\n";
            if (!WriteAll(Socket, Request))
            {
                CloseSocket(Socket);
                return Result;
            }
            Result.RequestWritten = true;
            Result.Read = ReadUntilClose(Socket);
            CloseSocket(Socket);
            return Result;
        }

    } // namespace

    inline auto OperationsQuery::StatusLine() const
        -> std::string
    {
        if (Read.Bytes.empty())
        {
            return "none";
        }
        const auto LineEnd = Read.Bytes.find("\r\n");
        if (LineEnd == std::string::npos)
        {
            return "partial";
        }
        return Read.Bytes.substr(0, LineEnd);
    }

    inline auto OperationsQuery::Description() const
        -> std::string
    {
        std::string Result = Target;
        Result.append(" status=").append(StatusLine());
        if (Error)
        {
            Result.append(" error=").append(Error.message());
        }
        else if (!Connected)
        {
            Result.append(" error=connect failed");
        }
        else if (!RequestWritten)
        {
            Result.append(" error=write failed");
        }
        else if (Read.TimedOut)
        {
            Result.append(" error=timeout");
        }
        else if (Read.Error)
        {
            Result.append(" error=read: ").append(Read.Error.message());
        }
        else if (!Read.Closed)
        {
            Result.append(" error=incomplete");
        }
        Result.append(" bytes=").append(std::to_string(Read.Bytes.size()));
        return Result;
    }

    inline auto OperationsDrainObservation::Description() const
        -> std::string
    {
        std::string Result = Sessions.Description();
        Result.append(" sessions_items=");
        if (SessionItemCount)
        {
            Result.append(std::to_string(*SessionItemCount));
        }
        else
        {
            Result.append(SessionItemsState);
        }
        Result.append("; ").append(Accounts.Description());
        Result.append(" accounts_active_sessions=");
        if (!AccountsItemsParsed)
        {
            return Result.append(AccountItemsState);
        }
        Result.push_back('[');
        for (std::size_t Index = 0; Index < AccountActiveSessions.size(); ++Index)
        {
            if (Index != 0U)
            {
                Result.append(", ");
            }
            Result.append(AccountActiveSessions[Index]);
        }
        return Result.append("]");
    }

    /**
     * @brief 读取管理接口报告的会话状态。
     * @param Port 管理接口监听的端口。
     * @return 会话查询的状态、字节和解析单元格。
     */
    inline auto ReadOperationsSessions(const std::uint16_t Port)
        -> OperationsQuery
    {
        return ReadOperationsQuery(Port, "/Operations/Sessions");
    }

    /**
     * @brief 读取管理接口报告的账户状态。
     * @param Port 管理接口监听的端口。
     * @return 账户查询的状态、字节和解析单元格。
     */
    inline auto ReadOperationsAccounts(const std::uint16_t Port)
        -> OperationsQuery
    {
        return ReadOperationsQuery(Port, "/Operations/Accounts");
    }

    /**
     * @brief 轮询管理接口直至会话和账户资源清空。
     * @param Port 管理接口监听的端口。
     * @param Timeout 等待资源清空的最长时间。
     * @param[out] Last 可选接收最后一次观察；超时或成功时均写入。
     * @return 截止前观察到资源清空时返回 true，否则返回 false。
     */
    inline auto WaitForResourcesEmpty(const std::uint16_t Port, const std::chrono::milliseconds Timeout,
                                      OperationsDrainObservation* Last)
        -> bool
    {
        const auto Deadline = std::chrono::steady_clock::now() + Timeout;
        while (std::chrono::steady_clock::now() < Deadline)
        {
            auto Sessions = ReadOperationsSessions(Port);
            auto Accounts = ReadOperationsAccounts(Port);
            OperationsDrainObservation Current;
            Current.Sessions = std::move(Sessions);
            Current.Accounts = std::move(Accounts);
            const auto Empty =
                OperationsResourcesEmpty(Current.Sessions.Read.Bytes, Current.Accounts.Read.Bytes, Current);
            if (Last != nullptr)
            {
                *Last = std::move(Current);
            }
            if (Empty)
            {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return false;
    }
} // namespace Prism::Testing::HttpForward
