/**
 * @file SocksOps.hpp
 * @brief SOCKS5 入口 Operations 查询的 inline 封装。
 */
#pragma once
#include "SocksCore.hpp"
#include <glaze/glaze.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <array>
#include <charconv>
#include <chrono>
#include <optional>
#include <string>
#include <thread>

namespace Prism::Testing::Socks5AccountIngress
{

    namespace
    {

        namespace Net = boost::asio;
        using Tcp = Net::ip::tcp;
        using Clock = std::chrono::steady_clock;
        using TimePoint = Clock::time_point;

        /** @brief 查询和命令操作共用的等待时长。 */
        inline constexpr auto OperationsWaitTimeout = std::chrono::seconds{4};

        /**
         * @brief 连接本机 Operations 端口并尝试切换为非阻塞模式。
         * @param Socket 借用的套接字；调用方负责关闭。
         * @param Port 本机监听端口。
         * @param Deadline 连接返回后检查的绝对截止时间。
         * @return 连接成功、检查时未超时且非阻塞设置成功时返回 true，否则返回 false。
         * @note 同步 connect 本身不会被 Deadline 中断。
         */
        [[nodiscard]] auto OperationsConnectSocket(Tcp::socket& Socket, const std::uint16_t Port,
                                                   const TimePoint Deadline)
            -> bool
        {
            boost::system::error_code Error;
            Socket.connect(Tcp::endpoint(Net::ip::address_v4::loopback(), Port), Error);
            if (Error || Clock::now() >= Deadline)
            {
                return false;
            }
            Socket.non_blocking(true, Error);
            return !Error;
        }

        /**
         * @brief 按截止时间检查重试并尝试写完整段请求。
         * @param Socket 借用的非阻塞套接字。
         * @param Bytes 借用至调用返回的请求字节。
         * @param Deadline 写入重试使用的绝对截止时间。
         * @return 全部写入时返回 true；超时或写入失败返回 false，可能已写出部分数据。
         */
        [[nodiscard]] auto OperationsWriteAll(Tcp::socket& Socket, const std::string_view Bytes,
                                              const TimePoint Deadline)
            -> bool
        {
            std::size_t Offset = 0;
            while (Offset < Bytes.size())
            {
                if (Clock::now() >= Deadline)
                {
                    return false;
                }
                boost::system::error_code Error;
                const auto Count =
                    Socket.write_some(Net::buffer(Bytes.data() + Offset, Bytes.size() - Offset), Error);
                if (!Error)
                {
                    if (Count == 0U)
                    {
                        return false;
                    }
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
            return true;
        }

        /**
         * @brief 读取响应直到 EOF、错误或截止时间。
         * @param Socket 借用的非阻塞套接字。
         * @param Deadline 读取重试使用的绝对截止时间。
         * @return 已收到的响应；错误或超时也可能返回部分数据。
         * @note Deadline 不会中断阻塞式 read_some。
         */
        [[nodiscard]] auto OperationsReadUntilClose(Tcp::socket& Socket, const TimePoint Deadline)
            -> std::string
        {
            std::array<char, 4096> Buffer{};
            std::string Response;
            while (Clock::now() < Deadline)
            {
                boost::system::error_code Error;
                const auto Count = Socket.read_some(Net::buffer(Buffer), Error);
                if (Count != 0U)
                {
                    Response.append(Buffer.data(), Count);
                }
                if (!Error)
                {
                    continue;
                }
                if (Error == Net::error::eof)
                {
                    return Response;
                }
                if (Error == Net::error::would_block || Error == Net::error::try_again)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    continue;
                }
                return Response;
            }
            return Response;
        }

        /**
         * @brief 尝试双向关闭并关闭套接字。
         * @param Socket 将被关闭的套接字。
         * @note 忽略 shutdown 与 close 错误。
         */
        auto OperationsCloseSocket(Tcp::socket& Socket) noexcept
            -> void
        {
            boost::system::error_code Error;
            Socket.shutdown(Tcp::socket::shutdown_both, Error);
            Socket.close(Error);
        }

        /**
         * @brief 向本机 Operations 服务发送一条原始请求。
         * @param Port 本机监听端口。
         * @param Wire 借用至调用返回的请求字节。
         * @param Deadline 写入和读取重试使用的绝对截止时间。
         * @return 收到的响应；连接或写入失败时为空，读取失败或超时可能返回部分数据。
         * @note 初始同步连接不受 Deadline 中断。
         */
        [[nodiscard]] auto SendOperationsWire(const std::uint16_t Port, const std::string_view Wire,
                                              const TimePoint Deadline)
            -> std::string
        {
            Net::io_context Io;
            Tcp::socket Socket(Io);
            if (!OperationsConnectSocket(Socket, Port, Deadline) ||
                !OperationsWriteAll(Socket, Wire, Deadline))
            {
                OperationsCloseSocket(Socket);
                return {};
            }
            auto Response = OperationsReadUntilClose(Socket, Deadline);
            OperationsCloseSocket(Socket);
            return Response;
        }

        /**
         * @brief 在 HTTP 正文中搜索命令令牌文本。
         * @param Response 借用的完整或部分响应文本。
         * @return 找到 64 个十六进制字符的令牌时返回副本，否则返回空值。
         * @note 此辅助函数按文本搜索，不解析 JSON。
         */
        [[nodiscard]] auto ReadOperationsCommandToken(const std::string_view Response)
            -> std::optional<std::string>
        {
            constexpr std::string_view Key{"\"command_token\":\""};
            const auto HeaderEnd = Response.find("\r\n\r\n");
            if (HeaderEnd == std::string_view::npos)
            {
                return std::nullopt;
            }
            const auto Begin = Response.find(Key, HeaderEnd + 4U);
            if (Begin == std::string_view::npos)
            {
                return std::nullopt;
            }
            const auto First = Begin + Key.size();
            const auto End = Response.find('"', First);
            if (End == std::string_view::npos || End - First != 64U)
            {
                return std::nullopt;
            }
            for (const auto Character : Response.substr(First, End - First))
            {
                const auto IsDigit = Character >= '0' && Character <= '9';
                const auto IsLowerHex = Character >= 'a' && Character <= 'f';
                const auto IsUpperHex = Character >= 'A' && Character <= 'F';
                if (!IsDigit && !IsLowerHex && !IsUpperHex)
                {
                    return std::nullopt;
                }
            }
            return std::string(Response.substr(First, End - First));
        }

        /**
         * @brief 请求 Bootstrap 并从响应中搜索命令令牌。
         * @param Port 本机 Operations 监听端口。
         * @param Deadline 请求重试使用的绝对截止时间。
         * @return 找到合法长度和字符的令牌时返回副本，否则返回空值。
         */
        [[nodiscard]] auto ReadOperationsCommandToken(const std::uint16_t Port, const TimePoint Deadline)
            -> std::optional<std::string>
        {
            const auto Authority = "127.0.0.1:" + std::to_string(Port);
            const auto Wire =
                "GET /Operations/Bootstrap HTTP/1.1\r\nHost: " + Authority + "\r\nConnection: close\r\n\r\n";
            return ReadOperationsCommandToken(SendOperationsWire(Port, Wire, Deadline));
        }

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
         * @brief 查找成功响应中的 items 数组。
         * @param Document 借用的 JSON 文档。
         * @return 匹配时返回借用的数组指针；状态或结构不匹配时返回空指针。
         * @note 使用指针期间原文档须保持有效且不发生使其失效的修改。
         */
        [[nodiscard]] auto FindOperationsItems(const glz::generic& Document)
            -> const glz::generic*
        {
            const auto* Status = FindJsonValue(Document, "status");
            if (Status == nullptr || !Status->is_string() || Status->get<std::string>() != "ok")
            {
                return nullptr;
            }
            const auto* Value = FindJsonValue(Document, "value");
            if (Value == nullptr || !Value->is_object())
            {
                return nullptr;
            }
            const auto* Items = FindJsonValue(*Value, "items");
            if (Items == nullptr || !Items->is_array())
            {
                return nullptr;
            }
            return Items;
        }

        /**
         * @brief 检查账户和会话快照是否达到预期活动状态。
         * @param Snapshot 包含两份 HTTP 响应的快照。
         * @param Active 是否期望存在一个活动会话。
         * @return 账户数、会话数和活动计数均匹配时返回 true，否则返回 false。
         */
        [[nodiscard]] auto MatchesOperations(const OperationsSnapshot& Snapshot, const bool Active)
            -> bool
        {
            const auto Accounts = ParseOperationsBody(Snapshot.Accounts);
            const auto Sessions = ParseOperationsBody(Snapshot.Sessions);
            if (!Accounts || !Sessions)
            {
                return false;
            }

            const auto* AccountItems = FindOperationsItems(*Accounts);
            const auto* SessionItems = FindOperationsItems(*Sessions);
            if (AccountItems == nullptr || SessionItems == nullptr)
            {
                return false;
            }
            if (AccountItems->get_array().size() != 1U)
            {
                return false;
            }
            unsigned int ExpectedSessionCount = 0U;
            if (Active)
            {
                ExpectedSessionCount = 1U;
            }
            if (SessionItems->get_array().size() != ExpectedSessionCount)
            {
                return false;
            }

            const auto* ActiveSessions = FindJsonValue(AccountItems->get_array().front(), "active_sessions");
            if (ActiveSessions == nullptr)
            {
                return false;
            }
            std::string_view Expected = "0";
            if (Active)
            {
                Expected = "1";
            }
            if (ActiveSessions->is_string())
            {
                const auto& Decimal = ActiveSessions->get<std::string>();
                std::uint64_t Count = 0U;
                const auto [End, ParseError] =
                    std::from_chars(Decimal.data(), Decimal.data() + Decimal.size(), Count);
                if (ParseError != std::errc{} || End != Decimal.data() + Decimal.size())
                {
                    return false;
                }
                unsigned int ExpectedCount = 0U;
                if (Active)
                {
                    ExpectedCount = 1U;
                }
                return Count == ExpectedCount;
            }
            if (!ActiveSessions->is_number())
            {
                return false;
            }
            double ExpectedNumber = 0.0;
            if (Active)
            {
                ExpectedNumber = 1.0;
            }
            return ActiveSessions->get_number() == ExpectedNumber;
        }

        /** @brief 借用一次同步请求的方法和目标。 */
        struct OperationsRequest final
        {
            /** @brief 调用期间保持有效的方法文本。 */
            std::string_view Method;
            /** @brief 调用期间保持有效的目标文本。 */
            std::string_view Target;
        };

        /**
         * @brief 组装并发送 Operations 请求。
         * @param Port 本机监听端口。
         * @param RequestValue 借用至调用返回的方法和目标。
         * @param Deadline 请求重试使用的绝对截止时间。
         * @return 收到的响应；令牌获取、连接或写入失败时为空，读取可能不完整。
         * @note GET 无条件追加 ?correlation=1；POST 先获取令牌。
         */
        [[nodiscard]] auto SendOperations(const std::uint16_t Port, const OperationsRequest RequestValue,
                                          const TimePoint Deadline)
            -> std::string
        {
            std::string Authorization;
            if (RequestValue.Method == "POST")
            {
                const auto Token = ReadOperationsCommandToken(Port, Deadline);
                if (!Token)
                {
                    return {};
                }
                Authorization = "Authorization: Bearer " + *Token + "\r\n";
            }
            auto Target = std::string(RequestValue.Target);
            if (RequestValue.Method == "GET")
            {
                Target += "?correlation=1";
            }
            std::string Wire = std::string(RequestValue.Method) + " " + Target +
                " HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(Port) + "\r\nConnection: close\r\n" +
                Authorization;
            if (RequestValue.Method == "POST")
            {
                Wire += "Content-Length: 0\r\n";
            }
            Wire += "\r\n";
            return SendOperationsWire(Port, Wire, Deadline);
        }

        /**
         * @brief 发送一次 Operations GET 查询。
         * @param Port 本机监听端口。
         * @param Target 借用至调用返回的请求目标。
         * @param Deadline 请求重试使用的绝对截止时间。
         * @return 收到的响应；失败时可能为空或不完整。
         */
        [[nodiscard]] auto QueryOperations(const std::uint16_t Port, const std::string_view Target,
                                           const TimePoint Deadline)
            -> std::string
        {
            return SendOperations(Port, OperationsRequest{"GET", Target}, Deadline);
        }

    } // namespace

    inline auto Socks5AccountIngressFixture::WaitForOperations(const bool Active)
        -> OperationsWaitResult
    {
        OperationsWaitResult Result;
        if (State_ == nullptr)
        {
            return Result;
        }

        const auto Deadline = Clock::now() + OperationsWaitTimeout;
        while (Clock::now() < Deadline)
        {
            OperationsSnapshot Current;
            Current.Accounts = QueryOperations(State_->OperationsPort(), "/Operations/Accounts", Deadline);
            Current.Sessions = QueryOperations(State_->OperationsPort(), "/Operations/Sessions", Deadline);
            Result.Last = Current;
            if (MatchesOperations(Current, Active))
            {
                Result.Matched = true;
                return Result;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return Result;
    }

    inline auto Socks5AccountIngressFixture::CommandOperations(const std::string_view Target)
        -> std::string
    {
        if (State_ == nullptr)
        {
            return {};
        }
        return SendOperations(State_->OperationsPort(), OperationsRequest{"POST", Target},
                              Clock::now() + OperationsWaitTimeout);
    }

    inline auto Socks5AccountIngressFixture::QueryCommandOperation(const std::uint64_t Operation)
        -> std::string
    {
        if (State_ == nullptr || Operation == 0U)
        {
            return {};
        }
        const auto Target = "/Operations/Operations/" + std::to_string(Operation);
        return QueryOperations(State_->OperationsPort(), Target, Clock::now() + OperationsWaitTimeout);
    }
} // namespace Prism::Testing::Socks5AccountIngress
