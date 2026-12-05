/**
 * @file Handshake.hpp
 * @brief WebSocket HTTP Upgrade 握手与超读数据保留。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Ws/Detail/Codec.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/Session.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/Transport.hpp>

namespace Prism::Ws::Detail
{

    namespace Net = boost::asio;

    /**
     * @class Handshake
     * @brief WebSocket HTTP Upgrade 握手 owner。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory>
    class Handshake final
    {
    public:
        /**
         * @brief 借用会话和传输状态建立握手 owner。
         * @param Session 会话状态，须比本对象存活更久。
         * @param Transport 底层读写状态，须比本对象存活更久。
         */
        Handshake(Session<Memory>& Session, Transport<Memory>& Transport)
            : Session_(Session), Transport_(Transport)
        {
        }

        /**
         * @brief 禁止复制握手 owner 及其借用状态。
         * @param 1 不可复制的握手 owner。
         */
        Handshake(const Handshake&) = delete;

        /**
         * @brief 禁止复制赋值握手 owner 及其借用状态。
         * @param 1 不可复制的握手 owner。
         * @return 此赋值操作被禁用，不产生结果。
         */
        auto operator=(const Handshake&)
            -> Handshake& = delete;

        /**
         * @brief 借用会话保存的 Sec-WebSocket-Accept。
         * @return 对会话持有值的只读引用；重新握手或会话销毁后失效。
         */
        [[nodiscard]] auto Accept() const noexcept
            -> const std::string&
        {
            return Session_.Accept();
        }

        /**
         * @brief 客户端发送 Upgrade 请求并等待 101 响应。
         * @param Key 请求中的 WebSocket 密钥，保持有效至协程完成。
         * @param Host 请求的 Host 字段值，保持有效至协程完成。
         * @return 等待握手结束；成功无值，失败返回协议或传输错误。
         */
        [[nodiscard]] auto WriteHandshake(std::string_view Key, std::string_view Host)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!Session_.HasUpstream())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            Prepare();
            const auto KeyValue = std::string(Key);
            const auto HostValue = std::string(Host);
            std::string Header;
            Header.reserve(128 + HostValue.size() + KeyValue.size());
            Header += "GET / HTTP/1.1\r\n";
            Header += "Host: " + HostValue + "\r\n";
            Header += "Upgrade: websocket\r\n";
            Header += "Connection: Upgrade\r\n";
            Header += "Sec-WebSocket-Key: " + KeyValue + "\r\n";
            Header += "Sec-WebSocket-Version: 13\r\n";
            Header += "\r\n";

            const auto Sent = co_await Transport_.SendBytes(AsU8(Header));
            if (Sent.Failure.Failed())
            {
                co_return std::unexpected(Sent.Failure);
            }

            std::array<std::uint8_t, 256> ResponseChunk{};
            std::string Response;
            for (int I = 0; I < 16; ++I)
            {
                const auto Part =
                    co_await Transport_.ReadHandshakeChunk(std::span<std::uint8_t>(ResponseChunk));
                const auto Count = Part.Bytes;
                if (Count > ResponseChunk.size())
                {
                    auto Failure = Part.Failure;
                    if (!Failure.Failed())
                    {
                        co_return ProtocolFailure(Error::BadLength);
                    }
                    co_return std::unexpected(Failure);
                }
                Response.append(reinterpret_cast<const char*>(ResponseChunk.data()), Count);
                if (Part.Failure.Failed())
                {
                    co_return std::unexpected(Part.Failure);
                }
                if (Count == 0)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                }
                if (Response.find("\r\n\r\n") != std::string::npos)
                {
                    break;
                }
            }

            const auto HeaderEnd = Response.find("\r\n\r\n");
            const auto StatusEnd = Response.find("\r\n");
            if (HeaderEnd == std::string::npos || StatusEnd == std::string::npos ||
                !IsStatus101(std::string_view(Response).substr(0, StatusEnd)))
            {
                co_return ProtocolFailure(Error::BadMagic);
            }
            const auto Expected = ComputeAccept(KeyValue);
            const auto AcceptValue = HeaderValue(Response, "Sec-WebSocket-Accept");
            if (!AcceptValue || *AcceptValue != Expected)
            {
                co_return ProtocolFailure(Error::BadAuth);
            }
            Transport_.PreserveTail(Response, HeaderEnd + 4);
            Session_.MarkHandshaken(Expected);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 服务端读取 Upgrade 请求并回复 101。
         * @param[out] Key 接收请求密钥，保持有效至协程完成；响应发送失败时也可能已写入。
         * @param ExpectedPath 非空时要求匹配的请求路径，保持有效至协程完成。
         * @param ExpectedHost 非空时要求匹配的 Host 字段值，保持有效至协程完成。
         * @return 等待握手结束；成功无值，失败返回协议或传输错误。
         */
        [[nodiscard]] auto ReadHandshake(std::string& Key, std::string_view ExpectedPath = {},
                                         std::string_view ExpectedHost = {})
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!Session_.HasUpstream())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            Prepare();
            std::array<std::uint8_t, 256> Chunk{};
            std::string Header;
            for (int I = 0; I < 16; ++I)
            {
                const auto Part = co_await Transport_.ReadHandshakeChunk(std::span<std::uint8_t>(Chunk));
                const auto Count = Part.Bytes;
                if (Count > Chunk.size())
                {
                    auto Failure = Part.Failure;
                    if (!Failure.Failed())
                    {
                        co_return ProtocolFailure(Error::BadLength);
                    }
                    co_return std::unexpected(Failure);
                }
                Header.append(reinterpret_cast<const char*>(Chunk.data()), Count);
                if (Part.Failure.Failed())
                {
                    co_return std::unexpected(Part.Failure);
                }
                if (Count == 0)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                }
                if (Header.find("\r\n\r\n") != std::string::npos)
                {
                    break;
                }
            }

            const auto HeaderEnd = Header.find("\r\n\r\n");
            const auto RequestEnd = Header.find("\r\n");
            if (HeaderEnd == std::string::npos || RequestEnd == std::string::npos ||
                !IsGetRequest(std::string_view(Header).substr(0, RequestEnd)))
            {
                co_return ProtocolFailure(Error::BadMagic);
            }

            const auto RequestLine = std::string_view(Header).substr(0, RequestEnd);
            const auto TargetEnd = RequestLine.find(' ', 4);
            if (TargetEnd == std::string_view::npos || TargetEnd <= 4)
            {
                co_return ProtocolFailure(Error::BadMagic);
            }
            if (!ExpectedPath.empty() && RequestLine.substr(4, TargetEnd - 4) != ExpectedPath)
            {
                co_return ProtocolFailure(Error::BadMagic);
            }

            const auto Upgrade = HeaderValue(Header, "Upgrade");
            const auto Connection = HeaderValue(Header, "Connection");
            const auto Host = HeaderValue(Header, "Host");
            const auto KeyHeader = HeaderValue(Header, "Sec-WebSocket-Key");
            const auto Version = HeaderValue(Header, "Sec-WebSocket-Version");
            if (!Upgrade || !ContainsToken(*Upgrade, "websocket") || !Connection ||
                !ContainsToken(*Connection, "upgrade") || !KeyHeader || KeyHeader->empty() || !Version ||
                *Version != "13" ||
                (!ExpectedHost.empty() && (!Host || !EqualInsensitive(Trim(*Host), ExpectedHost))))
            {
                co_return ProtocolFailure(Error::BadMagic);
            }
            Key = std::string(*KeyHeader);

            const auto AcceptValue = ComputeAccept(Key);
            std::string Response = "HTTP/1.1 101 Switching Protocols\r\n";
            Response += "Upgrade: websocket\r\n";
            Response += "Connection: Upgrade\r\n";
            Response += "Sec-WebSocket-Accept: " + AcceptValue + "\r\n";
            Response += "\r\n";
            const auto Sent = co_await Transport_.SendBytes(AsU8(Response));
            if (Sent.Failure.Failed())
            {
                co_return std::unexpected(Sent.Failure);
            }
            Transport_.PreserveTail(Header, HeaderEnd + 4);
            Session_.MarkHandshaken(AcceptValue);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        /**
         * @brief 把协议错误转换为握手失败。
         * @param Value 要映射的 WebSocket 协议错误。
         * @return 携带映射后故障分类的失败值。
         */
        [[nodiscard]] static auto ProtocolFailure(Error Value)
            -> std::unexpected<Prism::Fault::Failure>
        {
            return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::ToCode(Prism::make_error_code(Value))});
        }

        /**
         * @brief 清除上一轮握手、超读数据和流状态。
         */
        auto Prepare()
            -> void
        {
            Session_.BeginHandshake();
            Transport_.Reset();
        }

        /**
         * @brief 去除字符串视图首尾空格和制表符。
         * @param Value 仅在调用期间借用的输入视图。
         * @return 引用 Value 原缓冲的裁剪视图。
         */
        [[nodiscard]] static auto Trim(std::string_view Value) noexcept
            -> std::string_view
        {
            while (!Value.empty() && (Value.front() == ' ' || Value.front() == '\t'))
            {
                Value.remove_prefix(1);
            }
            while (!Value.empty() && (Value.back() == ' ' || Value.back() == '\t'))
            {
                Value.remove_suffix(1);
            }
            return Value;
        }

        /**
         * @brief 忽略 ASCII 大小写比较两个字符串。
         * @param Left 左侧视图，仅本次调用期间借用。
         * @param Right 右侧视图，仅本次调用期间借用。
         * @return 忽略 ASCII 大小写后相同时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto EqualInsensitive(std::string_view Left, std::string_view Right) noexcept
            -> bool
        {
            if (Left.size() != Right.size())
            {
                return false;
            }
            for (std::size_t Index = 0; Index < Left.size(); ++Index)
            {
                const auto Lower = [](char Character) noexcept -> char
                {
                    if (Character >= 'A' && Character <= 'Z')
                    {
                        return static_cast<char>(Character + ('a' - 'A'));
                    }
                    return Character;
                };
                if (Lower(Left[Index]) != Lower(Right[Index]))
                {
                    return false;
                }
            }
            return true;
        }

        /**
         * @brief 查找 HTTP 头字段值。
         * @param Header 仅在调用期间借用的完整头文本。
         * @param Name 仅在调用期间借用的字段名，比较时忽略大小写。
         * @return 找到时返回 Header 内的裁剪视图，否则返回空值。
         */
        [[nodiscard]] static auto HeaderValue(std::string_view Header, std::string_view Name) noexcept
            -> std::optional<std::string_view>
        {
            std::size_t Begin = 0;
            while (Begin < Header.size())
            {
                const auto End = Header.find("\r\n", Begin);
                if (End == std::string_view::npos)
                {
                    return std::nullopt;
                }
                const auto Line = Header.substr(Begin, End - Begin);
                if (Line.empty())
                {
                    return std::nullopt;
                }
                const auto Colon = Line.find(':');
                if (Colon != std::string_view::npos && EqualInsensitive(Trim(Line.substr(0, Colon)), Name))
                {
                    return Trim(Line.substr(Colon + 1));
                }
                Begin = End + 2;
            }
            return std::nullopt;
        }

        /**
         * @brief 检查逗号分隔的 HTTP 令牌列表中是否包含目标。
         * @param Value 仅在调用期间借用的令牌列表。
         * @param Token 仅在调用期间借用的目标令牌。
         * @return 找到忽略大小写相等的令牌时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto ContainsToken(std::string_view Value, std::string_view Token) noexcept
            -> bool
        {
            std::size_t Begin = 0;
            while (Begin <= Value.size())
            {
                const auto End = Value.find(',', Begin);
                std::string_view Part;
                if (End == std::string_view::npos)
                {
                    Part = Trim(Value.substr(Begin));
                }
                else
                {
                    Part = Trim(Value.substr(Begin, End - Begin));
                }
                if (EqualInsensitive(Part, Token))
                {
                    return true;
                }
                if (End == std::string_view::npos)
                {
                    break;
                }
                Begin = End + 1;
            }
            return false;
        }

        /**
         * @brief 判断请求行是否为 HTTP/1.1 GET。
         * @param RequestLine 仅在调用期间借用的请求行。
         * @return 使用 GET 方法和 HTTP/1.1 版本时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsGetRequest(std::string_view RequestLine) noexcept
            -> bool
        {
            return RequestLine.starts_with("GET ") && RequestLine.ends_with(" HTTP/1.1");
        }

        /**
         * @brief 判断状态行是否为 HTTP/1.1 101。
         * @param StatusLine 仅在调用期间借用的状态行。
         * @return 使用 HTTP/1.1 且状态码为 101 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsStatus101(std::string_view StatusLine) noexcept
            -> bool
        {
            return StatusLine.starts_with("HTTP/1.1 ") && StatusLine.size() >= 12 &&
                StatusLine.substr(9, 3) == "101" && (StatusLine.size() == 12 || StatusLine[12] == ' ');
        }

        /** @brief 借用且不拥有的 WebSocket 会话状态。 */
        Session<Memory>& Session_;
        /** @brief 借用且不拥有的底层读写状态。 */
        Transport<Memory>& Transport_;
    };

} // namespace Prism::Ws::Detail
