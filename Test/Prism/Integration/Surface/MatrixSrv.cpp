/**
 * @file MatrixSrv.cpp
 * @brief Mihomo 矩阵使用的回环 HTTP 文件目标。
 * @details 会话在异步回调期间保持存活。
 */
#include <boost/asio.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace net = boost::asio;

namespace
{
    constexpr std::size_t MaxRequestBytes = 16 * 1024;
    constexpr std::size_t FileChunkBytes = 64 * 1024;

    /**
     * @brief 检查目标路径相对根目录的词法位置。
     * @param Root 作为基准的路径。
     * @param Target 待检查的路径。
     * @return 相对路径非空、非绝对且首个分量不是上级目录时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsWithinRoot(const std::filesystem::path& Root, const std::filesystem::path& Target)
        -> bool
    {
        const auto Relative = Target.lexically_relative(Root);
        return !Relative.empty() && !Relative.is_absolute() && *Relative.begin() != "..";
    }

    /** @brief 处理一个矩阵文件目标连接及其异步读写。 */
    class MatrixFileSession final : public std::enable_shared_from_this<MatrixFileSession>
    {
    public:
        /**
         * @brief 接收已建立的连接和文件根目录。
         * @param Socket 按值移交的客户端连接。
         * @param Root 按值接收的文件根目录。
         */
        MatrixFileSession(net::ip::tcp::socket Socket, std::filesystem::path Root)
            : Socket_(std::move(Socket)), Strand_(net::make_strand(Socket_.get_executor())),
              Root_(std::move(Root))
        {
        }

        /** @brief 开始异步读取请求头。 */
        auto Start()
            -> void
        {
            ReadRequest();
        }

    private:
        /** @brief 提交请求头读取；回调持有会话。 */
        auto ReadRequest()
            -> void
        {
            auto Self = shared_from_this();
            net::async_read_until(Socket_, net::dynamic_buffer(Request_, MaxRequestBytes), "\r\n\r\n",
                net::bind_executor(Strand_,
                    [Self](const boost::system::error_code& ErrorCode, std::size_t)
                    {
                        if (!ErrorCode)
                        {
                            Self->HandleRequest();
                        }
                    }));
        }

        /** @brief 解析 GET 请求并准备文件或错误响应。 */
        auto HandleRequest()
            -> void
        {
            const auto LineEnd = Request_.find("\r\n");
            if (LineEnd == std::string::npos)
            {
                SendResponse("400 Bad Request", {});
                return;
            }

            const std::string_view RequestLine(Request_.data(), LineEnd);
            const auto FirstSpace = RequestLine.find(' ');
            auto SecondSpace = std::string_view::npos;
            if (FirstSpace != std::string_view::npos)
            {
                SecondSpace = RequestLine.find(' ', FirstSpace + 1);
            }
            if (FirstSpace == std::string_view::npos || SecondSpace == std::string_view::npos ||
                RequestLine.substr(0, FirstSpace) != "GET")
            {
                SendResponse("400 Bad Request", {});
                return;
            }

            auto RequestPath = RequestLine.substr(FirstSpace + 1, SecondSpace - FirstSpace - 1);
            const auto QueryStart = RequestPath.find('?');
            RequestPath = RequestPath.substr(0, QueryStart);
            if (RequestPath.empty() || RequestPath.front() != '/' ||
                RequestPath.find('\\') != std::string_view::npos)
            {
                SendResponse("404 Not Found", {});
                return;
            }

            std::error_code FileError;
            const auto Candidate = Root_ / std::filesystem::path(RequestPath.substr(1));
            const auto Resolved = std::filesystem::weakly_canonical(Candidate, FileError);
            if (FileError || !IsWithinRoot(Root_, Resolved))
            {
                SendResponse("404 Not Found", {});
                return;
            }

            File_.open(Resolved, std::ios::binary);
            if (!File_.is_open())
            {
                SendResponse("404 Not Found", {});
                return;
            }
            File_.seekg(0, std::ios::end);
            const auto Size = File_.tellg();
            File_.seekg(0, std::ios::beg);
            if (Size < 0)
            {
                SendResponse("500 Internal Server Error", {});
                return;
            }

            Response_ = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                std::to_string(Size) + "\r\nConnection: close\r\n\r\n";
            WriteResponse();
        }

        /**
         * @brief 构造并发送带有给定正文的响应。
         * @param Status HTTP 状态文本，仅在调用期间借用。
         * @param Body 响应正文，仅在调用期间借用。
         */
        auto SendResponse(std::string_view Status, std::string_view Body)
            -> void
        {
            if (File_.is_open())
            {
                File_.close();
            }
            Response_ = "HTTP/1.1 " + std::string(Status) +
                "\r\nContent-Length: " + std::to_string(Body.size()) + "\r\nConnection: close\r\n\r\n" +
                std::string(Body);
            WriteResponse();
        }

        /** @brief 异步写出响应；成功且文件已打开时继续发送文件。 */
        auto WriteResponse()
            -> void
        {
            auto Self = shared_from_this();
            net::async_write(Socket_, net::buffer(Response_),
                net::bind_executor(Strand_,
                    [Self](const boost::system::error_code& ErrorCode, std::size_t)
                    {
                        if (!ErrorCode && Self->File_.is_open())
                        {
                            Self->WriteFileChunk();
                        }
                    }));
        }

        /** @brief 读取并异步发送下一块文件内容。 */
        auto WriteFileChunk()
            -> void
        {
            auto Self = shared_from_this();
            File_.read(FileBuffer_.data(), static_cast<std::streamsize>(FileBuffer_.size()));
            const auto BytesRead = static_cast<std::size_t>(File_.gcount());
            if (BytesRead == 0)
            {
                return;
            }
            net::async_write(Socket_, net::buffer(FileBuffer_.data(), BytesRead),
                net::bind_executor(Strand_,
                    [Self](const boost::system::error_code& ErrorCode, std::size_t)
                    {
                        if (!ErrorCode)
                        {
                            Self->WriteFileChunk();
                        }
                    }));
        }

        /** @brief 当前客户端连接。 */
        net::ip::tcp::socket Socket_;
        /** @brief 串行执行当前连接的异步回调。 */
        net::strand<net::any_io_executor> Strand_;
        /** @brief 文件访问根目录。 */
        std::filesystem::path Root_;
        /** @brief 接收请求头的缓冲。 */
        std::string Request_;
        /** @brief 写出响应头和非文件正文的缓冲。 */
        std::string Response_;
        /** @brief 本次异步文件写入借用的块缓冲。 */
        std::array<char, FileChunkBytes> FileBuffer_{};
        /** @brief 当前打开的响应文件。 */
        std::ifstream File_;
    };

    /** @brief 管理矩阵文件服务的下一次异步接收。 */
    struct MatrixFileAcceptor final
    {
        /** @brief 借用的监听器。 */
        net::ip::tcp::acceptor& Acceptor;
        /** @brief 借用的事件循环。 */
        net::io_context& IoContext;
        /** @brief 借用的文件根目录。 */
        const std::filesystem::path& Root;

        /**
         * @brief 接收连接；成功时启动会话并继续接收，失败时停止。
         * @details 对象及引用须有效直至回调结束。
         */
        auto AcceptNext()
            -> void
        {
            Acceptor.async_accept(IoContext,
                [this](const boost::system::error_code& ErrorCode, net::ip::tcp::socket Socket)
                {
                    if (ErrorCode)
                        return;
                    std::make_shared<MatrixFileSession>(std::move(Socket), Root)->Start();
                    AcceptNext();
                });
        }
    };
} // namespace

auto main(int ArgumentCount, char** Arguments)
    -> int
{
    if (ArgumentCount < 2)
    {
        std::cerr << "usage: PrismMatrixFileServer <root_dir> [port] [threads]\n";
        return 1;
    }

    try
    {
        const auto Root = std::filesystem::canonical(Arguments[1]);
        auto PortValue = 18080UL;
        if (ArgumentCount > 2)
        {
            PortValue = std::stoul(Arguments[2]);
        }
        auto ThreadValue = 8UL;
        if (ArgumentCount > 3)
        {
            ThreadValue = std::stoul(Arguments[3]);
        }
        if (PortValue == 0 || PortValue > 65535 || ThreadValue == 0 || ThreadValue > 64)
        {
            std::cerr << "port must be 1..65535 and threads must be 1..64\n";
            return 2;
        }

        net::io_context IoContext;
        net::ip::tcp::acceptor Acceptor(IoContext,
            net::ip::tcp::endpoint(net::ip::make_address("127.0.0.1"),
                static_cast<std::uint16_t>(PortValue)));

        MatrixFileAcceptor FileAcceptor{Acceptor, IoContext, Root};
        FileAcceptor.AcceptNext();

        std::vector<std::thread> ThreadPool;
        ThreadPool.reserve(static_cast<std::size_t>(ThreadValue));
        for (unsigned long Index = 0; Index < ThreadValue; ++Index)
        {
            ThreadPool.emplace_back([&IoContext] { IoContext.run(); });
        }
        std::cerr << "Prism matrix file server listening on " << PortValue << ", root=" << Root.string()
                  << ", threads=" << ThreadValue << '\n';
        for (auto& Thread : ThreadPool)
        {
            Thread.join();
        }
    }
    catch (const std::exception& Failure)
    {
        std::cerr << "Prism matrix file server failed: " << Failure.what() << '\n';
        return 3;
    }
    return 0;
}
