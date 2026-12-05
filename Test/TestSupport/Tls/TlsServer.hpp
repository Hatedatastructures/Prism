/**
 * @file TlsServer.hpp
 * @brief 测试用内存 BIO TLS 服务端及 DoH 应答构造器。
 * @details 应用数据默认回显，也可交给应答器。
 */

#pragma once

#include <boost/asio.hpp>
#include <boost/system/system_error.hpp>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <array>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Testing::Tls
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace net = boost::asio;

    /** @brief 同步处理借用的应用数据；返回空值表示本次不回复。 */
    using TlsResponder = std::function<std::optional<std::vector<std::byte>>(const std::byte*, std::size_t)>;

    /**
     * @brief 持有 TLS 测试身份的私钥和 SSL_CTX。
     * @details SSL_CTX 持有证书引用。
     */
    class TlsServerIdentity final
    {
    public:
        /**
         * @brief 创建 TLS 1.3 测试身份和自签名证书。
         * @return 创建成功返回身份对象，OpenSSL 初始化检查失败返回空指针。
         * @note C++ 内存分配失败可能抛出异常。
         */
        [[nodiscard]] static auto Create()
            -> std::unique_ptr<TlsServerIdentity>
        {
            auto Identity = std::unique_ptr<TlsServerIdentity>{new TlsServerIdentity{}};
            Identity->Context_.reset(SSL_CTX_new(TLS_method()));
            if (!Identity->Context_)
            {
                return {};
            }
            if (SSL_CTX_set_min_proto_version(Identity->Context_.get(), TLS1_3_VERSION) != 1 ||
                SSL_CTX_set_max_proto_version(Identity->Context_.get(), TLS1_3_VERSION) != 1)
            {
                return {};
            }

            auto KeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>{
                EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), &EVP_PKEY_CTX_free};
            if (!KeyContext || EVP_PKEY_keygen_init(KeyContext.get()) <= 0 ||
                EVP_PKEY_CTX_set_ec_paramgen_curve_nid(KeyContext.get(), NID_X9_62_prime256v1) <= 0)
            {
                return {};
            }

            EVP_PKEY* GeneratedKey = nullptr;
            const int KeygenResult = EVP_PKEY_keygen(KeyContext.get(), &GeneratedKey);
            std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> KeyOwner{GeneratedKey, &EVP_PKEY_free};
            if (KeygenResult <= 0 || !KeyOwner)
            {
                return {};
            }
            Identity->PrivateKey_ = std::move(KeyOwner);

            auto Certificate = std::unique_ptr<X509, decltype(&X509_free)>{X509_new(), &X509_free};
            if (!Certificate || X509_set_version(Certificate.get(), 2) != 1 ||
                ASN1_INTEGER_set(X509_get_serialNumber(Certificate.get()), 1) != 1 ||
                !X509_gmtime_adj(X509_get_notBefore(Certificate.get()), 0) ||
                !X509_gmtime_adj(X509_get_notAfter(Certificate.get()), 3600 * 24))
            {
                return {};
            }

            auto Name =
                std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>{X509_NAME_new(), &X509_NAME_free};
            if (!Name ||
                X509_NAME_add_entry_by_txt(Name.get(), "CN", MBSTRING_ASC,
                                           reinterpret_cast<const unsigned char*>("MockTlsServer"), -1, -1,
                                           0) != 1 ||
                X509_set_subject_name(Certificate.get(), Name.get()) != 1 ||
                X509_set_issuer_name(Certificate.get(), Name.get()) != 1 ||
                X509_set_pubkey(Certificate.get(), Identity->PrivateKey_.get()) != 1 ||
                X509_sign(Certificate.get(), Identity->PrivateKey_.get(), EVP_sha256()) <= 0)
            {
                return {};
            }
            if (SSL_CTX_use_certificate(Identity->Context_.get(), Certificate.get()) != 1 ||
                SSL_CTX_use_PrivateKey(Identity->Context_.get(), Identity->PrivateKey_.get()) != 1)
            {
                return {};
            }
            return Identity;
        }

        /**
         * @brief 借用身份对象持有的 TLS 上下文。
         * @return 上下文指针；身份对象存活期间保持有效。
         */
        [[nodiscard]] auto Context() const noexcept
            -> SSL_CTX*
        {
            return Context_.get();
        }

    private:
        /** @brief 创建等待 Create 填充密钥和上下文的空身份。 */
        TlsServerIdentity() : PrivateKey_(nullptr, &EVP_PKEY_free), Context_(nullptr, &SSL_CTX_free)
        {
        }

        /** @brief 身份持有的测试服务端私钥。 */
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> PrivateKey_;
        /** @brief 持有自签名证书和密钥绑定的 TLS 上下文。 */
        std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> Context_;
    };

    /**
     * @brief 拥有单条测试 TLS 连接的 socket、SSL 状态与内存 BIO。
     * @details SSL 拥有两个 BIO，本对象借用指针。
     */
    class TlsServerConnection final
    {
    public:
        /**
         * @brief 创建单连接 TLS 状态。
         * @param Socket 接管的 TCP 套接字。
         * @param Context 创建 SSL 状态所用的上下文。
         * @param Responder 应答器引用，须保持有效至连接对象销毁。
         */
        TlsServerConnection(net::ip::tcp::socket Socket, SSL_CTX* Context, const TlsResponder& Responder)
            : Socket_(std::move(Socket)), Responder_(Responder), Ssl_(nullptr, &SSL_free)
        {
            /** @brief 构造期间独占维护单个 BIO 的临时所有者。 */
            using BioOwner = std::unique_ptr<BIO, decltype(&BIO_free)>;
            BioOwner ReadBio{BIO_new(BIO_s_mem()), &BIO_free};
            BioOwner WriteBio{BIO_new(BIO_s_mem()), &BIO_free};
            Ssl_.reset(SSL_new(Context));
            if (!ReadBio || !WriteBio || !Ssl_)
            {
                return;
            }

            SSL_set_accept_state(Ssl_.get());
            ReadBio_ = ReadBio.get();
            WriteBio_ = WriteBio.get();
            SSL_set_bio(Ssl_.get(), ReadBio.release(), WriteBio.release());
            Ready_ = true;
        }

        /**
         * @brief 驱动单连接的 TLS 读取和应答循环。
         * @return 等待读取循环结束；连接未就绪时直接返回。
         * @note 连接对象和借用的应答器须保持有效直至任务完成。
         */
        auto Run()
            -> net::awaitable<void>
        {
            if (!Ready_)
            {
                co_return;
            }

            std::array<std::byte, 16384> ReceiveBuffer{};
            std::array<std::byte, 16384> ApplicationBuffer{};
            while (true)
            {
                boost::system::error_code ErrorCode;
                const auto Bytes = co_await Socket_.async_read_some(
                    net::buffer(ReceiveBuffer), net::redirect_error(net::use_awaitable, ErrorCode));
                if (ErrorCode || Bytes == 0)
                {
                    co_return;
                }
                const auto Input = std::span<const std::byte>(ReceiveBuffer.data(), Bytes);
                if (!(co_await ProcessInput(Input, ApplicationBuffer)))
                {
                    co_return;
                }
            }
        }

    private:
        /**
         * @brief 写入密文、推进握手并处理应用数据。
         * @param Input 须活到本次等待结束的密文输入。
         * @param ApplicationBuffer 须活到本次等待结束的应用数据输出缓冲。
         * @return 输入接纳且握手可继续时为 true；BIO 写入、致命握手或握手输出刷新失败时为 false。
         */
        auto ProcessInput(std::span<const std::byte> Input, std::span<std::byte> ApplicationBuffer)
            -> net::awaitable<bool>
        {
            if (BIO_write(ReadBio_, Input.data(), static_cast<int>(Input.size())) <= 0)
            {
                co_return false;
            }
            if (!SSL_is_init_finished(Ssl_.get()))
            {
                const int Result = SSL_do_handshake(Ssl_.get());
                if (Result <= 0)
                {
                    const int Error = SSL_get_error(Ssl_.get(), Result);
                    if (Error != SSL_ERROR_WANT_READ && Error != SSL_ERROR_WANT_WRITE)
                    {
                        co_return false;
                    }
                }
                if (!(co_await FlushOutput()))
                {
                    co_return false;
                }
                if (!SSL_is_init_finished(Ssl_.get()))
                {
                    co_return true;
                }
            }

            while (true)
            {
                const int Bytes = SSL_read(Ssl_.get(), ApplicationBuffer.data(),
                                           static_cast<int>(ApplicationBuffer.size()));
                if (Bytes <= 0)
                {
                    break;
                }
                if (!WriteApplicationData(ApplicationBuffer.data(), static_cast<std::size_t>(Bytes)))
                {
                    break;
                }
                if (!(co_await FlushOutput()))
                {
                    break;
                }
            }
            co_return true;
        }

        /**
         * @brief 通过应答器或默认回显生成应用数据。
         * @param Data 仅在调用期间借用的输入数据。
         * @param Length 输入字节数。
         * @return 无应答器时 SSL 写入成功或应答器返回空值时 true；
         *         显式空应答或 SSL 写入失败时 false。
         */
        auto WriteApplicationData(const std::byte* Data, std::size_t Length)
            -> bool
        {
            if (Responder_)
            {
                auto Reply = Responder_(Data, Length);
                if (!Reply)
                {
                    return true;
                }
                return !Reply->empty() &&
                    SSL_write(Ssl_.get(), Reply->data(), static_cast<int>(Reply->size())) > 0;
            }
            return SSL_write(Ssl_.get(), Data, static_cast<int>(Length)) > 0;
        }

        /**
         * @brief 将 TLS 写 BIO 中的待发送字节刷新到套接字。
         * @return BIO 已无待发送字节时返回 true，套接字写入失败时返回 false。
         */
        auto FlushOutput()
            -> net::awaitable<bool>
        {
            std::array<std::byte, 16384> Buffer{};
            while (true)
            {
                const int Bytes = BIO_read(WriteBio_, Buffer.data(), static_cast<int>(Buffer.size()));
                if (Bytes <= 0)
                {
                    co_return true;
                }

                boost::system::error_code ErrorCode;
                co_await net::async_write(Socket_, net::buffer(Buffer.data(), Bytes),
                                          net::redirect_error(net::use_awaitable, ErrorCode));
                if (ErrorCode)
                {
                    co_return false;
                }
            }
        }

        /** @brief 连接独占持有的已接受 TCP 套接字。 */
        net::ip::tcp::socket Socket_;
        /** @brief 调用方持有的同步应用数据应答器。 */
        const TlsResponder& Responder_;
        /** @brief 独占持有的服务端 TLS 状态。 */
        std::unique_ptr<SSL, decltype(&SSL_free)> Ssl_;
        /** @brief 由 SSL 持有、本对象借用的读取 BIO。 */
        BIO* ReadBio_{nullptr};
        /** @brief 由 SSL 持有、本对象借用的写入 BIO。 */
        BIO* WriteBio_{nullptr};
        /** @brief SSL 和两个 BIO 是否已完整装配。 */
        bool Ready_{false};
    };

    /** @brief 提供有限连接的 TLS 测试服务端入口。 */
    struct TlsServer
    {
        /**
         * @brief 接受有限数量连接并逐条运行 TLS echo 或结构化应答。
         * @param Acceptor TCP 接受器；其生命周期由调用方覆盖整个协程。
         * @param MaxConnections 达到上限后退出。
         * @param Responder 可选应答器；空值使用原样回显，返回 nullopt 时本次不回复。
         * @return 等待顺序处理的连接结束；身份创建失败或已关闭的接受器终止协程。
         * @throws boost::system::system_error 接受连接时发生其他错误。
         * @details 关闭接受器导致的中止正常返回。
         */
        static auto Run(net::ip::tcp::acceptor& Acceptor, int MaxConnections = 1, TlsResponder Responder = {})
            -> net::awaitable<void>
        {
            auto Identity = TlsServerIdentity::Create();
            if (!Identity)
            {
                co_return;
            }

            for (int Index = 0; Index < MaxConnections; ++Index)
            {
                if (!Acceptor.is_open())
                {
                    co_return;
                }
                boost::system::error_code ErrorCode;
                auto Socket =
                    co_await Acceptor.async_accept(net::redirect_error(net::use_awaitable, ErrorCode));
                if (ErrorCode)
                {
                    if (!Acceptor.is_open() && ErrorCode == net::error::operation_aborted)
                    {
                        co_return;
                    }
                    throw boost::system::system_error(ErrorCode);
                }
                TlsServerConnection Connection{std::move(Socket), Identity->Context(), Responder};
                co_await Connection.Run();
            }
        }
    };

    /**
     * @brief 累积 DoH 请求并回送请求正文。
     * @details 正文完成后清空累积状态。
     * @note 仅按区分大小写的 Content-Length 文本读取长度，不解析分块编码。
     */
    class DohResponder final
    {
    public:
        /**
         * @brief 创建使用指定状态行累积请求的 DoH 应答器。
         * @param StatusLine 按值保存的 HTTP 响应状态行。
         */
        explicit DohResponder(std::string StatusLine)
            : State_(std::make_shared<std::string>()), StatusLine_(std::move(StatusLine))
        {
        }

        /**
         * @brief 累积输入并在收齐请求头和正文后构造响应。
         * @param Data 本次输入，调用期间复制。
         * @param Length 本次输入字节数。
         * @return 请求未收齐返回空值；收齐后返回响应，并丢弃本次多余字节。
         */
        auto operator()(const std::byte* Data, std::size_t Length)
            -> std::optional<std::vector<std::byte>>
        {
            State_->append(reinterpret_cast<const char*>(Data), Length);
            const auto HeaderEnd = State_->find("\r\n\r\n");
            if (HeaderEnd == std::string::npos)
            {
                return std::nullopt;
            }

            std::size_t ContentLength = 0;
            if (const auto Position = State_->find("Content-Length:");
                Position != std::string::npos && Position < HeaderEnd)
            {
                const auto* Character = State_->c_str() + Position + 15;
                while (*Character == ' ' || *Character == '\t')
                {
                    ++Character;
                }
                for (; *Character >= '0' && *Character <= '9'; ++Character)
                {
                    ContentLength = ContentLength * 10 + static_cast<std::size_t>(*Character - '0');
                }
            }

            const auto BodyStart = HeaderEnd + 4;
            if (State_->size() < BodyStart + ContentLength)
            {
                return std::nullopt;
            }
            const auto Body = State_->substr(BodyStart, ContentLength);
            State_->clear();

            std::string Response(StatusLine_);
            Response += "\r\nContent-Type: application/dns-message\r\nContent-Length: ";
            Response += std::to_string(Body.size());
            Response += "\r\n\r\n";
            std::vector<std::byte> Output;
            Output.reserve(Response.size() + Body.size());
            for (const auto Character : Response)
            {
                Output.push_back(static_cast<std::byte>(Character));
            }
            for (const auto Character : Body)
            {
                Output.push_back(static_cast<std::byte>(Character));
            }
            return Output;
        }

    private:
        /** @brief 可复制应答器共享的请求累积文本。 */
        std::shared_ptr<std::string> State_;
        /** @brief 构造响应时使用的 HTTP 状态行。 */
        std::string StatusLine_;
    };

    /**
     * @brief 创建可复制的 DoH 应答器；状态在各份 callable 间共享。
     * @param StatusLine 应答 HTTP 状态行。
     * @return 累积分块请求并保留 DNS 正文的应答器。
     */
    inline auto MakeDohResponder(std::string_view StatusLine)
        -> TlsResponder
    {
        return TlsResponder{DohResponder{std::string(StatusLine)}};
    }

} // namespace Prism::Testing::Tls
