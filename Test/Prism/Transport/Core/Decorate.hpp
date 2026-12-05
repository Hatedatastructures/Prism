/**
 * @file Decorate.hpp
 * @brief 传输装饰器测试共享的替身与构造辅助。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <Prism/Transport/IoCarrier.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/PreviewIo.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/ReplayIo.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    /** @brief TLS 握手载体的测试别名。 */
    using Encrypted = Prism::Transport::Encrypted;
    using boost::asio::experimental::awaitable_operators::operator&&;

    /**
     * @brief 重启并驱动事件循环，协程异常在循环退出后重新抛出。
     * @tparam A 协程对象类型。
     * @param Ioc 驱动协程的事件循环。
     * @param Coro 待执行的协程。
     */
    template <typename A>
    auto RunCoro(Net::io_context& Ioc, A Coro)
        -> void
    {
        Ioc.restart();
        std::exception_ptr Exception;
        Net::co_spawn(Ioc, std::move(Coro),
                      [&](std::exception_ptr Error)
                      {
                          Exception = Error;
                      });
        Ioc.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /** @brief 同步完成写入并记录重入深度的测试载体。 */
    class InlineWriteTransport final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建同步交付写入的测试载体。
         * @param Ex 用于载体操作和排队回调的执行器。
         */
        explicit InlineWriteTransport(Net::any_io_executor Ex) : Prism::IoCarrier(Ex), Ex_(std::move(Ex))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Ex_;
        }

        /**
         * @brief 查询是否已向替身交付关闭请求。
         * @return 尚未交付关闭请求时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

        /**
         * @brief 同步交付零字节和取消错误。
         * @param 1 未使用的读取缓冲。
         * @param Handler 接收零字节和取消错误的回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            std::error_code Ec;
            Ec = std::make_error_code(std::errc::operation_canceled);
            {
                std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(Ec)});
                return;
            }
        }

        /**
         * @brief 同步交付最多一字节的写入结果并记录重入深度。
         * @param Buffer 用于确定写入字节数，须保持有效至回调返回。
         * @param Handler 接收零或一字节及成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++CurrentDepth_;
            MaxDepth = std::max(MaxDepth, CurrentDepth_);
            std::size_t Count = 1;
            if (Buffer.empty())
            {
                Count = 0;
            }
            std::move(Handler)(Prism::IoResult{Count, {}});
            --CurrentDepth_;
        }

        /**
         * @brief 标记关闭请求已交付。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;

            return {};
        }

        /**
         * @brief 接收取消请求。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        /** @brief 写入回调交付期间观察到的最大重入深度。 */
        std::size_t MaxDepth{0};

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 当前嵌套的写入调用数。 */
        std::size_t CurrentDepth_{0};
        /** @brief 是否已向替身交付关闭请求。 */
        bool Closed_{false};

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }
    };

    /**
     * @brief 捕获写入字节的内存测试载体。
     */
    class FakeSink final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建记录写入字节的测试载体。
         * @param Ex 用于载体操作和排队回调的执行器。
         */
        explicit FakeSink(Net::any_io_executor Ex) : Prism::IoCarrier(Ex), Ex_(std::move(Ex))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 同步交付零字节和成功结果。
         * @param 1 未使用的读取缓冲。
         * @param Handler 接收零字节和成功结果的回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            OperationFailure.clear();
            {
                std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 保存全部写入字节并同步交付结果。
         * @param IoBuffer 待读取的字节，须保持有效且不变至回调返回。
         * @param Handler 接收缓冲大小和成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte> IoBuffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            OperationFailure.clear();
            Written_.insert(Written_.end(), IoBuffer.begin(), IoBuffer.end());
            {
                std::move(Handler)(
                    Prism::IoResult{IoBuffer.size(), Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 接收关闭请求。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 接收取消请求。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        /** @brief 按写入顺序保存的字节。 */
        std::vector<std::byte> Written_;

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }
    };

    /**
     * @brief 按配置交付读写结果，供 Reliable 组合操作测试使用。
     */
    class ProgrammableMock final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建可配置读写结果的测试载体。
         * @param Ex 用于载体操作和排队回调的执行器。
         */
        explicit ProgrammableMock(Net::any_io_executor Ex) : Prism::IoCarrier(Ex), Ex_(std::move(Ex))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 首次报告配置的字节数，之后交付配置的错误。
         * @param 1 未写入内容的读取缓冲。
         * @param Handler 接收配置的字节数或错误的回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            if (ReadCalls_++ == 0)
            {
                OperationFailure.clear();
                {
                    std::move(Handler)(
                        Prism::IoResult{ReadFirstN_, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }
            OperationFailure = ReadEc_;
            {
                std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 同步报告配置的写入字节数和成功结果。
         * @param 1 未读取内容的写入缓冲。
         * @param Handler 接收配置的字节数和成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            OperationFailure.clear();
            {
                std::move(Handler)(Prism::IoResult{WriteN_, Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 接收关闭请求。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 接收取消请求。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        /** @brief 首次读取报告的字节数。 */
        std::size_t ReadFirstN_{0};
        /** @brief 首次之后读取交付的原生错误码。 */
        std::error_code ReadEc_{};
        /** @brief 每次写入报告的字节数。 */
        std::size_t WriteN_{0};

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 已发起读取的次数。 */
        std::size_t ReadCalls_{0};

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }
    };

    /** @brief 首次读取最多交付三个前缀字节并报告连接重置，后续只报告该错误。 */
    class PartialErrorMock final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建同时报告读取进度和连接重置的测试载体。
         * @param Ex 用于载体操作和排队回调的执行器。
         */
        explicit PartialErrorMock(Net::any_io_executor Ex) : Prism::IoCarrier(Ex), Ex_(std::move(Ex))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 首次复制至多三个字节并报告重置，后续仅读取错误。
         * @param Buffer 接收前缀字节的缓冲，须保持有效至回调返回。
         * @param Handler 接收复制字节数和连接重置错误的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code Error;
            if (Read_)
            {
                Error = std::make_error_code(std::errc::connection_reset);
                {
                    std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(Error)});
                    return;
                }
            }
            Read_ = true;
            const auto Count = (std::min)(Buffer.size(), Payload_.size());
            std::copy(Payload_.begin(), Payload_.begin() + static_cast<std::ptrdiff_t>(Count),
                      Buffer.begin());
            Error = std::make_error_code(std::errc::connection_reset);
            {
                std::move(Handler)(Prism::IoResult{Count, Prism::Fault::FromNative(Error)});
                return;
            }
        }

        /**
         * @brief 同步报告整个写入缓冲已被处理。
         * @param Buffer 用于确定写入字节数，须保持有效至回调返回。
         * @param Handler 接收缓冲大小和成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code Error;
            Error.clear();
            {
                std::move(Handler)(Prism::IoResult{Buffer.size(), Prism::Fault::FromNative(Error)});
                return;
            }
        }

        /**
         * @brief 接收关闭请求。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 接收取消请求。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 首次读取交付的固定前缀。 */
        std::array<std::byte, 3> Payload_{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
        /** @brief 是否已发起首次读取。 */
        bool Read_{false};

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }
    };

    /**
     * @brief 生成 RSA 自签名证书并尝试加载到服务端 SSL 上下文。
     * @param Context 接收证书和私钥的上下文。
     * @details 使用 RSA 2048 适配 TLS 1.3。
     */
    auto LoadSelfSignedCert(Ssl::context& Context)
        -> void
    {
        auto* PrivateKey = EVP_PKEY_new();
        auto* Exponent = BN_new();
        BN_set_word(Exponent, RSA_F4);
        auto* RsaKey = RSA_new();
        RSA_generate_key_ex(RsaKey, 2048, Exponent, nullptr);
        EVP_PKEY_assign_RSA(PrivateKey, RsaKey);
        BN_free(Exponent);

        auto* Certificate = X509_new();
        X509_set_version(Certificate, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(Certificate), 1);
        X509_gmtime_adj(X509_get_notBefore(Certificate), 0);
        X509_gmtime_adj(X509_get_notAfter(Certificate), 3600 * 24);

        auto* Name = X509_NAME_new();
        X509_NAME_add_entry_by_txt(Name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("Test"),
                                   -1, -1, 0);
        X509_set_subject_name(Certificate, Name);
        X509_set_issuer_name(Certificate, Name);
        X509_NAME_free(Name);

        X509_set_pubkey(Certificate, PrivateKey);
        X509_sign(Certificate, PrivateKey, EVP_sha256());

        SSL_CTX_use_certificate(Context.native_handle(), Certificate);
        SSL_CTX_use_PrivateKey(Context.native_handle(), PrivateKey);

        X509_free(Certificate);
        EVP_PKEY_free(PrivateKey);
    }

    /**
     * @brief 将文本视图转为只读字节视图。
     * @param Data 源文本；使用返回视图时须保持其缓冲有效。
     * @return 借用源文本缓冲的字节视图。
     */
    [[nodiscard]] auto SvBytes(std::string_view Data)
        -> std::span<const std::byte>
    {
        return Prism::AsBytes(Data);
    }

} // namespace
