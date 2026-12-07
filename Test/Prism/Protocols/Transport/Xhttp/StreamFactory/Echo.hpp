/**
 * @file Echo.hpp
 * @brief XHTTP 流模式测试的 TLS、HTTP/2 与请求夹具。
 * @details 客户端与服务端通过回环连接交互。
 */
#pragma once

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Xhttp/StreamIo/Io.hpp>
#include <Prism/Protocols/Transport/Xhttp/Xhttp.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "../StreamMatrix/Retirement.hpp"

namespace
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief Boost.Asio TLS 命名空间别名。 */
    namespace SSL = Net::ssl;
    /** @brief Prism HTTP/2 命名空间别名。 */
    namespace Http2 = Prism::Http2;
    /** @brief Prism XHTTP 命名空间别名。 */
    namespace Xhttp = Prism::Xhttp;

    /** @brief 引入 awaitable 的并行等待运算符。 */
    using Net::experimental::awaitable_operators::operator&&;
    /** @brief 引入 awaitable 的竞争等待运算符。 */
    using Net::experimental::awaitable_operators::operator||;

    /** @brief 测试传输使用的共享 I/O 载体类型。 */
    using SharedIoTransport = Prism::SharedIoTransport;
    /** @brief 测试使用的共享 TLS 上下文类型。 */
    using SharedSslContext = std::shared_ptr<SSL::context>;
    /** @brief 引入 XHTTP 关闭与排空测试辅助函数。 */
    using XhttpTest::CloseAndDrainXhttp;

    /**
     * @brief 在共享载体存在时请求关闭。
     * @param Carrier 要检查并请求关闭的共享载体。
     * @return 载体存在时返回关闭结果，否则返回默认控制结果。
     */
    [[nodiscard]] auto CloseIfPresent(const SharedIoTransport& Carrier)
        -> Prism::IoTransport::ControlResult
    {
        if (Carrier)
        {
            return Carrier->Close();
        }
        return {};
    }

    /**
     * @brief 为 TLS 测试建立真实回环载体。
     * @param Executor 回环 acceptor 和 socket 使用的执行器。
     * @return 按客户端、服务端顺序返回已建立连接的两个共享载体。
     */
    [[nodiscard]] auto MakeLoopbackCarriers(const Net::any_io_executor& Executor)
        -> std::pair<SharedIoTransport, SharedIoTransport>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        Client.connect(Acceptor.local_endpoint());
        auto Server = Acceptor.accept();
        return {Prism::Transport::MakeReliable(std::move(Client)),
            Prism::Transport::MakeReliable(std::move(Server))};
    }

    /** @brief 校验 Stream-one 响应头并发布原有断言结果。 */
    struct XhttpResponseHeaderValidator final
    {
        /** @brief 接收响应头是否同时包含必需字段的结果。 */
        std::shared_ptr<bool> HeadersValid;

        /**
         * @brief 检查响应头并更新共享结果。
         * @param 1 测试回调提供的流标识，本夹具不检查。
         * @param Headers 要检查的响应头列表。
         * @param 3 测试回调提供的尾部标志，本夹具不检查。
         */
        auto operator()(std::int32_t, const Http2::HeaderList& Headers, bool) const
            -> void
        {
            bool HasStatus = false;
            bool HasContentType = false;
            for (const auto& Header : Headers)
            {
                if (Header.Name == ":status")
                {
                    HasStatus = true;
                    EXPECT_EQ(Header.Value, "200");
                }
                if (Header.Name == "content-type")
                {
                    HasContentType = true;
                    EXPECT_EQ(Header.Value, "text/event-stream");
                }
            }
            EXPECT_TRUE(HasStatus);
            EXPECT_TRUE(HasContentType);
            *HeadersValid = HasStatus && HasContentType;
        }
    };

    /** @brief 保存回显端使用的传输、TLS 上下文和测试结果。 */
    struct EchoRequest final
    {
        /** @brief 回显端使用的原始共享传输。 */
        SharedIoTransport Raw;
        /** @brief 回显端使用的共享 TLS 上下文。 */
        SharedSslContext Context;
        /** @brief 客户端发送并期望回显的负载。 */
        std::string Payload;
        /** @brief 回显场景最终成功状态的共享结果。 */
        std::shared_ptr<bool> Succeeded;
        /** @brief 可选的客户端 HTTP/2 初始接收窗口。 */
        std::optional<std::uint32_t> ReceiveWindow;
    };

    /** @brief 保存 Stream-one 双端场景和超时观察。 */
    struct StreamOneScenarioRequest final
    {
        /** @brief 客户端、服务端和 watchdog 使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 客户端回显请求及结果状态。 */
        EchoRequest Client;
        /** @brief 服务端回显请求及结果状态。 */
        EchoRequest Server;
        /** @brief watchdog 到期状态的共享结果。 */
        std::shared_ptr<bool> TimedOut;
    };

    /** @brief 保存工厂场景的双端资源、结果和可选诊断。 */
    struct FactoryScenarioRequest final
    {
        /** @brief 分离场景协程使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 客户端工厂使用的原始共享传输。 */
        SharedIoTransport ClientRaw;
        /** @brief 服务端工厂使用的原始共享传输。 */
        SharedIoTransport ServerRaw;
        /** @brief 客户端 TLS 握手使用的共享上下文。 */
        SharedSslContext ClientContext;
        /** @brief 服务端 TLS 握手使用的共享上下文。 */
        SharedSslContext ServerContext;
        /** @brief 两端工厂共用的 XHTTP 配置。 */
        Xhttp::Config Config;
        /** @brief 两端传输的测试负载。 */
        std::string Payload;
        /** @brief 客户端场景最终成功状态的共享结果。 */
        std::shared_ptr<bool> ClientSucceeded;
        /** @brief 服务端场景最终成功状态的共享结果。 */
        std::shared_ptr<bool> ServerSucceeded;
        /** @brief 分离场景 watchdog 到期状态的共享结果。 */
        std::shared_ptr<bool> TimedOut;

        /** @brief 记录分离模式客户端与服务端的阶段和错误。 */
        struct SplitTrace final
        {
            /** @brief 客户端最近记录的测试阶段。 */
            std::string ClientStage;
            /** @brief 服务端最近记录的测试阶段。 */
            std::string ServerStage;
            /** @brief 客户端最近记录的 I/O 错误文本。 */
            std::string ClientError;
            /** @brief 服务端最近记录的 I/O 错误文本。 */
            std::string ServerError;
            /** @brief 服务端关闭或排空失败的错误文本。 */
            std::string ServerRetirementError;
            /** @brief 客户端最近一次读或写的字节数。 */
            std::size_t ClientBytes{0};
            /** @brief 服务端最近一次读或写的字节数。 */
            std::size_t ServerBytes{0};
            /** @brief 客户端已读取字节的 FNV-1a 哈希。 */
            std::uint64_t ClientHash{1469598103934665603ULL};
            /** @brief 服务端已读取字节的 FNV-1a 哈希。 */
            std::uint64_t ServerHash{1469598103934665603ULL};
            /** @brief 分离场景捕获的异常说明。 */
            std::string Exception;
        };

        /** @brief 可选的分离场景阶段与错误记录。 */
        std::shared_ptr<SplitTrace> Trace{};
    };

    /**
     * @brief 格式化测试记录使用的错误文本。
     * @param Error 要格式化的错误码。
     * @return 错误码为空时返回空字符串，否则返回类别、数值和消息。
     */
    auto ErrorText(const std::error_code& Error)
        -> std::string
    {
        if (!Error)
        {
            return {};
        }
        return std::string(Error.category().name()) + ":" + std::to_string(Error.value()) + ":" +
            Error.message();
    }

    /**
     * @brief 将字节追加到 FNV-1a 哈希状态。
     * @param Hash 要原地更新的哈希状态。
     * @param Data 要加入状态的只读字节序列。
     */
    auto HashBytes(std::uint64_t& Hash, std::span<const std::byte> Data)
        -> void
    {
        for (const auto Byte : Data)
        {
            Hash ^= std::to_integer<std::uint8_t>(Byte);
            Hash *= 1099511628211ULL;
        }
    }

    /**
     * @brief 为 TLS 测试上下文生成并装入自签名证书。
     * @param Context 要装入证书和私钥的 TLS 上下文。
     */
    auto LoadSelfSigned(SSL::context& Context)
        -> void
    {
        auto* PkeyContext = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        EVP_PKEY* PrivateKey = nullptr;
        if (PkeyContext && EVP_PKEY_keygen_init(PkeyContext) > 0 &&
            EVP_PKEY_CTX_set_rsa_keygen_bits(PkeyContext, 2048) > 0)
        {
            EVP_PKEY_keygen(PkeyContext, &PrivateKey);
        }
        EVP_PKEY_CTX_free(PkeyContext);
        ASSERT_NE(PrivateKey, nullptr);

        auto* Certificate = X509_new();
        X509_set_version(Certificate, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(Certificate), 1);
        X509_gmtime_adj(X509_get_notBefore(Certificate), 0);
        X509_gmtime_adj(X509_get_notAfter(Certificate), 3600 * 24);

        auto* Name = X509_NAME_new();
        X509_NAME_add_entry_by_txt(Name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("xhttp-test"), -1, -1, 0);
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
     * @brief 检查接收数据是否以预期文本开头。
     * @param Received 要检查的只读字节序列。
     * @param Expected 期望出现在开头的文本。
     * @return 接收数据至少包含预期长度且前缀相同时返回 true，否则返回 false。
     */
    auto HasPayload(std::span<const std::byte> Received, std::string_view Expected)
        -> bool
    {
        if (Received.size() < Expected.size())
        {
            return false;
        }
        const auto ReceivedView =
            std::string_view(reinterpret_cast<const char*>(Received.data()), Expected.size());
        return ReceivedView == Expected;
    }

    /**
     * @brief 将 HTTP/2 wire 字节写一次到底层流。
     * @tparam Stream 提供异步写入接口并持有底层状态的流类型。
     * @param StreamValue 接收本次写入的流对象。
     * @param Wire 待写缓冲；启动写入前被移出并清空。
     * @param ErrorCode 接收异步写入错误码的输出参数。
     * @return 缓冲为空，或写入无错误且全部字节写入时返回 true；否则返回 false。
     */
    template <typename Stream>
    auto WriteHttp2Wire(Stream& StreamValue, std::vector<std::byte>& Wire,
        boost::system::error_code& ErrorCode)
        -> Net::awaitable<bool>
    {
        if (Wire.empty())
        {
            co_return true;
        }
        auto Output = std::move(Wire);
        Wire.clear();
        const auto OutputBuffer = Net::buffer(Output.data(), Output.size());
        auto WriteOperation =
            StreamValue.async_write_some(OutputBuffer, Net::redirect_error(Net::use_awaitable, ErrorCode));
        const auto Written = co_await std::move(WriteOperation);
        co_return !ErrorCode && Written == Output.size();
    }
} // namespace
