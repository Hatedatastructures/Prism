/**
 * @file IdFactory.hpp
 * @brief SessionId 实验基准共享的客户端和服务端工厂。
 */
#pragma once

#include "IdTool.hpp"

#include <Test/Prism/Integration/Transport/Errors/BenchRes.hpp>

#include <Prism/Protocols/Transport/Reality/Crypto/KeyMaterial.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string_view>
#include <utility>

namespace Prism::Tests::Experiments::Reality
{
    namespace Net = boost::asio;
    namespace Protocol = Prism::Reality;
    namespace SessionId = Prism::Reality::Detail::Experiments;
    using TransportResult = Prism::Tests::Integration::Layering::TransportResult;
    using Prism::Tests::Integration::Layering::ToTransportResult;

    /** @brief 接收一次密钥生成结果及其提示文本。 */
    using KeyGenerationHandler = std::function<void(Prism::Error, std::string_view)>;

    /** @brief 为 SessionId 实验基准提供客户端和服务端通道。 */
    class IdFactory
    {
    public:
        /**
         * @brief 生成两端密钥并初始化固定握手数据。
         * @param Handler 非空时分别接收服务端和客户端的密钥生成结果，仅在构造期间调用。
         */
        explicit IdFactory(KeyGenerationHandler Handler)
        {
            const auto ServerFailed = Prism::Reality::Detail::GenerateKeypair(ServerPrivate_, ServerPublic_);
            if (Handler)
            {
                auto Error = Prism::Error::None;
                if (ServerFailed)
                {
                    Error = Prism::Error::IoError;
                }
                Handler(Error, "Reality server key generation failed");
            }
            const auto ClientFailed = Prism::Reality::Detail::GenerateKeypair(ClientPrivate_, ClientPublic_);
            if (Handler)
            {
                auto Error = Prism::Error::None;
                if (ClientFailed)
                {
                    Error = Prism::Error::IoError;
                }
                Handler(Error, "Reality client key generation failed");
            }
            for (std::size_t Index = 0; Index < Random_.size(); ++Index)
            {
                Random_[Index] = static_cast<std::uint8_t>(Index * 5 + 2);
            }
            for (std::size_t Index = 0; Index < Hello_.size(); ++Index)
            {
                Hello_[Index] = static_cast<std::uint8_t>(Index);
            }
        }

        /**
         * @brief 在已有传输上接收并校验实验握手。
         * @param Upstream 交给通道持有的底层传输。
         * @return 等待服务端校验结束；成功返回通道，失败返回转换后的错误。
         * @note 工厂须存活至协程结束。
         */
        [[nodiscard]] auto ServerAccept(Prism::SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            SessionId::ServerConfig Config;
            Config.private_key = ServerPrivate_;
            Config.ShortIds.emplace_back();
            Config.ShortIds.back().fill(0x42);
            auto [ErrorCode, SessionIdValue, Connection] = co_await SessionId::Accept(
                {std::move(Upstream), Config, ClientPublic_, SessionId::HandshakeParams{Random_, Hello_}});
            (void)SessionIdValue;
            co_return ToTransportResult(ErrorCode, std::move(Connection));
        }

        /**
         * @brief 在已有传输上发送实验握手。
         * @param Upstream 交给通道持有的底层传输。
         * @return 等待客户端握手发送结束；成功返回通道，失败返回转换后的错误。
         * @note 工厂须存活至协程结束。
         */
        [[nodiscard]] auto ClientConnect(Prism::SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            SessionId::ClientConfig Config;
            Config.private_key = ClientPrivate_;
            Config.ShortId.fill(0x42);
            auto [ErrorCode, Connection] =
                co_await SessionId::Connect({std::move(Upstream), Config, ServerPublic_,
                                             SessionId::HandshakeParams{Random_, Hello_, Config.ShortId}});
            co_return ToTransportResult(ErrorCode, std::move(Connection));
        }

    private:
        /** @brief 服务端 X25519 私钥。 */
        std::array<std::uint8_t, Protocol::KeyLen> ServerPrivate_{};
        /** @brief 服务端 X25519 公钥。 */
        std::array<std::uint8_t, Protocol::KeyLen> ServerPublic_{};
        /** @brief 客户端 X25519 私钥。 */
        std::array<std::uint8_t, Protocol::KeyLen> ClientPrivate_{};
        /** @brief 客户端 X25519 公钥。 */
        std::array<std::uint8_t, Protocol::KeyLen> ClientPublic_{};
        /** @brief 基准使用的固定 ClientRandom。 */
        std::array<std::uint8_t, 32> Random_{};
        /** @brief 基准使用的固定 ClientHello 字节。 */
        std::array<std::uint8_t, 128> Hello_{};
    };
}
