/** @file MuxInteropBase.hpp @brief 应用级 mux 互操作测试的目标、编码和异步读写基础。 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/address.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace Prism::Testing::Integration::Mux
{
    namespace Net = boost::asio;

    /** @brief 保存互操作测试目标的主机和端口。 */
    struct HostPort final
    {
        /** @brief 测试目标主机名或地址文本。 */
        std::string Host;

        /** @brief 测试目标端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 标识应用级 mux 互操作测试使用的多路复用模式。 */
    enum class MuxMode : std::uint8_t
    {
        /** @brief Prism SMUX 模式，wire 值为零。 */
        Smux,

        /** @brief Prism YAMUX 模式，wire 值为一。 */
        Yamux,

        /** @brief HTTP/2 特殊 mux 模式，wire 值为二。 */
        H2Mux,
    };

    /**
     * @brief 将精确模式名解析为 mux 模式。
     * @param Value 区分大小写的模式名。
     * @return 名称匹配时返回对应模式，否则返回空值。
     */
    [[nodiscard]] inline auto ParseMuxMode(std::string_view Value)
        -> std::optional<MuxMode>
    {
        if (Value == "Smux")
            return MuxMode::Smux;
        if (Value == "Yamux")
            return MuxMode::Yamux;
        if (Value == "H2Mux")
            return MuxMode::H2Mux;
        return std::nullopt;
    }

    /** @brief 提供 Mux 传输测试的目标、模式和分段载荷。 */
    struct MuxTransferRequest final
    {
        /** @brief 互操作请求的目标主机和端口。 */
        HostPort Target;

        /** @brief 要写入连接 envelope 的 mux 模式。 */
        MuxMode Mode{MuxMode::Smux};

        /** @brief 第一条流发送并校验的首段负载。 */
        std::vector<std::byte> FirstPayload;

        /** @brief 第二条流发送并校验的首段负载。 */
        std::vector<std::byte> SecondPayload;

        /** @brief 第一条流关闭后第二条流继续发送的负载。 */
        std::vector<std::byte> ContinuationPayload;
    };

    /**
     * @brief 按测试协议编码目标地址、端口和借用负载。
     * @param Target 支持 IPv4、IPv6 或不超过 255 字节域名的目标。
     * @param Payload 追加到编码结果的借用负载。
     * @return 成功时返回拥有型请求，目标不可编码时返回空 vector。
     */
    [[nodiscard]] inline auto BuildMuxRequest(const HostPort& Target, std::span<const std::byte> Payload)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result{std::byte{0}, std::byte{0}};
        boost::system::error_code Error;
        const auto Address = Net::ip::make_address(Target.Host, Error);
        if (!Error && Address.is_v4())
        {
            Result.push_back(std::byte{1});
            for (const auto Byte : Address.to_v4().to_bytes())
                Result.push_back(std::byte{Byte});
        }
        else if (!Error && Address.is_v6())
        {
            Result.push_back(std::byte{4});
            for (const auto Byte : Address.to_v6().to_bytes())
                Result.push_back(std::byte{Byte});
        }
        else if (!Target.Host.empty() && Target.Host.size() <= 255U)
        {
            Result.push_back(std::byte{3});
            Result.push_back(std::byte{static_cast<unsigned char>(Target.Host.size())});
            for (const auto Byte : Target.Host)
                Result.push_back(std::byte{static_cast<unsigned char>(Byte)});
        }
        else
            return {};
        Result.push_back(std::byte{static_cast<unsigned char>(Target.Port >> 8U)});
        Result.push_back(std::byte{static_cast<unsigned char>(Target.Port)});
        Result.insert(Result.end(), Payload.begin(), Payload.end());
        return Result;
    }

    /**
     * @brief 循环写入直到借用缓冲全部分段提交。
     * @param Transport 非空载体，须有效至等待结束。
     * @param Bytes 调用方只读缓冲，借用至等待结束。
     * @return 所有字节成功写入时返回 true；空载体、错误或零进度返回 false。
     */
    [[nodiscard]] inline auto WriteAll(Prism::SharedIoTransport Transport, std::span<const std::byte> Bytes)
        -> Net::awaitable<bool>
    {
        if (!Transport)
            co_return false;
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            const auto Written = co_await Transport->WriteSome(Bytes.subspan(Offset));
            if (Written.Failure.Failed() || Written.Bytes == 0 || Written.Bytes > Bytes.size() - Offset)
                co_return false;
            Offset += Written.Bytes;
        }
        co_return true;
    }

    /**
     * @brief 循环读取直到填满借用输出缓冲。
     * @param Transport 非空载体，须有效至等待结束。
     * @param Bytes 接收目标缓冲，借用至等待结束。
     * @return 所有字节成功读取时返回 true；空载体、错误或零进度返回 false。
     */
    [[nodiscard]] inline auto ReadExact(Prism::SharedIoTransport Transport, std::span<std::byte> Bytes)
        -> Net::awaitable<bool>
    {
        if (!Transport)
            co_return false;
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            const auto Read = co_await Transport->ReadSome(Bytes.subspan(Offset));
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Bytes.size() - Offset)
                co_return false;
            Offset += Read.Bytes;
        }
        co_return true;
    }
} // namespace Prism::Testing::Integration::Mux
