#pragma once

/**
 * @file SessHelp.hpp
 * @brief VMess 连接与数据报测试共享的传输和任务辅助。
 */

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <expected>
#include <exception>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <Prism/Account/Account.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Fixtures/VmessWire.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
#include <TestSupport/Fixtures/Transport.hpp>

namespace
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief Prism VMess 命名空间别名。 */
    namespace Vmess = Prism::Vmess;
    /** @brief 引入字节序列转换辅助函数。 */
    using Prism::AsBytes;
    /** @brief 引入无符号字节转换辅助函数。 */
    using Prism::AsU8;
    /** @brief Prism 基础协议错误码类型。 */
    using Prism::Error;
    /** @brief 测试使用的内存流类型。 */
    using Prism::MemStream;
    /** @brief VMess 测试双端 owned transport 类型。 */
    using VmessTransportPair = Prism::Testing::OwnedTransportPair;
    /** @brief 测试夹具关闭回执类型。 */
    using VmessCloseReceipt = Prism::Testing::FixtureCloseReceipt;
    /** @brief VMess 数据报 packet result 类型。 */
    using DatagramRunResult = Prism::Contract::Io::PktXferRes;

    /**
     * @brief 读取 VMess packet 结果中的故障码。
     * @param Result 借用的 packet 结果。
     * @return 结果中保存的故障码。
     */
    auto DatagramStatus(const DatagramRunResult& Result)
        -> Prism::Fault::Code
    {
        return Result.Failure.Code;
    }

    /**
     * @brief 将基础协议错误映射为统一测试故障码。
     * @param Value 要转换的 VMess 测试错误。
     * @return 对应 Prism 错误码转换后的故障码。
     */
    auto FaultStatus(Error Value)
        -> Prism::Fault::Code
    {
        return Prism::Fault::ToCode(Prism::make_error_code(Value));
    }

    /**
     * @brief 驱动事件循环并重抛顶层测试协程异常。
     * @tparam Awaitable 测试协程类型。
     * @param Context 借用的测试事件循环。
     * @param Coroutine 按值移交的测试协程。
     * @note 事件循环返回后重抛已记录的顶层异常。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& Context, Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Context, std::move(Coroutine),
                      [&Failure](std::exception_ptr ErrorValue) { Failure = std::move(ErrorValue); });
        Context.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 启动并等待一个带结果的 VMess 测试协程。
     * @tparam Result 子任务返回的测试结果类型。
     * @details 本对象须活至完成回调执行。
     */
    template <typename Result>
    class VmessTestTask final
    {
    public:
        /**
         * @brief 在指定执行器创建带完成信号的结果任务。
         * @param Executor 子任务完成回调和信号使用的执行器。
         */
        explicit VmessTestTask(Net::any_io_executor Executor)
            : Executor_(std::move(Executor)), Completed_(Executor_, 1)
        {
        }

        /**
         * @brief 在固定 executor 上启动子任务。
         * @param Coroutine 待运行的测试协程。
         */
        auto Start(Net::awaitable<Result> Coroutine)
            -> void
        {
            Net::co_spawn(Executor_, std::move(Coroutine),
                          [this](std::exception_ptr Failure, Result Value)
                          {
                              Failure_ = std::move(Failure);
                              if (!Failure_)
                              {
                                  Result_.emplace(std::move(Value));
                              }
                              (void)Completed_.try_send(boost::system::error_code{});
                          });
        }

        /**
         * @brief 等待任务终止并取回结果。
         * @return 等待完成后移出结果，任务异常或缺少结果时抛出异常。
         */
        [[nodiscard]] auto Wait()
            -> Net::awaitable<Result>
        {
            co_await Completed_.async_receive(Net::use_awaitable);
            if (Failure_)
            {
                std::rethrow_exception(Failure_);
            }
            if (!Result_)
            {
                throw std::logic_error("VMess test task completed without a result");
            }
            co_return std::move(*Result_);
        }

    private:
        /** @brief 启动子任务和完成信号使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 接收子任务完成通知的无载荷信号。 */
        Net::experimental::channel<void(boost::system::error_code)> Completed_;
        /** @brief 子任务完成回调保存的异常。 */
        std::exception_ptr Failure_;
        /** @brief 子任务成功完成后保存的结果。 */
        std::optional<Result> Result_;
    };

    /**
     * @brief 用测试 io_context executor 创建双端共享流。
     * @param Context 借用的测试事件循环。
     * @return 持有共享执行器的双端传输 owner。
     */
    [[nodiscard]] auto MakeVmessTransportPair(Net::io_context& Context)
        -> VmessTransportPair
    {
        return Prism::Testing::MakeOwnedTransportPair(Context.get_executor());
    }

    /** @brief 在共享端点 owner 上分别执行最终关闭和活动 Drain。 */
    struct VmessEndpointCloseReceipts final
    {
        /** @brief 第一个端点 owner 的关闭回执。 */
        VmessCloseReceipt First;
        /** @brief 第二个端点 owner 的关闭回执。 */
        VmessCloseReceipt Second;
    };

    /**
     * @brief 依次关闭双端 owner 并等待各自退休。
     * @param Pair 要关闭的两个端点共享 owner。
     * @return 等待两端关闭流程结束后交付两个关闭回执。
     */
    [[nodiscard]] auto CloseVmessEndpoints(VmessTransportPair Pair)
        -> Net::awaitable<VmessEndpointCloseReceipts>
    {
        const auto First = co_await Prism::Testing::CloseFixture(Pair.FirstOwner);
        const auto Second = co_await Prism::Testing::CloseFixture(Pair.SecondOwner);
        co_return VmessEndpointCloseReceipts{First, Second};
    }

    /** @brief 分别关闭 VMess 数据报包装层与其 Conn owner，并等待两层 Drain。 */
    struct VmessDatagramCloseReceipts final
    {
        /** @brief VMess 数据报包装层的关闭回执。 */
        VmessCloseReceipt Datagram;
        /** @brief 数据报底层连接 owner 的关闭回执。 */
        VmessCloseReceipt Connection;
    };

    /**
     * @brief 先关闭数据报包装层，再关闭并排空底层连接 owner。
     * @param Datagram 要关闭的共享 VMess 数据报。
     * @return 等待两层关闭结束并交付各自回执。
     */
    [[nodiscard]] auto CloseVmessDatagram(Vmess::SharedDgram Datagram)
        -> Net::awaitable<VmessDatagramCloseReceipts>
    {
        const auto Connection = Datagram->Stream();
        const auto DatagramReceipt = co_await Prism::Testing::CloseFixture(Datagram);
        const auto ConnectionReceipt = co_await Prism::Testing::CloseFixture(Connection);
        co_return VmessDatagramCloseReceipts{DatagramReceipt, ConnectionReceipt};
    }

    /** @brief VMess 流命令服务端接受结果。 */
    using VmessStreamAcceptResult = std::expected<Vmess::AcceptedConnection, Prism::Fault::Failure>;
    /** @brief VMess UDP 命令服务端接受结果。 */
    using VmessDatagramAcceptResult = std::expected<Vmess::AcceptedDatagram, Prism::Fault::Failure>;

    /**
     * @brief 驱动服务端入口并要求得到 stream command。
     * @param Upstream 按值移交给接入流程的入站传输。
     * @param Config 按值移交给接入流程的服务端配置。
     * @return 等待接入完成；得到流时返回其连接，接入失败时返回错误，
     *         得到数据报时先关闭两层并返回 BadMessage。
     */
    [[nodiscard]] auto AcceptVmessStream(Prism::SharedIoCarrier Upstream, Vmess::ServerConfig Config)
        -> Net::awaitable<VmessStreamAcceptResult>
    {
        auto Result = co_await Vmess::AcceptSession(std::move(Upstream), Config);
        if (!Result)
            co_return std::unexpected(Result.error());
        if (auto* Stream = std::get_if<Vmess::AcceptedConnection>(&*Result))
            co_return std::move(*Stream);
        auto Datagram = std::move(std::get<Vmess::AcceptedDatagram>(*Result).Connection);
        const auto Receipts = co_await CloseVmessDatagram(std::move(Datagram));
        Prism::Testing::ExpectFixtureCloseReceipt(Receipts.Datagram);
        Prism::Testing::ExpectFixtureCloseReceipt(Receipts.Connection);
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
    }

    /**
     * @brief 驱动服务端入口并要求得到 datagram command。
     * @param Upstream 按值移交给接入流程的入站传输。
     * @param Config 按值移交给接入流程的服务端配置。
     * @return 等待接入完成；得到数据报时返回其会话，接入失败时返回错误，
     *         得到流时先关闭连接并返回 BadMessage。
     */
    [[nodiscard]] auto AcceptVmessDatagram(Prism::SharedIoCarrier Upstream, Vmess::ServerConfig Config)
        -> Net::awaitable<VmessDatagramAcceptResult>
    {
        auto Result = co_await Vmess::AcceptSession(std::move(Upstream), Config);
        if (!Result)
            co_return std::unexpected(Result.error());
        if (auto* Datagram = std::get_if<Vmess::AcceptedDatagram>(&*Result))
            co_return std::move(*Datagram);
        auto Connection = std::move(std::get<Vmess::AcceptedConnection>(*Result).Connection);
        const auto Receipt = co_await Prism::Testing::CloseFixture(Connection);
        Prism::Testing::ExpectFixtureCloseReceipt(Receipt);
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
    }

    /**
     * @brief 创建由可识别递增字节组成的测试 UUID。
     * @return 含 16 个递增字节的 UUID 值。
     */
    [[nodiscard]] auto TestUuid()
        -> std::array<std::uint8_t, 16>
    {
        std::array<std::uint8_t, 16> Uuid{};
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
        {
            Uuid[Index] = static_cast<std::uint8_t>(0x20 + Index);
        }
        return Uuid;
    }

    /**
     * @brief 将 UUID 复制为账户目录使用的字节数组。
     * @param Uuid 借用的 16 字节测试 UUID。
     * @return 内容相同且按值返回的字节数组。
     */
    [[nodiscard]] auto CredentialUuid(const std::array<std::uint8_t, 16>& Uuid)
        -> std::array<std::byte, 16>
    {
        std::array<std::byte, 16> Result{};
        for (std::size_t Index = 0; Index < Result.size(); ++Index)
        {
            Result[Index] = static_cast<std::byte>(Uuid[Index]);
        }
        return Result;
    }

    /**
     * @brief 构造 VMess 目标地址。
     * @param Type 目标地址类型。
     * @param Host 按值移入目标地址的主机文本。
     * @param Port 目标端口。
     * @return 保存指定类型、主机和端口的地址值。
     */
    [[nodiscard]] auto MakeAddress(Vmess::AddressType Type, std::string Host, std::uint16_t Port)
        -> Vmess::Address
    {
        Vmess::Address Address{};
        Address.Type = Type;
        Address.Host = std::move(Host);
        Address.Port = Port;
        return Address;
    }

    /**
     * @brief 循环读取直至缓冲填满、读到零字节或发生错误。
     * @param Stream 借用的传输 owner 引用，须保持有效至读取结束。
     * @param Destination 接收缓冲，须保持有效至读取结束。
     * @return 读满时为 false，出现错误或零字节读取时为 true。
     */
    [[nodiscard]] auto RecvExact(const std::shared_ptr<MemStream>& Stream,
                                 std::span<std::uint8_t> Destination)
        -> Net::awaitable<bool>
    {
        std::size_t Done = 0;
        while (Done < Destination.size())
        {
            const auto Read = co_await Stream->ReadSome(AsBytes(Destination.subspan(Done)));
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                co_return true;
            }
            Done += Read.Bytes;
        }
        co_return false;
    }

    /** @brief 原始客户端握手所需的随机密钥、nonce、版本和 wire 数据。 */
    struct RawClientHandshake final
    {
        /** @brief 原始客户端握手使用的随机 IV。 */
        std::array<std::uint8_t, 16> Iv{};
        /** @brief 原始客户端握手使用的随机密钥。 */
        std::array<std::uint8_t, 16> Key{};
        /** @brief 原始客户端 wire 中使用的随机版本字节。 */
        std::uint8_t Version{};
        /** @brief 启用的 chunk stream 与 masking 选项位。 */
        std::uint8_t Option{};
        /** @brief 已编码的原始客户端认证头。 */
        std::vector<std::uint8_t> Wire;
    };

    /**
     * @brief 构造带随机输入的原始客户端认证头。
     * @param Uuid 借用的 16 字节 VMess 用户标识。
     * @return 随机 IV、密钥、版本、选项和已编码 wire。
     */
    [[nodiscard]] auto MakeRawClientHandshake(const std::array<std::uint8_t, 16>& Uuid)
        -> RawClientHandshake
    {
        std::random_device Random;
        RawClientHandshake Handshake;
        for (auto& Byte : Handshake.Iv)
        {
            Byte = static_cast<std::uint8_t>(Random() & 0xFF);
        }
        for (auto& Byte : Handshake.Key)
        {
            Byte = static_cast<std::uint8_t>(Random() & 0xFF);
        }
        Handshake.Version = static_cast<std::uint8_t>(Random() & 0xFF);
        const auto Padding = static_cast<std::uint8_t>(Random() % 16);
        Handshake.Option = static_cast<std::uint8_t>(Vmess::Option::ChunkStream) |
            static_cast<std::uint8_t>(Vmess::Option::ChunkMasking);

        Vmess::RequestHeader Header;
        Header.Version = Vmess::ProtocolVersion;
        Header.Cmd = static_cast<std::uint8_t>(Vmess::Command::Tcp);
        Header.opt = Handshake.Option;
        Header.sec = Vmess::Security::Aes128Gcm;
        Header.Target = MakeAddress(Vmess::AddressType::Domain, "example.com", 443);
        Handshake.Wire = Prism::Testing::VmessWire::Build(
            Uuid, Header, {Handshake.Iv, Handshake.Key, Handshake.Version, Padding});
        return Handshake;
    }

    /**
     * @brief 发送认证头并验证服务端响应。
     * @param Stream 借用的共享流；引用须活至等待结束。
     * @param Handshake 借用的握手数据；须活至等待结束。
     * @return 响应完整、响应头验证成功且版本匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto CompleteRawClientHandshake(const std::shared_ptr<MemStream>& Stream,
                                                  const RawClientHandshake& Handshake)
        -> Net::awaitable<bool>
    {
        const auto HeaderWrite =
            co_await Stream->WriteSome(AsBytes(std::span<const std::uint8_t>(Handshake.Wire)));
        if (HeaderWrite.Failure.Failed())
        {
            co_return false;
        }

        std::array<std::uint8_t, 18> LengthEncrypted{};
        if (co_await RecvExact(Stream, LengthEncrypted))
        {
            co_return false;
        }
        const auto ResponseBodyKey = Vmess::detail::Sha256(Handshake.Key);
        const auto ResponseBodyIv = Vmess::detail::Sha256(Handshake.Iv);
        std::array<std::uint8_t, 16> ResponseKey16{};
        std::memcpy(ResponseKey16.data(), ResponseBodyKey.data(), ResponseKey16.size());
        std::array<std::uint8_t, 16> ResponseIv16{};
        std::memcpy(ResponseIv16.data(), ResponseBodyIv.data(), ResponseIv16.size());
        const auto ResponseLengthKey = Vmess::Kdf(ResponseKey16, Vmess::KdfRespLenKey);
        const auto ResponseLengthIv = Vmess::Kdf(ResponseIv16, Vmess::KdfRespLenIv);
        std::array<std::uint8_t, 16> LengthKey{};
        std::memcpy(LengthKey.data(), ResponseLengthKey.data(), LengthKey.size());
        std::array<std::uint8_t, 12> LengthIv{};
        std::memcpy(LengthIv.data(), ResponseLengthIv.data(), LengthIv.size());
        const auto LengthPlain =
            Vmess::detail::AesGcmOpen(Vmess::detail::OpenInput{LengthKey, LengthIv, LengthEncrypted, {}});
        if (LengthPlain.size() != 2)
        {
            co_return false;
        }

        const auto ResponseLength =
            (static_cast<std::size_t>(LengthPlain[0]) << 8) | static_cast<std::size_t>(LengthPlain[1]);
        std::vector<std::uint8_t> ResponseEncrypted(ResponseLength + 16);
        if (co_await RecvExact(Stream, ResponseEncrypted))
        {
            co_return false;
        }
        const auto ResponseKey = Vmess::Kdf(ResponseKey16, Vmess::KdfRespKey);
        const auto ResponseIv = Vmess::Kdf(ResponseIv16, Vmess::KdfRespIv);
        std::array<std::uint8_t, 16> Key{};
        std::memcpy(Key.data(), ResponseKey.data(), Key.size());
        std::array<std::uint8_t, 12> Iv{};
        std::memcpy(Iv.data(), ResponseIv.data(), Iv.size());
        Vmess::ResponseHeader Header;
        const auto ErrorValue =
            Vmess::OpenResponseHeader(Key, Vmess::RespHeaderParseInput{Iv, ResponseEncrypted}, Header);
        co_return ErrorValue == Error::None&& Header.Version == Handshake.Version;
    }

    /**
     * @brief 发送一个数据块和结束块。
     * @param Stream 借用的共享流；引用须活至等待结束。
     * @param Handshake 借用的握手密钥与选项；须活至等待结束。
     * @param Payload 借用的待加密载荷；须活至等待结束。
     * @return 数据块和结束块写入均未报告失败时返回 true，否则返回 false。
     */
    [[nodiscard]] auto SendRawClientChunks(const std::shared_ptr<MemStream>& Stream,
                                           const RawClientHandshake& Handshake, const std::string& Payload)
        -> Net::awaitable<bool>
    {
        Vmess::ChunkEncryptor Encryptor(std::span<const std::uint8_t, 16>(Handshake.Key),
                                        std::span<const std::uint8_t, 16>(Handshake.Iv), Handshake.Option);
        std::vector<std::uint8_t> Chunk(Payload.size() + Vmess::ChunkEncryptor::Overhead);
        const auto EncryptedSize =
            Encryptor.Seal(std::span<const std::uint8_t>(
                               reinterpret_cast<const std::uint8_t*>(Payload.data()), Payload.size()),
                           Chunk);
        const auto ChunkWrite =
            co_await Stream->WriteSome(AsBytes(std::span<const std::uint8_t>(Chunk).first(EncryptedSize)));
        if (ChunkWrite.Failure.Failed())
        {
            co_return false;
        }
        std::array<std::uint8_t, 34> EndBlock{};
        const auto EndSize = Encryptor.Finish(EndBlock);
        const auto EndWrite =
            co_await Stream->WriteSome(AsBytes(std::span<const std::uint8_t>(EndBlock).first(EndSize)));
        co_return !EndWrite.Failure.Failed();
    }

    /**
     * @brief 执行原始客户端的握手和数据发送流程。
     * @param Stream 借用的共享流；引用须活至等待结束。
     * @param Uuid 借用的 16 字节 VMess 用户标识；须活至等待结束。
     * @param Payload 借用的待发送载荷；须活至等待结束。
     * @return 握手响应校验通过且两次数据写入均未报告失败时返回 true，否则返回 false。
     */
    [[nodiscard]] auto RunRawClient(const std::shared_ptr<MemStream>& Stream,
                                    const std::array<std::uint8_t, 16>& Uuid, const std::string& Payload)
        -> Net::awaitable<bool>
    {
        const auto Handshake = MakeRawClientHandshake(Uuid);
        if (!(co_await CompleteRawClientHandshake(Stream, Handshake)))
        {
            co_return false;
        }
        co_return co_await SendRawClientChunks(Stream, Handshake, Payload);
    }
} // namespace
