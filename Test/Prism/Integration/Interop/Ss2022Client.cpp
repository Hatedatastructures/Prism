/**
 * @file Ss2022Client.cpp
 * @brief SS2022 C++ 客户端到 Go 服务端的互操作端点。
 * @details 校验加密响应中的回显。
 */

#include <boost/asio.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <optional>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>
#include <Prism/Foundation/Utility/Crypto/Base64.hpp>

namespace
{
    namespace Ss2022 = Prism::Shadowsocks2022;
    namespace Net = boost::asio;

    /** @brief 保存拆分出的主机和端口。 */
    struct HostPort final
    {
        /** @brief 拥有的主机文本。 */
        std::string Host;
        /** @brief 解析出的端口号。 */
        std::uint16_t Port{0};
    };

    /** @brief 保存 SS2022 客户端互操作选项。 */
    struct ClientOptions final
    {
        /** @brief 服务端地址文本。 */
        std::string ServerAddress{"127.0.0.1:19080"};
        /** @brief 回显目标地址文本。 */
        std::string EchoAddress{"127.0.0.1:19090"};
        /** @brief 测试使用的预共享密钥。 */
        std::array<std::uint8_t, 16> Psk{
            0xE6, 0x7E, 0x44, 0x4A, 0xEF, 0x79, 0xDE, 0x2F,
            0xE9, 0x8C, 0x8A, 0x74, 0xDA, 0x86, 0x6F, 0x1C};
    };

    /** @brief 保存校验服务端响应所需的密钥和载荷。 */
    struct ClientState final
    {
        /** @brief 测试使用的预共享密钥。 */
        std::array<std::uint8_t, 16> Psk;
        /** @brief 发送并期待回显的文本。 */
        std::string PayloadText{"hello interop ss2022"};
    };

    /**
     * @brief 按最后一个冒号拆分主机和端口。
     * @param Value 待拆分的地址文本。
     * @return 拆分结果；缺少主机或端口、端口大于 65535 时返回空。
     * @details 端口无法转换时会抛出异常。
     */
    auto ParseHostPort(std::string_view Value)
        -> std::optional<HostPort>
    {
        const auto Colon = Value.find_last_of(':');
        if (Colon == std::string_view::npos || Colon == 0 || Colon + 1 >= Value.size())
        {
            return std::nullopt;
        }
        const auto PortValue = std::stoul(std::string(Value.substr(Colon + 1)));
        if (PortValue > 65535)
        {
            return std::nullopt;
        }
        return HostPort{std::string(Value.substr(0, Colon)),
                        static_cast<std::uint16_t>(PortValue)};
    }

    /**
     * @brief 按位置读取客户端地址和可选密钥。
     * @param Argc 参数总数。
     * @param Argv 进程参数数组，仅在解析期间借用。
     * @return 解析后的选项；密钥解码长度不符时返回空。
     */
    auto ParseClientOptions(int Argc, char *Argv[])
        -> std::optional<ClientOptions>
    {
        ClientOptions Options;
        if (Argc > 1)
        {
            Options.ServerAddress = Argv[1];
        }
        if (Argc > 2)
        {
            Options.EchoAddress = Argv[2];
        }
        if (Argc <= 3)
        {
            return Options;
        }
        const auto Decoded = Prism::Crypto::Base64Decode(Argv[3]);
        if (Decoded.size() != Options.Psk.size())
        {
            return std::nullopt;
        }
        std::memcpy(Options.Psk.data(), Decoded.data(), Options.Psk.size());
        return Options;
    }

    /**
     * @brief 向服务端同步发送握手和测试载荷。
     * @param Socket 已连接的 TCP socket。
     * @param Options 服务端、目标和认证选项。
     * @return 保存响应校验所需密钥和载荷的状态；地址或读写错误可抛出异常。
     */
    auto WriteClientHandshake(Net::ip::tcp::socket &Socket,
                              const ClientOptions &Options)
        -> ClientState
    {
        const auto Echo = ParseHostPort(Options.EchoAddress);
        if (!Echo)
        {
            throw std::invalid_argument("bad SS2022 echo endpoint");
        }
        std::random_device RandomDevice;
        std::array<std::uint8_t, 16> Salt{};
        for (auto &Byte : Salt)
        {
            Byte = static_cast<std::uint8_t>(RandomDevice() & 0xFF);
        }
        const auto Key = Ss2022::SessionKey(Options.Psk, Salt, 16);
        Ss2022::Address Destination;
        Destination.Type = Ss2022::AddressType::Ipv4;
        Destination.Host = "127.0.0.1";
        Destination.Port = Echo->Port;
        const auto Now = static_cast<std::uint64_t>(std::time(nullptr));
        const auto Variable = Ss2022::BuildVarHeader(Destination, 1);
        const auto Fixed = Ss2022::ParseFixedHeader(
            Ss2022::HeaderTypeClient, Now,
            static_cast<std::uint16_t>(Variable.size()));
        Ss2022::ChunkCodec Codec(Key);
        const auto FixedEncrypted = Codec.SealRaw(Fixed);
        const auto VariableEncrypted = Codec.SealRaw(Variable);
        std::vector<std::uint8_t> Wire;
        Wire.reserve(Salt.size() + FixedEncrypted.size() + VariableEncrypted.size());
        Wire.insert(Wire.end(), Salt.begin(), Salt.end());
        Wire.insert(Wire.end(), FixedEncrypted.begin(), FixedEncrypted.end());
        Wire.insert(Wire.end(), VariableEncrypted.begin(), VariableEncrypted.end());
        Net::write(Socket, Net::buffer(Wire));

        ClientState State{Options.Psk};
        const auto Payload = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t *>(State.PayloadText.data()),
            State.PayloadText.size());
        Ss2022::ChunkCodec DataCodec(Key, 2);
        const auto Encoded = DataCodec.Seal(Payload);
        Net::write(Socket, Net::buffer(Encoded));
        return State;
    }

    /**
     * @brief 同步读取并校验服务端加密响应。
     * @param Socket 已连接的 TCP socket。
     * @param State 握手时保存的密钥和预期载荷。
     * @return 响应解密且回显匹配时返回 true，否则返回 false；读写错误可抛出异常。
     */
    auto ReadClientResponse(Net::ip::tcp::socket &Socket,
                            const ClientState &State)
        -> bool
    {
        std::array<std::uint8_t, 16 + 43> ResponseHead{};
        Net::read(Socket, Net::buffer(ResponseHead), Net::transfer_exactly(ResponseHead.size()));
        const auto ResponseSalt = std::span<const std::uint8_t>(ResponseHead).first(16);
        const auto ResponseKey = Ss2022::SessionKey(State.Psk, ResponseSalt, 16);
        Ss2022::ChunkCodec ResponseCodec(ResponseKey);
        const auto ResponseCiphertext = std::span<const std::uint8_t>(ResponseHead).subspan(16, 43);
        const auto FixedPlain = ResponseCodec.OpenRaw(ResponseCiphertext);
        if (FixedPlain.size() != Ss2022::RespFixedHdrPlain ||
            FixedPlain[0] != Ss2022::HeaderTypeServer)
        {
            std::fprintf(stderr, "FAIL: Server response fixed Header\n");
            return false;
        }
        auto PayloadLength = static_cast<std::size_t>((FixedPlain[25] << 8) | FixedPlain[26]);
        if (PayloadLength == 0)
        {
            std::array<std::uint8_t, 16> EmptyBlock{};
            Net::read(Socket, Net::buffer(EmptyBlock));
            std::vector<std::uint8_t> Empty;
            if (!ResponseCodec.OpenRaw(EmptyBlock, Empty))
            {
                return false;
            }
            std::array<std::uint8_t, 18> LengthBlock{};
            Net::read(Socket, Net::buffer(LengthBlock));
            const auto Length = ResponseCodec.OpenRaw(LengthBlock);
            if (Length.size() != 2)
            {
                return false;
            }
            PayloadLength = static_cast<std::size_t>((Length[0] << 8) | Length[1]);
        }
        std::vector<std::uint8_t> PayloadEncrypted(PayloadLength + 16);
        Net::read(Socket, Net::buffer(PayloadEncrypted),
                  Net::transfer_exactly(PayloadEncrypted.size()));
        const auto Plain = ResponseCodec.OpenRaw(PayloadEncrypted);
        if (Plain.empty())
        {
            std::fprintf(stderr, "FAIL: Decrypt Server response payload\n");
            return false;
        }
        const std::string Echo(reinterpret_cast<const char *>(Plain.data()), Plain.size());
        if (Echo != State.PayloadText)
        {
            std::fprintf(stderr, "FAIL: echo mismatch: got %.*s\n",
                         static_cast<int>(Plain.size()),
                         reinterpret_cast<const char *>(Plain.data()));
            return false;
        }
        std::printf("PASS: interop ss2022 echo bytes=%zu payload=%.*s\n", Plain.size(),
                    static_cast<int>(Plain.size()),
                    reinterpret_cast<const char *>(Plain.data()));
        return true;
    }

    /**
     * @brief 连接服务端并运行 SS2022 回显场景。
     * @param Options 服务端、目标和认证选项。
     * @return 校验成功返回 0，场景失败返回 1；解析或连接异常向调用方传播。
     */
    auto RunClient(const ClientOptions &Options)
        -> int
    {
        const auto Server = ParseHostPort(Options.ServerAddress);
        if (!Server)
        {
            std::fprintf(stderr, "bad Server Address: %s\n", Options.ServerAddress.c_str());
            return 1;
        }
        Net::io_context Io;
        Net::ip::tcp::resolver Resolver(Io);
        auto Endpoints = Resolver.resolve(Server->Host, std::to_string(Server->Port));
        Net::ip::tcp::socket Socket(Io);
        Net::connect(Socket, Endpoints);
        const auto State = WriteClientHandshake(Socket, Options);
        const auto Succeeded = ReadClientResponse(Socket, State);
        Socket.close();
        int ExitCode;
        if (Succeeded)
        {
            ExitCode = 0;
        }
        else
        {
            ExitCode = 1;
        }
        return ExitCode;
    }
}

/**
 * @brief 解析参数并运行 SS2022 回显场景。
 * @param Argc 命令行参数数量。
 * @param Argv 依次为程序名、服务端地址、回显地址和可选 Base64 密钥；回显目标固定使用本机及给定端口。
 * @return 场景成功返回 0，场景失败返回 1，密钥长度不符返回 2。
 */
auto main(const int Argc, char *Argv[])
    -> int
{
    const auto Options = ParseClientOptions(Argc, Argv);
    if (!Options)
    {
        return 2;
    }
    try
    {
        return RunClient(*Options);
    }
    catch (const std::exception &Error)
    {
        std::fprintf(stderr, "FAIL: exception: %s\n", Error.what());
        return 1;
    }
}
