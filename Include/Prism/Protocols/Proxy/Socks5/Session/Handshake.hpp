/**
 * @file Handshake.hpp
 * @brief SOCKS5 握手、请求和应答状态机。
 * @details 读写与认证分别交给传输和认证对象。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Proxy/Socks5/Messages.hpp>
#include <Prism/Protocols/Proxy/Socks5/Session/Auth.hpp>
#include <Prism/Protocols/Proxy/Socks5/Session/Io.hpp>
#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Socks5
{

    /**
     * @class ConnHs
     * @brief 保存 SOCKS5 客户端和服务端握手状态。
     * @tparam Memory 会话使用的内存策略。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnHs final
    {
    public:
        /**
         * @brief 创建握手状态和发送缓冲。
         * @param MemoryValue 缓冲使用的内存策略，须保持至本对象销毁。
         */
        explicit ConnHs(Memory& MemoryValue) : TxWire_(MemoryValue.Arena())
        {
        }

        /**
         * @brief 检查握手完成标记。
         * @return 握手曾成功完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsHandshaken() const noexcept
            -> bool
        {
            return Handshaken_;
        }

        /**
         * @brief 获取服务端握手保存的请求。
         * @return 请求的借用引用；本对象存活期间有效，后续服务端握手可更新其内容。
         */
        [[nodiscard]] auto Parsed() const
            -> const Request&
        {
            return Req_;
        }

        /**
         * @brief 获取客户端握手收到的绑定地址。
         * @return 地址的借用引用；本对象存活期间有效，后续客户端握手可更新其内容。
         */
        [[nodiscard]] auto BindEndpoint() const
            -> const Address&
        {
            return Bind_;
        }

        /** @brief 客户端握手使用的传输、认证状态和请求配置。 */
        struct WriteHandshakeRequest final
        {
            /** @brief 借用的传输对象，保持有效至握手协程完成。 */
            ConnIo& Transport;
            /** @brief 借用的认证状态，保持有效至握手协程完成。 */
            ConnAuth<Memory>& Auth;
            /** @brief 按值持有的命令和目标地址。 */
            Request Target;
            /** @brief 按值持有的客户端认证配置。 */
            ClientConfig Config;
        };

        /**
         * @brief 客户端协商认证方法并发送代理请求。
         * @param Input 按值传入的握手输入；其中的传输和认证状态借用至协程完成。
         * @return 等待服务端应答；成功无值，失败返回协议、认证或传输错误。
         */
        [[nodiscard]] auto WriteHandshake(WriteHandshakeRequest Input)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            Greeting GreetingValue;
            GreetingValue.Ver = Version;
            if (Input.Config.EnableAuth)
            {
                GreetingValue.Methods =
                    std::vector<std::uint8_t>{static_cast<std::uint8_t>(AuthMethod::UserPass)};
            }
            else
            {
                GreetingValue.Methods =
                    std::vector<std::uint8_t>{static_cast<std::uint8_t>(AuthMethod::NoAuth)};
            }
            BuildGreeting(GreetingValue, TxWire_);
            if (TxWire_.empty())
            {
                co_return std::unexpected(ProtocolFailure(Error::BadLength));
            }
            auto Written = co_await Input.Transport.SendBytes(TxWire_);
            if (Written.Failure.Failed())
            {
                co_return std::unexpected(Written.Failure);
            }

            std::array<std::uint8_t, 2> Selection{};
            auto Read = co_await Input.Transport.ReadExact(std::span<std::uint8_t>(Selection));
            if (Read.Failure.Failed())
            {
                co_return std::unexpected(Read.Failure);
            }
            if (Read.Bytes != Selection.size())
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
            if (Selection[0] != Version)
            {
                co_return std::unexpected(ProtocolFailure(Error::BadMagic));
            }
            auto ExpectedMethod = static_cast<std::uint8_t>(AuthMethod::NoAuth);
            if (Input.Config.EnableAuth)
            {
                ExpectedMethod = static_cast<std::uint8_t>(AuthMethod::UserPass);
            }
            if (Selection[1] != ExpectedMethod)
            {
                co_return std::unexpected(ProtocolFailure(Error::Unsupported));
            }

            if (Selection[1] == static_cast<std::uint8_t>(AuthMethod::UserPass))
            {
                BuildUserpass(Input.Config.Username, Input.Config.Password, TxWire_);
                if (TxWire_.empty())
                {
                    co_return std::unexpected(ProtocolFailure(Error::BadLength));
                }
                Written = co_await Input.Transport.SendBytes(TxWire_);
                if (Written.Failure.Failed())
                {
                    co_return std::unexpected(Written.Failure);
                }
                std::array<std::uint8_t, 2> Response{};
                Read = co_await Input.Transport.ReadExact(std::span<std::uint8_t>(Response));
                if (Read.Failure.Failed())
                {
                    co_return std::unexpected(Read.Failure);
                }
                if (Read.Bytes != Response.size())
                    co_return std::unexpected(ProtocolFailure(Error::BadMessage));
                if (Response[0] != 0x01 || Response[1] != 0x00)
                {
                    co_return std::unexpected(ProtocolFailure(Error::BadAuth));
                }
            }

            BuildRequest(Input.Target, TxWire_);
            if (TxWire_.empty())
            {
                co_return std::unexpected(ProtocolFailure(Error::BadAddress));
            }
            Written = co_await Input.Transport.SendBytes(TxWire_);
            if (Written.Failure.Failed())
            {
                co_return std::unexpected(Written.Failure);
            }

            const auto ReplyValue = co_await ReadReply(Input.Transport);
            if (!ReplyValue)
            {
                co_return std::unexpected(ReplyValue.error());
            }
            if (ReplyValue->Code != ReplyCode::Success)
            {
                co_return std::unexpected(FailureFromReplyCode(ReplyValue->Code));
            }
            Bind_ = ReplyValue->Bind;
            Handshaken_ = true;
            (void)Input.Auth;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 服务端协商认证方法并解析代理请求。
         * @param Transport 借用的传输对象，保持有效至协程完成。
         * @param Auth 保存认证结果的对象，保持有效至协程完成。
         * @param Config 借用的命令和认证配置，保持有效至协程完成。
         * @return 等待握手结束；成功返回请求，失败返回协议、认证或传输错误。
         * @note 配置可将成功应答交给调用方延迟发送。
         */
        [[nodiscard]] auto ReadHandshake(ConnIo& Transport, ConnAuth<Memory>& Auth,
            const ServerConfig& Config)
            -> Net::awaitable<std::expected<Request, Prism::Fault::Failure>>
        {
            auto GreetingValue = co_await ReadGreeting(Transport);
            if (!GreetingValue)
                co_return std::unexpected(GreetingValue.error());

            auto SelectedMethod = static_cast<std::uint8_t>(AuthMethod::NoAuth);
            if (Config.EnableAuth)
            {
                SelectedMethod = static_cast<std::uint8_t>(AuthMethod::UserPass);
            }
            const auto& Methods = GreetingValue->Methods;
            const bool Acceptable =
                std::find(Methods.begin(), Methods.end(), SelectedMethod) != Methods.end();
            if (!Acceptable)
            {
                const auto ReplyError =
                    co_await SendMethodReply(Transport, static_cast<std::uint8_t>(AuthMethod::NoAcceptable));
                if (!ReplyError)
                {
                    co_return std::unexpected(ReplyFailureValue(ReplyError.error()));
                }
                co_return std::unexpected(ProtocolFailure(Error::Unsupported));
            }

            const auto MethodReply = co_await SendMethodReply(Transport, SelectedMethod);
            if (!MethodReply)
            {
                co_return std::unexpected(ReplyFailureValue(MethodReply.error()));
            }
            if (SelectedMethod == static_cast<std::uint8_t>(AuthMethod::UserPass))
            {
                const auto Authentication = co_await Auth.UserpassAuth(Transport, Config.Authenticator);
                if (!Authentication)
                {
                    co_return std::unexpected(Authentication.error());
                }
            }

            auto ParsedRequest = co_await ReadRequest(Transport);
            if (!ParsedRequest)
            {
                (void)co_await SendReply(Transport, ReplyCode::GeneralFailure);
                co_return std::unexpected(ParsedRequest.error());
            }
            auto RequestValue = std::move(*ParsedRequest);
            if (RequestValue.Cmd == Command::Connect && !Config.EnableTcp)
            {
                (void)co_await SendReply(Transport, ReplyCode::CommandNotSupported);
                co_return std::unexpected(ProtocolFailure(Error::Unsupported));
            }
            if (RequestValue.Cmd == Command::UdpAssociate && !Config.EnableUdp)
            {
                (void)co_await SendReply(Transport, ReplyCode::CommandNotSupported);
                co_return std::unexpected(ProtocolFailure(Error::Unsupported));
            }
            if (!Config.DeferConnectReply)
            {
                const auto ReplyError = co_await SendReply(Transport, ReplyCode::Success);
                if (!ReplyError)
                {
                    co_return std::unexpected(ReplyFailureValue(ReplyError.error()));
                }
            }
            Req_ = RequestValue;
            Handshaken_ = true;
            co_return std::move(RequestValue);
        }

        /**
         * @brief 写 BND 应答并报告真实传输进度。
         * @param Transport Conn 持有的传输借用至 completion。
         * @param Code 按值传入的 SOCKS5 回复码。
         * @param Bind 按值拥有的地址；wire 缓冲由本 owner 持有至 WriteSome 返回。
         * @return 等待应答写入结束；成功返回字节数，失败返回协议、传输错误及进度。
         * @note 调用者保持 Conn 存活并串行化同方向写；关闭仍由 association retirement owner 完成。
         */
        [[nodiscard]] auto SendAssocReply(ConnIo& Transport, ReplyCode Code, Address Bind) const
            -> Net::awaitable<ReplyResult<std::size_t>>
        {
            Reply ReplyValue;
            ReplyValue.Ver = Version;
            ReplyValue.Code = Code;
            if (Bind.Host.empty())
            {
                ReplyValue.Bind.Type = AddressType::Ipv4;
                ReplyValue.Bind.Host = "0.0.0.0";
                ReplyValue.Bind.Port = 0;
            }
            else
            {
                ReplyValue.Bind = std::move(Bind);
            }
            BuildReply(ReplyValue, TxWire_);
            if (TxWire_.empty())
            {
                co_return std::unexpected(ReplyFailure{Error::BadAddress, {}, 0});
            }

            std::size_t Written = 0;
            while (Written < TxWire_.size())
            {
                const auto Remaining = TxWire_.size() - Written;
                const auto Buffer = std::span<const std::byte>(
                    reinterpret_cast<const std::byte*>(TxWire_.data() + Written), Remaining);
                const auto Result = co_await Transport.WriteSome(Buffer);
                const auto Progress = std::min(Result.Bytes, Remaining);
                Written += Progress;
                if (Result.Failure.Failed() || Result.Bytes == 0 || Result.Bytes > Remaining)
                {
                    auto Cause = Result.Failure;
                    if (!Cause.Failed())
                        Cause.Code = Prism::Fault::Code::IoError;
                    co_return std::unexpected(ReplyFailure{Error::IoError, std::move(Cause), Written});
                }
            }
            co_return Written;
        }

    private:
        /**
         * @brief 发送认证方法选择应答。
         * @param Transport 借用的传输，须保持有效至协程结束。
         * @param Method 选择的方法字节。
         * @return 等待发送结束；成功返回 wire 字节数，失败返回协议或传输错误及进度。
         */
        [[nodiscard]] auto SendMethodReply(const ConnIo& Transport, std::uint8_t Method) const
            -> Net::awaitable<ReplyResult<std::size_t>>
        {
            const std::array<std::uint8_t, 2> Wire{Version, Method};
            const auto Result = co_await Transport.SendBytes(Wire);
            if (Result.Failure.Failed())
            {
                co_return std::unexpected(ReplyFailure{Error::IoError, Result.Failure, Result.Bytes});
            }
            co_return Result.Bytes;
        }

        /**
         * @brief 构造并发送 SOCKS5 应答。
         * @param Transport 借用的传输，须保持有效至协程结束。
         * @param Code 应答码。
         * @param Bind 借用的绑定地址，须保持有效至协程结束；空主机使用默认地址。
         * @return 等待发送结束；成功返回 wire 字节数，失败返回协议或传输错误及进度。
         */
        [[nodiscard]] auto SendReply(const ConnIo& Transport, ReplyCode Code, const Address& Bind = {}) const
            -> Net::awaitable<ReplyResult<std::size_t>>
        {
            Reply ReplyValue;
            ReplyValue.Ver = Version;
            ReplyValue.Code = Code;
            if (Bind.Host.empty())
            {
                ReplyValue.Bind.Type = AddressType::Ipv4;
                ReplyValue.Bind.Host = "0.0.0.0";
                ReplyValue.Bind.Port = 0;
            }
            else
            {
                ReplyValue.Bind = Bind;
            }
            BuildReply(ReplyValue, TxWire_);
            if (TxWire_.empty())
            {
                co_return std::unexpected(ReplyFailure{Error::BadAddress, {}, 0});
            }
            const auto Result = co_await Transport.SendBytes(TxWire_);
            if (Result.Failure.Failed())
            {
                co_return std::unexpected(ReplyFailure{Error::IoError, Result.Failure, Result.Bytes});
            }
            co_return Result.Bytes;
        }

        /**
         * @brief 读取客户端认证方法列表。
         * @param Transport 借用的传输，须保持有效至协程结束。
         * @return 等待读取结束；成功返回方法列表，失败返回协议或传输错误。
         */
        [[nodiscard]] auto ReadGreeting(ConnIo& Transport)
            -> Net::awaitable<std::expected<Greeting, Prism::Fault::Failure>>;

        /**
         * @brief 读取客户端代理请求。
         * @param Transport 借用的传输，须保持有效至协程结束。
         * @return 等待读取结束；成功返回请求，失败返回协议或传输错误。
         */
        [[nodiscard]] auto ReadRequest(ConnIo& Transport)
            -> Net::awaitable<std::expected<Request, Prism::Fault::Failure>>;

        /**
         * @brief 读取 SOCKS5 应答及绑定地址。
         * @param Transport 借用的传输，须保持有效至协程结束。
         * @return 等待读取结束；成功返回应答，失败返回协议或传输错误。
         */
        [[nodiscard]] auto ReadReply(ConnIo& Transport)
            -> Net::awaitable<std::expected<Reply, Prism::Fault::Failure>>
        {
            std::array<std::uint8_t, 4> Head{};
            const auto HeadRead = co_await Transport.ReadExact(std::span<std::uint8_t>(Head));
            if (HeadRead.Failure.Failed())
            {
                co_return std::unexpected(HeadRead.Failure);
            }
            if (HeadRead.Bytes != Head.size())
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
            if (Head[0] != Version)
            {
                co_return std::unexpected(ProtocolFailure(Error::BadMagic));
            }
            if (Head[2] != 0)
            {
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
            }
            Reply Output;
            Output.Ver = Head[0];
            Output.Code = static_cast<ReplyCode>(Head[1]);
            Output.Bind.Type = static_cast<AddressType>(Head[3]);
            const auto AddressRead = co_await ReadAddress(Transport, Output.Bind);
            if (!AddressRead)
                co_return std::unexpected(AddressRead.error());
            co_return Output;
        }

        /**
         * @brief 根据已有地址类型读取主机与端口。
         * @param Transport 借用的传输，须保持有效至协程结束。
         * @param[in,out] Output 提供地址类型并接收主机与端口，须保持有效至协程结束；失败时可能部分更新。
         * @return 等待读取结束；成功无值，失败返回协议或传输错误。
         */
        [[nodiscard]] static auto ReadAddress(ConnIo& Transport, Address& Output)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (Output.Type == AddressType::Ipv4)
            {
                std::array<std::uint8_t, 4> Bytes{};
                const auto Read = co_await Transport.ReadExact(Bytes);
                if (Read.Failure.Failed())
                    co_return std::unexpected(Read.Failure);
                if (Read.Bytes != Bytes.size())
                    co_return std::unexpected(ProtocolFailure(Error::BadMessage));
                Prism::Protocol::Common::FormatIpv4(std::span<const std::uint8_t, 4>(Bytes), Output.Host);
            }
            else if (Output.Type == AddressType::Ipv6)
            {
                std::array<std::uint8_t, 16> Bytes{};
                const auto Read = co_await Transport.ReadExact(Bytes);
                if (Read.Failure.Failed())
                    co_return std::unexpected(Read.Failure);
                if (Read.Bytes != Bytes.size())
                    co_return std::unexpected(ProtocolFailure(Error::BadMessage));
                Output.Host.assign(reinterpret_cast<const char*>(Bytes.data()), Bytes.size());
            }
            else if (Output.Type == AddressType::Domain)
            {
                std::array<std::uint8_t, 1> Length{};
                const auto LengthRead = co_await Transport.ReadExact(Length);
                if (LengthRead.Failure.Failed())
                    co_return std::unexpected(LengthRead.Failure);
                if (LengthRead.Bytes != Length.size() || Length[0] == 0U)
                    co_return std::unexpected(ProtocolFailure(Error::BadMessage));
                std::vector<std::uint8_t> Bytes(Length[0]);
                const auto Read = co_await Transport.ReadExact(Bytes);
                if (Read.Failure.Failed())
                    co_return std::unexpected(Read.Failure);
                if (Read.Bytes != Bytes.size())
                    co_return std::unexpected(ProtocolFailure(Error::BadMessage));
                Output.Host.assign(Bytes.begin(), Bytes.end());
            }
            else
            {
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
            }

            std::array<std::uint8_t, 2> Port{};
            const auto PortRead = co_await Transport.ReadExact(Port);
            if (PortRead.Failure.Failed())
            {
                co_return std::unexpected(PortRead.Failure);
            }
            if (PortRead.Bytes != Port.size())
                co_return std::unexpected(ProtocolFailure(Error::BadMessage));
            Output.Port = static_cast<std::uint16_t>(Port[0]) << 8 | Port[1];
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 将 SOCKS5 协议错误映射为通用失败。
         * @param Value 协议错误。
         * @return 映射后的失败。
         */
        [[nodiscard]] static auto ProtocolFailure(const Error Value) noexcept
            -> Prism::Fault::Failure
        {
            return Prism::Protocol::Common::FailureFromProtocolError(Value);
        }

        /**
         * @brief 将 SOCKS5 应答码映射为失败。
         * @param Value 服务端应答码。
         * @return 对应的通用失败；成功码映射为 InvalidArgument，未知码映射为 BadMessage。
         */
        [[nodiscard]] static auto FailureFromReplyCode(const ReplyCode Value) noexcept
            -> Prism::Fault::Failure
        {
            using Code = Prism::Fault::Code;
            switch (Value)
            {
            case ReplyCode::Success:
                return {Code::InvalidArgument};
            case ReplyCode::GeneralFailure:
                return {Code::BadGateway};
            case ReplyCode::NotAllowed:
                return {Code::Forbidden};
            case ReplyCode::NetworkUnreachable:
                return {Code::NetNoreply};
            case ReplyCode::HostUnreachable:
                return {Code::HostNoreply};
            case ReplyCode::ConnectionRefused:
                return {Code::ConnectionRefused};
            case ReplyCode::TtlExpired:
                return {Code::TtlExpired};
            case ReplyCode::CommandNotSupported:
                return {Code::UnsupportedCommand};
            case ReplyCode::AddressNotSupported:
                return {Code::UnsupportedAddress};
            }
            return {Code::BadMessage};
        }

        /**
         * @brief 将应答失败归一为通用失败。
         * @param Value 包含传输和协议失败的结果。
         * @return 优先返回传输失败，其次为协议失败；均无失败时返回 IoError。
         */
        [[nodiscard]] static auto ReplyFailureValue(const ReplyFailure& Value) noexcept
            -> Prism::Fault::Failure
        {
            if (Value.Transport.Failed())
                return Value.Transport;
            if (Value.Protocol != Error::None)
                return ProtocolFailure(Value.Protocol);
            return {Prism::Fault::Code::IoError};
        }

        /** @brief 服务端最近一次成功握手保存的请求。 */
        Request Req_{};
        /** @brief 客户端最近一次成功握手收到的绑定地址。 */
        Address Bind_{};
        /** @brief 构造握手消息时复用的发送缓冲。 */
        mutable typename Memory::template Buffer<std::uint8_t> TxWire_;
        /** @brief 是否曾成功完成握手。 */
        bool Handshaken_{false};
    };

} // namespace Prism::Socks5

#include <Prism/Protocols/Proxy/Socks5/Session/HandshakeRead.hpp>
