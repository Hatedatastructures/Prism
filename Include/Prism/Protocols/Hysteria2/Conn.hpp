/**
 * @file Conn.hpp
 * @brief Hysteria2 认证和 TCP 流连接。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */

#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Common/IoBridge.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Hysteria2/Codec.hpp>
#include <Prism/Protocols/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Hysteria2/Io.hpp>
#include <Prism/Protocols/Hysteria2/Types.hpp>
#include <string_view>

namespace Prism::Hysteria2
{

    /**
     * @brief 持有底层传输并提供 Hysteria2 握手和流数据收发。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Conn : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建 Hysteria2 连接。
         * @param Upstream 按值持有的底层传输共享句柄。
         * @param Password 认证密码。
         * @param AuthOwner 可选认证器的共享句柄。
         */
        explicit Conn(
            SharedIoCarrier Upstream,
            std::string Password,
            Prism::SharedAuthenticator AuthOwner = {})
            : Prism::IoCarrier(Detail::InitialExecutor(Upstream)),
              NextLayer_(std::move(Upstream)), Password_(std::move(Password)),
              AuthOwner_(std::move(AuthOwner))
        {
        }

        /**
         * @brief 获取当前执行器。
         * @return 底层存在时返回其执行器，否则返回构造时保存的基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 客户端依次发送认证帧和 TCP 目标帧。
         * @param Target 目标地址，须保持有效且不变至协程完成。
         * @return 等待握手写入结束；成功返回 None，失败返回协议错误。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto WriteHandshake(const Address &Target)
            -> Net::awaitable<Error>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_)
            {
                co_return Error::NotOpen;
            }
            Handshaken_ = false;
            const auto Auth = MakeAuthRequest(Password_);
            if (Auth.empty())
            {
                co_return Error::BadLength;
            }
            const auto Tcp = BuildTcp(Target, {});
            if (Tcp.empty())
            {
                co_return Error::BadAddress;
            }
            if (co_await SendBytes(AsU8(Auth)))
            {
                co_return Error::IoError;
            }
            if (co_await SendBytes(Tcp))
            {
                co_return Error::IoError;
            }
            Target_ = Target;
            Handshaken_ = true;
            co_return Error::None;
        }

        /**
         * @brief 服务端验证认证请求并读取 TCP 目标帧。
         * @return 等待握手结束；成功返回 None 和解析消息，失败返回错误及空消息。
         * @details 使用认证器或配置密码验证凭据。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto ReadHandshake()
            -> Net::awaitable<std::pair<Error, Message>>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_)
            {
                co_return std::pair{Error::NotOpen, Message{}};
            }
            Handshaken_ = false;
            if (ReadTerminal_)
            {
                co_return std::pair{Detail::ReadFailureToError(*ReadTerminal_), Message{}};
            }
            // 1. 认证帧：HTTP/3 HEADERS 类型和长度均为 varint，随后是 QPACK 头块。
            std::array<std::uint8_t, 1> AuthType{};
            if (co_await ReadExact(std::span<std::uint8_t>(AuthType)))
            {
                co_return std::pair{Error::IoError, Message{}};
            }
            if (AuthType[0] != static_cast<std::uint8_t>(AuthFrameHeaders))
            {
                co_return std::pair{Error::BadMagic, Message{}};
            }
            std::array<std::uint8_t, 8> AuthLenBytes{};
            std::size_t AuthLenSize = 1;
            if (co_await ReadExact(std::span<std::uint8_t>(AuthLenBytes).first(1)))
            {
                co_return std::pair{Error::IoError, Message{}};
            }
            const auto LengthTag = AuthLenBytes[0] >> 6;
            AuthLenSize = static_cast<std::size_t>(1U << LengthTag);
            if (AuthLenSize > 1 &&
                co_await ReadExact(
                    std::span<std::uint8_t>(AuthLenBytes).subspan(1, AuthLenSize - 1)))
            {
                co_return std::pair{Error::IoError, Message{}};
            }
            std::uint64_t AuthLength = AuthLenBytes[0] & 0x3F;
            for (std::size_t I = 1; I < AuthLenSize; ++I)
            {
                AuthLength = (AuthLength << 8) | AuthLenBytes[I];
            }
            if (AuthLength > 64 * 1024)
            {
                co_return std::pair{Error::BadLength, Message{}};
            }
            std::vector<std::uint8_t> AuthBody(static_cast<std::size_t>(AuthLength));
            if (co_await ReadExact(AuthBody))
            {
                co_return std::pair{Error::IoError, Message{}};
            }
            WireAuthRequest AuthRequest;
            if (!ParseAuthRequestWire(
                    AuthBody, AuthRequest, Prism::Memory::CurrentResource()))
            {
                co_return std::pair{Error::BadAuth, Message{}};
            }
            const std::string Credential = AuthRequest.Credential;
            bool Ok;
            if (const auto *Authenticator = AuthOwner_.get())
            {
                auto AuthenticationResult = Authenticator->Authenticate(Prism::AuthenticationRequest{
                    .AccountId = {},
                    .Identity = {},
                    .Credential = Prism::Account::CredentialView::Token(Credential),
                    .Rate = {}});
                Ok = static_cast<bool>(AuthenticationResult);
                if (Ok)
                {
                    AuthLease_ = std::move(*AuthenticationResult);
                    AccountId_ = AuthLease_.AccountId();
                    Identity_ = std::string(AuthLease_.Identity());
                }
            }
            else
            {
                Ok = Prism::ConstantTimeEqual(Credential, Password_);
            }
            if (!Ok)
            {
                co_return std::pair{Error::BadAuth, Message{}};
            }

            // 2. TCP 目标帧
            Message MessageValue;
            const auto FrameError = co_await ReadFrame(MessageValue);
            if (FrameError != Error::None)
            {
                co_return std::pair{FrameError, Message{}};
            }
            Target_ = MessageValue.dst;
            Parsed_ = MessageValue;
            Handshaken_ = true;
            co_return std::pair{Error::None, std::move(MessageValue)};
        }

        /**
         * @brief 借用服务端握手解析的消息。
         * @return 内部消息引用；连接销毁时失效，后续成功握手可能更新其内容。
         */
        [[nodiscard]] auto Parsed() const
            -> const Message&;

        /**
         * @brief 移出账户租约。
         * @return 当前保存的租约；再次调用得到已移出状态。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return std::move(AuthLease_);
        }

        /**
         * @brief 获取当前保存的账户标识。
         * @return 认证器成功时保存的标识；未更新时为默认值或先前值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return AccountId_;
        }

        /**
         * @brief 借用当前保存的身份文本。
         * @return 身份视图；连接销毁或身份文本更新时失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Identity_;
        }

        /**
         * @brief 握手后向底层发起部分读取。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至完成处理返回。
         * @param Handler 接收字节数和错误；未握手或底层缺失时报告 NotOpen。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialRead(
                Prism::Protocols::PartialReadInput<Conn>{Owner(), Buffer, Executor()},
                std::move(Handler));
        }

        /**
         * @brief 握手后向底层发起部分写入。
         * @param Buffer 待写数据，须保持有效且不变至完成处理返回。
         * @param Handler 接收底层写入的字节数和错误。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialWrite(
                Prism::Protocols::PartialWriteInput<Conn>{Owner(), Buffer, Executor()},
                std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求交给底层载体。
         * @param Handler 接收底层结果；载体缺失时接收 NotOpen。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(),
                    std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 清除握手状态并交付底层关闭。
         * @return 底层缺失或关闭请求成功时返回空结果，否则返回底层错误。
         * @note 实际排空须另行等待相关活动。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 可重复取消底层挂起操作。
         * @return 底层缺失或取消请求成功时返回空结果，否则返回底层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 数据面部分读取实现，由正式前门复用。
         * @param[out] Buffer 目标缓冲区，须保持有效至协程完成。
         * @return 等待读取结束，交付字节数及失败结果。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_ || !Handshaken_)
            {
                co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))};
            }
            if (ReadTerminal_)
            {
                co_return Prism::IoResult{0, *ReadTerminal_};
            }
            co_return co_await NextLayer_->ReadSome(Buffer);
        }

        /**
         * @brief 数据面部分写入实现，由正式前门复用。
         * @param Buffer 借用的待写缓冲，须保持有效且不变至协程完成。
         * @return 等待写入结束，交付底层实际字节数及失败结果。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_ || !Handshaken_)
            {
                co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))};
            }
            co_return co_await NextLayer_->WriteSome(Buffer);
        }

        /**
         * @brief 借用底层传输。
         * @return 底层指针；为空时返回空指针，Release 或销毁可能使其失效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override;

        /**
         * @brief 借用只读的底层传输。
         * @return 底层指针；为空时返回空指针，Release 或销毁可能使其失效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override;

        /**
         * @brief 移出本对象持有的底层传输共享句柄并清除握手状态。
         * @return 原底层传输；其他共享持有者仍可保留它。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override;

        /**
         * @brief 查询是否已握手且仍持有底层传输。
         * @return 两个条件均满足时为 true，否则为 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool;

        /**
         * @brief 获取底层传输的共享句柄。
         * @return 底层句柄；没有底层传输时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> SharedIoCarrier;

        /**
         * @brief 借用会话内存资源。
         * @return 内存策略提供的资源指针；不保证超过本连接的存续期。
         * @note 调用方负责使用该资源分配的对象的生命周期。
         */
        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer;

    private:
        /**
         * @brief 获取本连接的共享指针，供异步操作保活。
         * @return 共享句柄；未受共享所有权管理时抛出 bad_weak_ptr。
         */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<Conn>
        {
            return std::static_pointer_cast<Conn>(IoCarrier::shared_from_this());
        }

        /** @brief 在底层存在时切换到其执行器。
         * @return 等待调度完成；底层缺失时直接结束。
         */
        [[nodiscard]] auto DispatchToExecutor()
            -> Net::awaitable<void>
        {
            if (NextLayer_)
            {
                co_await Net::dispatch(NextLayer_->Executor(), Net::use_awaitable);
            }
        }

        /**
         * @brief 读取简化流请求的类型和地址。
         * @param[out] MessageValue 接收解析结果，须保持有效至等待结束。
         * @return 等待读取结束；成功返回 None，失败返回相应错误。
         */
        [[nodiscard]] auto ReadFrame(Message &MessageValue)
            -> Net::awaitable<Error>
        {
            return Detail::ReadFrame(NextLayer_, MessageValue, ReadTerminal_);
        }

        /**
         * @brief 精确读取指定字节数。
         * @param[out] Dst 接收缓冲，须保持有效至协程结束；失败时可能部分写入。
         * @return 等待读取；完整时为 false，未完成或传输缺失时为 true，同次终态保留。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Dst)
            -> Net::awaitable<bool>
        {
            return Detail::ReadExact(NextLayer_, Dst, ReadTerminal_);
        }

        /**
         * @brief 发送全部字节。
         * @param Data 待写缓冲，须保持有效且不变至协程结束。
         * @return 等待写入；完成时为 false，传输缺失或写入失败时为 true；失败前可能已部分写入。
         */
        [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<bool>
        {
            return Detail::SendBytes(NextLayer_, Data);
        }

        /** @brief 共享持有的底层传输。 */
        SharedIoCarrier NextLayer_;
        /** @brief 协议认证使用的密码。 */
        std::string Password_;
        /** @brief 共享持有的认证器。 */
        Prism::SharedAuthenticator AuthOwner_{};
        /** @brief 协议认证取得的账户租约。 */
        Prism::Account::AccountLease AuthLease_{};
        /** @brief 认证后的账户标识。 */
        Prism::AccountId AccountId_{};
        /** @brief 保存的非敏感身份文本。 */
        std::string Identity_{};
        /** @brief 握手后的 TCP 目标地址。 */
        Address Target_;
        /** @brief 服务端握手解析出的消息。 */
        Message Parsed_{};
        /** @brief 精确字段之后持续保留的读取终态。 */
        std::optional<Prism::Fault::Failure> ReadTerminal_;
        /** @brief 是否已经完成协议握手。 */
        bool Handshaken_{false};
        /** @brief 会话使用的内存策略。 */
        Memory Mem_;
    };


    /// 流连接共享指针
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoCarrierLike<Conn<>>);

} // namespace Prism::Hysteria2

#include <Prism/Protocols/Hysteria2/ConnImpl.hpp>
