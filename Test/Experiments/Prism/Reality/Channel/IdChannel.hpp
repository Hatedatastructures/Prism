/**
 * @file IdChannel.hpp
 * @brief 实验用 Reality SessionId 握手和字节透传通道。
 * @details 仅供实验，实例非线程安全。
 * @note 不实现完整 TLS carrier。
 */

#pragma once

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Reality/Crypto/KeyMaterial.hpp>
#include <Prism/Protocols/Transport/Reality/Crypto/SessionId.hpp>
#include <Prism/Protocols/Transport/Reality.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Reality::Detail
{
    /** @brief 保存 SessionId 握手所需的随机数、消息和短 ID。 */
    struct HandshakeParams
    {
        /** @brief 借用的 32 字节 TLS ClientRandom。 */
        std::span<const std::uint8_t> ClientRandom;
        /** @brief 借用的 ClientHello 原始消息，用作附加认证数据。 */
        std::span<const std::uint8_t> Hello;
        /** @brief 客户端写入的短 ID。 */
        std::array<std::uint8_t, MaxShortIdLen> ShortId{};
    };

    /**
     * @brief Reality SessionId 实验使用的传输装饰器。
     * @tparam Memory 会话内存策略。
     * @details 共享持有底层，握手后透传字节。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class IdChannel : public Prism::IoTransport
    {
    public:
        /** @brief 供嵌套层和测试使用的会话内存策略。 */
        using MemoryType = Memory;

        /**
         * @brief 创建实验传输装饰器。
         * @param Upstream 底层传输的共享所有权。
         * @param PrivateKey 服务端或客户端的 32 字节 X25519 私钥。
         */
        explicit IdChannel(SharedIoTransport Upstream, std::array<std::uint8_t, KeyLen> PrivateKey)
            : Prism::IoTransport(
                  [&Upstream]() -> Net::any_io_executor
                  {
                      if (Upstream)
                      {
                          return Upstream->Executor();
                      }
                      return {};
                  }()),
              NextLayer_(std::move(Upstream)), PrivateKey_(PrivateKey)
        {
        }

        /**
         * @brief 获取底层传输的执行器。
         * @return 底层存在时返回其执行器，否则返回基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (!NextLayer_)
            {
                return Prism::IoTransport::Executor();
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 在客户端派生认证密钥并发送加密的 SessionId。
         * @param PeerPublicKey 服务端公钥（32 字节），借用至协程结束。
         * @param Params 握手参数及其视图，借用至协程结束。
         * @return 等待握手发送结束；成功返回 None，失败返回对应错误码。
         */
        [[nodiscard]] auto WriteHandshake(std::span<const std::uint8_t> PeerPublicKey,
                                          const HandshakeParams& Params)
            -> Net::awaitable<Error>
        {
            Handshaken_ = false;
            if (!NextLayer_)
            {
                co_return Error::NotOpen;
            }

            const auto ClientRandom = Params.ClientRandom;
            const auto Hello = Params.Hello;
            const auto& ShortId = Params.ShortId;
            // X25519 共享密钥
            std::array<std::uint8_t, KeyLen> Shared{};
            if (X25519Shared(PrivateKey_, PeerPublicKey, Shared))
            {
                co_return Error::KdfError;
            }
            SharedSecret_ = Shared;

            // 派生 AuthKey
            std::array<std::uint8_t, KeyLen> AuthKey{};
            if (DeriveAuthKey(Shared, ClientRandom, AuthKey))
            {
                co_return Error::KdfError;
            }
            AuthKey_ = AuthKey;

            // 构造明文 SessionId：version(1) + 保留零值(7) + ShortId(8)。
            std::array<std::uint8_t, 16> Plain{};
            Plain[0] = 0x01;
            std::copy(ShortId.begin(), ShortId.end(), Plain.begin() + 8);

            // Seal 并发送
            std::array<std::uint8_t, SessionIdAuthLen> Sealed{};
            if (SealSessionId(SessionIdSealInput{AuthKey, ClientRandom, Plain, Hello}, Sealed))
            {
                co_return Error::KdfError;
            }
            SessionId_ = Sealed;
            if (co_await SendBytes(Sealed))
            {
                (void)Prism::Diagnose::Trace("RealitySessionIdWriteFailed");
                co_return Error::IoError;
            }
            Handshaken_ = true;
            co_return Error::None;
        }

        /**
         * @brief 在服务端读取并校验加密的 SessionId。
         * @param PeerPublicKey 客户端公钥（32 字节），借用至协程结束。
         * @param Params 握手参数及其视图，借用至协程结束。
         * @param[out] ShortId 输出短 ID，先清零，认证成功后写入；借用至协程结束。
         * @return 等待读取和校验结束；成功返回 None，认证失败返回 BadAuth，其余失败返回对应错误码。
         */
        [[nodiscard]] auto ReadHandshake(std::span<const std::uint8_t> PeerPublicKey,
                                         const HandshakeParams& Params,
                                         std::array<std::uint8_t, MaxShortIdLen>& ShortId)
            -> Net::awaitable<Error>
        {
            Handshaken_ = false;
            ShortId.fill(0);
            if (!NextLayer_)
            {
                co_return Error::NotOpen;
            }

            const auto ClientRandom = Params.ClientRandom;
            const auto Hello = Params.Hello;
            // 读取客户端 SessionId 密文（32 字节）
            std::array<std::uint8_t, SessionIdAuthLen> SessionId{};
            if (co_await ReadExact(SessionId))
            {
                co_return Error::UnexpectedEof;
            }

            std::array<std::uint8_t, KeyLen> Shared{};
            if (X25519Shared(PrivateKey_, PeerPublicKey, Shared))
            {
                co_return Error::KdfError;
            }
            SharedSecret_ = Shared;

            std::array<std::uint8_t, KeyLen> AuthKey{};
            if (DeriveAuthKey(Shared, ClientRandom, AuthKey))
            {
                co_return Error::KdfError;
            }
            AuthKey_ = AuthKey;

            std::array<std::uint8_t, 16> Plain{};
            if (OpenSessionId(SessionIdOpenInput{AuthKey, ClientRandom, SessionId, Hello}, Plain))
            {
                co_return Error::BadAuth;
            }
            if (Plain[0] != 0x01)
            {
                co_return Error::BadAuth;
            }
            std::copy(Plain.begin() + 8, Plain.begin() + 16, ShortId.begin());
            Handshaken_ = true;
            co_return Error::None;
        }

        /**
         * @brief 向底层传输提交读取。
         * @param Buffer 读取缓冲，保持有效至完成回调开始。
         * @param Handler 接收底层结果；未握手或底层为空时接收 NotOpen 转换后的结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_ || !Handshaken_)
            {
                Prism::IoTransport::PostResult(
                    Executor(), std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层传输提交写入。
         * @param Buffer 写入缓冲，保持有效且不变至完成回调开始。
         * @param Handler 接收底层结果；未握手或底层为空时接收 NotOpen 转换后的结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_ || !Handshaken_)
            {
                Prism::IoTransport::PostResult(
                    Executor(), std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求转交底层载体。
         * @param Handler 接收底层结果；底层为空时接收 NotOpen 转换后的结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoTransport::PostResult(
                    Executor(), std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 清除握手状态并请求关闭底层传输。
         * @return 底层为空时返回成功，否则返回底层关闭结果。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Handshaken_ = false;
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Close();
        }

        /**
         * @brief 请求取消底层挂起操作。
         * @return 底层为空时返回成功，否则返回底层取消结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Cancel();
        }

        /**
         * @brief 借用底层传输以遍历装饰器链。
         * @return 底层存在时返回其指针，否则返回空指针；底层销毁后指针失效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 以只读方式借用底层传输以遍历装饰器链。
         * @return 底层存在时返回其指针，否则返回空指针；底层销毁后指针失效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移出底层传输的共享所有权并清除握手标志。
         * @return 原底层传输；没有底层传输时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport override
        {
            Handshaken_ = false;
            return std::move(NextLayer_);
        }

        /**
         * @brief 查看当前保存的认证密钥。
         * @return 密钥数组的引用，初始值全零；对象销毁后引用失效。
         */
        [[nodiscard]] auto AuthKey() const
            -> const std::array<std::uint8_t, KeyLen>&
        {
            return AuthKey_;
        }

        /**
         * @brief 查看当前保存的共享密钥。
         * @return 密钥数组的引用，初始值全零；对象销毁后引用失效。
         */
        [[nodiscard]] auto SharedSecret() const
            -> const std::array<std::uint8_t, KeyLen>&
        {
            return SharedSecret_;
        }

        /**
         * @brief 查看客户端最近加密的 SessionId。
         * @return 保存密文的数组引用，初始值全零；对象销毁后引用失效。
         */
        [[nodiscard]] auto SessionId() const
            -> const std::array<std::uint8_t, SessionIdAuthLen>&
        {
            return SessionId_;
        }

    private:
        /**
         * @brief 从底层传输读取并填满指定缓冲。
         * @param Dst 目标缓冲，保持有效至协程结束。
         * @return 等待读取结束；填满返回 false，底层缺失、读取失败或长度异常返回 true。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Dst)
            -> Net::awaitable<bool>
        {
            if (!NextLayer_)
            {
                co_return true;
            }

            std::size_t Done = 0;
            while (Done < Dst.size())
            {
                const auto Part = co_await NextLayer_->ReadSome(AsBytes(Dst.subspan(Done)));
                const auto ErrorCode = Prism::Fault::ToNative(Part.Failure);
                const auto N = Part.Bytes;
                if (ErrorCode || N == 0)
                {
                    co_return true;
                }
                if (N > Dst.size() - Done)
                {
                    co_return true;
                }
                Done += N;
            }
            co_return false;
        }

        /**
         * @brief 向底层传输发送全部字节。
         * @param Data 待发送字节，保持有效且不变至协程结束。
         * @return 等待发送结束；全部写入返回 false，底层缺失、写入失败或长度异常返回 true。
         */
        [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<bool>
        {
            if (!NextLayer_)
            {
                co_return true;
            }

            std::size_t Done = 0;
            while (Done < Data.size())
            {
                const auto Part = co_await NextLayer_->WriteSome(AsBytes(Data.subspan(Done)));
                const auto ErrorCode = Prism::Fault::ToNative(Part.Failure);
                const auto N = Part.Bytes;
                if (ErrorCode || N == 0 || N > Data.size() - Done)
                {
                    co_return true;
                }
                Done += N;
            }
            co_return false;
        }

        /** @brief 底层传输的共享所有权。 */
        SharedIoTransport NextLayer_;
        /** @brief 本端的 X25519 私钥。 */
        std::array<std::uint8_t, KeyLen> PrivateKey_{};
        /** @brief 最近派生的共享密钥。 */
        std::array<std::uint8_t, KeyLen> SharedSecret_{};
        /** @brief 最近派生的认证密钥。 */
        std::array<std::uint8_t, KeyLen> AuthKey_{};
        /** @brief 客户端最近加密的 SessionId。 */
        std::array<std::uint8_t, SessionIdAuthLen> SessionId_{};
        /** @brief 当前是否完成握手。 */
        bool Handshaken_{false};
    };

    /** @brief 使用默认内存策略的实验通道共享指针。 */
    using SharedConn = std::shared_ptr<IdChannel<>>;

    static_assert(Prism::IoTransportLike<IdChannel<>>);

} // namespace Prism::Reality::Detail
