/**
 * @file Conn.hpp
 * @brief AnyTLS 认证握手和透明数据传输连接。
 * @note 实例非线程安全，调用方须串行访问实例状态。
 */

#pragma once
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Anytls/Codec.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Anytls
{

    namespace Net = boost::asio;

    /**
     * @brief 持有底层传输并在认证后透传数据。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Conn : public Prism::IoCarrier
    {
    public:
        /** @brief 对外暴露的会话内存策略类型。 */
        using MemoryType = Memory;

        /**
         * @brief 创建 AnyTLS 连接。
         * @param Upstream 按值持有的底层传输共享句柄。
         * @param Password 认证密码。
         */
        explicit Conn(SharedIoCarrier Upstream, std::string Password)
            : Prism::IoCarrier(SelectInitialExecutor(Upstream)),
              NextLayer_(std::move(Upstream)), Password_(std::move(Password))
        {
        }

        /**
         * @brief 获取连接执行器。
         * @return 有底层传输时返回其执行器，否则返回构造时保存的基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (!NextLayer_)
            {
                return Prism::IoCarrier::Executor();
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 客户端发送认证帧。
         * @param PadLen 填充字节数。
         * @return 等待认证帧发送；成功表示全部帧字节写出且发送过程无失败，
         *         失败返回错误及可用的原生原因。
         * @note 失败返回前底层可能已收到部分或全部帧字节。
         * @note 底层写入协程直接抛出的异常向调用者传播。
         * @details 失败后的最终关闭由外层 owner 负责。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto WriteHandshake(std::uint16_t PadLen = 16)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!NextLayer_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            Handshaken_ = false;
            std::string Frame;
            try
            {
                const auto Err = BuildAuthFrame(Password_, PadLen, Frame);
                if (Err != Error::None)
                {
                    co_return std::unexpected(ProtocolFailure(Err));
                }
            }
            catch (const std::bad_alloc &)
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
            const auto Sent = co_await SendBytes(AsU8(Frame));
            if (!Sent) co_return std::unexpected(Sent.error());
            Handshaken_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 服务端读取并校验认证帧。
         * @return 等待认证结束；成功表示密码哈希通过，失败返回错误及可用的原生原因。
         * @details 读到完整认证帧时可暂存读取终态。
         * @note 失败后的最终关闭与排空由外层 owner 负责。
         * @note 底层读取协程直接抛出的异常向调用者传播。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto ReadHandshake()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!NextLayer_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            Handshaken_ = false;
            // 头：Hash(32) + PadLen(2 BE)
            std::array<std::uint8_t, AuthFrameHdrlen> Header{};
            const auto HeaderRead = co_await ReadExact(std::span<std::uint8_t>(Header));
            if (!HeaderRead) co_return std::unexpected(HeaderRead.error());
            std::array<std::uint8_t, PasswordHashLen> Hash{};
            std::memcpy(Hash.data(), Header.data(), PasswordHashLen);
            const auto PadLen = static_cast<std::uint16_t>(Header[PasswordHashLen]) << 8 |
                                 Header[PasswordHashLen + 1];
            if (PadLen > 0)
            {
                try
                {
                    std::vector<std::uint8_t> Padding(PadLen);
                    const auto PaddingRead = co_await ReadExact(Padding);
                    if (!PaddingRead) co_return std::unexpected(PaddingRead.error());
                }
                catch (const std::bad_alloc &)
                {
                    co_return std::unexpected(
                        Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
                }
            }
            if (!VerifyAuth(Password_, Hash))
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::AuthFailed});
            }
            Handshaken_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 向底层传输发起一次部分读取。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至完成处理返回。
         * @param Handler 接收实际字节数和错误；未握手或底层已释放时报告 NotOpen。
         * @details 握手后先交付已暂存的读终态。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_ || !Handshaken_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(),
                    std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            if (ReadTerminal_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler), Prism::IoResult{0, *ReadTerminal_});
                return;
            }
            NextLayer_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层传输发起一次部分写入。
         * @param Buffer 输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收实际字节数和错误；未握手或底层已释放时报告 NotOpen。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_ || !Handshaken_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(),
                    std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求交给底层载体。
         * @param Handler 接收半关闭结果的回调；底层缺失时报告 NotOpen。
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
         * @brief 请求关闭底层传输。
         * @return 底层关闭命令的接管结果；没有底层传输时成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Close();
        }

        /**
         * @brief 请求取消底层挂起操作。
         * @return 底层取消命令的接管结果；没有底层传输时成功。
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
         * @brief 获取底层传输。
         * @return 借用的底层指针；释放底层句柄后可能失效，没有底层时为空。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取只读底层传输。
         * @return 借用的底层指针；释放底层句柄后可能失效，没有底层时为空。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移交本连接持有的底层传输句柄。
         * @return 原底层传输的共享句柄；没有底层时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 认证完成后尝试获取底层中继字节流。
         * @return 未握手、已有读终态或无底层传输时返回空；否则返回底层获取结果。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            if (!Handshaken_ || ReadTerminal_ || !NextLayer_) return {};
            return NextLayer_->AcquireRelayStream();
        }

    private:
        /**
         * @brief 选择构造时保存的执行器。
         * @param Upstream 调用期间借用的底层句柄。
         * @return 底层存在时返回其执行器，否则返回空执行器。
         */
        [[nodiscard]] static auto SelectInitialExecutor(const SharedIoCarrier& Upstream)
            -> Net::any_io_executor
        {
            if (Upstream)
            {
                return Upstream->Executor();
            }
            return Net::any_io_executor{};
        }

        /**
         * @brief 按实际字节推进精确读取。
         * @param[out] Buffer 接收字节的缓冲，须保持有效至等待结束。
         * @return 等待精确读取；无先前终态且读满时成功，失败时返回错误及可用的原生原因。
         * @note 失败时缓冲可能已有部分数据。
         * @note 完整字段同次读取的终态会留给后续读取。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (ReadTerminal_)
            {
                co_return std::unexpected(*ReadTerminal_);
            }
            if (!NextLayer_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            std::size_t Done = 0;
            while (Done < Buffer.size())
            {
                const auto Part = co_await NextLayer_->ReadSome(
                    AsBytes(Buffer.subspan(Done)));
                const auto N = Part.Bytes;
                if (N > Buffer.size() - Done)
                {
                    co_return std::unexpected(Prism::Fault::Failure{
                        Prism::Fault::Code::InvalidArgument, Part.Failure.Native});
                }
                Done += N;
                if (Part.Failure.Failed())
                {
                    ReadTerminal_ = Part.Failure;
                    if (Done == Buffer.size())
                    {
                        co_return std::expected<void, Prism::Fault::Failure>{};
                    }
                    co_return std::unexpected(*ReadTerminal_);
                }
                if (N == 0)
                {
                    co_return std::unexpected(
                        Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                }
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 按实际字节推进完整发送。
         * @param Data 输入字节，须保持有效且不变至等待结束。
         * @return 等待写入推进结束；全部字节写出且期间无失败时成功，否则返回错误。
         * @note 失败返回前底层可能已收到部分或全部输入数据。
         * @note 失败前可能已有部分字节写出。
         */
        [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!NextLayer_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            std::size_t Done = 0;
            while (Done < Data.size())
            {
                const auto Part = co_await NextLayer_->WriteSome(
                    AsBytes(Data.subspan(Done)));
                const auto N = Part.Bytes;
                if (N > Data.size() - Done)
                {
                    co_return std::unexpected(Prism::Fault::Failure{
                        Prism::Fault::Code::InvalidArgument, Part.Failure.Native});
                }
                Done += N;
                if (Part.Failure.Failed())
                {
                    co_return std::unexpected(Part.Failure);
                }
                if (N == 0)
                {
                    co_return std::unexpected(
                        Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                }
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 将协议错误转换为领域失败值。
         * @param Value 要转换的协议错误。
         * @return 转换后的领域码，不携带原生原因。
         */
        [[nodiscard]] static auto ProtocolFailure(const Error Value) noexcept
            -> Prism::Fault::Failure
        {
            const auto Native = static_cast<std::error_code>(Prism::make_error_code(Value));
            return {Prism::Fault::ToCode(Native), {}};
        }

        /** @brief 共享持有的底层传输。 */
        SharedIoCarrier NextLayer_;
        /** @brief 认证密码。 */
        std::string Password_;
        /** @brief 握手是否已完成。 */
        bool Handshaken_{false};
        /** @brief 握手读取时保存的后续读终态。 */
        std::optional<Prism::Fault::Failure> ReadTerminal_{};
    };

    /** @brief 默认内存策略连接的共享所有权。 */
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoCarrierLike<Conn<>>);

} // namespace Prism::Anytls
