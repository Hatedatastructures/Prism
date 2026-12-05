/**
 * @file ConnStream.hpp
 * @brief TUIC Connect 握手和握手后可靠流 owner。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnIo.hpp>
#include <cstdint>

namespace Prism::Tuic::detail
{

    namespace Net = boost::asio;

    /**
     * @class ConnStream
     * @brief TUIC 可靠流握手和数据透传 owner。
     * @tparam Memory 会话内存策略
     */
    template <Prism::Memory::Restrict Memory>
    class ConnStream final
    {
    public:
        /**
         * @brief 绑定会话状态和读写辅助对象。
         * @param Session 借用的会话，须比本对象存活更久。
         * @param Io 借用的读写辅助对象，须比本对象存活更久。
         */
        ConnStream(ConnSess<Memory> &Session, ConnIo<Memory> &Io) noexcept
            : Session_(Session), Io_(Io)
        {
        }

        /**
         * @brief 禁止复制该会话组件。
         * @param 1 被禁止复制的组件。
         */
        ConnStream(const ConnStream &) = delete;

        /**
         * @brief 禁止复制赋值该会话组件。
         * @param 1 被禁止复制的组件。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const ConnStream &)
            -> ConnStream & = delete;

        /**
         * @brief 客户端发送 Connect 帧。
         * @param Target 目标地址，须保持有效至协程完成。
         * @return 等待发送结束；成功返回 None，认证、地址或 I/O 失败时返回对应错误。
         */
        [[nodiscard]] auto WriteHandshake(const Address &Target)
            -> Net::awaitable<Error>
        {
            co_await Io_.DispatchToExecutor();
            if (!Session_.IsAuthenticated())
            {
                co_return Error::BadAuth;
            }
            const auto Upstream = Session_.Underlying();
            if (!Upstream)
            {
                co_return Error::NotOpen;
            }
            Message MessageValue;
            MessageValue.Cmd = CmdConnect;
            MessageValue.dst = Target;
            const auto Wire = Build(MessageValue);
            if (Wire.empty())
            {
                co_return Error::BadAddress;
            }
            if (co_await ConnIo<Memory>::SendBytes(
                    Upstream, std::span<const std::uint8_t>(Wire)))
            {
                co_return Error::IoError;
            }
            Session_.SetTarget(Target);
            Session_.SetHandshaken(true);
            co_return Error::None;
        }

        /**
         * @brief 服务端读取并校验 Connect 帧。
         * @return 等待读取结束；成功返回 None 和消息，失败返回错误及空消息。
         */
        [[nodiscard]] auto ReadHandshake()
            -> Net::awaitable<std::pair<Error, Message>>
        {
            co_await Io_.DispatchToExecutor();
            if (!Session_.IsAuthenticated())
            {
                co_return std::pair{Error::BadAuth, Message{}};
            }
            if (!Session_.Underlying())
            {
                co_return std::pair{Error::NotOpen, Message{}};
            }
            Message MessageValue;
            const auto FrameError = co_await Io_.ReadFrame(MessageValue);
            if (FrameError != Error::None)
            {
                co_return std::pair{FrameError, Message{}};
            }
            if (MessageValue.Cmd != CmdConnect)
            {
                co_return std::pair{Error::BadMessage, Message{}};
            }
            Session_.SetTarget(MessageValue.dst);
            Session_.SetParsed(MessageValue);
            Session_.SetHandshaken(true);
            co_return std::pair{Error::None, std::move(MessageValue)};
        }

        /**
         * @brief 借用已解析的消息。
         * @return 会话内消息引用，有效期不超过会话。
         */
        [[nodiscard]] auto Parsed() const noexcept
            -> const Message &
        {
            return Session_.Parsed();
        }

        /**
         * @brief 握手后读取部分流数据。
         * @param Buffer 输出缓冲，须保持有效至协程完成。
         * @return 等待读取结束，交付字节数和错误；未握手时返回 IoError。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_await Io_.DispatchToExecutor();
            if (!Session_.Underlying() || !Session_.IsHandshaken())
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await Io_.ReadSome(Buffer);
        }

        /**
         * @brief 握手后写入部分流数据。
         * @param Buffer 输入缓冲，须保持有效且不变至协程完成。
         * @return 等待写入结束，交付字节数和错误；未握手时返回 IoError。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_await Io_.DispatchToExecutor();
            if (!Session_.Underlying() || !Session_.IsHandshaken())
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await Io_.WriteSome(Buffer);
        }

    private:
        /** @brief 借用的连接会话状态。 */
        ConnSess<Memory> &Session_;
        /** @brief 借用的底层载体 I/O 接口。 */
        ConnIo<Memory> &Io_;
    };

} // namespace Prism::Tuic::detail
