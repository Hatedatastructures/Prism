/**
 * @file Session.hpp
 * @brief TrustTunnel stream 连接的请求、模板实现和共享句柄。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Http/RequestFields.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Infra/Text/Ascii.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/PendingWire.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/ForwardAction.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Trusttunnel
{
    /** @brief 简化 TrustTunnel 对 Boost.Asio 类型的引用。 */
    namespace Net = boost::asio;

    /** @brief 保存创建 TrustTunnel stream 连接所需的按值输入。 */
    struct ConnRequest final
    {
        /** @brief 移交给连接的底层传输共享所有权。 */
        SharedIoTransport Upstream;

        /** @brief 写入 Basic 认证首部的用户名。 */
        std::string User;

        /** @brief 写入 Basic 认证首部的密码。 */
        std::string Password;
    };

    namespace Detail
    {
        /**
         * @class TrustTunnelSession
         * @brief TrustTunnel 会话连接（IoTransport 装饰器）。
         * @tparam Memory 会话内存策略。
         * @details 共享持有上游，握手成功后透传数据。
         */
        template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
        class TrustTunnelSession : public Prism::IoTransport
        {
        public:
            /** @brief 模板参数对应的会话内存策略类型。 */
            using MemoryType = Memory;

            /**
             * @brief 校验上游并按模板内存策略创建流连接。
             * @param Request 按值接收的传输、用户名和密码。
             * @return 成功时返回共享连接；上游为空时返回 InvalidArgument。
             */
            [[nodiscard]] static auto Create(ConnRequest Request)
                -> std::expected<std::shared_ptr<TrustTunnelSession>, Prism::Fault::Failure>
            {
                if (!Request.Upstream)
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
                return std::shared_ptr<TrustTunnelSession>(new TrustTunnelSession(std::move(Request)));
            }

        private:
            /**
             * @brief 从已校验的冷路径输入构造连接。
             * @param Request 移交传输和认证文本的构造请求。
             * @details 仅由 Create() 在校验后调用。
             */
            explicit TrustTunnelSession(ConnRequest Request)
                : Prism::IoTransport(Request.Upstream->Executor()), NextLayer_(std::move(Request.Upstream)),
                  User_(std::move(Request.User)), Pass_(std::move(Request.Password))
            {
                Activity_ = std::make_shared<ForwardAction>(Prism::IoTransport::Activity(),
                    NextLayer_->Activity(), CloseReceipt());
            }

        public:
            /**
             * @brief 查询当前底层传输的执行器。
             * @return 上游执行器副本；上游已被释放或为空时返回空执行器。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override
            {
                if (!NextLayer_)
                {
                    return {};
                }
                return NextLayer_->Executor();
            }

            /**
             * @brief 查询本层与上游组合的关闭回执。
             * @return 持有至连接销毁的组合活动共享句柄。
             */
            [[nodiscard]] auto Activity() const noexcept
                -> std::shared_ptr<Prism::Contract::TransportAction> override
            {
                return Activity_;
            }

            /**
             * @brief 查询关闭回执是否由外部持有者完成。
             * @return 当前实现固定返回 true。
             */
            [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
                -> bool override
            {
                return true;
            }

            /**
             * @brief 读取并校验服务端收到的 CONNECT 握手。
             * @param[out] Target 接收目标主机；须保持有效至协程结束。
             * @return 等待读取、解析和认证结束；成功无值，失败返回对应错误。
             * @details 失败可能保留已解析目标或空目标。
             */
            [[nodiscard]] auto ReadHandshake(std::string& Target)
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
            {
                Handshaken_ = false;
                PendingFailure_ = {};
                Target.clear();
                if (!NextLayer_)
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                std::array<std::uint8_t, 256> Chunk{};
                std::string Header;
                Prism::Fault::Failure ReadFailure;
                for (int Index = 0; Index < 16; ++Index)
                {
                    const auto Part = co_await NextLayer_->ReadSome(AsBytes(std::span<std::uint8_t>(Chunk)));
                    if (Part.Bytes > Chunk.size())
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                    if (Part.Bytes != 0)
                        Header.append(reinterpret_cast<const char*>(Chunk.data()), Part.Bytes);
                    if (Part.Failure.Failed())
                    {
                        ReadFailure = Part.Failure;
                    }
                    if (Header.find("\r\n\r\n") != std::string::npos)
                        break;
                    if (ReadFailure.Failed())
                    {
                        break;
                    }
                    if (Part.Bytes == 0)
                    {
                        ReadFailure = {Prism::Fault::Code::Eof};
                        break;
                    }
                }
                const auto HeaderEnd = Header.find("\r\n\r\n");
                if (HeaderEnd == std::string::npos)
                {
                    if (ReadFailure.Failed())
                        co_return std::unexpected(ReadFailure);
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
                }
                const auto FirstLineEnd = Header.find("\r\n");
                if (FirstLineEnd == std::string::npos || FirstLineEnd > HeaderEnd ||
                    Header.find("CONNECT ") != 0)
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
                const auto TargetLine = Header.substr(8, FirstLineEnd - 8);
                const auto Colon = TargetLine.find(':');
                Target = TargetLine;
                if (Colon != std::string::npos)
                {
                    Target = TargetLine.substr(0, Colon);
                }
                const auto Auth = Prism::Http11::HeaderFields::FindHeaderValue(Header, "Proxy-Authorization");
                if (!Auth || !VerifyBasicAuth(*Auth, User_, Pass_))
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::AuthFailed});
                Target_ = Target;
                Pending_.PreserveTail(Header, HeaderEnd + 4);
                PendingFailure_ = ReadFailure;
                Handshaken_ = true;
                co_return std::expected<void, Prism::Fault::Failure>{};
            }

            /**
             * @brief 优先读取握手超读缓冲，否则转交底层读取。
             * @param[out] Buffer 借用的输出缓冲，须保持有效至完成处理返回。
             * @param Handler 接收字节数和错误的完成回调。
             * @details 后续数据先于同读终态交付。
             */
            auto StartRead(std::span<std::byte> Buffer, Completion Handler)
                -> void override
            {
                if (!NextLayer_ || !Handshaken_)
                {
                    Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                        Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                    return;
                }
                if (Buffer.empty() || Pending_.HasData())
                {
                    Prism::IoTransport::PostResult(Executor(), std::move(Handler), Pending_.Take(Buffer));
                    return;
                }
                if (PendingFailure_.Failed())
                {
                    Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                        Prism::IoResult{0, PendingFailure_});
                    return;
                }
                NextLayer_->ReadSome(Buffer, std::move(Handler));
            }

            /**
             * @brief 将写入原样转交底层载体。
             * @param Buffer 借用的输入缓冲，须保持有效且不变至完成处理返回。
             * @param Handler 接收字节数和错误的完成回调。
             * @details 未握手或上游缺失时异步交付 NotOpen。
             */
            auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
                -> void override
            {
                if (!NextLayer_ || !Handshaken_)
                {
                    Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                        Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                    return;
                }
                NextLayer_->WriteSome(Buffer, std::move(Handler));
            }

            /**
             * @brief 真实写半关闭转交底层载体；反向读取仍然可用。
             * @param Handler 接收半关闭结果的完成回调。
             * @details 上游缺失时异步交付 NotOpen。
             */
            auto StartWriteShutdown(Completion Handler)
                -> void override
            {
                if (!NextLayer_)
                {
                    Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                        Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                    return;
                }
                NextLayer_->WriteShutdown(std::move(Handler));
            }

            /**
             * @brief 清除握手状态并请求关闭底层传输。
             * @return 上游关闭请求结果；上游为空时返回成功。
             * @details 无论结果均封止，退休须另行等待。
             */
            [[nodiscard]] auto OnClose()
                -> ControlResult override
            {
                Handshaken_ = false;
                ControlResult Result;
                if (NextLayer_)
                {
                    Result = NextLayer_->Close();
                }
                Activity_->Seal();
                return Result;
            }

            /**
             * @brief 请求取消底层挂起操作。
             * @return 上游取消请求结果；上游为空时返回成功。
             * @details 取消成功不表示连接已经关闭。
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
             * @brief 借用底层传输指针用于装饰器链导航。
             * @return 当前上游观察指针；上游释放后为空。
             * @details Release() 或销毁后不再由本对象保活。
             */
            [[nodiscard]] auto NextLayer() noexcept
                -> Prism::IoTransport* override
            {
                return NextLayer_.get();
            }

            /**
             * @brief 只读借用底层传输指针用于装饰器链导航。
             * @return 当前上游观察指针；上游释放后为空。
             * @details Release() 或销毁后不再由本对象保活。
             */
            [[nodiscard]] auto NextLayer() const noexcept
                -> const Prism::IoTransport* override
            {
                return NextLayer_.get();
            }

            /**
             * @brief 释放底层传输所有权并断开组合活动的子层关系。
             * @return 移出的上游共享所有权；上游为空时返回空句柄。
             * @details 调用后清除握手状态，后续执行器查询为空。
             */
            [[nodiscard]] auto Release()
                -> SharedIoTransport override
            {
                Handshaken_ = false;
                Activity_->ReleaseChild();
                return std::move(NextLayer_);
            }

        private:
            /** @brief 共享持有的上游传输。 */
            SharedIoTransport NextLayer_;

            /** @brief 本层及上游的关闭和排空回执。 */
            std::shared_ptr<ForwardAction> Activity_;

            /** @brief 握手 Basic 认证使用的用户名。 */
            std::string User_;

            /** @brief 握手 Basic 认证使用的密码。 */
            std::string Pass_;

            /** @brief 最近一次成功握手解析出的目标主机。 */
            std::string Target_;

            /** @brief 当前连接是否已完成握手。 */
            bool Handshaken_{false};

            /** @brief 握手同读后保留、等待后续读取交付的字节缓冲。 */
            Prism::Transport::PendingWire Pending_{};

            /** @brief 预读数据耗尽后粘滞交付的握手读取终态。 */
            Prism::Fault::Failure PendingFailure_{};
        };

        static_assert(Prism::IoTransportLike<TrustTunnelSession<>>);
    } // namespace Detail

    /** @brief 使用默认内存策略的 TrustTunnel 流连接共享所有权。 */
    using SharedConn = std::shared_ptr<Detail::TrustTunnelSession<>>;
} // namespace Prism::Trusttunnel
