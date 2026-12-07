/**
 * @file Session.hpp
 * @brief TrustTunnel stream 连接的请求、模板实现和共享句柄。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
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
             * @brief 写出带 Basic 认证的 CONNECT 请求完成客户端握手。
             * @param Target CONNECT 目标主机，借用至协程结束。
             * @param Port CONNECT 目标端口。
             * @return 等待完整请求写出；全部写出返回成功，否则返回首个底层或参数错误。
             * @details 失败时保持未握手，成功后保存目标主机。
             */
            [[nodiscard]] auto WriteHandshake(std::string_view Target, std::uint16_t Port)
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
            {
                Handshaken_ = false;
                if (!NextLayer_)
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                const auto Auth = BasicAuth(User_, Pass_);
                std::string Header;
                Header.reserve(64 + Target.size() + Auth.size());
                Header += "CONNECT " + std::string(Target) + ":" + std::to_string(Port) + " HTTP/2\r\n";
                Header += "Proxy-Authorization: " + Auth + "\r\n\r\n";
                const auto Sent = co_await SendBytes(AsU8(Header));
                if (!Sent)
                    co_return std::unexpected(Sent.error());
                Target_ = std::string(Target);
                Handshaken_ = true;
                co_return std::expected<void, Prism::Fault::Failure>{};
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
                const auto Auth = HeaderValue(Header, "Proxy-Authorization");
                if (!Auth || !VerifyBasicAuth(*Auth, User_, Pass_))
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::AuthFailed});
                Target_ = Target;
                PreserveHandshakeTail(Header, HeaderEnd + 4);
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
                if (Buffer.empty() || PendingOffset_ < PendingWire_.size())
                {
                    Prism::IoTransport::PostResult(Executor(), std::move(Handler), TakePending(Buffer));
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
            /**
             * @brief 去除 HTTP 首部字段边缘的空格与制表符。
             * @param Value 调用期间借用的字段文本。
             * @return 指向原文本的首尾裁剪视图；原文本须在使用期间有效。
             */
            [[nodiscard]] static auto Trim(std::string_view Value) noexcept
                -> std::string_view
            {
                while (!Value.empty() && (Value.front() == ' ' || Value.front() == '\t'))
                {
                    Value.remove_prefix(1);
                }
                while (!Value.empty() && (Value.back() == ' ' || Value.back() == '\t'))
                {
                    Value.remove_suffix(1);
                }
                return Value;
            }

            /**
             * @brief 按 ASCII 大小写不敏感比较 HTTP 首部名称。
             * @param Left 左侧首部名称视图。
             * @param Right 右侧首部名称视图。
             * @return 长度相同且 ASCII 字母忽略大小写相等时返回 true，否则返回 false。
             */
            [[nodiscard]] static auto EqualInsensitive(std::string_view Left, std::string_view Right) noexcept
                -> bool
            {
                if (Left.size() != Right.size())
                {
                    return false;
                }
                for (std::size_t Index = 0; Index < Left.size(); ++Index)
                {
                    const auto Lower = [](char Character) noexcept -> char
                    {
                        if (Character >= 'A' && Character <= 'Z')
                        {
                            return static_cast<char>(Character + ('a' - 'A'));
                        }
                        return Character;
                    };
                    if (Lower(Left[Index]) != Lower(Right[Index]))
                    {
                        return false;
                    }
                }
                return true;
            }

            /**
             * @brief 从 HTTP 请求头读取指定字段。
             * @param Header 调用期间借用的完整请求头。
             * @param Name 要匹配的字段名称。
             * @return 指向原请求头的字段值，未找到时为空；使用期间原请求头须有效。
             */
            [[nodiscard]] static auto HeaderValue(std::string_view Header, std::string_view Name) noexcept
                -> std::optional<std::string_view>
            {
                std::size_t Begin = 0;
                while (Begin < Header.size())
                {
                    const auto End = Header.find("\r\n", Begin);
                    if (End == std::string_view::npos)
                    {
                        return std::nullopt;
                    }
                    const auto Line = Header.substr(Begin, End - Begin);
                    if (Line.empty())
                    {
                        return std::nullopt;
                    }
                    const auto Colon = Line.find(':');
                    if (Colon != std::string_view::npos &&
                        EqualInsensitive(Trim(Line.substr(0, Colon)), Name))
                    {
                        return Trim(Line.substr(Colon + 1));
                    }
                    Begin = End + 2;
                }
                return std::nullopt;
            }

            /**
             * @brief 循环写完握手载荷并返回首个底层错误。
             * @param Data 借用至协程结束的待写字节。
             * @return 全部写出时成功，否则返回底层错误、WouldBlock 或 InvalidArgument。
             */
            [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data) const
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
            {
                if (!NextLayer_)
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                std::size_t Offset = 0;
                while (Offset < Data.size())
                {
                    const auto Part = co_await NextLayer_->WriteSome(AsBytes(Data.subspan(Offset)));
                    if (Part.Failure.Failed())
                        co_return std::unexpected(Part.Failure);
                    const auto Remaining = Data.size() - Offset;
                    if (Part.Bytes == 0)
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                    if (Part.Bytes > Remaining)
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                    Offset += Part.Bytes;
                }
                co_return std::expected<void, Prism::Fault::Failure>{};
            }

            /**
             * @brief 消费握手超读缓冲到调用方缓冲。
             * @param Buffer 调用期间借用的输出缓冲。
             * @return 复制的字节数；空缓冲或已消费完时返回 0 字节成功。
             */
            [[nodiscard]] auto TakePending(std::span<std::byte> Buffer)
                -> Prism::IoResult
            {
                if (Buffer.empty() || PendingOffset_ >= PendingWire_.size())
                {
                    return {0, {}};
                }
                const auto Count = (std::min)(Buffer.size(), PendingWire_.size() - PendingOffset_);
                std::memcpy(Buffer.data(), PendingWire_.data() + PendingOffset_, Count);
                PendingOffset_ += Count;
                if (PendingOffset_ == PendingWire_.size())
                {
                    PendingWire_.clear();
                    PendingOffset_ = 0;
                }
                return {Count, {}};
            }

            /**
             * @brief 保存握手首部之后的同读尾部数据。
             * @param Data 调用期间借用的完整握手读取文本。
             * @param Offset 首部结束位置之后的首个字节索引。
             */
            auto PreserveHandshakeTail(const std::string& Data, std::size_t Offset)
                -> void
            {
                PendingWire_.clear();
                PendingOffset_ = 0;
                if (Offset < Data.size())
                {
                    const auto* Begin = reinterpret_cast<const std::byte*>(Data.data() + Offset);
                    PendingWire_.assign(Begin, Begin + (Data.size() - Offset));
                }
            }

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

            /** @brief 握手同读后保留、等待后续读取交付的字节。 */
            std::vector<std::byte> PendingWire_;

            /** @brief PendingWire_ 下一字节的消费位置。 */
            std::size_t PendingOffset_{0};

            /** @brief 预读数据耗尽后粘滞交付的握手读取终态。 */
            Prism::Fault::Failure PendingFailure_{};
        };

        static_assert(Prism::IoTransportLike<TrustTunnelSession<>>);
    } // namespace Detail

    /** @brief 使用默认内存策略的 TrustTunnel 流连接共享所有权。 */
    using SharedConn = std::shared_ptr<Detail::TrustTunnelSession<>>;
} // namespace Prism::Trusttunnel
