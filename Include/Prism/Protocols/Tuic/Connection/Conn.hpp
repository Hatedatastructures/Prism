/**
 * @file Conn.hpp
 * @brief TUIC 会话连接公共聚合入口。
 * @details 聚合认证、Connect 握手和数据报接口。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Account/Lease.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnAuth.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnDgram.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnIo.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnSess.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnStream.hpp>
#include <Prism/Protocols/Tuic/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <tuple>

namespace Prism::Tuic
{

    namespace Net = boost::asio;

    /**
     * @class Conn
     * @brief TUIC 会话连接（IoCarrier 装饰器）。
     * @tparam Memory 会话内存策略
     * @details 连接级资源由会话状态持有。
     * @note 异步操作期间调用方须保持连接对象有效。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Conn : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建连接并保存上游和认证信息。
         * @param Upstream 共享持有的上游传输。
         * @param Uuid 连接使用的 UUID。
         * @param AuthOwner 可选的共享认证器。
         */
        explicit Conn(
            SharedIoCarrier Upstream,
            std::array<std::uint8_t, UuidLen> Uuid,
            Prism::SharedAuthenticator AuthOwner = {})
            : Prism::IoCarrier([&]() -> Net::any_io_executor
              {
                  if (Upstream)
                  {
                      return Upstream->Executor();
                  }
                  return {};
              }()),
              Session_(std::move(Upstream), Uuid, std::move(AuthOwner)),
              Io_(Session_),
              Authenticator_(Session_),
              Stream_(Session_, Io_),
              Datagram_(Session_, Io_)
        {
        }

        /**
         * @brief 禁止复制连接。
         * @param 1 被禁止复制的连接。
         */
        Conn(const Conn &) = delete;

        /**
         * @brief 禁止复制赋值连接。
         * @param 1 被禁止复制的连接。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const Conn &)
            -> Conn & = delete;

        /**
         * @brief 获取连接执行器。
         * @return 上游执行器；没有上游时返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Io_.Executor();
        }

        /**
         * @brief 在独立单向流发送 TUIC 认证帧。
         * @param AuthStream 共享持有的认证流。
         * @param Exporter 借用的 TLS exporter，须保持有效至协程结束。
         * @param Password 借用的 exporter 上下文，须保持有效至协程结束。
         * @return 等待发送及半关闭请求结束；成功返回 None，否则返回错误。
         * @note 半关闭结果被忽略；成功不代表对端已验证。
         */
        [[nodiscard]] auto WriteAuthentication(
            SharedIoCarrier AuthStream,
            const KeyingMaterialExporter &Exporter,
            std::string_view Password)
            -> Net::awaitable<Error>
        {
            return Authenticator_.WriteAuthentication(
                std::move(AuthStream), Exporter, Password);
        }

        /**
         * @brief 从独立单向流验证认证帧和账户凭据。
         * @param AuthStream 共享持有的认证流。
         * @param Material 按值持有的 exporter 和账户凭据。
         * @return 等待认证结束，返回认证状态和读取终态。
         */
        [[nodiscard]] auto ReadAuthentication(
            SharedIoCarrier AuthStream,
            ServerAuthenticationMaterial Material)
            -> Net::awaitable<AuthenticationReadResult>
        {
            return Authenticator_.ReadAuthentication(
                std::move(AuthStream), std::move(Material));
        }

        /**
         * @brief 移出会话保存的账户租约。
         * @return 保存的租约；没有租约时为空租约。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return Authenticator_.TakeAuthLease();
        }

        /**
         * @brief 获取保存的账户标识。
         * @return 已保存的标识；未保存时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return Authenticator_.AccountId();
        }

        /**
         * @brief 借用保存的账户身份文本。
         * @return 身份视图；身份变化或连接销毁后失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Authenticator_.Identity();
        }

        /**
         * @brief 将已有的连接级认证结果保存到流会话。
         * @param AccountId 账户标识。
         * @param Lease 移交给会话的账户租约。
         * @param Identity 移交给会话的身份文本。
         */
        auto MarkAuthenticated(
            Prism::AccountId AccountId = {},
            Prism::Account::AccountLease Lease = {},
            std::string Identity = {})
            -> void
        {
            Authenticator_.MarkAuthenticated(
                AccountId, std::move(Lease), std::move(Identity));
        }

        /**
         * @brief 客户端发送 Connect 帧。
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @return 等待发送结束；成功返回 None，否则返回协议或 I/O 错误。
         */
        [[nodiscard]] auto WriteHandshake(const Address &Target)
            -> Net::awaitable<Error>
        {
            return Stream_.WriteHandshake(Target);
        }

        /**
         * @brief 服务端读取 Connect 帧。
         * @return 等待读取结束；成功返回 None 和消息，失败返回错误及空消息。
         */
        [[nodiscard]] auto ReadHandshake()
            -> Net::awaitable<std::pair<Error, Message>>
        {
            return Stream_.ReadHandshake();
        }

        /**
         * @brief 借用服务端握手保存的消息。
         * @return 会话内消息引用；连接存活期间有效，后续握手可更新内容。
         */
        [[nodiscard]] auto Parsed() const noexcept
            -> const Message &
        {
            return Stream_.Parsed();
        }

        /**
         * @brief 发送连接级数据报。
         * @param Request 移交的关联标识、目标和拥有型载荷。
         * @return 等待发送结束；成功返回 None，否则返回协议错误。
         * @note 同一发送方向不得重叠；关闭由连接 owner 负责。
         */
        [[nodiscard]] auto AsyncSendDatagram(DatagramSendRequest Request)
            -> Net::awaitable<Error>
        {
            return Datagram_.AsyncSendDatagram(std::move(Request));
        }

        /**
         * @brief 接收并重组连接级数据报。
         * @param[out] Output 接收关联标识、地址和载荷；须保持有效至协程结束，失败时不变。
         * @return 等待接收结束；成功返回 None，否则返回协议错误。
         * @note 同一接收方向不得重叠；关闭由连接 owner 负责。
         */
        [[nodiscard]] auto AsyncReceiveDatagram(ReceivedDatagram &Output)
            -> Net::awaitable<Error>
        {
            return Datagram_.AsyncReceiveDatagram(Output);
        }

        /**
         * @brief 提交握手后的部分读取。
         * @param Buffer 借用的输出缓冲，须保持有效至回调返回。
         * @param Handler 接收字节数和读取结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<TuicReadWork>(
                TuicRead{std::static_pointer_cast<Conn>(IoCarrier::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 提交握手后的部分写入，保留底层短写结果。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至回调返回。
         * @param Handler 接收字节数和写入结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<TuicWriteWork>(
                TuicWrite{std::static_pointer_cast<Conn>(IoCarrier::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求转交底层连接。
         * @param Handler 接收半关闭结果。
         * @note 读取方向保持可用。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Io_.WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 清除连接状态并请求关闭底层传输。
         * @return 底层关闭请求结果。
         * @note 实际退出由活动句柄的 Drain 等待。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Io_.Close();
        }

        /**
         * @brief 请求取消底层挂起操作，保留连接状态。
         * @return 底层取消请求结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Io_.Cancel();
        }

        /**
         * @brief 借用底层载体。
         * @return 载体指针；没有载体时为空，移出载体或销毁会话后失效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier * override
        {
            return Io_.NextLayer();
        }

        /**
         * @brief 借用只读底层载体。
         * @return 载体指针；没有载体时为空，移出载体或销毁会话后失效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier * override
        {
            return Io_.NextLayer();
        }

        /**
         * @brief 释放底层传输并清理连接级租约。
         * @return 移出的共享载体；没有载体时为空。
         */
        [[nodiscard]] auto Release()
            -> Prism::SharedIoCarrier override
        {
            return Io_.Release();
        }

        /**
         * @brief 检查底层载体和握手标志。
         * @return 有底层载体且已标记握手完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return Io_.HasUpstream() && Session_.IsHandshaken();
        }

        /**
         * @brief 获取底层载体的共享句柄。
         * @return 底层句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> Prism::SharedIoCarrier
        {
            return Io_.Underlying();
        }

        /**
         * @brief 获取会话内存策略的资源指针。
         * @return 内存策略提供的资源指针。
         */
        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer
        {
            return Session_.Arena();
        }

    private:
        using Session = detail::ConnSess<Memory>;
        using Io = detail::ConnIo<Memory>;
        using AuthenticatorOwner = detail::ConnAuth<Memory>;
        using Stream = detail::ConnStream<Memory>;
        using Datagram = detail::ConnDgram<Memory>;

        /** @brief 携带异步流读取的连接和借用缓冲。 */
        struct TuicRead final
        {
            /** @brief 持有执行异步操作的连接。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 借用的读取目标缓冲。 */
            std::span<std::byte> Buffer;
        };
        /** @brief 携带异步流写入的连接和借用缓冲。 */
        struct TuicWrite final
        {
            /** @brief 持有执行异步操作的连接。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 借用的只读写入缓冲。 */
            std::span<const std::byte> Buffer;
        };
        /** @brief 在连接执行器上执行异步流读取。 */
        struct TuicReadWork final
        {
            /**
             * @brief 配置操作并在连接执行器上执行读取。
             * @tparam State 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 持有连接并借用缓冲的输入。
             */
            template<class State>
            auto operator()(State Operation, TuicRead Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner) co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                co_return std::tuple{co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->Stream_.ReadSome(Input.Buffer), Net::deferred)};
            }
        };

        /** @brief 在连接执行器上执行异步流写入。 */
        struct TuicWriteWork final
        {
            /**
             * @brief 配置操作并在连接执行器上执行写入。
             * @tparam State 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 持有连接并借用缓冲的输入。
             */
            template<class State>
            auto operator()(State Operation, TuicWrite Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner) co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                co_return std::tuple{co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->Stream_.WriteSome(Input.Buffer), Net::deferred)};
            }
        };

        /**
         * @brief 以组合操作提交连接 I/O。
         * @tparam Work 执行读写的工作对象类型。
         * @tparam Input 持有连接并借用缓冲的输入类型。
         * @param Value 按值移交的工作输入。
         * @param Handler 接收 I/O 结果的完成处理器。
         */
        template<class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /** @brief 连接级状态与共享底层传输。 */
        Session Session_;
        /** @brief 借用会话状态的载体 I/O 适配器。 */
        Io Io_;
        /** @brief 借用会话状态的认证处理器。 */
        AuthenticatorOwner Authenticator_;
        /** @brief 借用会话和 I/O 的流协议处理器。 */
        Stream Stream_;
        /** @brief 借用会话和 I/O 的数据报处理器。 */
        Datagram Datagram_;
    };

    /// TUIC 流连接共享指针。
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoCarrierLike<Conn<>>);

} // namespace Prism::Tuic
