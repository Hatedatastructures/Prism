/**
 * @file Session.hpp
 * @brief SOCKS5 流连接的 IoTransport 载体。
 * @details 握手、认证和底层传输分别由组件持有。
 */

#pragma once
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Socks5/Session/Auth.hpp>
#include <Prism/Protocols/Proxy/Socks5/Session/Handshake.hpp>
#include <Prism/Protocols/Proxy/Socks5/Session/Io.hpp>
#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Socks5
{

    /**
     * @class Conn
     * @brief 管理 SOCKS5 流连接的握手和数据传输。
     * @tparam Memory 会话内存策略（默认 1 KiB Arena，溢出使用上游资源）。
     * @note 取消和关闭请求转交底层；实际 I/O 退栈须等待 Activity()->Drain()。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<1024>>
    class Conn : public Prism::IoTransport
    {
    public:
        /** @brief 会话使用的内存策略类型。 */
        using MemoryType = Memory;

        /**
         * @brief 创建 SOCKS5 流载体。
         * @param Upstream 按值持有的底层载体共享句柄。
         */
        explicit Conn(SharedIoTransport Upstream)
            : Prism::IoTransport(
                  [&Upstream]() -> Net::any_io_executor
                  {
                      if (Upstream)
                      {
                          return Upstream->Executor();
                      }
                      return {};
                  }()),
              Mem_{}, Transport_(std::move(Upstream)), Handshake_(Mem_)
        {
        }

        /**
         * @brief 获取执行器。
         * @return 底层执行器非空时返回该执行器，否则返回基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            const auto Value = Transport_.Executor();
            if (Value)
            {
                return Value;
            }
            return Prism::IoTransport::Executor();
        }

        /**
         * @brief 发起优先使用预读缓冲的部分读取。
         * @param Buffer 接收缓冲，保持有效至 Handler 返回。
         * @param Handler 接收读取字节数和错误的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Transport_.ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 转交底层部分写入，保留短写结果。
         * @param Buffer 待写缓冲，保持有效且不变至 Handler 返回。
         * @param Handler 接收写入字节数和错误的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Transport_.WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层请求写半关闭，读取方向仍可使用。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Transport_.WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 向底层交付关闭请求。
         * @return 底层关闭请求结果；没有底层载体时返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Transport_.Close();
        }

        /**
         * @brief 向底层交付取消请求。
         * @return 底层取消请求结果；没有底层载体时返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Transport_.Cancel();
        }

        /**
         * @brief 检查连接是否可以使用。
         * @return 握手已成功且底层载体存在时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return Transport_.HasUpstream() && Handshake_.IsHandshaken();
        }

        /**
         * @brief 获取底层载体的共享句柄。
         * @return 底层载体的共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> SharedIoTransport
        {
            return Transport_.Underlying();
        }

        /**
         * @brief 从只读连接获取底层载体的共享句柄。
         * @return 底层载体的共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() const noexcept
            -> SharedIoTransport
        {
            return Transport_.Underlying();
        }

        /**
         * @brief 获取底层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Transport_.NextLayer();
        }

        /**
         * @brief 获取只读的底层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Transport_.NextLayer();
        }

        /**
         * @brief 移交本对象持有的底层载体句柄。
         * @return 底层载体的共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport override
        {
            return Transport_.Release();
        }

        /**
         * @brief 发起客户端握手并等待服务端应答。
         * @param RequestValue 代理请求，调用时复制。
         * @param Config 客户端认证配置，调用时复制。
         * @return 等待握手结束；成功无值，失败返回协议、认证或传输错误。
         * @note 本对象须保持至协程完成。
         */
        [[nodiscard]] auto WriteHandshake(const Prism::Socks5::Request& RequestValue,
            const ClientConfig& Config)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            using HandshakeRequest = typename ConnHs<Memory>::WriteHandshakeRequest;
            return Handshake_.WriteHandshake(HandshakeRequest{Transport_, Auth_, RequestValue, Config});
        }

        /**
         * @brief 发起服务端握手并解析代理请求。
         * @param Config 借用的服务端配置，保持有效至协程完成。
         * @return 等待握手结束；成功返回请求，失败返回协议、认证或传输错误。
         * @note 本对象须保持至协程完成；配置可延迟成功应答。
         */
        [[nodiscard]] auto ReadHandshake(const ServerConfig& Config)
            -> Net::awaitable<std::expected<Prism::Socks5::Request, Prism::Fault::Failure>>
        {
            return Handshake_.ReadHandshake(Transport_, Auth_, Config);
        }

        /**
         * @brief 获取服务端握手保存的请求。
         * @return 请求的借用引用；本对象存活期间有效，后续握手可更新其内容。
         */
        [[nodiscard]] auto Parsed() const
            -> const Prism::Socks5::Request&
        {
            return Handshake_.Parsed();
        }

        /**
         * @brief 获取客户端握手收到的绑定地址。
         * @return 地址的借用引用；本对象存活期间有效，后续握手可更新其内容。
         */
        [[nodiscard]] auto BindEndpoint() const
            -> const Address&
        {
            return Handshake_.BindEndpoint();
        }

        /**
         * @brief 移交协议认证产生的账户租约。
         * @return 已保存的租约；没有租约时返回空租约。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return Auth_.TakeAuthLease();
        }

        /**
         * @brief 获取已保存的账户标识。
         * @return 账户标识；尚未成功认证时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return Auth_.AccountId();
        }

        /**
         * @brief 获取已保存的身份文本。
         * @return 借用视图；更新身份或销毁对象时失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Auth_.Identity();
        }

        /**
         * @brief 获取已保存的展示身份文本。
         * @return 借用视图；更新身份或销毁对象时失效。
         */
        [[nodiscard]] auto DisplayIdentity() const noexcept
            -> std::string_view
        {
            return Auth_.DisplayIdentity();
        }

        /**
         * @brief 发送带 BND 地址的 UDP_ASSOCIATE 应答。
         * @param Code 按值传入的 SOCKS5 回复码。
         * @param Bind 按值拥有的 BND 地址；暂停期间不借用调用者的对象。
         * @return 等待应答写入结束；成功返回字节数，失败返回协议、传输错误及进度。
         * @note 本对象须保持至协程完成；调用者须串行化同方向写。
         * @note UDP 关联的最终关闭由关联的退休 owner 负责。
         */
        [[nodiscard]] auto SendAssocReply(ReplyCode Code, Address Bind)
            -> Net::awaitable<ReplyResult<std::size_t>>
        {
            return Handshake_.SendAssocReply(Transport_, Code, std::move(Bind));
        }

    private:
        /**
         * @brief 从握手预读缓冲复制并消费转发前缀。
         * @param[out] Buffer 接收前缀的缓冲。
         * @return 复制的字节数；缓冲为空或没有前缀时为零。
         */
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte> Buffer) noexcept
            -> std::size_t override
        {
            return Transport_.ReadForwardingPrefix(Buffer);
        }

        /**
         * @brief 获取可用于后续转发的底层载体。
         * @return 已握手时返回载体句柄；未握手时为空。
         */
        [[nodiscard]] auto AcquireTransferNext() noexcept
            -> SharedIoTransport override
        {
            if (!Handshake_.IsHandshaken())
                return {};
            return Transport_.Underlying();
        }

        /**
         * @brief 获取未消费的转发前缀和其后交付的终态。
         * @return 前缀及终态快照；前缀视图仅在当前同步检查或复制期间有效。
         */
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<TransferReadState> override
        {
            return Transport_.SnapshotTransferRead();
        }

        /** @brief 确认转发移交时清除已移交的预读和终态。 */
        auto CommitTransferRead() noexcept
            -> void override
        {
            Transport_.CommitTransferRead();
        }

        /** @brief 会话使用的内存策略，须在握手状态之后销毁。 */
        Memory Mem_;
        /** @brief 底层载体和预读缓冲。 */
        ConnIo Transport_;
        /** @brief 认证结果和账户租约。 */
        ConnAuth<Memory> Auth_;
        /** @brief 握手状态和请求结果。 */
        ConnHs<Memory> Handshake_;
    };

    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoTransportLike<Conn<>>);

} // namespace Prism::Socks5
