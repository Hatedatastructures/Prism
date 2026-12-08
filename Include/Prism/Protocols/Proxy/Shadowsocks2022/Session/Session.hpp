/**
 * @file Session.hpp
 * @brief Shadowsocks 2022 客户端/服务端流连接公共聚合入口。
 * @details 握手、记录和包由专用对象处理。
 * @note 实例非线程安全，应在同一协程或线程内使用。每个 Conn 只能使用
 *       chunk 加密流 API（StartRead/StartWrite/StartWriteShutdown）或长度帧
 *       datagram API（AsyncSendDatagram/AsyncReceiveDatagram）中的一种；两者
 *       共享上游，不得混用或交错读写。标准 UDP 包使用独立 Dgram 的
 *       AsyncSendTo/AsyncReceiveFrom 入口。
 */
#pragma once
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Common/FramedRelayStream.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Record/PacketIo.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Record/Session.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Session/Handshake.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Session/State.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Shadowsocks2022
{

    namespace Net = boost::asio;
    namespace ss = Prism::Shadowsocks2022;

    /**
     * @class Conn
     * @brief SS2022 流连接装饰器。
     * @tparam Memory 会话内存策略
     * @details 会话持有底层传输、凭据和缓冲。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<1024>>
    class Conn : public Prism::IoTransport
    {
        /** @brief 独占借用已握手的 record owner；一次预约覆盖完整中继生命期。 */
        struct RelayAdapter final
        {
            /**
             * @brief 接管连接、中继预约和可选下层流。
             * @param Owner 持有连接并维持中继生命期的共享指针。
             * @param Sequence 中继生命期持有的 I/O 预约。
             * @param Lower 可选下层中继流；为空时使用会话当前下层载体。
             */
            RelayAdapter(std::shared_ptr<Conn> Owner, IoSequence Sequence,
                std::unique_ptr<Prism::Transport::ByteStream> Lower)
                : Owner_(std::move(Owner)), Sequence_(std::move(Sequence)), Lower_(std::move(Lower))
            {
                if (Lower_)
                {
                    Owner_->Record_.AttachRelayStream(Lower_.get());
                }
            }

            /**
             * @brief 禁止复制中继适配器。
             * @param 1 被禁止复制的源适配器。
             */
            RelayAdapter(const RelayAdapter&) = delete;

            /**
             * @brief 禁止复制赋值中继适配器。
             * @param 1 被禁止复制的源适配器。
             * @return 操作已删除，无法调用。
             */
            auto operator=(const RelayAdapter&) -> RelayAdapter& = delete;

            /**
             * @brief 禁止移动中继适配器。
             * @param 1 被禁止移动的源适配器。
             */
            RelayAdapter(RelayAdapter&&) = delete;

            /**
             * @brief 禁止移动赋值中继适配器。
             * @param 1 被禁止移动的源适配器。
             * @return 操作已删除，无法调用。
             */
            auto operator=(RelayAdapter&&) -> RelayAdapter& = delete;

            /** @brief 解除 record 绑定并释放中继借用标记。 */
            ~RelayAdapter()
            {
                Owner_->Record_.DetachRelayStream(Lower_.get());
                Owner_->RelayArmed_ = false;
            }

            /**
             * @brief 检查关联连接是否已取消或关闭中继。
             * @return 已取消或关闭返回 true。
             */
            [[nodiscard]] auto IsCanceled() const noexcept
                -> bool
            {
                return Owner_->RelayCanceled_;
            }

            /**
             * @brief 获取绑定连接的执行器。
             * @return 连接保存的执行器。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor
            {
                return Owner_->Executor();
            }

            /**
             * @brief 读取并解密部分 relay 数据。
             * @param[out] Buffer 借用至协程完成的输出缓冲。
             * @return 等待读取结束。
             */
            [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult>
            {
                return Owner_->Record_.ReadSome(Buffer);
            }

            /**
             * @brief 尝试同步非阻塞读取并解密已就绪帧。
             * @param[out] Buffer 借用的输出缓冲。
             * @return 同步取得数据、EOF 或错误时返回结果，否则返回 std::nullopt。
             */
            [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer)
                -> std::optional<Prism::IoResult>
            {
                return Owner_->Record_.TryReadSomeSync(Buffer);
            }

            /**
             * @brief 按 chunk 加密并写出明文。
             * @param Buffer 借用至协程完成且保持不变的输入缓冲。
             * @return 等待写入结束。
             */
            [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult>
            {
                return Owner_->Record_.WriteSome(Buffer);
            }

            /**
             * @brief 尝试同步非阻塞加密并写出明文。
             * @param Buffer 借用的只读输入缓冲。
             * @return 同步完成写入或出错时返回结果，否则返回 std::nullopt。
             */
            [[nodiscard]] auto TryWriteSomeSync(std::span<const std::byte> Buffer)
                -> std::optional<Prism::IoResult>
            {
                return Owner_->Record_.TryWriteSomeSync(Buffer);
            }

            /**
             * @brief 请求底层记录流写半关闭。
             * @return 等待半关闭结束。
             */
            [[nodiscard]] auto ShutdownWrite()
                -> Net::awaitable<ControlResult>
            {
                return Owner_->Record_.WriteShutdown();
            }

        private:
            /** @brief 共享持有的协议连接。 */
            std::shared_ptr<Conn> Owner_;
            /** @brief 中继生命期持有的 I/O 预约。 */
            IoSequence Sequence_;
            /** @brief 可选中继下层流；存在时优先于会话下层。 */
            std::unique_ptr<Prism::Transport::ByteStream> Lower_;
        };

        /** @brief 独占借用已握手的 record owner；一次预约覆盖完整中继生命期。 */
        using RelayByteStream = Prism::Protocols::Common::FramedRelayStream<RelayAdapter>;

    public:
        /**
         * @brief 使用连接选项创建协议连接。
         * @param Options 移交的执行器、密钥和认证配置。
         */
        explicit Conn(ConnOpts Options)
            : Prism::IoTransport(Options.Executor), Session_(std::move(Options)), Record_(Session_),
              Handshake_(Session_, Record_), Datagram_(Session_, Record_)
        {
        }

        /**
         * @brief 获取协议连接绑定的执行器。
         * @return 会话当前使用的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Session_.Executor();
        }

        /**
         * @brief 获取本层及握手后下层载体的活动退休接口。
         * @return 已建立组合活动时返回其接口，否则返回基类接口。
         * @note 组合活动等待本层完成及下层载体退休。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            if (CloseActivity_)
            {
                return CloseActivity_->Activity();
            }
            return Prism::IoTransport::Activity();
        }

        /**
         * @brief 在原执行域独占借出已握手的 SS2022 record 流。
         * @details 适配器持有连接和活动预约。
         * @return 成功返回独占流；执行域、状态、空闲、取消或资源不满足时返回空。
         * @note 每个方向只允许一项 I/O。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

        /**
         * @brief 部分读取；结果与借用沿正式前门交付一次。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数和错误；relay 正在借用时报告 WouldBlock。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (RelayArmed_)
            {
                PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::WouldBlock}});
                return;
            }
            Record_.ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 按 chunk 加密；成功写完输入，失败时报告已完成前缀。
         * @param Buffer 待写数据，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数和错误；relay 正在借用时报告 WouldBlock。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (RelayArmed_)
            {
                PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::WouldBlock}});
                return;
            }
            Record_.WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 真实写半关闭转交底层载体；反向读取仍然可用。
         * @param Handler 接收半关闭结果；relay 正在借用时报告 WouldBlock。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (RelayArmed_)
            {
                PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::WouldBlock}});
                return;
            }
            Record_.WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 封止并交付底层关闭；实际退出由 Activity()->Drain() 另行等待。
         * @return 底层关闭请求结果；没有载体时返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            RelayCanceled_ = true;
            auto Result = Session_.Close();
            if (Result && CloseActivity_)
            {
                CloseActivity_->RequireChildDrain();
            }
            return Result;
        }

        /**
         * @brief 可重复取消底层挂起操作；成功只表示命令已接管。
         * @return 底层取消请求结果；没有载体时返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            RelayCanceled_ = true;
            return Session_.Cancel();
        }

        /**
         * @brief 借用当前下层载体。
         * @return 载体指针；没有载体时为空，移出或替换载体后失效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Session_.NextLayer_.get();
        }

        /**
         * @brief 借用只读的当前下层载体。
         * @return 载体指针；没有载体时为空，移出或替换载体后失效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Session_.NextLayer_.get();
        }

        /**
         * @brief 移出下层载体的共享句柄。
         * @return relay 正在借用时为空；否则返回原下层句柄，原句柄也可能为空。
         */
        [[nodiscard]] auto Release()
            -> Prism::SharedIoTransport override
        {
            if (RelayArmed_)
            {
                return {};
            }
            return std::move(Session_.NextLayer_);
        }

        /**
         * @brief 查询载体和握手是否均已就绪。
         * @return 下层载体存在且握手完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return Session_.NextLayer_ != nullptr && Session_.Handshaken_;
        }

        /**
         * @brief 获取下层载体的共享句柄。
         * @return 当前下层载体句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> Prism::SharedIoTransport
        {
            return Session_.NextLayer_;
        }

        /**
         * @brief 获取会话拥有的内存资源。
         * @return 会话内存分配器提供的资源指针；有效期随会话。
         */
        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer
        {
            return Session_.Mem_.Arena();
        }

        /**
         * @brief 执行客户端握手。
         * @param Upstream 共享持有的上游载体。
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @return 等待握手结束；成功返回空失败值，否则返回握手失败。
         */
        [[nodiscard]] auto WriteHandshake(Prism::SharedIoTransport Upstream, const ss::Address& Target)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            BindCloseActivity(Upstream);
            co_return co_await Handshake_.WriteHandshake(std::move(Upstream), Target);
        }

        /**
         * @brief 发送一条流式包。
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @param Payload 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待发送结束；成功返回 None，否则返回协议或 I/O 错误。
         */
        [[nodiscard]] auto AsyncSendDatagram(const ss::Address& Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Error>
        {
            co_return co_await Datagram_.AsyncSendDatagram(Target, Payload);
        }

        /**
         * @brief 接收并认证一条流式包。
         * @param[out] Target 借用的目标输出，须保持有效至协程结束。
         * @param[out] Payload 借用的载荷输出，须保持有效至协程结束。
         * @return 等待接收结束；成功返回 None，否则返回协议或 I/O 错误。
         * @note 输出仅在解析成功时更新。
         */
        [[nodiscard]] auto AsyncReceiveDatagram(ss::Address& Target, std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<Error>
        {
            co_return co_await Datagram_.AsyncReceiveDatagram(Target, Payload);
        }

        /**
         * @brief 执行服务端握手并解析请求。
         * @param Upstream 共享持有的上游载体。
         * @return 等待握手结束；成功返回请求，失败返回握手或认证错误。
         */
        [[nodiscard]] auto ReadHandshake(Prism::SharedIoTransport Upstream)
            -> Net::awaitable<std::expected<ss::Message, Prism::Fault::Failure>>
        {
            BindCloseActivity(Upstream);
            co_return co_await Handshake_.ReadHandshake(std::move(Upstream));
        }

        /**
         * @brief 获取会话保存的请求。
         * @return 借用的请求引用，有效期受会话状态限制。
         */
        [[nodiscard]] auto Parsed() const
            -> const ss::Message&
        {
            return Handshake_.Parsed();
        }

        /**
         * @brief 移出会话保存的认证租约。
         * @return 已保存的租约；没有租约时返回空租约。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return Handshake_.TakeAuthLease();
        }

        /**
         * @brief 获取会话保存的账户标识。
         * @return 账户标识；没有账户时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return Handshake_.AccountId();
        }

        /**
         * @brief 获取会话保存的认证身份。
         * @return 借用视图；身份变更或会话销毁后失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Handshake_.Identity();
        }

    private:
        /** @brief 保存连接状态和内存资源的会话类型。 */
        using Session = detail::ConnSess<Memory>;
        /** @brief 处理 SS2022 chunk record 的记录 owner 类型。 */
        using Record = detail::ConnRecord<Memory>;
        /** @brief 执行 SS2022 客户端或服务端握手的类型。 */
        using Handshake = detail::ConnHs<Memory>;
        /** @brief 发送和接收 SS2022 流式包的类型。 */
        using Datagram = detail::DgramIo<Memory>;

        /**
         * @brief 绑定本层与握手上游的联合活动。
         * @param Upstream 握手使用的上游载体；调用期间借用。
         */
        auto BindCloseActivity(const Prism::SharedIoTransport& Upstream)
            -> void
        {
            if (!Upstream)
            {
                return;
            }
            CloseActivity_ = std::make_shared<Prism::Transport::ActivityOwner>(Prism::IoTransport::Activity(),
                Upstream->Activity());
        }

        /** @brief 连接拥有的会话状态和内存资源。 */
        Session Session_;
        /** @brief 处理 chunk record 构建与解析和部分 I/O 的 owner。 */
        Record Record_;
        /** @brief 处理客户端或服务端握手的对象。 */
        Handshake Handshake_;
        /** @brief 处理 SS2022 流式包的对象。 */
        Datagram Datagram_;
        /** @brief 握手后组合本层与上游的活动所有者。 */
        std::shared_ptr<Prism::Transport::ActivityOwner> CloseActivity_;
        /** @brief relay 流是否已借出。 */
        bool RelayArmed_{false};
        /** @brief 关闭或取消后是否禁止新的 relay 借用。 */
        bool RelayCanceled_{false};
    };

    /** @brief 流连接共享指针。 */
    using SharedConn = std::shared_ptr<Conn<>>;

} // namespace Prism::Shadowsocks2022

#include <Prism/Protocols/Proxy/Shadowsocks2022/Session/RelayStream.hpp>
