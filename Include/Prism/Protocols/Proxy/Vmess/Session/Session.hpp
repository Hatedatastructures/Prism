/**
 * @file Session.hpp
 * @brief VMess 流连接的公共聚合入口。
 * @details 聚合认证、分块和传输生命周期。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once
#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Chunk/Action.hpp>
#include <Prism/Protocols/Proxy/Vmess/Chunk/Session.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/Handshake.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/Io.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/State.hpp>
#include <Prism/Protocols/Proxy/Vmess/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <atomic>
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

namespace Prism::Vmess
{
    namespace Net = boost::asio;

    template <Prism::Memory::Restrict Memory>
    class Dgram;

    /** @brief 保存 VMess 连接的执行器、身份、随机源和认证器。 */
    struct ConnOptions final
    {
        /**
         * @brief 固定连接执行域；连接保留 executor 值，但不拥有其 execution_context。
         * @note 上游进程或 worker owner 必须保持该 context，直到连接和活动均排空。
         */
        Net::any_io_executor Executor;
        /** @brief 连接认证使用的 UUID。 */
        std::array<std::uint8_t, 16> Uuid{};
        /** @brief 握手使用的随机源。 */
        RandomSource Source{};
        /** @brief 共享持有的认证器。 */
        Prism::SharedAuthenticator AuthenticatorOwner;
    };

    /**
     * @class Conn
     * @brief VMess 流连接装饰器。
     * @tparam Memory 会话内存策略
     * @details 持有会话、I/O、分块和握手状态。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<1024>>
    class Conn : public Prism::IoTransport
    {
        /** @brief 在操作作用域退出时清除活动标志。 */
        struct ActiveReset final
        {
            /** @brief 借用的活动标志，须存活至守卫析构。 */
            bool& Active;

            /** @brief 在作用域退出时清除活动标志。 */
            ~ActiveReset()
            {
                Active = false;
            }
        };

        /** @brief 独占借用已握手的 chunk owner；预约持续到两个中继方向退出。 */
        class RelayByteStream final : public Prism::Transport::ByteStream
        {
        public:
            /**
             * @brief 接管连接及独占 I/O 预约。
             * @param Owner 共享持有的连接。
             * @param Sequence 按值接收的 I/O 预约。
             */
            RelayByteStream(std::shared_ptr<Conn> Owner, IoSequence Sequence)
                : Owner_(std::move(Owner)), Sequence_(std::move(Sequence))
            {
            }

            /** @brief 撤销中继借用标记并释放持有的预约。 */
            ~RelayByteStream() override
            {
                Owner_->RelayArmed_ = false;
            }

            /**
             * @brief 从连接读取部分明文。
             * @param[out] Buffer 借用的输出缓冲，须存活至协程结束。
             * @return 等待读取结束，返回字节数和失败；同向重叠操作返回 WouldBlock。
             */
            [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override;

            /**
             * @brief 向连接写入部分明文。
             * @param Buffer 借用的输入，须保持有效且不变至协程结束。
             * @return 等待写入结束，返回字节数和失败；同向操作占用或已半关闭时返回 WouldBlock。
             */
            [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override;

            /**
             * @brief 请求上游写半关闭。
             * @return 等待底层关闭尝试结束，返回结果；成功不代表对端已接收。
             */
            [[nodiscard]] auto ShutdownWrite()
                -> Net::awaitable<ControlResult> override;

            /**
             * @brief 获取连接的执行器。
             * @return 连接保存的执行器。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override
            {
                return Owner_->Executor();
            }

        private:
            /**
             * @brief 将当前异常映射为通用失败。
             * @return 映射后的失败。
             * @note 必须在异常处理期间调用。
             */
            [[nodiscard]] static auto CurrentFailure() noexcept
                -> Prism::Fault::Failure;

            /** @brief 共享持有的连接。 */
            std::shared_ptr<Conn> Owner_;
            /** @brief 中继使用期间持有的 I/O 预约。 */
            IoSequence Sequence_;
            /** @brief 读取异常转换后的粘滞失败。 */
            std::optional<Prism::Fault::Failure> ReadFailure_;
            /** @brief 写入或半关闭保存的粘滞失败。 */
            std::optional<Prism::Fault::Failure> WriteFailure_;
            /** @brief 读取方向是否有操作在途。 */
            bool ReadActive_{false};
            /** @brief 写入或半关闭是否在途。 */
            bool WriteActive_{false};
            /** @brief 底层写半关闭是否成功。 */
            bool WriteClosed_{false};
        };

    public:
        /**
         * @brief 接管执行器、UUID、随机源和认证器配置。
         * @param Options 按值接收的连接选项。
         */
        explicit Conn(ConnOptions Options)
            : Prism::IoTransport(std::move(Options.Executor)),
              Session_(Options.Uuid, std::move(Options.Source), std::move(Options.AuthenticatorOwner)),
              Io_(Session_, Prism::IoTransport::Executor()), Chunk_(Session_, Io_),
              Handshake_(Session_, Io_, Chunk_),
              Activity_(std::make_shared<detail::ConnAct>(Prism::IoTransport::Activity()))
        {
        }

        /**
         * @brief 获取连接执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Prism::IoTransport::Executor();
        }

        /**
         * @brief 获取连接及其子载体的活动句柄。
         * @return 共享活动句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 在原执行域独占借出已握手的 VMess 数据流。
         * @details 适配器持有连接及活动预约。
         * @return 成功返回独占流；状态不满足或资源不足时返回空。
         * @note 每方向只允许一项 I/O；调用方须等待两方向退出后再销毁适配器并排空活动。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

        /**
         * @brief 提交一次部分读取并保活连接。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至回调返回。
         * @param Handler 接收读取字节数和失败。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 提交一次部分写入。
         * @param Buffer 借用的输入，须保持有效且不变至回调返回。
         * @param Handler 接收写入字节数和失败。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 将写半关闭转交底层载体；读取方向保持可用。
         * @param Handler 接收半关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 封止并请求底层关闭。
         * @return 底层关闭请求结果；活动退出须另行等待 Activity()->Drain()。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 请求取消底层 I/O。
         * @return 取消请求结果；成功不表示连接已关闭。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 借用上游载体。
         * @return 上游指针；没有上游时为空，释放或替换上游后不得继续使用。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Io_.NextLayer();
        }

        /**
         * @brief 借用只读上游载体。
         * @return 上游指针；没有上游时为空，释放或替换上游后不得继续使用。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Io_.NextLayer();
        }

        /**
         * @brief 移出上游载体。
         * @return 原上游共享句柄；中继占用或无上游时为空。
         */
        [[nodiscard]] auto Release()
            -> Prism::SharedIoTransport override
        {
            if (RelayArmed_)
                return {};
            auto Released = Io_.Release();
            if (Released)
                Activity_->ClearChild();
            return Released;
        }

        /**
         * @brief 检查上游和握手状态。
         * @return 有上游且已握手时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return Io_.HasUpstream() && Session_.IsHandshaken();
        }

        /**
         * @brief 获取上游载体的共享句柄。
         * @return 上游句柄；没有上游时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> Prism::SharedIoTransport
        {
            return Io_.Underlying();
        }

        /**
         * @brief 获取会话使用的内存资源。
         * @return 非拥有资源指针；资源须由实际 owner 保持有效。
         */
        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer
        {
            return Session_.Arena();
        }

        /**
         * @brief 写入请求并完成客户端握手。
         * @param Upstream 共享持有的上游载体。
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @param CommandValue 请求命令。
         * @return 等待握手结束；成功无值，失败返回协议或 I/O 错误。
         * @note 操作持有连接；最终关闭仍由调用方负责。
         */
        [[nodiscard]] auto WriteHandshake(Prism::SharedIoTransport Upstream, const Address& Target,
            Command CommandValue = Command::Tcp)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            auto Owner = std::static_pointer_cast<Conn>(Prism::IoTransport::weak_from_this().lock());
            return WriteHandshakeOwned(
                HandshakeWriteRequest{std::move(Owner), std::move(Upstream), &Target, CommandValue});
        }

        /**
         * @brief 读取请求握手并在挂起期间固定连接 owner。
         * @param Upstream 共享持有的上游载体。
         * @param EnableUdp 是否允许 UDP 命令。
         * @param EnableMux 是否允许 MUX 命令。
         * @return 等待握手结束；成功返回请求，失败返回协议或 I/O 错误。
         */
        [[nodiscard]] auto ReadHandshake(Prism::SharedIoTransport Upstream, bool EnableUdp = true,
            bool EnableMux = true)
            -> Net::awaitable<std::expected<Message, Prism::Fault::Failure>>
        {
            auto Owner = std::static_pointer_cast<Conn>(Prism::IoTransport::weak_from_this().lock());
            return ReadHandshakeOwned(
                HandshakeReadRequest{std::move(Owner), std::move(Upstream), EnableUdp, EnableMux});
        }

        /**
         * @brief 获取会话保存的请求。
         * @return 借用的请求引用，有效期受会话状态限制。
         */
        [[nodiscard]] auto Parsed() const
            -> const Message&
        {
            return Handshake_.Parsed();
        }

        /**
         * @brief 设置下次握手使用的预解析请求。
         * @param Prepared 共享持有的请求；为空时不使用预解析结果。
         */
        auto SetPrepared(std::shared_ptr<const PreparedRequest> Prepared)
            -> void
        {
            Handshake_.SetPrepared(std::move(Prepared));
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
        template <Prism::Memory::Restrict DgramMemory>
        friend class Dgram;

        using Session = detail::ConnSess<Memory>;
        using Io = detail::ConnIo<Memory>;
        using Chunk = detail::ConnChunk<Memory>;
        using Handshake = detail::ConnHs<Memory>;

        /**
         * @brief 为包连接发送 VMess 包块。
         * @param Payload 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待发送结束，返回载荷、wire 进度和失败。
         */
        [[nodiscard]] auto AsyncSendDatagram(std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::Io::PacketResult>
        {
            auto Owner = std::static_pointer_cast<Conn>(Prism::IoTransport::weak_from_this().lock());
            return SendDatagramOwned(std::move(Owner), Payload);
        }

        /**
         * @brief 为包连接接收 VMess 包块。
         * @param[out] Payload 借用的输出，须保持有效至协程结束。
         * @return 等待接收结束，返回载荷、wire 进度和失败。
         */
        [[nodiscard]] auto AsyncReceiveDatagram(std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<Prism::Contract::Io::PacketResult>
        {
            auto Owner = std::static_pointer_cast<Conn>(Prism::IoTransport::weak_from_this().lock());
            return ReceiveDatagramOwned(std::move(Owner), Payload);
        }

        /** @brief 持有握手写入的连接和上游，并借用目标地址。 */
        struct HandshakeWriteRequest final
        {
            /** @brief 共享持有的连接。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 共享持有的上游载体。 */
            Prism::SharedIoTransport Upstream;
            /** @brief 借用的目标地址，须保持至握手结束。 */
            const Address* Target;
            /** @brief 请求命令。 */
            Command CommandValue;
        };

        /** @brief 持有握手读取的连接、上游和协议能力开关。 */
        struct HandshakeReadRequest final
        {
            /** @brief 共享持有的连接。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 共享持有的上游载体。 */
            Prism::SharedIoTransport Upstream;
            /** @brief 是否允许 UDP 命令。 */
            bool EnableUdp;
            /** @brief 是否允许 MUX 命令。 */
            bool EnableMux;
        };

        /**
         * @brief 持有连接并执行客户端握手。
         * @param Request 按值持有连接和上游；目标须保持有效至协程结束。
         * @return 等待握手结束；成功无值，失败返回原因。
         */
        [[nodiscard]] static auto WriteHandshakeOwned(HandshakeWriteRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 持有连接并执行服务端握手。
         * @param Request 按值持有连接、上游和能力开关。
         * @return 等待握手结束；成功返回请求，失败返回原因。
         */
        [[nodiscard]] static auto ReadHandshakeOwned(HandshakeReadRequest Request)
            -> Net::awaitable<std::expected<Message, Prism::Fault::Failure>>;

        /**
         * @brief 持有连接并发送包块。
         * @param Owner 共享持有的连接；为空时返回失败。
         * @param Payload 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待发送结束，返回载荷、wire 进度和失败。
         */
        [[nodiscard]] static auto SendDatagramOwned(std::shared_ptr<Conn> Owner,
            std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::Io::PacketResult>;

        /**
         * @brief 持有连接并接收包块。
         * @param Owner 共享持有的连接；为空时返回失败。
         * @param[out] Payload 借用的输出，须保持有效至协程结束。
         * @return 等待接收结束，返回载荷、wire 进度和失败。
         */
        [[nodiscard]] static auto ReceiveDatagramOwned(std::shared_ptr<Conn> Owner,
            std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<Prism::Contract::Io::PacketResult>;

        /** @brief 持有分块读取的连接并借用目标缓冲区。 */
        struct ChunkRead final
        {
            /** @brief 保活连接。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 借用的输出缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 持有分块写入的连接并借用待写缓冲区。 */
        struct ChunkWrite final
        {
            /** @brief 保活连接。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 借用的输入缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在连接执行器启动一次分块读取。 */
        struct ChunkReadWork final
        {
            /**
             * @brief 在连接执行器读取并交付结果。
             * @tparam State 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 持有连接并借用输出缓冲的请求。
             */
            template <class State>
            auto operator()(State Operation, ChunkRead Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                co_return std::tuple{co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Chunk_.ReadSome(Input.Buffer), Net::deferred)};
            }
        };

        /** @brief 在连接执行器启动一次分块写入。 */
        struct ChunkWriteWork final
        {
            /**
             * @brief 在连接执行器写入并交付结果。
             * @tparam State 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 持有连接并借用输入缓冲的请求。
             */
            template <class State>
            auto operator()(State Operation, ChunkWrite Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                co_return std::tuple{co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Chunk_.WriteSome(Input.Buffer), Net::deferred)};
            }
        };

        /**
         * @brief 提交连接执行器上的组合 I/O。
         * @tparam Work 组合操作的工作类型。
         * @tparam Input 操作输入类型。
         * @param Value 按值接收的操作输入。
         * @param Handler 接收 I/O 结果的回调。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /** @brief 持有连接会话，须先于其他依赖它的成员构造。 */
        Session Session_;
        /** @brief 借用会话的底层 I/O 状态。 */
        Io Io_;
        /** @brief 借用会话及 I/O 状态的分块数据面。 */
        Chunk Chunk_;
        /** @brief 借用会话、I/O 和分块状态的握手过程。 */
        Handshake Handshake_;
        /** @brief 连接及其子载体的活动句柄。 */
        std::shared_ptr<detail::ConnAct> Activity_;
        /** @brief 是否有独占中继流借用连接。 */
        bool RelayArmed_{false};
        /** @brief 是否已请求取消当前中继流。 */
        bool RelayCanceled_{false};
    };

    /// 流连接共享指针。
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoTransportLike<Conn<>>);

} // namespace Prism::Vmess

#include <Prism/Protocols/Proxy/Vmess/Session/RelayStream.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/Run.hpp>
