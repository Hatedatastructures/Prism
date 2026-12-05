/**
 * @file Conn.hpp
 * @brief ShadowTLS v3 会话连接的 IoCarrier 装饰器。
 * @details 支持握手和可选的记录保护。
 * @note 实例非线程安全，应在所属执行器上使用。
 */

#pragma once
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Category.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Shadowtls/Detail/Hello.hpp>
#include <Prism/Protocols/Shadowtls/Detail/RecProtect.hpp>
#include <Prism/Protocols/Shadowtls/Detail/RecordRx.hpp>
#include <Prism/Protocols/Shadowtls/Detail/RelayIo.hpp>
#include <Prism/Protocols/Shadowtls/Detail/CarrWire.hpp>
#include <Prism/Protocols/Shadowtls/Types.hpp>
#include <Prism/Transport/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Shadowtls::Detail
{

    namespace Net = boost::asio;

    /** @brief 保存 carrier 向已握手连接移交的读写状态。 */
    struct RecordProtectionHandover final
    {
        /** @brief 本端写出使用的记录保护器。 */
        RecProtect Write;
        /** @brief 本端读取使用的记录保护器。 */
        RecProtect Read;
        /** @brief 首帧认证后尚未交付给读取方的明文。 */
        std::vector<std::uint8_t> PendingPayload;
        /** @brief 可移交的读取终态；接收方保留已有终态。 */
        std::optional<Failure> PendingTerminal;
    };

    /**
     * @class Conn
     * @brief 包装底层承载并管理 ShadowTLS 握手和记录保护。
     * @tparam Memory 会话内存策略。
     * @details 持有底层承载的共享所有权。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Conn : public Prism::IoCarrier
    {
    public:
        /** @brief 对外暴露的会话内存策略类型。 */
        using MemoryType = Memory;

        /**
         * @brief 接收底层承载和认证密码。
         * @param Upstream 非空的底层承载共享 owner。
         * @param Password 按值接收的认证密码。
         * @throws std::invalid_argument 上游为空时，在构造任何 executor 服务前拒绝。
         */
        explicit Conn(SharedIoCarrier Upstream, std::string Password)
            : Prism::IoCarrier(RequireExecutor(Upstream)),
              NextLayer_(std::move(Upstream)), Password_(std::move(Password))
        {
        }

        /**
         * @brief 获取底层载体使用的执行器。
         * @return 上游执行器；上游已释放时返回构造时保存的基类执行器。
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
         * @brief 构造并发送带认证 SessionId 的简化 ClientHello。
         * @param ServerRandom 32 字节服务端随机数，须保持有效至协程结束。
         * @param ClientRandom 32 字节客户端随机数，须保持有效至协程结束。
         * @return 等待完整发送结束；输入或上游不可用返回 BadLength，计算或发送失败返回对应错误。
         */
        [[nodiscard]] auto WriteHandshake(std::span<const std::uint8_t> ServerRandom,
                                           std::span<const std::uint8_t> ClientRandom)
            -> Net::awaitable<Result<void>>;

        /**
         * @brief 认证并发送调用方提供的标准 TLS ClientHello record。
         * @param ClientHelloWire 完整 TLS record；须有效至协程开始并完成复制。
         * @return 等待完整发送结束；成功保存 wire 并握手，失败的解析、计算或传输错误原样返回。
         * @details 模板必须包含 32 字节 SessionId。
         * @note 本方法只负责 ShadowTLS SessionId 认证，不执行 TLS 状态机；外层
         *       TLS 握手完成并取得 ServerRandom 后，调用 EnableRecordProtection()。
         */
        [[nodiscard]] auto WriteStandardHandshake(std::span<const std::uint8_t> ClientHelloWire)
            -> Net::awaitable<Result<void>>
        {
            ClientHelloWire_.clear();
            if (!NextLayer_)
            {
                co_return std::unexpected(FailureFromError(Error::NotOpen));
            }
            Handshaken_ = false;
            WriteProtector_.reset();
            Reader_.ResetProtection();
            ServerRandom_.clear();
            ClientHelloWire_.clear();
            std::vector<std::uint8_t> Wire(ClientHelloWire.begin(), ClientHelloWire.end());
            ClientHelloRecord Parsed;
            auto Err = ParseClientHelloRecord(Wire, Parsed);
            if (Err != Error::None)
            {
                co_return std::unexpected(FailureFromError(Err));
            }
            auto SessionId = std::span<std::uint8_t, TlsSessionIdSz>(
                Wire.data() + Parsed.SessionIdOffset, TlsSessionIdSz);
            std::fill(SessionId.begin() + TlsSessionIdSz - HmacSize, SessionId.end(), 0);
            Err = GenerateSessionId(
                SessionIdInput{Password_, std::span<const std::uint8_t>(Wire).subspan(TlsHdrsize), SessionId});
            if (Err != Error::None)
            {
                co_return std::unexpected(FailureFromError(Err));
            }
            auto Sent = co_await Io::SendBytes(NextLayer_, Wire);
            if (!Sent) co_return std::unexpected(Sent.error());
            ClientHelloWire_ = Wire;
            Handshaken_ = true;
            co_return Result<void>{};
        }

        /**
         * @brief 显式启用 ShadowTLS v3 application-data record 保护。
         * @param ServerRandom 外层 TLS 握手得到的 32 字节 ServerHello random。
         * @param Directions 本端读写方向对应的记录密钥标签。
         * @return 成功时替换双向保护状态；握手或长度不符返回 BadLength，保护器无效返回 IoError。
         * @note 默认不启用，保留旧的简化 Conn 行为；真实 carrier 完成外层 TLS
         *       后必须显式调用本接口，避免在缺少 ServerRandom 时伪造标准会话。
         */
        [[nodiscard]] auto EnableRecordProtection(
            std::span<const std::uint8_t> ServerRandom,
            RecordDirections Directions = {})
            -> Result<void>
        {
            if (!Handshaken_ || ServerRandom.size() != TlsRndSize)
            {
                return std::unexpected(FailureFromError(Error::BadLength));
            }
            RecProtect Write(RecordProtectionOptions{
                Password_, ServerRandom, Directions.Write, RecordSeed::Directional,
                ProtectionMode::Application});
            RecProtect Read(RecordProtectionOptions{
                Password_, ServerRandom, Directions.Read, RecordSeed::Directional,
                ProtectionMode::Application});
            if (!Write.IsValid() || !Read.IsValid())
            {
                return std::unexpected(FailureFromError(Error::IoError));
            }
            WriteProtector_ = std::move(Write);
            Reader_.SetProtection(std::move(Read));
            return {};
        }

        /**
         * @brief 接管已推进的双向 record 保护状态。
         * @param Handover 移入的双向保护器、首帧明文与读取终态。
         * @return 成功无值；未握手或保护器无效返回 BadLength。
         * @note 供标准 carrier relay 在消费首个客户端 application-data 后
         *       将连接交给内层 handler；不会重新计算或回放该首帧。
         */
        [[nodiscard]] auto AdoptRecordProtection(RecordProtectionHandover Handover)
            -> Result<void>
        {
            if (!Handshaken_ || !Handover.Write.IsValid() || !Handover.Read.IsValid())
            {
                return std::unexpected(FailureFromError(Error::BadLength));
            }
            WriteProtector_ = std::move(Handover.Write);
            Reader_.Adopt(std::move(Handover.Read), std::move(Handover.PendingPayload),
                std::move(Handover.PendingTerminal));
            return {};
        }

        /**
         * @brief 读取并认证固定长度的简化 ClientHello。
         * @return 等待精确读取和认证结束；成功进入已握手状态，失败返回 NotOpen、传输或 BadAuth。
         */
        [[nodiscard]] auto ReadHandshake()
            -> Net::awaitable<Result<void>>;

        /**
         * @brief 读取、认证并保存标准 TLS ClientHello record。
         * @return 等待首包读取和认证结束；成功保存 wire，失败返回 NotOpen、传输或协议错误。
         * @note 与简化 ReadHandshake() 分开，标准 carrier 不会丢失
         *       ClientHello 的扩展、SNI 或后续 relay 所需的原始字节。
         */
        [[nodiscard]] auto ReadStandardHandshake()
            -> Net::awaitable<Result<void>>;

        /**
         * @brief 移出已保存的标准 ClientHello 原始 wire。
         * @return 已发送或认证的完整 TLS record；未保存或已取出时为空。
         */
        [[nodiscard]] auto TakeClientHelloWire()
            -> std::vector<std::uint8_t>
        {
            return std::move(ClientHelloWire_);
        }

    private:
        /**
         * @brief 读取 ShadowTLS 明文或透传未保护数据。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @param Fast 可选的底层直通流；非空时须保持有效至协程结束。
         * @return 等待读取结束并交付字节数和失败；未握手时返回 NotOpen 映射的错误。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer,
            Prism::Transport::ByteStream* Fast = nullptr)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 写出受保护记录或透传未保护数据。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至协程结束。
         * @param Fast 可选的底层直通流；非空时须保持有效至协程结束。
         * @return 等待当前记录或透传写结束，交付消费字节数和失败；空输入返回零。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer,
                                        Prism::Transport::ByteStream *Fast = nullptr)
            -> Net::awaitable<Prism::IoResult>;

    public:
        /**
         * @brief 提交握手后的部分读取。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至 Handler 被调用。
         * @param Handler 接收本次读取的字节数和结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ShadowReadWork>(ShadowRead{std::static_pointer_cast<Conn>(IoCarrier::shared_from_this()), Buffer}, std::move(Handler));
        }

        /**
         * @brief 提交握手后的部分写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 被调用。
         * @param Handler 接收本次写入的明文消费字节数和结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ShadowWriteWork>(ShadowWrite{std::static_pointer_cast<Conn>(IoCarrier::shared_from_this()), Buffer}, std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求转交底层载体。
         * @param Handler 接收半关闭结果；没有上游时异步收到 IoError。
         * @note 读取方向保持可用。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 将关闭请求转交底层载体。
         * @return 上游接受关闭请求时成功；无上游时空成功，否则返回上游错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 将取消请求转交底层载体。
         * @return 上游接受取消请求时成功；无上游时空成功，否则返回上游错误。
         * @note 不重置握手或记录保护状态。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /** @brief 保存一次 ShadowTLS 读取的连接和缓冲。 */
        struct ShadowRead final
        {
            /** @brief 保持连接和协议状态存活至读取完成。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 借用的输出缓冲，须有效至读取完成。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存一次 ShadowTLS 写入的连接和缓冲。 */
        struct ShadowWrite final
        {
            /** @brief 保持连接和协议状态存活至写入完成。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 借用的输入缓冲，须有效且不变至写入完成。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在连接执行器上执行一次 ShadowTLS 读取。 */
        struct ShadowReadWork final
        {
            /**
             * @brief 运行组合异步读取。
             * @tparam State 组合操作的框架状态类型。
             * @param Operation 框架提供的组合操作状态。
             * @param Input 持有连接并借用输出缓冲的读取输入。
             */
            template<class State>
            auto operator()(State Operation, ShadowRead Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner) co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(Input.Buffer), Net::deferred);
                co_return std::tuple{std::move(Result)};
            }
        };

        /** @brief 在连接执行器上执行一次 ShadowTLS 写入。 */
        struct ShadowWriteWork final
        {
            /**
             * @brief 运行组合异步写入。
             * @tparam State 组合操作的框架状态类型。
             * @param Operation 框架提供的组合操作状态。
             * @param Input 持有连接并借用输入缓冲的写入输入。
             */
            template<class State>
            auto operator()(State Operation, ShadowWrite Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner) co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{std::move(Result)};
            }
        };

        /**
         * @brief 以组合协程提交一次带借用缓冲的操作。
         * @tparam Work 运行读写的组合工作类型。
         * @tparam Input 按值移交的一次操作输入。
         * @param Value 保存连接与借用缓冲的操作输入。
         * @param Handler 接收零或一个 IoResult 的完成处理器。
         */
        template<class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 在稳态借用一次 relay 数据面流。
         * @return 独占借用流；已借用、状态不满足或构造异常时返回空。
         * @details 底层无直通流时回退连接读写。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            try
            {
                if (RelayBorrowed_ || !NextLayer_ || !Handshaken_ || !WriteProtector_ ||
                    !Reader_.HasProtection())
                {
                    return {};
                }
                // 递归借用叶子 socket 级数据面，归还时由 relay 流释放；
                // 借不到或执行域不一致时保留空值，读写自动回退 IoCarrier 前门。
                auto Inner = NextLayer_->AcquireRelayStream();
                if (Inner && Inner->Executor() != Executor()) Inner.reset();
                auto Owner = std::static_pointer_cast<Conn>(IoCarrier::shared_from_this());
                auto Stream =
                    std::make_unique<RelayIo<Conn>>(std::move(Owner), std::move(Inner));
                RelayBorrowed_ = true;
                return Stream;
            }
            catch (...)
            {
                return {};
            }
        }

        /**
         * @brief 借用底层载体指针。
         * @return 上游指针；未设置、已释放或连接销毁后为空或失效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读底层载体指针。
         * @return 上游指针；未设置、已释放或连接销毁后为空或失效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移出底层载体的共享句柄。
         * @return 移出的共享 owner；未设置或已释放时为空。
         * @details 保留握手和记录保护状态。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            return std::move(NextLayer_);
        }

    private:
        /**
         * @brief 允许 relay 流在析构时释放协议借用。
         * @tparam 1 访问连接借用状态的连接类型。
         */
        template <class> friend class RelayIo;

        /**
         * @brief 获取并验证拥有型上游的执行器。
         * @param Upstream 待验证的非空底层载体。
         * @return Upstream 当前执行器的副本。
         * @throws std::invalid_argument Upstream 为空时抛出。
         */
        [[nodiscard]] static auto RequireExecutor(const SharedIoCarrier &Upstream)
            -> Net::any_io_executor
        {
            if (!Upstream) throw std::invalid_argument("ShadowTLS 上游不能为空");
            return Upstream->Executor();
        }

        /** @brief 底层载体的共享 owner。 */
        SharedIoCarrier NextLayer_;
        /** @brief 握手认证和记录保护共用的密码。 */
        std::string Password_;
        /** @brief relay 流是否独占协议状态直至释放。 */
        bool RelayBorrowed_{false};
        /** @brief 会话内存策略及其 Arena。 */
        Memory Mem_;
        /** @brief 简化客户端握手成功后保存的服务端随机数。 */
        typename Memory::template Buffer<std::uint8_t> ServerRandom_{Mem_.Arena()};
        /** @brief 是否已完成选定的握手流程。 */
        bool Handshaken_{false};
        /** @brief 标准握手发送或接收的完整 ClientHello record。 */
        std::vector<std::uint8_t> ClientHelloWire_;
        /** @brief 可选的写出记录保护器。 */
        std::optional<RecProtect> WriteProtector_;
        /** @brief 独占读取保护、缓存明文、record 缓存和终态。 */
        RecordRx Reader_;
        /** @brief 编码受保护记录时复用的内存缓冲。 */
        std::vector<std::uint8_t> WriteScratch_;
    };

    /** @brief 使用默认会话内存策略的共享流连接。 */
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoCarrierLike<Conn<>>);

} // namespace Prism::Shadowtls::Detail

#include <Prism/Protocols/Shadowtls/Detail/ConnOps.hpp>
