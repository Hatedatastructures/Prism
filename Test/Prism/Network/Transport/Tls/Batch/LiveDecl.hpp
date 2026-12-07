/** @file LiveDecl.hpp @brief 真实 TLS 适配器测试场景的声明和状态。 */
#pragma once

#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/NativeTls.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <utility>
#include <vector>

#include "../Layer/Retire.hpp"
#include "../Session/TlsFixture.hpp"

namespace Prism::Test::H6aProductionAdapter
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;
    namespace Cost = Prism::Test::TlsFixture;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 测量顺序中的分组数。 */
    constexpr std::size_t Blocks = 4;
    /** @brief 每组的测量位置数。 */
    constexpr std::size_t PositionsPerBlock = 6;
    /** @brief 每种路径的测量样本数。 */
    constexpr std::size_t SamplesPerArm = 8;
    /** @brief 所有路径的测量样本总数。 */
    constexpr std::size_t MeasuredSamples = 24;
    /** @brief 每次预热传输的字节数。 */
    constexpr std::size_t WarmupBytes = Cost::WarmupBytes;
    /** @brief 每次计时传输的字节数。 */
    constexpr std::size_t PayloadBytes = Cost::PayloadBytes;
    /** @brief 明文校验逻辑块的字节数。 */
    constexpr std::size_t LogicalBlockBytes = Cost::WriteBytes;
    /** @brief 生产中继路径单次请求的字节数。 */
    constexpr std::size_t ProductionRequestBytes = 64U * 1024U;
    /** @brief 计时阶段完整校验正文的逻辑块间隔。 */
    constexpr std::size_t FullCheckEveryChunks = 256;
    /** @brief 测量结果的 schema 标识。 */
    constexpr std::string_view Schema = "h6a-production-adapter/1";
    /** @brief 测试入口源码路径。 */
    constexpr std::string_view TestPath = "Test/Prism/Transport/Tls/RetireTest.cpp";
    /** @brief 测试夹具入口源码路径。 */
    constexpr std::string_view SupportPath = "Test/Prism/Transport/Tls/LiveTls.hpp";
    /** @brief 输出中的路径设计说明。 */
    constexpr std::string_view DesignText = "three-server-adapters-same-upgrade-native-tls-root";
    /** @brief 输出中的明文校验方式说明。 */
    constexpr std::string_view VerificationText =
        "offset-header-each-16KiB; full-body-every-256-chunks-in-measured-window; "
        "separate-64MiB-full-body-correctness-pass";

    /**
     * @brief 获取测量路径的固定 JSON 名称。
     * @param Arm 测量使用的适配路径。
     * @return 已知路径对应的名称；未知枚举值返回 Unknown。
     */
    [[nodiscard]] inline auto ArmName(const ArmKind Arm) noexcept
        -> const char*
    {
        switch (Arm)
        {
        case ArmKind::AsioFacade:
            return "AsioFacade";
        case ArmKind::RelayPreview:
            return "RelayPreview";
        case ArmKind::AttachedPreview:
            return "AttachedPreview";
        }
        return "Unknown";
    }

    /**
     * @brief 获取固定的分组和路径测量顺序。
     * @return 包含 24 个位置的路径序列。
     */
    [[nodiscard]] inline auto BuildOrder()
        -> std::vector<ArmKind>
    {
        return {ArmKind::AsioFacade, ArmKind::RelayPreview, ArmKind::AttachedPreview,
            ArmKind::AttachedPreview, ArmKind::RelayPreview, ArmKind::AsioFacade, ArmKind::AsioFacade,
            ArmKind::AttachedPreview, ArmKind::RelayPreview, ArmKind::RelayPreview, ArmKind::AttachedPreview,
            ArmKind::AsioFacade, ArmKind::RelayPreview, ArmKind::AsioFacade, ArmKind::AttachedPreview,
            ArmKind::AttachedPreview, ArmKind::AsioFacade, ArmKind::RelayPreview, ArmKind::AttachedPreview,
            ArmKind::AsioFacade, ArmKind::RelayPreview, ArmKind::RelayPreview, ArmKind::AsioFacade,
            ArmKind::AttachedPreview};
    }

    /**
     * @brief 将路径顺序编码为逗号分隔的文本。
     * @param Order 按测量顺序排列的路径。
     * @return 对应路径名的紧凑文本；空序列返回空串。
     */
    [[nodiscard]] inline auto OrderText(const std::vector<ArmKind>& Order)
        -> std::string
    {
        std::string Result;
        for (const auto Arm : Order)
        {
            if (!Result.empty())
                Result.push_back(',');
            Result += ArmName(Arm);
        }
        return Result;
    }

    /** @brief 从冻结 TLS 支持复制证书和 TLS 1.3 配置，供 NativeTls shared context 使用。 */
    class SharedTlsContexts final
    {
    public:
        /** @brief 加载测试证书并配置客户端和服务端 TLS 1.3 上下文。 */
        SharedTlsContexts();

        /**
         * @brief 禁止复制上下文集合。
         * @param 1 不可复制的源集合。
         */
        SharedTlsContexts(const SharedTlsContexts&) = delete;

        /**
         * @brief 禁止复制赋值上下文集合。
         * @param 1 不可复制的源集合。
         * @return 此运算符已删除，不能调用。
         */
        auto operator=(const SharedTlsContexts&) -> SharedTlsContexts& = delete;

        /** @brief 持有服务端证书和私钥的上下文。 */
        std::shared_ptr<Net::ssl::context> Server;
        /** @brief 校验测试服务端证书的客户端上下文。 */
        std::shared_ptr<Net::ssl::context> Client;
    };

    class ProductionSession;
    /** @brief 统筹本测试会话和共享 TLS 上下文的运行所有者。 */
    using RunOwner = H6aRunOwner<ProductionSession, SharedTlsContexts>;

    /**
     * @brief 在真实 TLS 升级根上比较服务端不同传输入口。
     * @details 异步操作结束前会话须存活。
     */
    class ProductionSession final
    {
    public:
        /**
         * @brief 构造回环 TCP 端点和指定适配路径的 TLS 场景。
         * @param Executor 会话使用的执行器。
         * @param Contexts 提供客户端和服务端共享上下文的集合。
         * @param Arm 该会话使用的服务端传输路径。
         */
        ProductionSession(Net::any_io_executor Executor, SharedTlsContexts& Contexts, ArmKind Arm);

        /**
         * @brief 禁止复制测试会话。
         * @param 1 不可复制的源会话。
         */
        ProductionSession(const ProductionSession&) = delete;

        /**
         * @brief 禁止复制赋值测试会话。
         * @param 1 不可复制的源会话。
         * @return 此运算符已删除，不能调用。
         */
        auto operator=(const ProductionSession&) -> ProductionSession& = delete;

        /**
         * @brief 同时执行服务端 TLS 升级和客户端握手。
         * @return 等待握手、证书和预览载体检查完成；失败通过协程抛出异常。
         */
        [[nodiscard]] auto Handshake()
            -> Net::awaitable<void>;

        /**
         * @brief 为接管式路径准备并提交中继流，其他路径无需准备。
         * @return 等待路径准备结束；准备或提交失败时抛出异常。
         */
        [[nodiscard]] auto PrepareArm()
            -> Net::awaitable<void>;

        /**
         * @brief 执行预热传输并记录耗时。
         * @return 等待预热传输结束；读写或校验失败时抛出异常。
         */
        [[nodiscard]] auto Warmup()
            -> Net::awaitable<void>;

        /**
         * @brief 传输 256 KiB 并完整校验每个数据块。
         * @return 等待完整传输和校验结束；读写或校验失败时抛出异常。
         * @note 任务执行时重置会话计数；会话须存活至任务完成。
         */
        [[nodiscard]] auto CorrectnessPass()
            -> Net::awaitable<void>;

        /**
         * @brief 执行计时传输并累计读写计数。
         * @param Counters 借用的传输计数，须保持有效直至任务完成。
         * @return 等待传输完成并返回墙钟和 CPU 耗时；读写或校验失败时抛出异常。
         * @note 会话须存活至任务完成。
         */
        [[nodiscard]] auto Measure(TransferCounters& Counters)
            -> Net::awaitable<TransferObservation>;

        /**
         * @brief 等待 TLS 回调返回并检查会话已静止。
         * @return 等待静止检查完成；活动类型不符或未静止时抛出异常。
         */
        [[nodiscard]] auto Settle()
            -> Net::awaitable<void>;

        /**
         * @brief 等待操作退出、归还预约并关闭和退休载体。
         * @return 等待资源退休和释放；清理失败时保留失败状态并抛出异常。
         */
        [[nodiscard]] auto Finish()
            -> Net::awaitable<void>;

        /** @brief 停止接收新操作并请求取消关联生命周期和 socket 操作。 */
        auto RequestCancellation() noexcept
            -> void;

        /**
         * @brief 保留首个业务异常。
         * @param Failure 待记录的异常；已有首因时忽略。
         */
        auto PreserveFailure(std::exception_ptr Failure) noexcept
            -> void
        {
            Retirement_.Preserve(Failure);
        }

        /**
         * @brief 借用会话的退休结果。
         * @return 内部结果的只读引用；其内容可能随退休过程更新，会话销毁后失效。
         */
        [[nodiscard]] auto Retirement() const noexcept
            -> const RetirementResult&
        {
            return Retirement_;
        }

        /** @brief 预热和正确性传输使用的计数。 */
        TransferCounters Counters;

        /** @brief 仅供失败分支验收；不改变生产投递和数值 gate。 */
        bool RejectUnwindForTest{false};
        /** @brief 测试时模拟退休预约归还受阻。 */
        bool BlockReservationForTest{false};

        /**
         * @brief 获取握手后记录的 TLS 元数据。
         * @return 会话内部元数据的只读引用，会话销毁后失效。
         */
        [[nodiscard]] auto Metadata() const noexcept
            -> const Cost::TlsMetadata&
        {
            return Metadata_;
        }

        /**
         * @brief 获取两端 socket 配置的文本说明。
         * @return 会话内部字符串的只读引用，会话销毁后失效。
         */
        [[nodiscard]] auto SocketOptions() const noexcept
            -> const std::string&
        {
            return SocketOptions_;
        }

        /**
         * @brief 查询握手后是否发现预览载体。
         * @return 已发现时为 true，否则为 false。
         */
        [[nodiscard]] auto PreviewPresent() const noexcept
            -> bool
        {
            return PreviewPresent_;
        }

        /**
         * @brief 查询客户端是否复用了 TLS 会话。
         * @return 客户端存在且复用时为 true，否则为 false。
         */
        [[nodiscard]] auto TlsSessionReused() const noexcept
            -> bool
        {
            return Client_ && SSL_session_reused(Client_->native_handle()) != 0;
        }

        /**
         * @brief 查询是否持有升级后的加密载体。
         * @return 已持有时为 true，否则为 false。
         */
        [[nodiscard]] auto HasTls() const noexcept
            -> bool
        {
            return EncryptedOwner_ != nullptr;
        }

        /**
         * @brief 查询接管式 TLS 流是否已提交。
         * @return 已提交时为 true，否则为 false。
         */
        [[nodiscard]] auto AttachedCommitted() const noexcept
            -> bool
        {
            return AttachedCommitted_;
        }

        /**
         * @brief 获取测试根载体的独立退休活动。
         * @return 加密载体存在时返回其共享活动，否则返回空指针。
         */
        [[nodiscard]] auto RootActivity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction>;

        /**
         * @brief 关闭测试客户端 socket。
         * @return 返回实际关闭错误；客户端不存在时返回 bad_descriptor。
         */
        [[nodiscard]] auto CloseClientForTest() noexcept
            -> boost::system::error_code;

        /**
         * @brief 获取当前路径单次写入请求的字节数。
         * @return AsioFacade 返回逻辑块大小，其余路径返回生产请求大小。
         */
        [[nodiscard]] auto RequestBytes() const noexcept
            -> std::size_t
        {
            if (Arm_ == ArmKind::AsioFacade)
            {
                return LogicalBlockBytes;
            }
            return ProductionRequestBytes;
        }

        /**
         * @brief 获取最近一次握手耗时。
         * @return 已记录的墙钟耗时，单位为纳秒；未记录时为零。
         */
        [[nodiscard]] auto HandshakeNs() const noexcept
            -> std::uint64_t
        {
            return HandshakeNs_;
        }

        /**
         * @brief 获取最近一次预热耗时。
         * @return 已记录的墙钟耗时，单位为纳秒；未记录时为零。
         */
        [[nodiscard]] auto WarmupNs() const noexcept
            -> std::uint64_t
        {
            return WarmupNs_;
        }

        /**
         * @brief 获取成功退休后的关闭耗时。
         * @return 已记录的墙钟耗时，单位为纳秒；未记录时为零。
         */
        [[nodiscard]] auto CloseNs() const noexcept
            -> std::uint64_t
        {
            return CloseNs_;
        }

    private:
        /**
         * @brief 按计划并发传输和校验明文。
         * @param Plan 数据量、计时与校验配置。
         * @param[in,out] Counters 累计读写计数，须保持有效至协程结束。
         * @return 等待两端结束；计时模式返回耗时，未计时模式返回零值。
         */
        [[nodiscard]] auto Transfer(TransferPlan Plan, TransferCounters& Counters)
            -> Net::awaitable<TransferObservation>;

        /**
         * @brief 通过选定服务端路径逐段写入测试数据。
         * @param Bytes 本次写入的字节数。
         * @param[in,out] Counters 累计写入计数，须保持有效至协程结束。
         * @return 等待全部写入；取消、无进度或写入失败时抛出异常。
         */
        [[nodiscard]] auto WriteData(std::size_t Bytes, TransferCounters& Counters)
            -> Net::awaitable<void>;

        /**
         * @brief 在客户端读取并按配置校验测试明文。
         * @param Bytes 本次读取的字节数，按逻辑块处理。
         * @param FullVerify 为 true 时完整校验每块，否则按间隔校验正文。
         * @param[in,out] Counters 累计读取计数，须保持有效至协程结束。
         * @return 等待读取和校验结束；取消、无进度或内容不符时抛出异常。
         */
        [[nodiscard]] auto ReadData(std::size_t Bytes, bool FullVerify, TransferCounters& Counters)
            -> Net::awaitable<void>;

        /**
         * @brief 用模板和绝对偏移填充写入缓冲。
         * @param Offset 本次写入在整个传输中的字节偏移。
         * @param Bytes 填充字节数，不得超过缓冲容量；每个末块须容纳八字节偏移头。
         */
        auto FillWriteBuffer(std::size_t Offset, std::size_t Bytes) noexcept
            -> void;

        /**
         * @brief 检查 TLS、载体和测试操作是否均达到静止条件。
         * @return 满足当前路径的静止条件时为 true，否则为 false。
         */
        [[nodiscard]] auto IsSettled() const noexcept
            -> bool;

        /**
         * @brief 在尚无异常时保留当前异常。
         * @param[in,out] Failure 接收首个异常的槽位。
         * @param Current 待保留的异常。
         */
        auto RecordFailure(std::exception_ptr& Failure, std::exception_ptr Current) const noexcept
            -> void;

        /** @brief 会话和操作使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 会话选定的服务端传输路径。 */
        ArmKind Arm_;
        /** @brief 保持服务端 TLS 上下文存活。 */
        std::shared_ptr<Net::ssl::context> ServerContext_;
        /** @brief 保持客户端 TLS 上下文存活。 */
        std::shared_ptr<Net::ssl::context> ClientContext_;
        /** @brief 服务端 TCP 底层载体。 */
        std::shared_ptr<Transport::Reliable> ServerCarrier_;
        /** @brief 对端原生 TLS 流。 */
        std::shared_ptr<Net::ssl::stream<Net::ip::tcp::socket>> Client_;
        /** @brief 升级后的服务端根载体。 */
        Prism::SharedIoTransport Encrypted_;
        /** @brief 根载体的加密类型化句柄。 */
        std::shared_ptr<Transport::Encrypted> EncryptedOwner_;
        /** @brief 接管式中继流的生命周期。 */
        std::shared_ptr<Transport::ConnLifetime> Lifetime_;
        /** @brief 接管式路径持有的中继会话。 */
        std::unique_ptr<Transport::RelaySession> AttachedSession_;
        /** @brief 已提交的接管式中继流。 */
        std::unique_ptr<Transport::ByteStream> Attached_;
        /** @brief 握手后记录的客户端 TLS 元数据。 */
        Cost::TlsMetadata Metadata_;
        /** @brief 两端 socket 配置的文本说明。 */
        std::string SocketOptions_;
        /** @brief 供服务端写入使用的暂存区。 */
        std::vector<std::byte> WriteBuffer_;
        /** @brief 供客户端读取使用的暂存区。 */
        std::vector<std::byte> ReadBuffer_;
        /** @brief 带当前逻辑偏移的预期明文。 */
        std::vector<std::byte> Expected_;
        /** @brief 用于生成写入数据的逻辑块模板。 */
        std::vector<std::byte> ChunkTemplate_;
        /** @brief 握手后是否发现预览载体。 */
        bool PreviewPresent_{false};
        /** @brief 接管式 TLS 流是否已提交。 */
        bool AttachedCommitted_{false};
        /** @brief 业务异常和资源退休进度。 */
        RetirementResult Retirement_;
        /** @brief 是否正在执行退休收尾。 */
        bool Finishing_{false};
        /** @brief 是否已停止接收新的测试操作。 */
        bool Stopping_{false};
        /** @brief 尚未退出的测试操作数。 */
        std::size_t Operations_{0};

        /** @brief && 的两个子操作交付后才归还一次测试操作计数。 */
        struct OperationScope final
        {
            /** @brief 操作期间借用的测试会话。 */
            ProductionSession& Owner;

            /**
             * @brief 登记一个测试操作；会话已停止时抛出异常。
             * @param Value 操作期间保持有效的测试会话。
             */
            explicit OperationScope(ProductionSession& Value) : Owner(Value)
            {
                if (Owner.Stopping_)
                    throw std::runtime_error("H6a session stopped accepting work");
                ++Owner.Operations_;
            }

            /** @brief 操作作用域结束时归还计数。 */
            ~OperationScope()
            {
                --Owner.Operations_;
            }
        };

        /** @brief 最近一次握手墙钟耗时，单位为纳秒。 */
        std::uint64_t HandshakeNs_{0};
        /** @brief 最近一次预热墙钟耗时，单位为纳秒。 */
        std::uint64_t WarmupNs_{0};
        /** @brief 成功退休的墙钟耗时，单位为纳秒。 */
        std::uint64_t CloseNs_{0};
    };

    /**
     * @brief 将捕获的异常转换为便于检查的文本。
     * @param Failure 待转换的异常指针，可为空。
     * @return 空指针返回空串；标准异常返回其说明，其他异常返回固定文本。
     */
    [[nodiscard]] inline auto ExceptionText(const std::exception_ptr& Failure)
        -> std::string
    {
        if (!Failure)
            return {};
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::exception& Error)
        {
            return Error.what();
        }
        catch (...)
        {
            return "non-standard exception";
        }
    }

    /**
     * @brief 根据种子填写样本的路径、分组和会话身份。
     * @param Seed 样本的测量路径、位置和会话编号。
     * @return 填好身份、请求大小和混合形态标志的样本。
     */
    [[nodiscard]] auto MakeSampleIdentity(SampleSeed Seed)
        -> Sample;

} // namespace Prism::Test::H6aProductionAdapter
