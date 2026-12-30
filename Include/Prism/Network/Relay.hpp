/**
 * @file Relay.hpp
 * @brief Runtime 与协议共用的有界可靠中继契约。
 */
#pragma once

#include <Prism/Contracts/Services/PayloadBudget.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Dialer/Stream.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <optional>

namespace Prism::Contract::Services
{
    class FirstTransfer;
}

namespace Prism::Transport
{
    class BufferPool;
    class RelaySessionRetirement;
} // namespace Prism::Transport

namespace Prism::Network::Relay
{
    namespace Net = boost::asio;

    /** @brief 在原入站执行域同步登记出站载体或提交前的退休 owner。
     * @details 每次登记只携带一个资源。
     * @note 回调不保留本对象。出站登记成功后写回带预约的别名。
     *       Direction 为 0 表示入站，1 表示出站。
     */
    struct Registration final
    {
        /** @brief 待登记的出站载体。 */
        SharedIoTransport Outbound;
        /** @brief 待登记的中继退休所有者。 */
        std::shared_ptr<Transport::RelaySessionRetirement> Retirement;
        /** @brief 资源对应方向：零为入站，一为出站。 */
        std::size_t Direction{0};
    };

    /**
     * @brief 移交两端、共享 worker 字节池和冻结策略。
     * @details 请求持有端点和字节池至退休完成。
     * @note 每方向独享缓冲租约并按负载增减，退出时归还。首次成功写入时至多通知观察者一次。
     *       IdleTimeout 为零时不创建监视任务。调用方保活 executor context。
     */
    struct Request final
    {
        /** @brief 本次中继接管的入站载体。 */
        SharedIoTransport Inbound;
        /** @brief 已拨号的上游端点，由本次转发接管。 */
        DialStream Outbound;
        /** @brief 每个方向的缓冲大小上限，以字节为单位。 */
        std::size_t BufferSize{16 * 1024};
        /** @brief 空闲超时；零表示不启用空闲监视。 */
        std::chrono::milliseconds IdleTimeout{0};
        /** @brief 转发进度的流量观察配置。 */
        Foundation::TrafficObservation Observation{};
        /** @brief 本次转发共享持有的字节池。 */
        std::shared_ptr<Memory::BytePool> Bytes;
        /** @brief 可选的各方向首次成功写入观察者。 */
        std::shared_ptr<Prism::Contract::Services::FirstTransfer> FirstTransfer;
        /** @brief 所属 worker 的有界 relay 池，生命周期覆盖本次 relay 的全部方向。 */
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers;
        /** @brief 原生出站使用 Lane 时的读取上限；零表示沿用 BufferSize。 */
        std::size_t NativeBufferSize{0};
        /** @brief 同步登记调用方持有的退休 owner；出站别名须写回 Registration。 */
        std::function<std::expected<void, Fault::Failure>(Registration&)> Register;
        /** @brief 一次性拨号回复；成功或设置失败时由 Relay 传入最终拨号状态。 */
        std::function<Net::awaitable<Fault::Failure>(Fault::Failure)> Reply;
        /** @brief 检查所属会话是否已请求取消或关闭；调用发生在 Reply 启动之前。 */
        std::function<bool()> IsCancelled;
        /** @brief 拨号阶段已确定的首因，由统一回复和关闭流程处理。 */
        Fault::Failure SetupFailure{};
        /** @brief 协议限制的单次上游读写窗，适用于两种转发驱动。 */
        std::optional<std::size_t> ReadLimit{};
        /** @brief 登记和回复前安装协议的出站载体层；空结果表示安装失败。 */
        std::function<SharedIoTransport(SharedIoTransport)> DecorateOutbound;
        /** @brief 逻辑流写入前的共享预算，成功且为空时允许直接转发。 */
        Contract::PayloadAccess Budget{};
    };

    /** @brief 成功写出字节、首因与每个方向的失败事实；EOF 半关闭不记为业务失败。 */
    struct Result final
    {
        /** @brief 本次中继保留的首个失败。 */
        Fault::Failure Failure;
        /** @brief 两方向成功写出的字节数；零为上传，一为下载。 */
        std::array<std::size_t, 2> Total{};
        /** @brief 两方向各自保留的失败，顺序与 Total 一致。 */
        std::array<Fault::Failure, 2> DirectionFailure{};
        /** @brief 成功回复自身失败，不能再尝试失败回复。 */
        bool ReplyFailed{false};
        /** @brief 回复成功之前发生原生包装、登记或准入失败。 */
        bool SetupFailed{false};
        /** @brief 失败回复自身的次要错误；Failure 保留原有设置错误。 */
        Fault::Failure FailureReply{};
        /** @brief 部分原执行域 owner 尚未退休；关闭存储继续持有，调用方须等待真实回执。 */
        bool RetirementPending{false};
    };

    /**
     * @brief 接管两端并执行有界双向中继。
     * @param Input 按值移交两个传输、worker 字节池与观察 owner。
     * @return 每个方向实际成功的字节数与领域/原生首因；普通取消作为 Canceled 值返回。
     * @details 入站执行域负责转发与关闭。
     * @note EOF 只半关闭目标写向。错误或取消停止两端并等待排空。
     *       RetirementPending 表示原关闭者须继续重试。调用方保活执行域和依赖资源直至退休。
     */
    [[nodiscard]] auto Run(Request Input)
        -> Net::awaitable<Result>;
} // namespace Prism::Network::Relay
