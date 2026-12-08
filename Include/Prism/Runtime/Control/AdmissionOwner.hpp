/**
 * @file AdmissionOwner.hpp
 * @brief 接管 listener socket、连接配额和 worker executor 的准入事务。
 * @details 失败时尝试关闭尚未移交的 socket。
 */
#pragma once

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Network/SocketTransfer.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Runtime/Control/ConnectionDrain.hpp>
#include <Prism/Runtime/Control/ConnectionGate.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace Prism::Runtime
{
    /**
     * @class AffinityBalancer
     * @brief 为每次准入原子轮转选择 worker。
     */
    class AffinityBalancer
    {
    public:
        /**
         * @brief 创建工作线程轮转选择器。
         * @param WorkerCount 可选工作线程数量；零按一处理。
         */
        explicit AffinityBalancer(std::size_t WorkerCount);

        /**
         * @brief 原子轮转选择一个工作线程下标。
         * @return 从零开始的工作线程下标。
         */
        [[nodiscard]] auto Select() const noexcept
            -> std::size_t;

        /**
         * @brief 查询参与轮转的工作线程数。
         * @return 至少为一的工作线程数。
         */
        [[nodiscard]] auto WorkerCount() const noexcept
            -> std::size_t;

    private:
        /** @brief 参与轮转的工作线程数。 */
        std::size_t WorkerCount_{1};
        /** @brief 下一次选择使用的原子序号。 */
        mutable std::atomic_size_t Next_{0};
    };
} // namespace Prism::Runtime

namespace Prism::Runtime::Detail
{
    namespace Net = boost::asio;

    /** @brief 一个被选中 worker 的 owning listener admission 结果。 */
    struct PreparedListenerAdmission final
    {
        /** @brief 已接管的共享传输载体。 */
        Prism::SharedIoTransport Transport;
        /** @brief 保留监听器配额及工作线程准入的预约。 */
        std::shared_ptr<ConnectionGate::Reservation> ConnectionSlot;
        /** @brief 准入后续失败时用于关闭和排空的 owner。 */
        std::shared_ptr<ConnectionDrain> RejectionDrain;
        /** @brief 对端地址文本；无法读取时为 unknown。 */
        std::string Peer;
        /** @brief 被选中的工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 准入时固定的配置代次。 */
        Prism::Foundation::GenerationPin GenerationPin;
    };

    /** @brief 真实 listener 准入事务，拥有 quota 到 transport/drain 的全部冷路径交接。 */
    class AdmitOwner final
    {
    public:
        /** @brief 提供准入依赖；借用的对象须在准备期间保持有效。 */
        struct Dependencies final
        {
            /** @brief 没有工作线程组时使用的监听器执行器。 */
            Net::any_io_executor ListenerExecutor;
            /** @brief 监听器共享连接配额。 */
            std::shared_ptr<ConnectionGate::Quota> ConnectionQuota;
            /** @brief 借用的工作线程选择器。 */
            AffinityBalancer& Balancer;
            /** @brief 可选的借用工作线程组。 */
            WorkGroup* Workers{nullptr};
            /** @brief 取得当前配置代次的发布器。 */
            std::shared_ptr<GenPublish> Publication;
            /** @brief 可选的借用回调，用于取得代次使用租约。 */
            const std::function<std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>(
                const Prism::Foundation::GenerationPin&)>* AcquireGenerationUse{nullptr};
            /** @brief 可选的预选工作线程标识；有效时直接复用 accept 阶段已选定的目标 worker。 */
            Prism::WorkerId PreselectedWorker{};
        };

        /** @brief 保存选定工作线程及其准入回执和代次预约。 */
        struct WorkerSelection final
        {
            /** @brief 被选择的连接执行器。 */
            Net::any_io_executor Executor;
            /** @brief 工作线程准入回执；没有工作线程组时为空。 */
            std::shared_ptr<Prism::Runtime::Worker::AdmissionReceipt> Receipt;
            /** @brief 对端地址文本；无法读取时为 unknown。 */
            std::string Peer;
            /** @brief 被选中的工作线程标识。 */
            Prism::WorkerId Worker{};
            /** @brief 准入使用的当前配置代次。 */
            Prism::Foundation::GenerationPin GenerationPin;
            /** @brief 可选的代次使用租约。 */
            Prism::Foundation::GenerationUseLease GenerationUse;
        };

        /**
         * @brief 为已接受的套接字准备工作线程、连接配额和退休 owner。
         * @param Socket 按值接管的已接受套接字。
         * @param Input 准备期间借用的准入依赖。
         * @return 成功返回可交接的准入结果；选择、配额、资源准备或载体移交失败时返回空值。
         * @note 失败后的载体关闭和排空可能由保留的 owner 继续。
         */
        [[nodiscard]] static auto Prepare(Net::ip::tcp::socket Socket, const Dependencies& Input) noexcept
            -> std::optional<PreparedListenerAdmission>;

    private:
        /**
         * @brief 为已接受连接选择工作线程及其代次预约。
         * @param Socket 调用期间借用的已接受套接字。
         * @param Input 调用期间借用的准入依赖。
         * @return 成功返回选择结果；发布代次、代次租约或工作线程准入不可用时为空。
         * @note 地址转换、代次回调或分配异常由调用方处理。
         */
        [[nodiscard]] static auto SelectWorker(const Net::ip::tcp::socket& Socket, const Dependencies& Input)
            -> std::optional<WorkerSelection>;

        /**
         * @brief 尝试关闭尚未交接的套接字。
         * @param Socket 调用期间借用的套接字。
         */
        static auto CloseSocket(Net::ip::tcp::socket& Socket) noexcept
            -> void;
    };
} // namespace Prism::Runtime::Detail
