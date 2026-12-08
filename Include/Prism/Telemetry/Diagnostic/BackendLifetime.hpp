/**
 * @file BackendLifetime.hpp
 * @brief Diagnose backend 的生命周期控制接口。
 */
#pragma once

#include <Prism/Telemetry/Diagnostic/Context/Epoch.hpp>
#include <Prism/Telemetry/Diagnostic/Context/SubmitRequest.hpp>
#include <Prism/Telemetry/Diagnostic/SubmitAck.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Diagnose::Detail
{
    /** @brief 后台队列、工作线程和输出资源的控制 owner。 */
    class BackOwner;

    /**
     * @brief 进程日志资源的唯一控制 owner。
     * @details Shutdown 关闭 sink 和 worker。
     */
    class BackLife final
    {
        friend struct BackendLifecycleTestAccess;

    public:
        /**
         * @brief 创建尚未安装后台的控制 owner。
         * @throws std::bad_alloc 分配控制对象失败时。
         */
        BackLife();

        /**
         * @brief 禁止复制后台控制对象。
         * @param 1 被禁止复制的对象。
         */
        BackLife(const BackLife&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的对象。
         * @return 此操作已禁用。
         */
        auto operator=(const BackLife&) -> BackLife& = delete;

        /** @brief 销毁控制 owner 时尝试同步关闭后台，并忽略关闭回执。 */
        ~BackLife() noexcept;

        /**
         * @brief 安装并启动诊断 backend。
         * @param Settings 按值接收的配置；已安装相同配置时保留现有 backend。
         * @return 安装成功返回成功状态；配置、资源或 owner 冲突时返回分类错误。
         * @throws std::bad_alloc 资源分配失败时。
         * @note 相同配置已存在时直接返回，不重新检查是否仍接收提交。
         */
        [[nodiscard]] auto Install(BackendSettings Settings)
            -> std::expected<void, BackendError>;

        /**
         * @brief 准备新的渲染代次，但不发布为当前代次。
         * @param Settings 按值接收的代次配置。
         * @return 成功返回代次 pin；准备失败返回分类错误。
         * @throws std::bad_alloc 资源分配失败时。
         * @note 准备阶段未处理的其他异常向调用方传播。
         */
        [[nodiscard]] auto PrepareEpoch(BackendSettings Settings)
            -> std::expected<Prism::Diagnose::RenderEpochPin, BackendError>;

        /**
         * @brief 尝试发布所属 backend 的渲染代次。
         * @param Epoch 待发布的代次 pin。
         * @return 发布成功或当前代次不早于该代次时返回 true；无效、已关闭或停止接入时返回 false。
         */
        auto PublishEpoch(const Prism::Diagnose::RenderEpochPin& Epoch) noexcept
            -> bool;

        /**
         * @brief 读取后台当前发布的渲染代次。
         * @return 当前代次 pin；没有后台状态或当前代次时为空。
         * @note 停止接入后，后台状态尚存时仍可能返回 pin。
         */
        [[nodiscard]] auto CurrentEpoch() const noexcept
            -> Prism::Diagnose::RenderEpochPin;

        /**
         * @brief 尝试同步捕获并提交内容，返回回执。
         * @param Request 调用期间借用的提交请求。
         * @return 接收、丢弃、过滤或失败等提交状态。
         * @note 请求中的上下文、文本及捕获输入只在本调用期间借用；Accepted 不代表已写出。
         */
        [[nodiscard]] auto Submit(const SubmitRequest& Request) noexcept
            -> SubmitAck;

        /**
         * @brief 封止新的提交准入，不等待后台退出。
         * @note 在途提交可能仍入队；已接收记录不会因封止被清除。
         */
        auto BeginShutdown() noexcept
            -> void;

        /** @brief 尝试异步提交刷新命令；无后台或入队失败时可跳过，不等待刷新回执。 */
        auto Flush() noexcept
            -> void;

        /**
         * @brief 在非协程控制线程等待屏障刷新，不取消已接收记录。
         * @param Timeout 提交屏障及等待共用的超时时间。
         * @return 已刷新时返回 Flushed；超时或其他失败返回相应状态。
         * @note Flushed 不保证 fsync；后台状态存在时，负时限超时，过大时限失败。
         */
        [[nodiscard]] auto DrainOnControlThread(std::chrono::milliseconds Timeout) const
            -> SubmitAck;

        /**
         * @brief 停止接入并同步等待后台退出、刷新和关闭输出。
         * @return 关闭成功返回 Closed，关闭失败返回 Failed；无后台状态时返回上次关闭状态及零序号。
         * @note Closed 不保证 fsync。
         */
        [[nodiscard]] auto Shutdown() noexcept
            -> SubmitAck;

        /**
         * @brief 检查后端状态是否存在且仍接收提交。
         * @return 满足两个条件时返回 true，否则返回 false；开始关闭后可为 false。
         */
        [[nodiscard]] auto IsInstalled() const noexcept
            -> bool;

        /**
         * @brief 读取指定级别因入队竞争或容量不足而丢弃的记录数。
         * @param Level 要查询的日志级别。
         * @return 丢弃条数；级别越界或无后台状态时为零。
         */
        [[nodiscard]] auto Dropped(LogLevel Level) const noexcept
            -> std::uint64_t;

        /**
         * @brief 读取队列占用槽位的历史高水位。
         * @return 槽位数量；无后台状态时为零。
         */
        [[nodiscard]] auto QueueHighWatermark() const noexcept
            -> std::size_t;

        /**
         * @brief 读取审计记录因队列竞争或容量不足而丢弃的次数。
         * @return 丢弃次数；无后台状态时为零，不代表所有审计失败。
         */
        [[nodiscard]] auto TerminalFailures() const noexcept
            -> std::uint64_t;

        /**
         * @brief 读取记录捕获或入队准备失败的计数。
         * @return 失败次数；无后台状态时为零。
         */
        [[nodiscard]] auto CaptureFailures() const noexcept
            -> std::uint64_t;

        /**
         * @brief 读取后台渲染失败或异常导致未处理队列项的计数。
         * @return 失败或未处理项数；无后台状态时为零。
         */
        [[nodiscard]] auto RenderFailures() const noexcept
            -> std::uint64_t;

        /**
         * @brief 读取输出写入、刷新或关闭等失败的计数。
         * @return 失败次数；无后台状态时为零。
         */
        [[nodiscard]] auto SinkFailures() const noexcept
            -> std::uint64_t;

        /**
         * @brief 读取输出集合报告写入成功的记录数。
         * @return 成功记录数；无后台状态时为零，不保证 fsync。
         */
        [[nodiscard]] auto Written() const noexcept
            -> std::uint64_t;

        /** @brief 将队列高水位重置为当前占用槽位数；无后台状态时不操作。 */
        auto ResetQueueHighWatermark() noexcept
            -> void;

    private:
        /** @brief 独占持有的后台生命周期控制 owner。 */
        std::unique_ptr<BackOwner> Owner_;
    };
} // namespace Prism::Diagnose::Detail
