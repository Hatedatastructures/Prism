/**
 * @file SqliteUsage.hpp
 * @brief 专属 SQLite 执行域的账户持久端口适配接口。
 */
#pragma once

#include <Prism/Account/Usage/Port.hpp>

#include <memory>

namespace Prism::Application::Storage
{

    class StoreRun;

    /**
     * @brief 持有 storage 句柄；Application 关闭该共享数据库 owner。
     * @note 工作在存储执行域运行，结果交回调用方执行器；已受理工作不因取消停止。
     * @note 调用者须保持端口和相关执行上下文存活并驱动至异步操作完成。
     */
    class Usage final : public Account::UsagePort
    {
    public:
        /**
         * @brief 接管共享存储 owner。
         * @param Owner 非空存储 owner；为空时抛出 invalid_argument。
         */
        explicit Usage(std::shared_ptr<StoreRun> Owner);

        /**
         * @brief 在存储域解析并保存当前结算周期。
         * @param Request 按值接收的账户、周期配置和当前时间。
         * @return 等待事务后返回当前周期；输入或存储失败时返回错误。
         */
        auto ResolveCycle(Account::UsageCycleRequest Request)
            -> boost::asio::awaitable<std::expected<Account::UsageCycle, Fault::Failure>> override;

        /**
         * @brief 在存储域读取账户周期快照，不创建账本。
         * @param Request 按值接收的账户键、周期及额度上限。
         * @return 等待读取后返回快照；无记录时返回按输入构造的空用量快照，失败时返回错误。
         */
        auto Read(Account::UsageReadRequest Request)
            -> boost::asio::awaitable<std::expected<Account::UsageSnapshot, Fault::Failure>> override;

        /**
         * @brief 以请求键预约持久流量额度。
         * @param Request 按值接收的预约请求；重试须使用相同键及参数。
         * @return 等待后返回已提交的预约或同一未结算预约；实际额度可能小于请求量，失败返回错误。
         * @note 无可用额度返回 Blocked，重复键的参数或状态冲突返回 ReplayDetected。
         */
        auto Reserve(Account::UsageReservationRequest Request)
            -> boost::asio::awaitable<std::expected<Account::UsageReservation, Fault::Failure>> override;

        /**
         * @brief 结算预约累计消耗，最终结算时归还未用额度。
         * @param Request 按值接收的预约标识、累计字节数和最终标记。
         * @return 等待后返回账本快照；输入无效、冲突或存储失败时返回错误。
         * @note 相同的最终结算可重复提交。
         */
        auto Settle(Account::UsageSettlementRequest Request)
            -> boost::asio::awaitable<std::expected<Account::UsageSnapshot, Fault::Failure>> override;

        /**
         * @brief 按修订号及请求键调整账户额度。
         * @param Request 按值接收的账户、调整类型、额度、修订号、请求键和原因。
         * @return 等待后返回调整快照；输入、修订或存储失败时返回错误。
         * @note 重复键参数或修订号不符时返回 ReplayDetected。
         */
        auto Adjust(Account::UsageAdjustmentRequest Request)
            -> boost::asio::awaitable<std::expected<Account::UsageSnapshot, Fault::Failure>> override;

    private:
        /** @brief 异步操作使用的共享数据库 owner。 */
        std::shared_ptr<StoreRun> Owner_;
    };

} // namespace Prism::Application::Storage
