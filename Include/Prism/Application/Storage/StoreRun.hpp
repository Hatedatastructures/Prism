/**
 * @file StoreRun.hpp
 * @brief 两库、实例身份、单写目录与异步关闭的进程级所有者。
 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Resource/Executor.hpp>
#include <Prism/Infra/Sqlite.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <string>
#include <tuple>

namespace Prism::Application::Storage::Detail
{
    class DirLock;
}

namespace Prism::Application::Storage
{
    /** @brief 打开进程存储所需的目录和运行标识。 */
    struct StorageOptions final
    {
        /** @brief 两库和目录锁所在的目录。 */
        std::filesystem::path Directory;
        /** @brief 本次运行标识；为空时在初始化时生成。 */
        std::string Incarnation;
    };

    /**
     * @brief 持有双数据库、目录锁和专属存储执行域。
     * @details 数据库引用仅在存储域工作中借用。
     */
    class StoreRun final : public std::enable_shared_from_this<StoreRun>
    {
    public:
        /**
         * @brief 创建存储 owner；数据库由 Open 初始化。
         * @param Options 按值接收的存储配置。
         */
        explicit StoreRun(StorageOptions Options);

        /** @brief 销毁存储运行时。 */
        ~StoreRun();

        /**
         * @brief 在存储线程打开并初始化数据库。
         * @param Options 按值接收的存储配置。
         * @return 初始化成功时返回共享 owner；失败时尝试关闭并返回初始化错误。
         */
        [[nodiscard]] static auto Open(StorageOptions Options)
            -> boost::asio::awaitable<std::expected<std::shared_ptr<StoreRun>, Fault::Failure>>;

        /**
         * @brief 获取专属存储执行域。
         * @return 存储执行域的共享指针。
         */
        [[nodiscard]] auto Domain() const
            -> std::shared_ptr<Resource::Storage::Executor>
        {
            return Domain_;
        }

        /**
         * @brief 借用持久实例标识。
         * @return 实例标识的引用，有效期不超过本对象。
         * @details 持久主键不得使用运行时账户数字 ID。
         */
        [[nodiscard]] auto InstanceKey() const
            -> const std::string&
        {
            return InstanceKey_;
        }

        /**
         * @brief 借用本次运行标识。
         * @return 运行标识的引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Incarnation() const
            -> const std::string&
        {
            return Incarnation_;
        }

        /**
         * @brief 借用打开时的配置。
         * @return 存储配置的引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Options() const
            -> const StorageOptions&
        {
            return Options_;
        }

        /**
         * @brief 借用账户用量账本数据库。
         * @return 数据库引用，仅供本对象的存储执行域内同步工作使用。
         */
        [[nodiscard]] auto Ledger()
            -> Prism::Storage::Database&
        {
            return Ledger_;
        }

        /**
         * @brief 借用历史窗口数据库。
         * @return 数据库引用，仅供本对象的存储执行域内同步工作使用。
         */
        [[nodiscard]] auto History()
            -> Prism::Storage::Database&
        {
            return History_;
        }

        /**
         * @brief 协议、统计和操作 owner 排空后，封止工作并关闭两库及目录锁。
         * @return 等待关闭工作结束；成功表示两库及目录锁已关闭，失败返回错误；不等待其他工作的完成回调。
         * @note 已受理的关闭工作不因取消停止；失败时部分资源可能已经关闭。
         * @details 调用方须保活本对象至操作结束。
         */
        [[nodiscard]] auto Shutdown()
            -> boost::asio::awaitable<std::expected<void, Fault::Failure>>;

        /** @brief 完成 Shutdown 后由进程冷关闭路径等待专属线程真实退出。 */
        auto Join()
            -> void;

        /** @brief 致命停机路径强制停止存储线程并释放数据库及目录锁。 */
        auto ForceStopAndJoin() noexcept
            -> void;

        /**
         * @brief 在存储线程裁剪已结束预约并做有界 WAL 检查点。
         * @param BeforeCycleEnd 早于该截止时刻的已结束预约将被裁剪。
         * @param Limit 单次裁剪的记录上限。
         * @return 维护完成后返回裁剪记录数，失败返回 typed failure。
         */
        [[nodiscard]] auto Maintain(std::int64_t BeforeCycleEnd, std::size_t Limit)
            -> boost::asio::awaitable<std::expected<std::uint64_t, Fault::Failure>>;

    private:
        /**
         * @brief 使用数据库生成随机标识。
         * @param Database 用于生成标识的数据库。
         * @return 小写十六进制随机标识。
         */
        [[nodiscard]] static auto RandomKey(Prism::Storage::Database& Database)
            -> std::string;

        /** @brief 获取目录锁、打开并初始化两库及实例标识。 */
        auto Initialize()
            -> void;

        /**
         * @brief 检查数据库版本是否受支持。
         * @param Database 待检查的数据库。
         */
        static auto CheckVersion(Prism::Storage::Database& Database)
            -> void;

        /** @brief 初始化账本表并恢复未完成的预约及命令。 */
        auto InitializeLedger()
            -> void;

        /** @brief 遗留预约转异常占额；已 checkpoint 的消耗保持已结算，不重复扣量。 */
        auto RecoverReservations()
            -> void;

        /**
         * @brief 将一条遗留预约的未确认额度转为异常占额。
         * @param Row 预约标识、账户、周期起点和未确认字节数。
         */
        auto RecoverReservation(const std::tuple<std::string, std::string, std::int64_t, std::uint64_t>& Row)
            -> void;

        /** @brief 初始化历史记录和缺测表。 */
        auto InitializeHistory()
            -> void;

        /** @brief 打开时提供的存储配置。 */
        StorageOptions Options_;
        /** @brief 防止多个进程同时写入存储目录的锁。 */
        std::unique_ptr<Detail::DirLock> Lock_;
        /** @brief 账户用量账本数据库。 */
        Prism::Storage::Database Ledger_;
        /** @brief 历史窗口数据库。 */
        Prism::Storage::Database History_;
        /** @brief 在存储目录中持久化的实例标识。 */
        std::string InstanceKey_;
        /** @brief 本次运行标识。 */
        std::string Incarnation_;
        /** @brief 专用于数据库工作的执行域，须最后声明以便析构时先汇合线程再关库。 */
        std::shared_ptr<Resource::Storage::Executor> Domain_;
    };
} // namespace Prism::Application::Storage
