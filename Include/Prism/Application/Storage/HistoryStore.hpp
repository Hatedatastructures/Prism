/** @file HistoryStore.hpp @brief 与额度事务隔离的窗口历史存储，保留完整直方图并公开缺测。 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Sqlite.hpp>
#include <Prism/Telemetry/Statistics/Analysis/HistogramSeries.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Application::Storage
{
    class StoreRun;

    /**
     * @brief 在存储线程处理历史窗口并将结果交回调用方执行器；关闭由 StoreRun 负责。
     * @details 已受理工作不因取消停止。
     */
    class HistStore final
    {
    public:
        /**
         * @brief 接管共享的存储 owner。
         * @param Owner 非空存储 owner；空指针会导致构造抛出异常。
         */
        explicit HistStore(std::shared_ptr<StoreRun> Owner);

        /**
         * @brief 写入完整窗口；相同序列和窗口覆盖已有值，不重复求和。
         * @param Records 按值接管的窗口记录；调用方须保活本对象至操作结束。
         * @return 等待写入事务提交或空批次完成；校验、容量或存储失败时返回错误。
         */
        [[nodiscard]] auto Append(std::vector<Statistics::HistoryRecord> Records)
            -> boost::asio::awaitable<std::expected<void, Fault::Failure>>;

        /**
         * @brief 从单一源分辨率读取并聚合历史窗口，不相加重叠分辨率。
         * @param Request 按值接管的查询；调用方须保活本对象至操作结束。
         * @return 等待后返回历史结果及缺测信息；查询或存储失败时返回错误。
         */
        [[nodiscard]] auto Query(Statistics::HistoryQuery Request)
            -> boost::asio::awaitable<std::expected<Statistics::HistoryResult, Fault::Failure>>;

        /**
         * @brief 按保留期限清理历史窗口并检查点日志。
         * @param Now 当前时间戳，单位为毫秒；调用方须保活本对象至操作结束。
         * @return 成功表示删除事务及检查点完成；失败时删除事务可能已经提交。
         */
        [[nodiscard]] auto Prune(std::uint64_t Now)
            -> boost::asio::awaitable<std::expected<void, Fault::Failure>>;

    private:
        /**
         * @brief 读取当前系统时间。
         * @return 自系统时钟纪元起的毫秒数。
         */
        [[nodiscard]] static auto Now()
            -> std::uint64_t;

        /**
         * @brief 计算历史数据库及其日志占用。
         * @param Owner 存储运行时。
         * @return 数据库页及可读取日志的总字节数。
         */
        [[nodiscard]] static auto UsedBytes(StoreRun& Owner)
            -> std::uint64_t;

        /**
         * @brief 将延迟直方图桶构建为文本。
         * @param Value 待构建的直方图。
         * @return 以逗号分隔的桶计数。
         */
        [[nodiscard]] static auto EncodeHistogram(const Statistics::LatencyHistogram& Value)
            -> std::string;

        /**
         * @brief 从文本解析延迟直方图桶。
         * @param Text 以逗号分隔的桶计数。
         * @return 解析后的直方图；损坏数据抛出数据库错误。
         */
        [[nodiscard]] static auto DecodeHistogram(std::string_view Text)
            -> Statistics::LatencyHistogram;

        /**
         * @brief 检查历史记录的标识、分辨率和时间戳。
         * @param Value 待检查的记录。
         * @return 有效时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto ValidRecord(const Statistics::HistoryRecord& Value)
            -> bool;

        /**
         * @brief 插入历史窗口，或覆盖同一窗口的已有记录。
         * @param Database 历史数据库。
         * @param Value 要保存的记录。
         */
        static auto InsertRecord(Prism::Storage::Database& Database, const Statistics::HistoryRecord& Value)
            -> void;

        /**
         * @brief 在存储执行域校验并写入一批历史记录。
         * @param Owner 存储运行时。
         * @param Records 待写入的窗口记录。
         * @return 成功无值；校验或容量不足时返回错误。
         */
        [[nodiscard]] static auto AppendOnStorage(StoreRun& Owner,
            const std::vector<Statistics::HistoryRecord>& Records)
            -> std::expected<void, Fault::Failure>;

        /**
         * @brief 从数据库查询行读取历史窗口。
         * @param Row 当前查询行。
         * @return 解析后的历史记录。
         */
        [[nodiscard]] static auto ReadRecord(const Prism::Storage::Statement& Row)
            -> Statistics::HistoryRecord;

        /**
         * @brief 在存储执行域查询并聚合历史窗口。
         * @param Owner 存储运行时。
         * @param Request 时间范围、资源和点数限制。
         * @return 成功返回带缺测信息的结果；请求无效时返回错误。
         */
        [[nodiscard]] static auto QueryOnStorage(StoreRun& Owner, const Statistics::HistoryQuery& Request)
            -> std::expected<Statistics::HistoryResult, Fault::Failure>;

        /**
         * @brief 清理各分辨率的过期记录并检查点日志。
         * @param Database 历史数据库。
         * @param Timestamp 清理基准时间，单位为毫秒。
         */
        static auto PruneOnStorage(Prism::Storage::Database& Database, std::uint64_t Timestamp)
            -> void;

        /**
         * @brief 清理指定分辨率下早于截止时间的记录。
         * @param Database 历史数据库。
         * @param Value 分辨率与截止时间，单位均为毫秒。
         */
        static auto PruneResolution(Prism::Storage::Database& Database,
            std::pair<std::uint64_t, std::uint64_t> Value)
            -> void;

        /** @brief 共享持有的存储运行时。 */
        std::shared_ptr<StoreRun> Owner_;
    };
} // namespace Prism::Application::Storage
