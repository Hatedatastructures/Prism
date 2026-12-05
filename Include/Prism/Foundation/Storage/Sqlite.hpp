/** @file Sqlite.hpp @brief 中立 SQLite 所有权、预编译语句及事务；仅由专有存储线程调用。 */
#pragma once
#include <Prism/Foundation/Fault/Failure.hpp>
#include <sqlite3.h>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

namespace Prism::Storage
{
    /** @brief SQLite 原生错误类别，保留扩展错误码；类别存活到程序结束。 */
    class SqliteCategory final : public std::error_category
    {
    public:
        /**
         * @brief 获取类别名称。
         * @return 静态字符串的指针。
         */
        auto name() const noexcept
            -> const char* override;

        /**
         * @brief 获取 SQLite 错误文本。
         * @param Value 原生错误码。
         * @return SQLite 对应的错误描述副本。
         */
        auto message(int Value) const
            -> std::string override;
    };

    /**
     * @brief 将 SQLite 原生错误保存在故障值中。
     * @param Value 原生错误码。
     * @return IoError 及保留原码的系统错误。
     */
    [[nodiscard]] auto SqliteFailure(int Value)
        -> Fault::Failure;

    /** @brief 只穿过同步存储栈，异步边界必须转换回 Failure。 */
    class SqliteError final : public std::runtime_error
    {
    public:
        /**
         * @brief 从原生错误码构造同步存储异常。
         * @param Value SQLite 原生错误码。
         */
        explicit SqliteError(int Value);
        /** @brief SQLite 原生错误码。 */
        int Code;
    };

    /**
     * @brief 将无符号整数编码为十进制文本，避免数据库转换造成精度损失。
     * @param Value 要编码的整数。
     * @return 对应的十进制字符串。
     * @details 数据库中不得转为 REAL 或有符号整数。
     */
    [[nodiscard]] auto Decimal(std::uint64_t Value)
        -> std::string;

    /**
     * @brief 解析完整的无符号十进制文本。
     * @param Value 调用期间借用的文本。
     * @return 解析得到的整数；空文本、非法字符或越界时抛出 SqliteError。
     */
    [[nodiscard]] auto ParseDecimal(std::string_view Value)
        -> std::uint64_t;

    /**
     * @brief 精确相加两个无符号整数。
     * @param Left 左操作数。
     * @param Right 右操作数。
     * @return 两数之和；溢出时抛出 SqliteError。
     */
    [[nodiscard]] auto AddExact(std::uint64_t Left, std::uint64_t Right)
        -> std::uint64_t;

    /** @brief 独占 sqlite3_stmt，输入以 SQLITE_TRANSIENT 复制，不保留借用。 */
    class Statement final
    {
    public:
        /**
         * @brief 在给定连接上准备语句。
         * @param Database 借用的连接，语句使用期间须保持有效。
         * @param Sql 调用期间借用的 SQL 文本。
         */
        Statement(sqlite3* Database, std::string_view Sql);

        /** @brief 结束所拥有的预编译语句。 */
        ~Statement() noexcept;

        /**
         * @brief 禁止复制预编译语句。
         * @param 1 被禁止复制的语句。
         */
        Statement(const Statement&) = delete;

        /**
         * @brief 禁止复制赋值预编译语句。
         * @param 1 被禁止复制的语句。
         * @return 此操作已禁用。
         */
        auto operator=(const Statement&)
            -> Statement& = delete;

        /**
         * @brief 移交预编译语句的所有权。
         * @param Other 被移交的语句。
         */
        Statement(Statement&& Other) noexcept;

        /**
         * @brief 绑定文本，并在调用期间复制输入。
         * @param Index 从一开始的参数位置。
         * @param Value 调用期间借用的文本。
         */
        auto Text(int Index, std::string_view Value)
            -> void;

        /**
         * @brief 绑定有符号整数。
         * @param Index 从一开始的参数位置。
         * @param Value 要绑定的值。
         */
        auto Integer(int Index, std::int64_t Value)
            -> void;

        /**
         * @brief 绑定无符号整数的十进制文本。
         * @param Index 从一开始的参数位置。
         * @param Value 要绑定的值。
         */
        auto Unsigned(int Index, std::uint64_t Value)
            -> void;

        /**
         * @brief 绑定 SQL NULL。
         * @param Index 从一开始的参数位置。
         */
        auto Null(int Index)
            -> void;

        /**
         * @brief 推进语句一次。
         * @return 有结果行时返回 true，执行完成时返回 false；SQLite 失败时抛出 SqliteError。
         */
        [[nodiscard]] auto Step()
            -> bool;

        /** @brief 执行不应返回行的语句；出现结果行或 SQLite 失败时抛出 SqliteError。 */
        auto Run()
            -> void;

        /**
         * @brief 复制当前结果行的一列文本。
         * @param Index 从零开始的列位置。
         * @return 文本副本；SQLite 返回空指针时返回空字符串。
         */
        [[nodiscard]] auto String(int Index) const
            -> std::string;

        /**
         * @brief 读取当前结果行的有符号整数。
         * @param Index 从零开始的列位置。
         * @return SQLite 转换后的有符号整数。
         */
        [[nodiscard]] auto Signed(int Index) const
            -> std::int64_t;

        /**
         * @brief 将当前结果行的文本列解析为无符号整数。
         * @param Index 从零开始的列位置。
         * @return 解析结果；文本非法或越界时抛出 SqliteError。
         */
        [[nodiscard]] auto Uint(int Index) const
            -> std::uint64_t;

        /**
         * @brief 判断当前结果行的列是否为 SQL NULL。
         * @param Index 从零开始的列位置。
         * @return 列为 NULL 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsNull(int Index) const
            -> bool;

    private:
        /**
         * @brief 检查 SQLite 操作结果。
         * @param Code 原生结果码；非 SQLITE_OK 时抛出 SqliteError。
         */
        static auto Check(int Code)
            -> void;
        /** @brief 独占的预编译语句句柄；空指针表示未持有。 */
        sqlite3_stmt* Value_{nullptr};
    };

    /** @brief SQLite 连接只由存储域使用和关闭；析构不取消已提交事务。 */
    class Database final
    {
    public:
        /** @brief 创建尚未打开连接的数据库对象。 */
        Database() = default;

        /**
         * @brief 禁止复制数据库连接。
         * @param 1 被禁止复制的连接。
         */
        Database(const Database&) = delete;

        /**
         * @brief 禁止复制赋值数据库连接。
         * @param 1 被禁止复制的连接。
         * @return 此操作已禁用。
         */
        auto operator=(const Database&)
            -> Database& = delete;

        /** @brief 请求关闭连接。 */
        ~Database() noexcept;

        /**
         * @brief 打开或创建数据库并启用外键。
         * @param Path 数据库文件路径。
         */
        auto Open(const std::filesystem::path& Path)
            -> void;

        /** @brief 请求关闭当前连接并清空句柄；关闭前应结束使用中的语句。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 同步执行 SQL 文本。
         * @param Sql 调用期间借用并复制的 SQL 文本。
         */
        auto Execute(std::string_view Sql)
            -> void;

        /**
         * @brief 在当前连接上准备语句。
         * @param Sql 调用期间借用的 SQL 文本。
         * @return 拥有预编译语句的对象，使用期间须保持连接有效。
         */
        [[nodiscard]] auto Prepare(std::string_view Sql)
            -> Statement;

        /**
         * @brief 获取连接最近一次写操作的变更行数。
         * @return SQLite 返回的行数。
         */
        [[nodiscard]] auto Changes() const noexcept
            -> std::int64_t;

        /**
         * @brief 读取查询首行首列的有符号整数。
         * @param Sql 调用期间借用的查询文本。
         * @return 首列值；没有结果行或执行失败时抛出 SqliteError。
         */
        [[nodiscard]] auto Scalar(std::string_view Sql)
            -> std::int64_t;

    private:
        /** @brief 所持 SQLite 连接句柄；空指针表示未打开。 */
        sqlite3* Value_{nullptr};
    };

    /**
     * @brief 未成功提交时在析构中尝试回滚的事务。
     * @details Commit 成功后才可公开持久预约。
     */
    class Transaction final
    {
    public:
        /**
         * @brief 开始立即事务。
         * @param Value 借用的数据库连接，须保活至事务销毁。
         */
        explicit Transaction(Database& Value);

        /** @brief 未成功提交时尝试回滚；析构期间忽略回滚异常。 */
        ~Transaction() noexcept;

        /**
         * @brief 禁止复制事务。
         * @param 1 被禁止复制的事务。
         */
        Transaction(const Transaction&) = delete;

        /**
         * @brief 禁止复制赋值事务。
         * @param 1 被禁止复制的事务。
         * @return 此操作已禁用。
         */
        auto operator=(const Transaction&)
            -> Transaction& = delete;

        /** @brief 提交事务；成功后析构不会回滚，执行失败时抛出 SqliteError。 */
        auto Commit()
            -> void;

    private:
        /** @brief 事务期间借用的数据库连接。 */
        Database& Database_;
        /** @brief 是否已成功提交；未提交时析构尝试回滚。 */
        bool Committed_{false};
    };
}
