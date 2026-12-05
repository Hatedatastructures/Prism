/** @file Secrets.hpp @brief 配置 secrets 解析事务与明文擦除器私有实现声明。 */
#pragma once

#include <Prism/Account/SecretBuf.hpp>
#include <Prism/Application/Configuration/SecretSet.hpp>
#include <Prism/Application/Configuration/SecretFind.hpp>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration::Detail
{

    /** @brief 作用域退出时擦除借用字符串中的内容。 */
    class SensitiveStringWiper final
    {
    public:
        /**
         * @brief 借用待擦除的字符串。
         * @param Value 须保持有效至本擦除器析构的字符串。
         */
        explicit SensitiveStringWiper(std::string& Value) noexcept;

        /** @brief 擦除字符串当前内容并清空字符串。 */
        ~SensitiveStringWiper();

        /**
         * @brief 禁止复制字符串擦除器。
         * @param 1 被禁止复制的擦除器。
         */
        SensitiveStringWiper(const SensitiveStringWiper&) = delete;

        /**
         * @brief 禁止复制赋值字符串擦除器。
         * @param 1 被禁止复制的擦除器。
         * @return 此操作已禁用。
         */
        auto operator=(const SensitiveStringWiper&)
            -> SensitiveStringWiper& = delete;

    private:
        /** @brief 借用的待擦除字符串。 */
        std::string* Value_;
    };

    /** @brief 作用域退出时擦除借用映射的值，释放责任后不再处理。 */
    class SensitiveStringMapWiper final
    {
    public:
        /**
         * @brief 借用待擦除值的映射。
         * @param Values 须保持有效至本擦除器析构或 Release 的映射。
         */
        explicit SensitiveStringMapWiper(std::map<std::string, std::string>& Values) noexcept;

        /** @brief 未释放责任时擦除各值并清空映射。 */
        ~SensitiveStringMapWiper();

        /**
         * @brief 禁止复制映射擦除器。
         * @param 1 被禁止复制的擦除器。
         */
        SensitiveStringMapWiper(const SensitiveStringMapWiper&) = delete;

        /**
         * @brief 禁止复制赋值映射擦除器。
         * @param 1 被禁止复制的擦除器。
         * @return 此操作已禁用。
         */
        auto operator=(const SensitiveStringMapWiper&)
            -> SensitiveStringMapWiper& = delete;

        /** @brief 放弃擦除映射的责任；不修改映射本身。 */
        auto Release() noexcept
            -> void;

    private:
        /** @brief 借用的映射；释放责任后为空。 */
        std::map<std::string, std::string>* Values_;
    };

    /** @brief 持有秘密引用解析状态并在封止后交付解析结果。 */
    class SecretResolutionTransaction final
    {
    public:
        /**
         * @brief 接收内联秘密并保存外部解析回调。
         * @param InlineValues 借用并转存非空值；构造期间擦除原值并清空映射。
         * @param ExternalResolver 按值接收的外部解析回调，可以为空。
         */
        SecretResolutionTransaction(std::map<std::string, std::string>&& InlineValues,
                                    SecretFind::Callback ExternalResolver);

        /**
         * @brief 复制内联秘密并保存外部解析回调。
         * @param InlineValues 调用期间借用的内联映射；原映射不被修改。
         * @param ExternalResolver 按值接收的外部解析回调，可以为空。
         */
        SecretResolutionTransaction(const std::map<std::string, std::string>& InlineValues,
                                    SecretFind::Callback ExternalResolver);

        /** @brief 封止事务并销毁剩余秘密状态。 */
        ~SecretResolutionTransaction();

        /**
         * @brief 禁止复制秘密解析事务。
         * @param 1 被禁止复制的事务。
         */
        SecretResolutionTransaction(const SecretResolutionTransaction&) = delete;

        /**
         * @brief 禁止复制赋值秘密解析事务。
         * @param 1 被禁止复制的事务。
         * @return 此操作已禁用。
         */
        auto operator=(const SecretResolutionTransaction&)
            -> SecretResolutionTransaction& = delete;

        /**
         * @brief 禁止移动秘密解析事务。
         * @param 1 被禁止移动的事务。
         */
        SecretResolutionTransaction(SecretResolutionTransaction&&) = delete;

        /**
         * @brief 禁止移动赋值秘密解析事务。
         * @param 1 被禁止移动的事务。
         * @return 此操作已禁用。
         */
        auto operator=(SecretResolutionTransaction&&)
            -> SecretResolutionTransaction& = delete;

        /**
         * @brief 解析引用并缓存首次结果；封止后仅查询已有结果。
         * @param Reference 调用期间借用的秘密引用名。
         * @return 成功时返回借用的秘密字节；未找到、空结果或回调异常时返回空视图。
         * @note 移出已解析秘密或事务销毁后不得使用视图；外部回调异常按未解析处理。
         */
        [[nodiscard]] auto Resolve(std::string_view Reference)
            -> SecretSet::View;

        /**
         * @brief 查询已缓存的解析结果，不调用外部解析器。
         * @param Reference 调用期间借用的秘密引用名。
         * @return 找到非空结果时返回借用字节，否则返回空视图；视图在结果移出或事务销毁时失效。
         */
        [[nodiscard]] auto Lookup(std::string_view Reference) const
            -> SecretSet::View;

        /** @brief 封止事务并清除未使用的内联秘密和外部回调；保留已解析结果。 */
        auto Seal() noexcept
            -> void;

        /**
         * @brief 封止事务并移出全部非空解析结果。
         * @return 拥有已解析秘密的新存储，原事务的结果缓存随后清空。
         * @note 此前借用的结果视图不再可用。
         */
        [[nodiscard]] auto TakeResolvedSecrets()
            -> std::unique_ptr<SecretSet>;

    private:
        /** @brief 尚未使用的内联秘密。 */
        std::map<std::string, Prism::Account::SecretBuf> InlineValues_;
        /** @brief 各引用的首次解析结果；空值记录未解析。 */
        std::map<std::string, std::optional<Prism::Account::SecretBuf>> Resolved_;
        /** @brief 尚未封止时使用的外部解析回调。 */
        SecretFind::Callback ExternalResolver_;
        /** @brief 是否已停止解析新引用。 */
        bool Sealed_{false};
    };

} // namespace Prism::Application::Configuration::Detail
