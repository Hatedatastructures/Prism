/**
 * @file Prepare.cpp
 * @brief 配置 secret 解析、清理和结果移交实现。
 */
#include <Prism/Application/Configuration/Check/Secrets.hpp>
#include <Prism/Application/Configuration/Prepare.hpp>

#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <utility>

namespace Prism::Application::Configuration
{

    namespace
    {

        /**
         * @brief 覆写字符串当前内容并将其清空。
         * @param Value 调用期间借用并擦除的字符串。
         * @note 只覆写当前长度内的字节，不声明擦除未使用的容量。
         */
        auto WipeString(std::string& Value) noexcept
            -> void
        {
            volatile char* Bytes = Value.data();
            for (std::size_t Index = 0; Index < Value.size(); ++Index)
            {
                Bytes[Index] = '\0';
            }
            Value.clear();
        }

    } // namespace

    auto SecretSet::Lookup(const std::string_view Reference) const
        -> View
    {
        const auto It = Values_.find(std::string(Reference));
        if (It == Values_.end())
        {
            return {};
        }
        return It->second.View();
    }

    auto SecretSet::Add(std::string Reference, Prism::Account::SecretBuffer Value)
        -> void
    {
        Values_.try_emplace(std::move(Reference), std::move(Value));
    }

    Detail::SensitiveStringWiper::SensitiveStringWiper(std::string& Value) noexcept : Value_(&Value)
    {
    }

    Detail::SensitiveStringWiper::~SensitiveStringWiper()
    {
        if (Value_)
        {
            WipeString(*Value_);
        }
    }

    Detail::SensitiveStringMapWiper::SensitiveStringMapWiper(
        std::map<std::string, std::string>& Values) noexcept
        : Values_(&Values)
    {
    }

    Detail::SensitiveStringMapWiper::~SensitiveStringMapWiper()
    {
        if (Values_)
        {
            for (auto& [Key, Value] : *Values_)
            {
                (void)Key;
                WipeString(Value);
            }
            Values_->clear();
        }
    }

    auto Detail::SensitiveStringMapWiper::Release() noexcept
        -> void
    {
        Values_ = nullptr;
    }

    Detail::SecretResolutionTransaction::SecretResolutionTransaction(
        std::map<std::string, std::string>&& InlineValues, SecretFind::Callback ExternalResolver)
        : ExternalResolver_(std::move(ExternalResolver))
    {
        Detail::SensitiveStringMapWiper Wiper(InlineValues);
        for (auto& [Reference, Value] : InlineValues)
        {
            Detail::SensitiveStringWiper ValueWiper(Value);
            if (!Value.empty())
            {
                InlineValues_.try_emplace(Reference, Prism::Account::SecretBuffer(std::string_view(Value)));
            }
        }
    }

    Detail::SecretResolutionTransaction::SecretResolutionTransaction(
        const std::map<std::string, std::string>& InlineValues, SecretFind::Callback ExternalResolver)
        : ExternalResolver_(std::move(ExternalResolver))
    {
        for (const auto& [Reference, Value] : InlineValues)
        {
            if (!Value.empty())
            {
                InlineValues_.try_emplace(Reference, Prism::Account::SecretBuffer(std::string_view(Value)));
            }
        }
    }

    Detail::SecretResolutionTransaction::~SecretResolutionTransaction()
    {
        Seal();
    }

    auto Detail::SecretResolutionTransaction::Resolve(const std::string_view Reference)
        -> SecretSet::View
    {
        if (Sealed_)
        {
            return Lookup(Reference);
        }

        auto [It, Inserted] = Resolved_.try_emplace(std::string(Reference));
        if (!Inserted)
        {
            if (It->second)
            {
                return It->second->View();
            }
            return {};
        }

        if (const auto Inline = InlineValues_.find(It->first); Inline != InlineValues_.end())
        {
            if (Inline->second.Size() != 0U)
            {
                It->second.emplace(std::move(Inline->second));
                InlineValues_.erase(Inline);
                return It->second->View();
            }
            InlineValues_.erase(Inline);
        }

        if (!ExternalResolver_)
        {
            return {};
        }

        std::optional<std::string> Value;
        try
        {
            Value = ExternalResolver_(Reference);
        }
        catch (...)
        {
            return {};
        }
        if (!Value)
        {
            return {};
        }

        Detail::SensitiveStringWiper Wiper(*Value);
        if (Value->empty())
        {
            return {};
        }
        It->second.emplace(std::string_view(*Value));
        return It->second->View();
    }

    auto Detail::SecretResolutionTransaction::Lookup(const std::string_view Reference) const
        -> SecretSet::View
    {
        const auto It = Resolved_.find(std::string(Reference));
        if (It != Resolved_.end())
        {
            if (It->second)
            {
                return It->second->View();
            }
        }
        return {};
    }

    auto Detail::SecretResolutionTransaction::Seal() noexcept
        -> void
    {
        if (Sealed_)
        {
            return;
        }
        InlineValues_.clear();
        ExternalResolver_ = {};
        Sealed_ = true;
    }

    auto Detail::SecretResolutionTransaction::TakeResolvedSecrets()
        -> std::unique_ptr<SecretSet>
    {
        Seal();
        auto Result = std::make_unique<SecretSet>();
        for (auto& [Reference, Value] : Resolved_)
        {
            if (Value && Value->Size() != 0U)
            {
                Result->Add(Reference, std::move(*Value));
            }
        }
        Resolved_.clear();
        return Result;
    }

    PrepConfig::PrepConfig(PrismConfig Configuration,
        std::unique_ptr<Detail::SecretResolutionTransaction> Resolution)
        : Configuration_(std::move(Configuration)), Resolution_(std::move(Resolution))
    {
        Detail::SensitiveStringMapWiper Wiper(Configuration_.Secrets);
    }

    PrepConfig::PrepConfig(PrepConfig&&) noexcept = default;

    auto PrepConfig::operator=(PrepConfig&&) noexcept -> PrepConfig& = default;

    PrepConfig::~PrepConfig() = default;

    auto PrepConfig::Resolution() noexcept
        -> Detail::SecretResolutionTransaction&
    {
        return *Resolution_;
    }

    auto PrepConfig::TakeResolvedSecrets() &&
        -> std::unique_ptr<SecretSet>
    {
        auto Result = Resolution_->TakeResolvedSecrets();
        Resolution_.reset();
        return Result;
    }

} // namespace Prism::Application::Configuration
