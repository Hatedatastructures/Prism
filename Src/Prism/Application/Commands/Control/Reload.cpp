/**
 * @file Reload.cpp
 * @brief Operations 配置 reload 持久化实现。
 */
#include <Prism/Application/Commands/Control/Reload.hpp>
#include <Prism/Application/Configuration/Check/Secrets.hpp>

#include <glaze/glaze.hpp>

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <system_error>

namespace Prism::Application::OperationsReload
{

    namespace
    {

        /** @brief 析构时覆写并清空借用的 JSON 字符串。 */
        class SensitiveJsonWiper final
        {
        public:
            /**
             * @brief 借用待清理的字符串。
             * @param Value 须保持有效至本对象销毁的字符串。
             */
            explicit SensitiveJsonWiper(std::string& Value) noexcept : Value_(&Value)
            {
            }

            ~SensitiveJsonWiper()
            {
                if (Value_)
                {
                    volatile char* Bytes = Value_->data();
                    for (std::size_t Index = 0; Index < Value_->size(); ++Index)
                    {
                        Bytes[Index] = '\0';
                    }
                    Value_->clear();
                }
            }

            SensitiveJsonWiper(const SensitiveJsonWiper&) = delete;

            auto operator=(const SensitiveJsonWiper&) -> SensitiveJsonWiper& = delete;

        private:
            std::string* Value_;
        };

        auto WipeGenericValue(glz::generic& Value) noexcept
            -> void
        {
            if (Value.is_string())
            {
                auto& Text = Value.get<std::string>();
                volatile char* Bytes = Text.data();
                for (std::size_t Index = 0; Index < Text.size(); ++Index)
                {
                    Bytes[Index] = '\0';
                }
                Text.clear();
                return;
            }
            if (Value.is_array())
            {
                for (auto& Item : Value.get_array())
                {
                    WipeGenericValue(Item);
                }
                return;
            }
            if (Value.is_object())
            {
                for (auto& [Key, Item] : Value.get_object())
                {
                    (void)Key;
                    WipeGenericValue(Item);
                }
            }
        }

        /** @brief 析构时擦除通用 JSON 文档中的全部字符串值。 */
        class GenericDocumentWiper final
        {
        public:
            explicit GenericDocumentWiper(glz::generic& Document) noexcept : Document_(&Document)
            {
            }

            ~GenericDocumentWiper()
            {
                if (Document_ != nullptr)
                {
                    WipeGenericValue(*Document_);
                }
            }

            GenericDocumentWiper(const GenericDocumentWiper&) = delete;

            auto operator=(const GenericDocumentWiper&) -> GenericDocumentWiper& = delete;

        private:
            glz::generic* Document_;
        };

        [[nodiscard]] auto LoadPreservedDiskSecrets(const std::filesystem::path& Path,
            std::map<std::string, std::string>& Out)
            -> std::expected<void, Failure>
        {
            std::error_code Error;
            if (!std::filesystem::exists(Path, Error))
            {
                if (Error)
                {
                    return std::unexpected(Failure{Prism::Fault::Code::IoError});
                }
                return {};
            }
            std::ifstream File(Path, std::ios::binary);
            if (!File)
            {
                return std::unexpected(Failure{Prism::Fault::Code::IoError});
            }
            std::string RawJson;
            SensitiveJsonWiper RawWiper(RawJson);
            RawJson.assign(std::istreambuf_iterator<char>(File), std::istreambuf_iterator<char>());
            if (File.bad())
            {
                return std::unexpected(Failure{Prism::Fault::Code::IoError});
            }
            glz::generic Document;
            GenericDocumentWiper DocWiper(Document);
            if (const auto ParseError = glz::read_json(Document, RawJson); ParseError)
            {
                return std::unexpected(Failure{Prism::Fault::Code::ConfigErr});
            }
            if (!Document.is_object())
            {
                return std::unexpected(Failure{Prism::Fault::Code::ConfigErr});
            }
            const auto& Root = Document.get_object();
            const auto Found = Root.find("Secrets");
            if (Found == Root.end() || Found->second.is_null())
            {
                return {};
            }
            if (!Found->second.is_object())
            {
                return std::unexpected(Failure{Prism::Fault::Code::ConfigErr});
            }
            for (const auto& [Key, Value] : Found->second.get_object())
            {
                if (!Value.is_string())
                {
                    return std::unexpected(Failure{Prism::Fault::Code::ConfigErr});
                }
                Out.emplace(Key, Value.get<std::string>());
            }
            return {};
        }

    } // namespace

    auto RunPersistedReload(PersistedReloadRequest Request)
        -> Net::awaitable<Outcome>
    {
        auto Prepared =
            co_await Prism::Application::Reload::PrepareGenerationReload(Request.State, Request.Work);
        if (!Prepared)
            co_return co_await Prism::Application::Reload::PublicationTransaction::Abort(Request.State,
                std::move(Request.Work.Candidate), Prepared.error());
        auto PersistConfig = Prepared->Candidate->Generation->Configuration();
        Configuration::Detail::SensitiveStringMapWiper SecretsWiper(PersistConfig.Secrets);
        if (const auto Preserved =
                LoadPreservedDiskSecrets(Request.State->ConfigurationPath, PersistConfig.Secrets);
            !Preserved)
        {
            co_return co_await Prism::Application::Reload::PublicationTransaction::Abort(Request.State,
                std::move(Prepared->Candidate), Preserved.error());
        }
        auto Json = Configuration::ConfigParser::SerializeJson(PersistConfig);
        if (!Json)
            co_return co_await Prism::Application::Reload::PublicationTransaction::Abort(Request.State,
                std::move(Prepared->Candidate), Failure{Prism::Fault::Code::InvalidArgument});
        SensitiveJsonWiper JsonWiper(*Json);
        auto File = Prism::Application::OperationsConfigurationPersistence::FileTxn::Replace(
            Request.State->ConfigurationPath, *Json, Request.Operation);
        if (!File)
            co_return co_await Prism::Application::Reload::PublicationTransaction::Abort(Request.State,
                std::move(Prepared->Candidate), File.error());
        const auto Report =
            co_await Prism::Application::Reload::PublicationTransaction::PublishPreparedReloadWithStage(
                Request.State, std::move(*Prepared));
        if (!Report.Result)
        {
            if (Report.Stage == Prism::Application::Reload::PublicationTransaction::PublishStage::Committed)
            {
                File->Commit();
                co_return Report.Result;
            }
            const auto Restored = File->Rollback();
            if (!Restored && Request.State)
            {
                Request.State->ObservationFailures.fetch_add(1U, std::memory_order_relaxed);
            }
            co_return Report.Result;
        }
        File->Commit();
        co_return Report.Result;
    }

} // namespace Prism::Application::OperationsReload
