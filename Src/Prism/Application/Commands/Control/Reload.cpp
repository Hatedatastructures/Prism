/** @file Reload.cpp @brief Operations 配置 reload 持久化实现。 */
#include <Prism/Application/Commands/Control/Reload.hpp>

#include <cstddef>
#include <string>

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

    } // namespace

    auto RunPersistedReload(PersistedReloadRequest Request)
        -> Net::awaitable<Outcome>
    {
        auto Prepared =
            co_await Prism::Application::Reload::PrepareGenerationReload(Request.State, Request.Work);
        if (!Prepared)
            co_return co_await Prism::Application::Reload::PublicationTransaction::Abort(Request.State,
                std::move(Request.Work.Candidate), Prepared.error());
        auto Json =
            Configuration::ConfigParser::SerializeJson(Prepared->Candidate->Generation->Configuration());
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
