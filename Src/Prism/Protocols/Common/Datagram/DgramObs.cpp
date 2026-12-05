/** @file DgramObs.cpp @brief Common 数据报观察与结束摘要实现。 */

#include <Prism/Protocols/Common/Datagram/DgramObs.hpp>

#include <string>
#include <string_view>

namespace Prism::Protocols
{
    namespace
    {
        /**
         * @brief 选择用于诊断展示的身份文本。
         * @param Observation 数据报会话的观察快照。
         * @return 展示名称、账户编号文本或空字符串。
         */
        [[nodiscard]] auto DisplayUser(const DgramObs& Observation)
            -> std::string
        {
            if (!Observation.DisplayIdentity.empty())
            {
                return Observation.DisplayIdentity;
            }
            if (Observation.AccountId)
            {
                return std::to_string(Observation.AccountId.Value());
            }
            return {};
        }
    }

    auto DgramObs::FirstTarget(
        const Prism::Network::Target& Target) const noexcept
        -> void
    {
        if (Target.Host.Empty() || Target.Port == 0)
        {
            return;
        }
        try
        {
            const auto Text = Prism::Network::ToText(Target.Host);
            const auto User = DisplayUser(*this);
            const auto Source = [this]() -> std::string_view
            {
                if (Request.SourceIp.empty())
                {
                    return "Unknown";
                }
                return Request.SourceIp;
            }();
            if (User.empty())
            {
                (void)Prism::Diagnose::Info(Request.Trace, "Request SourceIp={} Target={}:{}",
                    Source, Text.View(), Target.Port);
            }
            else
            {
                (void)Prism::Diagnose::Info(Request.Trace, "Request SourceIp={} Target={}:{} User={}",
                    Source, Text.View(), Target.Port, User);
            }
        }
        catch (...)
        {
        }
    }

    auto DgramObs::Finish(DatagramSummary Summary) const noexcept
        -> void
    {
        try
        {
            (void)Prism::Diagnose::Trace(Request.Trace,
                "UdpSessionSummary Protocol={} SourceIp={} Datagrams={} UpBytes={} DownBytes={}",
                Prism::Contract::ToStringView(Protocol), Request.SourceIp,
                Summary.Datagrams, Summary.UpBytes, Summary.DownBytes);
        }
        catch (...)
        {
        }
    }
} // namespace Prism::Protocols
