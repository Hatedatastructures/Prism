/**
 * @file Observer.cpp
 * @brief Common 包观察与结束摘要实现。
 */

#include <Prism/Infra/Text/FixedText.hpp>
#include <Prism/Protocols/Common/Packet/Observer.hpp>

#include <string>
#include <string_view>

namespace Prism::Protocols
{
    namespace
    {
        /**
         * @brief 选择用于诊断展示的身份文本。
         * @param Observation 包会话的观察快照。
         * @return 展示名称、账户编号文本或占位符。
         */
        [[nodiscard]] auto DisplayUser(const DatagramObserver& Observation)
            -> std::string
        {
            if (!Observation.DisplayIdentity.empty())
            {
                return Observation.DisplayIdentity;
            }
            if (!Observation.Identity.empty())
            {
                return Observation.Identity;
            }
            if (Observation.AccountId)
            {
                return std::to_string(Observation.AccountId.Value());
            }
            return "-";
        }

        /**
         * @brief 将包会话协议格式化为简洁展示标签。
         * @param Protocol 已识别的协议类型。
         * @return 类似 "Socks5+Udp" 或 "SS2022+Udp" 的有界标签。
         */
        [[nodiscard]] auto FormatDatagramProtocol(const Prism::Contract::ProtocolType Protocol) noexcept
            -> Prism::Text::FixedText<32U>
        {
            using Prism::Contract::ProtocolType;
            Prism::Text::FixedText<32U> Label;
            if (Protocol == ProtocolType::Shadowsocks)
            {
                Label.Append("SS2022");
            }
            else if (Protocol != ProtocolType::Unknown)
            {
                const auto Name = Prism::Text::PascalCaseValue(Prism::Contract::ToStringView(Protocol));
                Label.Append(Name.View());
            }
            if (!Label.Empty())
            {
                Label.Append("+Udp");
            }
            else
            {
                Label.Append("Udp");
            }
            return Label;
        }
    } // namespace

    auto DatagramObserver::FirstTarget(const Prism::Network::Target& Target) const noexcept
        -> void
    {
        if (Target.Host.Empty() || Target.Port == 0)
        {
            return;
        }
        try
        {
            const auto Text = Prism::Network::ToText(Target.Host);
            const auto HostView = Text.View();
            Prism::Text::FixedText<280U> TargetText;
            if (HostView.find(':') != std::string_view::npos)
            {
                TargetText.PushBack('[');
                TargetText.Append(HostView);
                TargetText.PushBack(']');
            }
            else
            {
                TargetText.Append(HostView);
            }
            TargetText.PushBack(':');
            TargetText.AppendNumber(Target.Port);
            const auto User = DisplayUser(*this);
            const auto ProtocolLabel = FormatDatagramProtocol(Protocol);
            std::string_view Source{"-"};
            if (!Request.SourceIp.empty())
            {
                Source = Request.SourceIp;
            }
            (void)Prism::Diagnose::Info(Request.Trace, "{{{}}} [{}] ({{{}}} -> {{{}}})", User,
                ProtocolLabel, Source, TargetText);
        }
        catch (...)
        {
        }
    }

    auto DatagramObserver::Finish(DatagramSummary Summary) const noexcept
        -> void
    {
        try
        {
            (void)Prism::Diagnose::Trace(Request.Trace,
                "UdpSessionSummary Protocol={} SourceIp={} Datagrams={} UpBytes={} DownBytes={}",
                Prism::Contract::ToStringView(Protocol), Request.SourceIp, Summary.Datagrams, Summary.UpBytes,
                Summary.DownBytes);
        }
        catch (...)
        {
        }
    }
} // namespace Prism::Protocols
