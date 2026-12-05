/**
 * @file Acceptors.hpp
 * @brief Application 把已编译的 typed protocol bindings 接入冷候选 registry。
 */
#pragma once

#include <Prism/Application/Protocol/Detail/Profile.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>
#include <Prism/Composition/Provider/TlsProvCat.hpp>
#include <Prism/Composition/Protocol/ProtoCat.hpp>
#include <Prism/Composition/Recognition/CandReg.hpp>

#include <optional>
#include <memory>
#include <string>
#include <string_view>
#include <stop_token>
#include <vector>

namespace Prism::Application::ProtocolProfile
{
    /**
     * @brief 将载体准备或绑定错误转换为启动错误。
     * @param Failure 载体错误及配置位置。
     * @return 按错误类别和载体路径构造的启动错误。
     */
    [[nodiscard]] inline auto MakeCarrierStartupError(const Prism::Contract::ProvFail& Failure)
        -> StartupError
    {
        auto Code = StartupErrorCode::InvalidConfiguration;
        if (Failure.Code == Prism::Contract::ProviderError::MissingTls ||
            Failure.Code == Prism::Contract::ProviderError::MissingResolver ||
            Failure.Code == Prism::Contract::ProviderError::MissingAuthentication)
        {
            Code = StartupErrorCode::UnsupportedService;
        }
        else if (Failure.Code == Prism::Contract::ProviderError::DuplicateInstance ||
                 Failure.Code == Prism::Contract::ProviderError::AlreadyBound)
        {
            Code = StartupErrorCode::Runtime;
        }
        return Startup::MakeStartupError(Code, "Carriers." + Failure.Instance + "." + Failure.Path,
                                         "typed TLS carrier preparation or binding failed");
    }

    /**
     * @brief 准备、冻结并绑定载体，再注册到候选表。
     * @param[in,out] Registry 接收载体候选的注册表。
     * @param Context 同步借用的配置、代次和服务上下文。
     * @return 全部步骤成功返回成功；准备、绑定、注册或接管失败返回启动错误。
     * @note 注册后接管失败时，Registry 可能已经改变。
     */
    [[nodiscard]] inline auto RegisterTlsCarriers(Recognition::CandReg& Registry,
                                                  const ProtocolFactoryContext& Context)
        -> std::expected<void, StartupError>
    {
        const auto ResolveSecret = [&Context](const std::string_view Reference) -> std::optional<std::string>
        {
            const auto Secret = Context.Generation.LookupSecret(Reference);
            if (Secret.empty())
            {
                return std::nullopt;
            }
            return std::string(reinterpret_cast<const char*>(Secret.data()), Secret.size());
        };
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        if (Context.ProviderBindings)
            UseState = Context.ProviderBindings->UseState();
        Prism::Composition::Provider::TlsCarrierPreparationServices Services{
            Context.NativeTls, Context.Dial, ResolveSecret, std::move(UseState)};
        auto Prepared = Prism::Composition::Provider::TlsProvCat::Prepare(
            Context.ConfigurationValue.Carriers, std::move(Services));
        if (!Prepared)
        {
            return std::unexpected(MakeCarrierStartupError(Prepared.error()));
        }
        auto Frozen = Prepared->Freeze();
        if (!Frozen)
        {
            return std::unexpected(MakeCarrierStartupError(Frozen.error()));
        }
        auto Bound = Frozen->Bind(std::stop_token{});
        if (!Bound)
        {
            return std::unexpected(MakeCarrierStartupError(Bound.error()));
        }
        auto Registered = (*Bound)->Register(Registry);
        if (!Registered)
        {
            return std::unexpected(MakeCarrierStartupError(Registered.error()));
        }
        if (Context.ProviderBindings)
        {
            auto Adopted = Context.ProviderBindings->AdoptCarrierOwner(
                "Tls", std::static_pointer_cast<Prism::Contract::CarrCatOwn>(*Bound));
            if (!Adopted)
            {
                return std::unexpected(MakeCarrierStartupError(Adopted.error()));
            }
        }
        return {};
    }

    /**
     * @brief 将已绑定的协议实例及其 mux 候选登记到识别表。
     * @param[in,out] Registry 接收候选的注册表。
     * @param Configured 需要登记的协议配置。
     * @param Context 同步借用的绑定和配置上下文。
     * @return 登记成功返回成功；缺少绑定或登记失败返回启动错误。
     */
    [[nodiscard]] inline auto
    RegisterProviderCandidate(Recognition::CandReg& Registry,
                              const Prism::Contract::ProtConfig& Configured,
                              const ProtocolFactoryContext& Context)
        -> std::expected<void, StartupError>
    {
        const Prism::Composition::Provider::BoundInstance* Entry = nullptr;
        if (Context.ProviderBindings)
        {
            Entry = Context.ProviderBindings->Find(Configured.Id);
        }
        if (!Entry)
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Bind,
                                                             "Protocols." + Configured.Id,
                                                             "prepared protocol instance is not bound"));
        const auto Muxes = Context.ProviderBindings->MuxesForProtocol(Configured.Id);
        const Recognition::ProviderCandidateInputs Inputs{*Entry, Muxes};
        if (!Registry.RegisterConfiguredProvider(Configured.Id, Inputs))
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::Runtime, "Protocols." + Configured.Id,
                                          "protocol instance candidate registration failed"));
        return {};
    }

    /**
     * @brief 验证 TCP 协议描述并登记其已绑定候选。
     * @param[in,out] Registry 接收候选的注册表。
     * @param Configured 需要登记的协议配置。
     * @param Context 同步借用的绑定和配置上下文。
     * @return 支持且登记成功时返回成功，否则返回启动错误。
     */
    [[nodiscard]] inline auto RegisterTcpCandidate(Recognition::CandReg& Registry,
                                                   const Prism::Contract::ProtConfig& Configured,
                                                   const ProtocolFactoryContext& Context)
        -> std::expected<void, StartupError>
    {
        const auto Descriptor = Prism::Composition::Protocol::ProtoCat::Find(Configured.Builtin);
        if (!Descriptor || Descriptor->Kind != Prism::Composition::Protocol::DescriptorKind::Protocol ||
            !Descriptor->SupportsTcp || !Provider::ProvCat::Handles(Configured.Builtin))
        {
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::UnsupportedService, "Protocols." + Configured.Id,
                                          "configured TCP protocol has no prepared provider binding"));
        }
        return RegisterProviderCandidate(Registry, Configured, Context);
    }

    /**
     * @brief 为配置的 TCP 协议和载体构建候选注册表。
     * @param Context 同步借用的协议构造上下文。
     * @return 成功返回注册表；描述缺失或载体、协议登记失败返回启动错误。
     * @note 支持 QUIC 的描述在此 TCP 候选循环中跳过。
     */
    [[nodiscard]] inline auto MakeTcpCandidateRegistry(const ProtocolFactoryContext& Context)
        -> std::expected<Recognition::CandReg, StartupError>
    {
        Recognition::CandReg Registry;
        const auto RegisteredCarriers = RegisterTlsCarriers(Registry, Context);
        if (!RegisteredCarriers)
            return std::unexpected(RegisteredCarriers.error());
        for (const auto& Configured : Context.ConfigurationValue.Protocols)
        {
            const auto Descriptor = Prism::Composition::Protocol::ProtoCat::Find(Configured.Builtin);
            if (!Descriptor)
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::UnsupportedService, "Protocols." + Configured.Id,
                    "configured protocol has no static descriptor"));
            if (Descriptor->SupportsQuic)
                continue;
            const auto Registered = RegisterTcpCandidate(Registry, Configured, Context);
            if (!Registered)
                return std::unexpected(Registered.error());
        }
        return Registry;
    }

    /**
     * @brief 将识别 profile 构建错误转换为启动错误。
     * @param Error 原始 profile 错误。
     * @param ListenerIndex 配置中 TCP 监听器的索引。
     * @return 包含监听器配置路径的启动错误。
     */
    [[nodiscard]] inline auto MakeProfileBuildError(const Core::ProfileError Error,
                                                    const std::size_t ListenerIndex)
        -> StartupError
    {
        auto Code = StartupErrorCode::Generation;
        if (Error == Core::ProfileError::QuicCandidateRequiresGateway)
            Code = StartupErrorCode::UnsupportedService;
        return Startup::MakeStartupError(
            Code, "Listeners.Tcp[" + std::to_string(ListenerIndex) + "].Recognition",
            "Prism TCP recognition profile build failed: " + std::string(Core::ToStringView(Error)));
    }

    /**
     * @brief 构建所有 TCP 监听器的识别 profile。
     * @param Context 同步借用的协议构造上下文。
     * @return 成功返回共享只读目录；候选、监听器选择或构建失败返回启动错误。
     */
    [[nodiscard]] inline auto MakeTcpProfiles(const ProtocolFactoryContext& Context)
        -> std::expected<std::shared_ptr<const Prism::Runtime::ListenerRecognitionCatalog>, StartupError>
    {
        auto Registry = MakeTcpCandidateRegistry(Context);
        if (!Registry)
            return std::unexpected(Registry.error());
        auto Factory = Registry->MakeFactory();
        auto Catalog = std::make_shared<Prism::Runtime::ListenerRecognitionCatalog>();
        const auto& Endpoints = Context.ConfigurationValue.Listeners.Tcp;
        for (std::size_t Index = 0; Index < Endpoints.size(); ++Index)
        {
            auto Definition = MakeTcpRecognitionConfig(Context.ConfigurationValue);
            const auto Selected = ApplyListenerRecognition(Definition, Endpoints[Index], Index);
            if (!Selected)
                return std::unexpected(Selected.error());
            auto Built = Recognition::ProfBuild::Build(std::move(Definition), Factory);
            if (!Built)
                return std::unexpected(MakeProfileBuildError(Built.error(), Index));
            Catalog->Entries.emplace(Endpoints[Index].Id,
                                     Prism::Runtime::ListenerRecognitionBinding{std::move(Built->Profile),
                                                                                std::move(Built->Resolver)});
        }
        return std::shared_ptr<const Prism::Runtime::ListenerRecognitionCatalog>{std::move(Catalog)};
    }
} // namespace Prism::Application::ProtocolProfile
