/**
 * @file RootsPrep.hpp
 * @brief 准备配置化 Mux 双根场景。
 */
#pragma once

#include "RootsTypes.hpp"
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Composition/Protocol/ProtoCat.hpp>

namespace
{
    /**
     * @brief 取出指定根的服务端载体和字节池作为接入输入。
     * @param State 场景状态，调用期间保持有效。
     * @param Index 根索引，须小于二。
     * @return 持有载体和字节池的接入输入。
     */
    [[nodiscard]] auto MakeMultiRootAcceptInput(
        const std::shared_ptr<MultiRootState> &State,
        const std::size_t Index)
        -> Prism::Contract::StreamAcceptInput
    {
        return {State->Server[Index], {}, State->Bytes[Index]};
    }

    /**
     * @brief 获取指定根的测试载荷。
     * @param Index 根索引，须小于二。
     * @return 指向静态测试载荷的视图。
     */
    auto MultiRootPayload(const std::size_t Index)
        -> std::string_view
    {
        return MultiRootPayloads[Index];
    }

    /**
     * @brief 构造发往对应上游的目标和载荷字节。
     * @param State 提供上游端口的场景状态。
     * @param Index 根索引，须小于二。
     * @return 包含目标地址与载荷的请求。
     */
    auto BuildMultiRootRequest(const std::shared_ptr<MultiRootState> &State, const std::size_t Index)
        -> std::vector<std::byte>
    {
        const auto Port = State->BackendPort[Index];
        std::vector<std::byte> Request{
            std::byte{0}, std::byte{0}, std::byte{1}, std::byte{127}, std::byte{0},
            std::byte{0}, std::byte{1}, std::byte{static_cast<std::uint8_t>(Port >> 8)},
            std::byte{static_cast<std::uint8_t>(Port)}};
        const auto Bytes = std::as_bytes(std::span(MultiRootPayload(Index)));
        Request.insert(Request.end(), Bytes.begin(), Bytes.end());
        return Request;
    }

    /**
     * @brief 编译配置并准备两个独立的 Mux 根绑定。
     * @param State 接收配置、账户和绑定的非空场景状态。
     * @return 两个工厂及其根绑定均独立时返回 true，准备失败时返回 false。
     */
    auto PrepareMultiRoot(const std::shared_ptr<MultiRootState> &State)
        -> bool
    {
        const auto RootPath = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        const auto Name = ProtocolName(State->Family);
        auto Phase = Application::Startup::GenerationPhase::Build({
            RootPath / "Test/TestSupport/Prism/ConfiguredMux" / (std::string(Name) + ".json"), {}});
        if (!Phase)
        {
            State->SetupError = Phase.error().Path + ": " + Phase.error().Message;
            return false;
        }
        State->Pin = Phase->Generation;
        State->WeakGeneration = State->Pin;
        State->UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Published = Prism::Testing::PublishConfiguredAccountCatalog(
            Phase->Accounts, Phase->Generation);
        if (!Published)
        {
            State->SetupError = "multi-root account authority publish failed: " +
                Prism::Fault::ToNative(Published.error()).message();
            return false;
        }
        State->AdmissionPublication = std::move(*Published);
        const auto Descriptor = Prism::Composition::Protocol::ProtoCat::Find(Name);
        if (!Descriptor || Descriptor->Kind != Prism::Composition::Protocol::DescriptorKind::Protocol)
        {
            State->SetupError = "configured protocol was not recognized";
            return false;
        }
        const auto *Authentication = Phase->Accounts.Find("mux-" + std::string(Name));
        if (!Authentication)
        {
            State->SetupError = "configured account services were not published";
            return false;
        }
        State->Directory = std::make_shared<Prism::Testing::ProvAcct>(
            Prism::Testing::ProvAcct{Phase->Accounts.Store, Authentication->Credentials,
                Authentication->Authenticator});
        State->Record = State->Directory->Store->FindById(Prism::AccountId{1});
        State->Egress = std::make_shared<MultiRootEgress>(State);
        Provider::ConfigurationInput Input{
            Phase->Generation, State->UseState, Phase->Generation->Configuration().Protocols,
            Phase->Generation->Configuration().ProtocolBindings, {}};
        Input.Authentication.emplace("mux-" + std::string(Name), *Authentication);
        Provider::BindingServices ProviderServices{State->Executor, {}, {}, {}};
        ProviderServices.Streams.Egress = State->Egress;
        ProviderServices.Streams.Bytes = State->Bytes[0];
        auto MissingUseStateInput = Input;
        MissingUseStateInput.UseState.reset();
        auto MissingUseState = Provider::Compile(std::move(MissingUseStateInput), ProviderServices);
        if (MissingUseState || MissingUseState.error().Code != Prism::Contract::ProviderError::GenerationMismatch)
        {
            State->SetupError = "mux provider accepted a missing generation use-state";
            return false;
        }
        auto Prepared = Provider::Compile(std::move(Input), std::move(ProviderServices));
        if (!Prepared)
        {
            State->SetupError = "provider compile failed";
            return false;
        }
        auto Frozen = Prepared->Freeze();
        if (!Frozen)
        {
            State->SetupError = "provider freeze failed";
            return false;
        }
        auto Bound = Frozen->Bind({});
        if (!Bound)
        {
            State->SetupError = "provider bind failed";
            return false;
        }
        State->Bound = std::make_shared<Provider::BoundCat>(std::move(*Bound));
        const auto *Entry = State->Bound->Find("mux-" + std::string(Name));
        if (!Entry || !State->Record)
        {
            State->SetupError = "bound instance or configured account was missing";
            return false;
        }
        State->NoColdAuthentication = State->Record->Runtime()->ActiveConnections() == 0U &&
            State->Record->Runtime()->ActiveStreams() == 0U;
        for (std::size_t RootIndex = 0; RootIndex < State->Factory.size(); ++RootIndex)
        {
            Prism::Contract::StreamServices Services;
            Services.Egress = State->Egress;
            Services.Bytes = State->Bytes[RootIndex];
            State->RootBinding[RootIndex] = std::make_shared<Prism::Mux::RootBind>(
                Prism::Mux::RootOpts{.Wire = Prism::Mux::Mode::Smux,
                    .Services = std::move(Services), .GenerationUseState = State->UseState});
            State->Factory[RootIndex] = Entry->MuxStream(State->RootBinding[RootIndex]);
            if (!State->Factory[RootIndex])
            {
                State->SetupError = "second cold mux factory was not published";
                return false;
            }
        }
        State->DistinctFactories = State->Factory[0] != State->Factory[1];
        State->DistinctRootBindings = State->RootBinding[0] != State->RootBinding[1];
        return State->DistinctFactories && State->DistinctRootBindings;
    }

} // namespace
