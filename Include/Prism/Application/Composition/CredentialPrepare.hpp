/**
 * @file CredentialPrepare.hpp
 * @brief 协议凭据材料的唯一冷分派入口。
 */
#pragma once

#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>

#include <expected>
#include <string_view>

namespace Prism::Composition::Provider::ProtocolCredentialPreparation
{

    /**
     * @brief 将凭据文本交给对应协议解析。
     * @param Protocol 凭据所属的协议类型。
     * @param Credential 同步借用的凭据文本，调用期间保持有效。
     * @return 成功返回拥有材料的凭据；协议不支持或解析失败时返回错误。
     */
    [[nodiscard]] auto Prepare(Prism::Contract::ProtocolType Protocol, std::string_view Credential)
        -> std::expected<Prism::Account::Credential, Prism::Contract::ProviderFailure>;

} // namespace Prism::Composition::Provider::ProtocolCredentialPreparation
