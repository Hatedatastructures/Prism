/**
 * @file ReqCodec.hpp
 * @brief Trojan 握手 request wire 编解码
 * @details 无状态转换凭据、命令及地址。
 * @note 请求尾部使用 CRLF。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Trojan/AddrCodec.hpp>
#include <Prism/Protocols/Trojan/Types.hpp>

namespace Prism::Trojan
{

    /**
     * @brief Trojan 请求编码参数。
     * @details 凭据和地址在编码期间须有效。
     */
    struct RequestParameters
    {
        /** @brief 借用的凭据文本。 */
        std::string_view Credential;
        /** @brief 请求命令。 */
        Command Cmd;
        /** @brief 借用的目标地址。 */
        const Address& Target;
    };

    /**
     * @brief 构造完整请求头并写入复用缓冲。
     * @tparam Alloc 输出向量的分配器类型。
     * @param Params 借用的请求装配参数。
     * @param[out] Output 输出缓冲；凭据、命令或地址无效时清空。
     */
    template <typename Alloc>
    inline auto BuildRequest(const RequestParameters& Params, std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        if (Params.Credential.size() != CredentialLen ||
            (Params.Cmd != Command::Connect && Params.Cmd != Command::UdpAssociate &&
             Params.Cmd != Command::Mux))
        {
            return;
        }
        Output.reserve(CredentialLen + 2 + 1 + Params.Target.Host.size() + 2 + 2);
        Output.insert(Output.end(), Params.Credential.begin(), Params.Credential.end());
        Output.push_back('\r');
        Output.push_back('\n');
        Output.push_back(static_cast<std::uint8_t>(Params.Cmd));
        if (!EncodeAddress(Params.Target, Output))
        {
            Output.clear();
            return;
        }
        Output.push_back('\r');
        Output.push_back('\n');
    }

    /**
     * @brief 构造完整请求头
     * @param CredentialValue 56 字符凭据
     * @param Cmd 命令
     * @param Target 目标地址
     * @return 请求头字节；凭据、命令或地址无效时返回空向量。
     */
    [[nodiscard]] auto BuildRequest(std::string_view CredentialValue, Command Cmd, const Address& Target)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析 Trojan 请求头。
     * @param Data 输入数据。
     * @param[out] Output 输出请求头；失败时可能已部分修改。
     * @param[out] Consumed 成功时接收消耗字节数；失败时不修改。
     * @return 成功返回 None，数据不足或格式无效时返回对应错误。
     */
    [[nodiscard]] auto ParseRequest(std::span<const std::uint8_t> Data, RequestHeader& Output,
                                    std::size_t& Consumed)
        -> Error;

} // namespace Prism::Trojan
