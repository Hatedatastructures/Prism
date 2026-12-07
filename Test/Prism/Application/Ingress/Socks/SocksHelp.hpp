/**
 * @file SocksHelp.hpp
 * @brief SOCKS5 入口测试的 JSON 与诊断辅助。
 */
#pragma once
#include <glaze/glaze.hpp>
#include <gtest/gtest.h>

#include <charconv>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

#include "../Tunnels/SocksOps.hpp"
#include "SocksCli.hpp"
#include "SocksCore.hpp"

namespace
{

    namespace Testing = Prism::Testing::Socks5AccountIngress;

    /**
     * @brief 汇总最后一次账户与会话查询响应，用于测试失败诊断。
     * @param Result 已保存查询响应的观察结果。
     * @return 包含两项响应的诊断字符串。
     */
    auto OperationsFailure(const Testing::OperationsWaitResult& Result)
        -> std::string
    {
        return "Accounts response:\n" + Result.Last.Accounts + "\nSessions response:\n" +
            Result.Last.Sessions;
    }

    /**
     * @brief 查找 JSON 对象中的指定成员。
     * @param Document 借用的 JSON 文档或节点。
     * @param Key 要查找的成员名。
     * @return 成员存在时返回借用指针；节点不是对象或成员不存在时返回空指针。
     * @note 使用返回指针时，文档及对应成员须保持有效。
     */
    [[nodiscard]] auto FindJsonValue(const glz::generic& Document, const std::string_view Key)
        -> const glz::generic*
    {
        if (!Document.is_object())
        {
            return nullptr;
        }
        const auto& Object = Document.get_object();
        const auto Found = Object.find(Key);
        if (Found == Object.end())
        {
            return nullptr;
        }
        return &Found->second;
    }

    /**
     * @brief 从 HTTP 响应分隔符后解析 JSON 正文。
     * @param Response 待解析的完整响应文本。
     * @return 解析成功时返回 JSON 值；缺少分隔符或解析失败时返回空值。
     */
    [[nodiscard]] auto ParseJsonBody(const std::string_view Response)
        -> std::optional<glz::generic>
    {
        const auto HeaderEnd = Response.find("\r\n\r\n");
        if (HeaderEnd == std::string_view::npos)
        {
            return std::nullopt;
        }
        glz::generic Document;
        if (glz::read_json(Document, Response.substr(HeaderEnd + 4U)))
        {
            return std::nullopt;
        }
        return Document;
    }

    /**
     * @brief 从 Operations 响应的唯一会话条目中读取会话标识。
     * @param Response 待解析的 HTTP 响应。
     * @return 响应状态、条目和数字标识有效时返回标识，否则返回空值。
     */
    [[nodiscard]] auto SessionIdFromOperations(const std::string_view Response)
        -> std::optional<Prism::SessionId>
    {
        const auto Document = ParseJsonBody(Response);
        if (!Document)
        {
            return std::nullopt;
        }
        const auto* Status = FindJsonValue(*Document, "status");
        const auto* Value = FindJsonValue(*Document, "value");
        if (Status == nullptr || !Status->is_string() || Status->get<std::string>() != "ok" ||
            Value == nullptr || !Value->is_object())
        {
            return std::nullopt;
        }
        const auto* Items = FindJsonValue(*Value, "items");
        if (Items == nullptr || !Items->is_array() || Items->get_array().size() != 1U)
        {
            return std::nullopt;
        }
        const auto* Id = FindJsonValue(Items->get_array().front(), "id");
        if (Id == nullptr || !Id->is_string())
        {
            return std::nullopt;
        }
        const auto& Text = Id->get_string();
        std::uint64_t SessionValue{};
        const auto [End, Error] = std::from_chars(Text.data(), Text.data() + Text.size(), SessionValue);
        if (Error != std::errc{} || End != Text.data() + Text.size())
        {
            return std::nullopt;
        }
        return Prism::SessionId{SessionValue};
    }

    /** @brief Operations 命令响应中的状态、消息和可选操作标识。 */
    struct CommandObservation final
    {
        /** @brief 命令响应中的状态文本。 */
        std::string Status;
        /** @brief 命令响应中的消息文本。 */
        std::string Message;
        /** @brief 非零时解析得到的操作标识。 */
        std::optional<std::uint64_t> Operation;
    };

    /**
     * @brief 解析 Operations 命令响应。
     * @param Response 待解析的 HTTP 响应。
     * @return 字段及数字操作标识有效时返回观察结果，否则返回空值；标识为零时不填 Operation。
     */
    [[nodiscard]] auto ParseCommandObservation(const std::string_view Response)
        -> std::optional<CommandObservation>
    {
        const auto Document = ParseJsonBody(Response);
        if (!Document)
        {
            return std::nullopt;
        }
        const auto* Status = FindJsonValue(*Document, "status");
        const auto* Message = FindJsonValue(*Document, "message");
        const auto* Operation = FindJsonValue(*Document, "operation");
        if (Status == nullptr || Message == nullptr || Operation == nullptr || !Status->is_string() ||
            !Message->is_string() || !Operation->is_string())
        {
            return std::nullopt;
        }

        std::uint64_t OperationValue{};
        const auto& OperationText = Operation->get<std::string>();
        const auto [End, Error] = std::from_chars(OperationText.data(),
            OperationText.data() + OperationText.size(), OperationValue);
        if (Error != std::errc{} || End != OperationText.data() + OperationText.size())
        {
            return std::nullopt;
        }
        std::optional<std::uint64_t> OperationId;
        if (OperationValue != 0U)
        {
            OperationId = OperationValue;
        }
        return CommandObservation{Status->get<std::string>(), Message->get<std::string>(), OperationId};
    }

} // namespace
