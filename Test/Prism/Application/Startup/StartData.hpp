/**
 * @file StartData.hpp
 * @brief 应用启动测试共用的结构化日志读取和协议数据辅助。
 */
#pragma once

#include <glaze/glaze.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace
{
    /**
     * @brief 查找结构化日志对象中的字段。
     * @param Document 借用的 JSON 值。
     * @param Key 要查找的字段名。
     * @return 找到时返回借用的成员指针；非对象或缺失时返回空指针。
     * @note 使用指针期间文档须保持有效且不发生使其失效的修改。
     */
    [[nodiscard]] auto FindStructuredValue(const glz::generic& Document, const std::string_view Key)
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
     * @brief 读取结构化日志中的字符串字段。
     * @param Document 借用的 JSON 文档。
     * @param Key 要查找的字段名。
     * @return 借用的字符串视图；缺失或类型不符时为空视图。
     * @note 使用视图期间文档须保持有效且不发生使其失效的修改。
     */
    [[nodiscard]] auto FindStructuredString(const glz::generic& Document, const std::string_view Key)
        -> std::string_view
    {
        const auto* Value = FindStructuredValue(Document, Key);
        if (Value == nullptr || !Value->is_string())
        {
            return {};
        }
        return Value->get<std::string>();
    }

    /**
     * @brief 读取结构化日志 Fields 对象中的字符串字段。
     * @param Document 借用的 JSON 文档。
     * @param Key 要查找的字段名。
     * @return 借用的字符串视图；字段缺失或类型不符时为空视图。
     * @note 使用视图期间文档须保持有效且不发生使其失效的修改。
     */
    [[nodiscard]] auto FindStructuredField(const glz::generic& Document, const std::string_view Key)
        -> std::string_view
    {
        const auto* Fields = FindStructuredValue(Document, "Fields");
        if (Fields == nullptr || !Fields->is_object())
        {
            return {};
        }
        const auto& Object = Fields->get_object();
        const auto Found = Object.find(Key);
        if (Found == Object.end() || !Found->second.is_string())
        {
            return {};
        }
        return Found->second.get<std::string>();
    }

    /**
     * @brief 从逐行 JSON 日志中查找匹配的 Warn 记录。
     * @param Contents 借用的日志文本。
     * @param MessagePrefix 消息字段须匹配的前缀。
     * @return 首条匹配记录的值；没有匹配时返回空值。
     * @note 无法解析的行会被跳过；缺失或非字符串的 Message 按空串处理。
     */
    [[nodiscard]] auto FindStructuredWarnRecord(const std::string_view Contents,
                                                const std::string_view MessagePrefix)
        -> std::optional<glz::generic>
    {
        std::size_t RecordStart = 0;
        while (RecordStart < Contents.size())
        {
            const auto RecordEnd = Contents.find('\n', RecordStart);
            std::size_t RecordBytes = 0U;
            if (RecordEnd == std::string_view::npos)
            {
                RecordBytes = Contents.size() - RecordStart;
            }
            else
            {
                RecordBytes = RecordEnd - RecordStart;
            }
            const auto Line = Contents.substr(RecordStart, RecordBytes);
            glz::generic Record;
            if (const auto Error = glz::read_json(Record, Line); !Error &&
                FindStructuredString(Record, "Level") == "Warn" &&
                FindStructuredString(Record, "Message").starts_with(MessagePrefix))
            {
                return Record;
            }
            if (RecordEnd == std::string_view::npos)
            {
                break;
            }
            RecordStart = RecordEnd + 1U;
        }
        return {};
    }

    /**
     * @brief 计算 SOCKS5 回复中固定地址的尾部字节数。
     * @param AddressType SOCKS5 地址类型字节。
     * @return IPv4 为 6，IPv6 为 18，其他类型为 0。
     */
    [[nodiscard]] auto SocksReplyTailBytes(const std::uint8_t AddressType)
        -> std::size_t
    {
        if (AddressType == 0x01)
        {
            return 6U;
        }
        if (AddressType == 0x04)
        {
            return 18U;
        }
        return 0U;
    }
} // namespace
