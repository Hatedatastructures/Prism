/**
 * @file Category.cpp
 * @brief Fault 分类错误消息缓存实现。
 */
#include <Prism/Foundation/Fault/Category.hpp>

#include <array>

namespace Prism::Fault
{
    auto CachedMessage(const Code ErrorValue) noexcept
        -> const std::string&
    {
        constexpr auto CodeCount = static_cast<std::size_t>(Code::Count);
        static const auto Messages = []()
        {
            std::array<std::string, CodeCount + 1> MessageEntries{};
            for (std::size_t Index = 0; Index < CodeCount; ++Index)
            {
                MessageEntries[Index] = std::string(Describe(static_cast<Code>(Index)));
            }
            MessageEntries[CodeCount] = "unknown";
            return MessageEntries;
        }();

        if (const auto Index = static_cast<std::size_t>(ErrorValue); Index < CodeCount)
        {
            return Messages[Index];
        }
        return Messages[CodeCount];
    }

    auto FaultCategory::message(const int ErrorValue) const
        -> std::string
    {
        return CachedMessage(static_cast<Code>(ErrorValue));
    }

    auto BoostFaultCategory::message(const int ErrorValue) const
        -> std::string
    {
        return CachedMessage(static_cast<Code>(ErrorValue));
    }
} // namespace Prism::Fault
