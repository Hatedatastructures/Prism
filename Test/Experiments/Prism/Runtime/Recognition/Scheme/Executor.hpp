/**
 * @file Executor.hpp
 * @brief 提供按方案名注册和执行传输包装的实验设施。
 */

#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>

#include <Prism/Network/Transport/IoTransport.hpp>

namespace Prism::Recognition::Experiment
{

    namespace Net = boost::asio;

    /**
     * @brief 注册并执行传输包装方案。
     * @details 注册不可与查询或执行并发。
     */
    class Executor
    {
    public:
        /** @brief 接收传输并异步返回包装结果的函数。 */
        using SchemeFn = std::function<Net::awaitable<SharedIoTransport>(SharedIoTransport)>;

        /**
         * @brief 注册方案包装函数。
         * @param Name 方案名，按 ASCII 小写形式查找。
         * @param Function 接收传输并返回包装结果的函数。
         * @return 注册成功返回 true；名称或函数为空、名称重复时返回 false。
         */
        auto RegisterScheme(std::string Name, SchemeFn Function)
            -> bool
        {
            Name = Normalize(Name);
            if (Name.empty() || !Function)
            {
                return false;
            }
            return Registry_.emplace(std::move(Name), std::move(Function)).second;
        }

        /**
         * @brief 执行方案包装。
         * @param Scheme 方案名，其字符须保持有效直至协程完成。
         * @param Inbound 待包装传输；空指针直接返回。
         * @return 等待包装完成后返回函数结果；方案名为空返回原传输，未注册返回空指针。
         * @details 执行期间须保持执行器有效。
         */
        [[nodiscard]] auto Execute(std::string_view Scheme, SharedIoTransport Inbound)
            -> Net::awaitable<SharedIoTransport>
        {
            if (Scheme.empty() || !Inbound)
            {
                co_return Inbound;
            }
            const auto It = Registry_.find(Normalize(Scheme));
            if (It == Registry_.end())
            {
                co_return SharedIoTransport{};
            }
            co_return co_await It->second(std::move(Inbound));
        }

        /**
         * @brief 查询方案是否已注册。
         * @param Scheme 待查询的方案名。
         * @return 名称对应已注册方案时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Has(std::string_view Scheme) const
            -> bool
        {
            return Registry_.find(Normalize(Scheme)) != Registry_.end();
        }

        /**
         * @brief 获取已注册的方案数。
         * @return 已注册方案的数量。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Registry_.size();
        }

    private:
        /**
         * @brief 将方案名中的 ASCII 大写字母转换为小写。
         * @param Value 待转换的方案名。
         * @return 转换后的名称，其余字符保持不变。
         */
        [[nodiscard]] static auto Normalize(std::string_view Value)
            -> std::string
        {
            std::string Result;
            Result.reserve(Value.size());
            for (const auto Character : Value)
            {
                const auto Byte = static_cast<unsigned char>(Character);
                auto NormalizedByte = Byte;
                if (Byte >= 'A' && Byte <= 'Z')
                {
                    NormalizedByte = static_cast<unsigned char>(Byte + ('a' - 'A'));
                }
                Result.push_back(static_cast<char>(NormalizedByte));
            }
            return Result;
        }

        /** @brief 按规范化方案名保存的包装函数。 */
        std::unordered_map<std::string, SchemeFn> Registry_;
    };

} // namespace Prism::Recognition::Experiment
