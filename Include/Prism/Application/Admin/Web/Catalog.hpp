/** @file Catalog.hpp @brief 后台资源固定清单及精确同源页面查询。 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Operations::Web
{
    /** @brief 清单允许加载的最大资源项数。 */
    inline constexpr std::size_t MaxResources = 512;
    /** @brief 单个资源正文允许的最大字节数。 */
    inline constexpr std::size_t MaxResourceBytes = 4 * 1024 * 1024;
    /** @brief 清单文件允许的最大字节数。 */
    inline constexpr std::size_t MaxCatalogBytes = 1024 * 1024;
    /** @brief 所有资源正文允许的最大总字节数。 */
    inline constexpr std::size_t MaxTotalBytes = 64 * 1024 * 1024;

    /** @brief 构建生成的清单项；启动时核对路径、类型、大小与内容哈希。 */
    struct ResourceDescriptor final
    {
        /** @brief 清单中的资源相对路径。 */
        std::string Path;
        /** @brief 由资源后缀确定的响应媒体类型。 */
        std::string ContentType;
        /** @brief 资源正文的 SHA-256 十六进制摘要。 */
        std::string Sha256;
        /** @brief 清单记录的正文大小，单位为字节。 */
        std::uint64_t Size{0};
        /** @brief 是否允许响应使用长期不可变缓存。 */
        bool Immutable{false};
    };

    /** @brief 待加载的资源清单。 */
    struct ResourceManifest final
    {
        /** @brief 清单版本；加载器当前接受版本 1。 */
        std::uint32_t Version{0};
        /** @brief 待加载资源的描述项。 */
        std::vector<ResourceDescriptor> Assets;
    };

    /** @brief 拥有完整正文；发布后只读，热路径不访问文件系统。 */
    struct Resource final
    {
        /** @brief 匹配请求目标的资源相对路径。 */
        std::string Path;
        /** @brief 写入响应的媒体类型。 */
        std::string ContentType;
        /** @brief 资源正文的 SHA-256 十六进制摘要。 */
        std::string Sha256;
        /** @brief 资源正文的自有字节。 */
        std::string Body;
        /** @brief 是否使用长期不可变缓存响应。 */
        bool Immutable{false};
    };

    /**
     * @brief 检查资源相对路径的长度和可用字符。
     * @param Value 仅在同步调用期间借用的路径，不含开头的斜杠。
     * @return 长度为 1 至 256 字节、只含 ASCII 字母、数字、.、-、_ 与 /，
     *         且没有空段、. 段或 .. 段时为 true；否则为 false。
     */
    [[nodiscard]] auto IsResourcePath(std::string_view Value) noexcept
        -> bool;

    /**
     * @brief 按区分大小写的文件后缀选择响应媒体类型。
     * @param Value 仅在同步调用期间借用的资源路径。
     * @return 支持的后缀返回静态字符串视图，未知后缀返回空视图。
     */
    [[nodiscard]] auto ContentTypeFor(std::string_view Value) noexcept
        -> std::string_view;

    /**
     * @brief 检查目标是否为固定的页面路径。
     * @param Value 仅在同步调用期间借用的完整路径；本函数不剥离查询串。
     * @return 精确匹配页面路径时为 true，否则为 false。
     */
    [[nodiscard]] auto IsPage(std::string_view Value) noexcept
        -> bool;

    /**
     * @brief 拥有不可变资源清单和正文。
     */
    class Catalog final
    {
    public:
        /**
         * @brief 按值接收已准备的资源集合；本构造函数不执行清单校验。
         * @param Assets 要交给目录持有的资源集合。
         */
        explicit Catalog(std::vector<Resource> Assets);

        /**
         * @brief 按请求目标查找已加载的资源。
         * @param Target 同步借用的请求目标；剥离查询串后，固定页面路径映射至 index.html。
         * @return 命中时返回借用指针；/Operations 前缀、非法路径或未命中时返回空指针。
         * @note 目录被赋值、移动或销毁后，不得继续使用此前返回的指针。
         */
        [[nodiscard]] auto Lookup(std::string_view Target) const noexcept
            -> const Resource*;

        /**
         * @brief 查询目录中的资源项数。
         * @return 当前资源集合的项数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

    private:
        /** @brief 由目录拥有的资源集合。 */
        std::vector<Resource> Assets_;
    };
} // namespace Prism::Operations::Web
