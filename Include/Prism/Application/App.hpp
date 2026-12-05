/**
 * @file App.hpp
 * @brief 应用进程控制接口及启动 DTO。
 */

#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>

#include <boost/asio/io_context.hpp>

#include <cstdint>
#include <filesystem>
#include <expected>
#include <functional>
#include <iostream>
#include <iosfwd>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Application
{

    /** @brief 应用启动阶段的错误分类。 */
    enum class StartupErrorCode : std::uint8_t
    {
        /** @brief 配置文件无法打开。 */
        MissingConfiguration,
        /** @brief 配置内容无效。 */
        InvalidConfiguration,
        /** @brief 配置请求了不支持的服务。 */
        UnsupportedService,
        /** @brief 内建能力注册或冻结失败。 */
        Builtin,
        /** @brief 配置代次构造或绑定失败。 */
        Generation,
        /** @brief 监听地址绑定失败。 */
        Bind,
        /** @brief 进程信号设置失败。 */
        Signal,
        /** @brief 其他运行时构造或启动错误。 */
        Runtime,
    };

    /** @brief 应用启动错误，不携带生产配置或运行时对象。 */
    struct StartupError final
    {
        /** @brief 启动错误的分类。 */
        StartupErrorCode Code{StartupErrorCode::Runtime};
        /** @brief 与错误关联的配置路径或字段路径。 */
        std::string Path;
        /** @brief 错误说明。 */
        std::string Message;
        /** @brief 底层装配提供的原始错误。 */
        Prism::Fault::Failure Cause{};
    };

    /** @brief 成功绑定后的只读就绪状态。 */
    struct Readiness final
    {
        /** @brief 已绑定的 TCP 监听端口。 */
        std::vector<std::uint16_t> TcpPorts;
        /** @brief 管理服务端口；未绑定时为零。 */
        std::uint16_t OperationsPort{0};
        /** @brief 已发布的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 已绑定的 UDP 端口；未绑定时为零。 */
        std::uint16_t UdpPort{0};
        /** @brief UDP 入口是否健康。 */
        bool UdpReady{false};
        /** @brief QUIC 是否已配置且入口健康。 */
        bool QuicReady{false};
        /** @brief UDP 套接字是否已绑定。 */
        bool UdpSocketReady{false};
        /** @brief QUIC 套接字是否就绪。 */
        bool QuicSocketReady{false};
        /** @brief QUIC 握手能力是否就绪。 */
        bool QuicHandshakeReady{false};
        /** @brief QUIC 协议处理是否就绪。 */
        bool QuicProtocolReady{false};
    };

    /** @brief 应用启动选项。 */
    struct Options final
    {
        /** @brief 启动时读取的配置文件路径。 */
        std::filesystem::path ConfigurationPath;
        /** @brief 调用方持有并在使用期间保活的输出流；为空时使用标准输出。 */
        std::ostream* Output{nullptr};
        /**
         * @brief 解析配置中秘密引用的回调。
         * @note 引用文本仅在回调期间借用；空结果、空字符串或异常视为未解析。
         */
        std::function<std::optional<std::string>(std::string_view)> SecretResolver{};
        /** @brief 配置未覆盖时使用的管理资源目录；空值不提供静态页面。 */
        std::filesystem::path OperationsWebDirectory;
    };

    /**
     * @brief 持有 Prism 运行对象并协调启动、运行和停机。
     * @details 启动失败时不发布就绪状态。
     */
    class App final
    {
    public:
        /** @brief 应用运行时状态的实现类型。 */
        struct AppState;

        /**
         * @brief 使用指定选项创建应用。
         * @param OptionsValue 应用启动选项。
         */
        explicit App(Options OptionsValue);

        /**
         * @brief 使用配置文件路径创建应用。
         * @param ConfigurationPath 启动时读取的配置文件路径。
         */
        explicit App(std::filesystem::path ConfigurationPath);

        /** @brief 销毁应用；正常路径会请求停机并处理清理。 */
        ~App() noexcept;

        /**
         * @brief 禁止复制应用。
         * @param 1 被禁止复制的应用。
         */
        App(const App&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的应用。
         * @return 此操作已禁用。
         */
        auto operator=(const App&)
            -> App& = delete;

        /**
         * @brief 禁止移动应用。
         * @param 1 被禁止移动的应用。
         */
        App(App&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的应用。
         * @return 此操作已禁用。
         */
        auto operator=(App&&)
            -> App& = delete;

        /**
         * @brief 启动应用并发布就绪状态。
         * @return 成功返回就绪快照；失败返回启动错误。
         * @note 就绪后重复调用返回已有快照；启动失败后返回保存的错误，停机后不能重新启动。
         */
        [[nodiscard]] auto Start()
            -> std::expected<Readiness, StartupError>;

        /**
         * @brief 运行应用事件循环并等待退出。
         * @return 应用退出码；启动失败时返回 1。
         */
        [[nodiscard]] auto Run()
            -> int;

        /** @brief 请求幂等停机；此调用不等待排空完成。 */
        auto Stop() noexcept
            -> void;

        /**
         * @brief 查询应用是否处于就绪阶段。
         * @return 就绪时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsReady() const noexcept
            -> bool;

        /**
         * @brief 查询应用是否处于停机阶段。
         * @return 正在停机时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsStopping() const noexcept
            -> bool;

        /**
         * @brief 查询运行时资源是否已完成最终清理。
         * @return 已完成清理时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsStopped() const noexcept
            -> bool;

        /**
         * @brief 查询保存的启动错误。
         * @return 错误值的常量引用；没有启动错误时为空，有效期不超过本对象，后续启动调用可改变内容。
         */
        [[nodiscard]] auto LastError() const noexcept
            -> const std::optional<StartupError>&;

    private:
        /** @brief 创建应用时提供的启动选项。 */
        Options Options_;
        /** @brief 已提交的运行时状态。 */
        std::shared_ptr<AppState> State_;
        /** @brief 已发布的就绪快照。 */
        std::optional<Readiness> Readiness_;
        /** @brief 保存的启动错误。 */
        std::optional<StartupError> LastError_;
    };

} // namespace Prism::Application
