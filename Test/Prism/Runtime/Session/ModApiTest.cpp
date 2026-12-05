/**
 * @file ModApiTest.cpp
 * @brief Session 公共生命周期和数据面类型契约测试。
 */

#include <memory>
#include <type_traits>

#include <Prism/Runtime/Session/CloseRule.hpp>
#include <Prism/Runtime/Session/DataRelay.hpp>
#include <Prism/Runtime/Session/RecAdmit.hpp>
#include <Prism/Runtime/Session.hpp>

namespace
{

    using Session = Prism::Runtime::Session;
    using Options = Prism::Runtime::SessionOptions;

    static_assert(std::is_constructible_v<Session, Options>);
    static_assert(requires(Session& Value) {
        Value.Control();
        Value.Services();
        Value.Cancel();
        Value.Close();
    });

    static_assert(std::is_class_v<Prism::Runtime::CloseRule>);
    static_assert(std::is_class_v<Prism::Runtime::DataRelay>);
    static_assert(std::is_class_v<Prism::Runtime::RecAdmit>);

} // namespace
