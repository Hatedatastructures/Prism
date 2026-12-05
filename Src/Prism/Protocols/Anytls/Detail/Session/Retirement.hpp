/**
 * @file Retirement.hpp
 * @brief AnyTLS 传输链关闭、活动排空与失败回收入口。
 * @details 失败时保留真实资源，允许重试。
 */
#pragma once

#include <Prism/Protocols/Anytls/Detail/Session/TransRet.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/RetireCb.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/RetireApi.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/RetireRun.hpp>
