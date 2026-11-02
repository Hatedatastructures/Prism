import * as React from "react"

const MOBILE_BREAKPOINT = 768
const NAVIGATION_BREAKPOINT = 1024

function useBelowBreakpoint(breakpoint: number) {
  const [isMobile, setIsMobile] = React.useState(() =>
    typeof window !== "undefined" && window.matchMedia(`(max-width: ${breakpoint - 1}px)`).matches
  )

  React.useEffect(() => {
    const mql = window.matchMedia(`(max-width: ${breakpoint - 1}px)`)
    const onChange = () => {
      setIsMobile(mql.matches)
    }
    mql.addEventListener("change", onChange)
    onChange()
    return () => mql.removeEventListener("change", onChange)
  }, [breakpoint])

  return isMobile
}

export function useIsMobile() {
  return useBelowBreakpoint(MOBILE_BREAKPOINT)
}

/** @brief 导航在平板宽度使用抽屉，业务主从视图继续以 768px 切换。 */
export function useIsNavigationDrawer() {
  return useBelowBreakpoint(NAVIGATION_BREAKPOINT)
}
