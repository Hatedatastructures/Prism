# stress 子模块测试
if(PRISM_ENABLE_STRESS)
    add_subdirectory(Integration)
    add_subdirectory(Network)
    add_subdirectory(Recognition)
endif()
