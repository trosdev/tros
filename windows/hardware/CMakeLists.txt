# A short-lived, unelevated worker. Each source can be timed out independently.
add_executable(tros-hardware WIN32 hardware.cpp)
apply_standard_settings(tros-hardware)
target_compile_definitions(tros-hardware PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(tros-hardware PRIVATE wbemuuid ole32 oleaut32 dxgi cfgmgr32 iphlpapi propsys)
add_dependencies(${BINARY_NAME} tros-hardware)

add_executable(tros-firmware-test EXCLUDE_FROM_ALL firmware_test.cpp)
apply_standard_settings(tros-firmware-test)
