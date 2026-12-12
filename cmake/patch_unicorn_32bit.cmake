# Ensure Unicorn's compiler-macro architecture probe and qemu/configure respect CMAKE_C_FLAGS
# (e.g. -m32 multilib builds on 64-bit Linux runners).
if(NOT EXISTS "${UNICORN_CMAKELISTS}")
    message(FATAL_ERROR "Unicorn CMakeLists.txt not found: ${UNICORN_CMAKELISTS}")
endif()

file(READ "${UNICORN_CMAKELISTS}" _uc_content)
if(PLH_UNICORN_PROBE_FLAGS)
    string(REPLACE
        "COMMAND \${CMAKE_C_COMPILER} -dM -E -"
        "COMMAND \${CMAKE_C_COMPILER} ${PLH_UNICORN_PROBE_FLAGS} -dM -E -"
        _uc_content
        "${_uc_content}"
    )
    string(REPLACE
        "--cc=\${CMAKE_C_COMPILER}"
        "--cc=\${CMAKE_C_COMPILER} --extra-cflags=${PLH_UNICORN_PROBE_FLAGS} --extra-ldflags=${PLH_UNICORN_PROBE_FLAGS}"
        _uc_content
        "${_uc_content}"
    )
    file(WRITE "${UNICORN_CMAKELISTS}" "${_uc_content}")
endif()
