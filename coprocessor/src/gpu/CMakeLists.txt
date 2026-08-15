# CMakeLists.txt for HEonGPU Wrappers
#
# This builds the C wrapper libraries that provide FFI bindings
# for Rust to call HEonGPU.
#
# Build:
#   mkdir build && cd build
#   cmake .. -DCMAKE_BUILD_TYPE=Release
#   make

cmake_minimum_required(VERSION 3.18)
project(heongpu_wrappers LANGUAGES CXX CUDA)

# C++ 17 required for HEonGPU
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# CUDA settings
set(CMAKE_CUDA_STANDARD 17)
set(CMAKE_CUDA_STANDARD_REQUIRED ON)

# Find CUDA
find_package(CUDAToolkit REQUIRED)

# Try to find HEonGPU via cmake package (preferred)
list(APPEND CMAKE_PREFIX_PATH "/usr/local/lib/cmake")
find_package(HEonGPU 1.1 QUIET)

if(HEonGPU_FOUND)
    message(STATUS "Found HEonGPU via cmake package")
    set(HEONGPU_FOUND TRUE)
else()
    # Fallback to manual detection
    find_library(HEONGPU_LIBRARY heongpu PATHS /usr/local/lib)
    find_path(HEONGPU_INCLUDE heongpu/heongpu.hpp PATHS /usr/local/include ~/HEonGPU/src/include)

    if(HEONGPU_LIBRARY AND HEONGPU_INCLUDE)
        message(STATUS "Found HEonGPU manually: ${HEONGPU_LIBRARY}")
        message(STATUS "HEonGPU include: ${HEONGPU_INCLUDE}")
        set(HEONGPU_FOUND TRUE)
    else()
        message(WARNING "HEonGPU not found - building stub libraries")
        set(HEONGPU_FOUND FALSE)
    endif()
endif()

# =========================================================================
# Legacy Wrapper (for backwards compatibility)
# =========================================================================

# Force CUDA compilation for proper device code linking
set_source_files_properties(heongpu_wrapper.cpp PROPERTIES LANGUAGE CUDA)

add_library(heongpu_wrapper SHARED
    heongpu_wrapper.cpp
)

target_include_directories(heongpu_wrapper PRIVATE
    ${CUDAToolkit_INCLUDE_DIRS}
)

target_link_libraries(heongpu_wrapper PRIVATE
    CUDA::cudart
)

if(HEONGPU_FOUND)
    target_compile_definitions(heongpu_wrapper PRIVATE HEONGPU_AVAILABLE)

    if(HEonGPU_FOUND)
        # Use cmake package - handles all includes/links automatically
        target_link_libraries(heongpu_wrapper PRIVATE HEonGPU::heongpu)
    else()
        # Manual linking - need to include HEonGPU build deps
        set(HEONGPU_ROOT "$ENV{HOME}/HEonGPU")
        set(HEONGPU_BUILD "${HEONGPU_ROOT}/build")

        target_include_directories(heongpu_wrapper BEFORE PRIVATE
            "${HEONGPU_BUILD}/_deps/rmm-src/include"
            "${HEONGPU_BUILD}/_deps/cccl-src/libcudacxx/include"
            "${HEONGPU_BUILD}/_deps/cccl-src/thrust/thrust/cmake/../.."
            "${HEONGPU_BUILD}/_deps/cccl-src/cub/cub/cmake/../.."
            "${HEONGPU_BUILD}/_deps/spdlog-src/include"
            "${HEONGPU_BUILD}/_deps/fmt-src/include"
            "${HEONGPU_BUILD}/_deps/nvtx3-src/c/include"
        )
        target_include_directories(heongpu_wrapper PRIVATE ${HEONGPU_INCLUDE})
        target_link_libraries(heongpu_wrapper PRIVATE ${HEONGPU_LIBRARY})
    endif()
endif()

# CUDA device code linking is required when using HEonGPU static library
set_target_properties(heongpu_wrapper PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
    CUDA_SEPARABLE_COMPILATION ON
    CUDA_RESOLVE_DEVICE_SYMBOLS ON
)

# =========================================================================
# BFV Wrapper (new, matches heongpu/ffi.rs bindings)
# =========================================================================

# Force CUDA compilation for proper device code linking
set_source_files_properties(heongpu_bfv_wrapper.cpp PROPERTIES LANGUAGE CUDA)

add_library(heongpu_bfv_wrapper SHARED
    heongpu_bfv_wrapper.cpp
)

target_include_directories(heongpu_bfv_wrapper PRIVATE
    ${CUDAToolkit_INCLUDE_DIRS}
)

target_link_libraries(heongpu_bfv_wrapper PRIVATE
    CUDA::cudart
)

if(HEONGPU_FOUND)
    target_compile_definitions(heongpu_bfv_wrapper PRIVATE HEONGPU_AVAILABLE)

    if(HEonGPU_FOUND)
        # Use cmake package - handles all includes/links automatically
        target_link_libraries(heongpu_bfv_wrapper PRIVATE HEonGPU::heongpu)
    else()
        # Manual linking
        set(HEONGPU_ROOT "$ENV{HOME}/HEonGPU")
        set(HEONGPU_BUILD "${HEONGPU_ROOT}/build")

        target_include_directories(heongpu_bfv_wrapper BEFORE PRIVATE
            "${HEONGPU_BUILD}/_deps/rmm-src/include"
            "${HEONGPU_BUILD}/_deps/cccl-src/libcudacxx/include"
            "${HEONGPU_BUILD}/_deps/cccl-src/thrust/thrust/cmake/../.."
            "${HEONGPU_BUILD}/_deps/cccl-src/cub/cub/cmake/../.."
            "${HEONGPU_BUILD}/_deps/spdlog-src/include"
            "${HEONGPU_BUILD}/_deps/fmt-src/include"
            "${HEONGPU_BUILD}/_deps/nvtx3-src/c/include"
        )
        target_include_directories(heongpu_bfv_wrapper PRIVATE ${HEONGPU_INCLUDE})
        target_link_libraries(heongpu_bfv_wrapper PRIVATE ${HEONGPU_LIBRARY})
    endif()
endif()

# CUDA device code linking is required when using HEonGPU static library
set_target_properties(heongpu_bfv_wrapper PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
    CUDA_SEPARABLE_COMPILATION ON
    CUDA_RESOLVE_DEVICE_SYMBOLS ON
)

# =========================================================================
# Install targets
# =========================================================================

install(TARGETS heongpu_wrapper heongpu_bfv_wrapper
    LIBRARY DESTINATION lib
)
