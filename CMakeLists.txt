cmake_minimum_required(VERSION 3.20)

project(cryptography_education_lab VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(cryptography_education
    methods/common/bytes/bytes.cpp
    methods/classical/caesar_cipher/caesar_cipher.cpp
    methods/classical/vigenere_cipher/vigenere_cipher.cpp
    methods/symmetric/aes128/aes128.cpp
    methods/symmetric/xor_stream_cipher/xor_stream_cipher.cpp
    methods/hashing/sha256/sha256.cpp
    methods/hashing/hmac/hmac.cpp
    methods/public_key/diffie_hellman/diffie_hellman.cpp
    methods/public_key/rsa/rsa.cpp
    methods/post_quantum/toy_module_lwe_kem/toy_module_lwe_kem.cpp
    methods/post_quantum/lamport_signatures/lamport_signatures.cpp
    methods/post_ai/hybrid_key_exchange/hybrid_key_exchange.cpp
    methods/post_ai/crypto_agility/crypto_agility.cpp
)

target_include_directories(cryptography_education PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

if(MSVC)
    target_compile_options(cryptography_education PRIVATE /W4 /permissive- /EHsc)
else()
    target_compile_options(cryptography_education PRIVATE -Wall -Wextra -Wpedantic)
endif()

function(add_crypto_example target source)
    add_executable(${target} ${source})
    target_link_libraries(${target} PRIVATE cryptography_education)
endfunction()

add_crypto_example(classical_demo examples/classical_demo.cpp)
add_crypto_example(symmetric_demo examples/symmetric_demo.cpp)
add_crypto_example(public_key_demo examples/public_key_demo.cpp)
add_crypto_example(post_quantum_demo examples/post_quantum_demo.cpp)
add_crypto_example(post_ai_demo examples/post_ai_demo.cpp)

enable_testing()

add_executable(cryptography_tests tests/cryptography_tests.cpp)
target_link_libraries(cryptography_tests PRIVATE cryptography_education)

add_test(NAME cryptography_tests COMMAND cryptography_tests)
