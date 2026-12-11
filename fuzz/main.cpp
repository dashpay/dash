// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// One program per fuzz target: BLS24_FUZZ_TARGET names the target the program runs. With
// libFuzzer the program is a fuzzer. Without it the program runs the target once on every file
// it is given, and on every file of every directory it is given: the corpus as a regression test.

#include <fuzz/fuzz.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#define BLS24_STRINGIFY_(x) #x
#define BLS24_STRINGIFY(x) BLS24_STRINGIFY_(x)

static fuzz::Target SelectedTarget()
{
    static const fuzz::Target target{[] {
        for (const fuzz::Registration* r{fuzz::Targets()}; r; r = r->next) {
            if (std::strcmp(r->name, BLS24_STRINGIFY(BLS24_FUZZ_TARGET)) == 0) return r->run;
        }
        std::fprintf(stderr, "no fuzz target named %s\n", BLS24_STRINGIFY(BLS24_FUZZ_TARGET));
        std::abort();
    }()};
    return target;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    SelectedTarget()(std::span<const uint8_t>{data, size});
    return 0;
}

#ifndef BLS24_FUZZ_WITH_LIBFUZZER
int main(int argc, char** argv)
{
    size_t inputs{0};
    const auto run_file{[&](const std::filesystem::path& path) {
        std::ifstream file{path, std::ios::binary};
        const std::vector<uint8_t> bytes{std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{}};
        LLVMFuzzerTestOneInput(bytes.data(), bytes.size());
        inputs++;
    }};
    for (int i{1}; i < argc; i++) {
        const std::filesystem::path path{argv[i]};
        if (std::filesystem::is_directory(path)) {
            for (const auto& entry : std::filesystem::directory_iterator{path}) {
                if (entry.is_regular_file()) run_file(entry.path());
            }
        } else {
            run_file(path);
        }
    }
    std::printf("%s: %zu inputs\n", BLS24_STRINGIFY(BLS24_FUZZ_TARGET), inputs);
    return 0;
}
#endif
