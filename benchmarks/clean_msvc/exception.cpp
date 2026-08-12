#include <cstdio>
#include <stdexcept>

static void throw_and_catch() {
    try {
        throw std::runtime_error("expected test exception");
    } catch (const std::exception& error) {
        std::printf("caught: %s\n", error.what());
    }
}

int main() {
    throw_and_catch();
    return 0;
}
