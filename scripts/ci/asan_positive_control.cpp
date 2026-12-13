// AddressSanitizer leg positive control (scripts/ci/asan_positive_control.sh).
//
//   ctl clean   allocate, use, free: nothing to report
//   ctl uaf     read a heap block after freeing it: an AddressSanitizer report
//   ctl leak    drop 16 heap blocks: a LeakSanitizer report at exit. Each block
//               is dropped by overwriting the only pointer to it, so at least 15
//               are unreachable whatever a stale stack slot still holds.
#include <cstdlib>
#include <cstring>

int main(int argc, char** argv) {
    const char* arm = argc > 1 ? argv[1] : "clean";
    if (std::strcmp(arm, "uaf") == 0) {
        int* p = new int[16];
        p[0] = 1;
        delete[] p;
        volatile int read_after_free = p[0];
        return read_after_free == 12345 ? 3 : 0;
    }
    if (std::strcmp(arm, "leak") == 0) {
        for (int i = 0; i < 16; ++i) {
            char* volatile p = static_cast<char*>(std::malloc(4096));
            p[0] = static_cast<char>(i);
        }
        return 0;
    }
    char* p = static_cast<char*>(std::malloc(4096));
    p[0] = 1;
    const int value = p[0];
    std::free(p);
    return value == 1 ? 0 : 2;
}
