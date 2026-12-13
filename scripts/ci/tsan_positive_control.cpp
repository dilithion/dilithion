// ThreadSanitizer leg positive control (scripts/ci/tsan_positive_control.sh).
//
//   ctl race    two threads increment one int with no synchronisation: a data race
//   ctl clean   the same increments under a mutex: nothing to report
//
// TSan orders accesses by happens-before, not by timing, so the race arm is
// reported even if one thread finishes before the other starts.
#include <cstring>
#include <mutex>
#include <thread>

static int g_counter = 0;
static std::mutex g_mutex;

int main(int argc, char** argv) {
    const bool race = argc > 1 && std::strcmp(argv[1], "race") == 0;
    auto bump = [race] {
        for (int i = 0; i < 1000; ++i) {
            if (race) {
                ++g_counter;
            } else {
                std::lock_guard<std::mutex> lock(g_mutex);
                ++g_counter;
            }
        }
    };
    std::thread a(bump);
    std::thread b(bump);
    a.join();
    b.join();
    return g_counter > 0 ? 0 : 2;
}
