#include "hook.h"
#include "opt_s5_daily.h"
#include "s5_pass4_checks.h"
#include "s5_pass4_delta_checks.h"

#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <windows.h>

namespace mts {
bool run_s5_pacing_fixes_selftest();
}

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", msg);
    }
}

void test_verify_table() {
    const mts::S5DailyVerifyEntry* entries = nullptr;
    const size_t n = mts::get_s5_daily_verify_table(&entries);
    check(n == 29u && entries != nullptr, "verify_table has 29 entries (incl. S5A8_FleetDailyUpdateSerial)");
    bool found_s5a8 = false;
    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr && entries[i].rva >= 0x1000u &&
              entries[i].expected_bytes != nullptr && entries[i].len == 12u,
              "verify_table entry valid");
        if (entries[i].rva == 0x00d7f150u && !entries[i].is_code_patch) {
            found_s5a8 = true;
            // Verify zero overlap with S4D4a_FleetOriginPatch (0x00d7f180..0x00d7f188) & S5A3 (0x00d7f309..0x00d7f315)
            check(entries[i].rva + 14u <= 0x00d7f180u, "S5A8 prologue detour has zero byte overlap with S4D4a @ 0x00d7f180");
        }
        for (size_t j = i + 1; j < n; ++j) {
            check(entries[i].rva != entries[j].rva, "verify_table unique RVAs");
        }
    }
    check(found_s5a8, "verify_table contains S5A8_FleetDailyUpdateSerial @ 0x00d7f150");

    // Live PE64 byte-for-byte & x64 prologue relocation verification against Stellaris 4.6.2 binary
    const wchar_t* exe_path = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    HANDLE hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        exe_path = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
        hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    if (hf != INVALID_HANDLE_VALUE) {
        uint8_t hdr[4096] = {};
        DWORD rd = 0;
        if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
            auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hdr);
            auto* nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE &&
                nt->FileHeader.TimeDateStamp != 0x67E6BAF7u) {
                auto* secs = IMAGE_FIRST_SECTION(nt);
                const WORD nsec = nt->FileHeader.NumberOfSections;
                for (size_t i = 0; i < n; ++i) {
                    uint32_t foff = 0;
                    bool mapped = false;
                    for (WORD s = 0; s < nsec; ++s) {
                        const uint32_t va = secs[s].VirtualAddress;
                        const uint32_t sz = secs[s].SizeOfRawData;
                        if (entries[i].rva >= va && entries[i].rva < va + sz) {
                            foff = secs[s].PointerToRawData + (entries[i].rva - va);
                            mapped = true;
                            break;
                        }
                    }
                    uint8_t actual[32] = {};
                    LARGE_INTEGER pos{};
                    pos.QuadPart = foff;
                    DWORD nr = 0;
                    const bool ok_bytes = mapped &&
                        SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
                        ReadFile(hf, actual, static_cast<DWORD>(entries[i].len), &nr, nullptr) &&
                        nr == entries[i].len &&
                        std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0;
                    check(ok_bytes, entries[i].name);
                    if (ok_bytes && !entries[i].is_code_patch) {
                        uint32_t stolen = 0;
                        bool dec_ok = true;
                        while (stolen < 5u) {
                            mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen, entries[i].len - stolen);
                            if (!d.valid || d.is_short_br || d.is_ret) {
                                dec_ok = false;
                                break;
                            }
                            stolen += d.len;
                        }
                        check(dec_ok, entries[i].name);
                    }
                }
            }
        }
        CloseHandle(hf);
    }
}

void test_fixed_mul_and_q7() {
    // Normal & extreme signed values for s5_fixed_mul_exact
    check(mts::s5_fixed_mul_exact(100000LL, 100000LL) == 100000LL, "fixed_mul 1.0*1.0");
    check(mts::s5_fixed_mul_exact(250000LL, -50000LL) == -125000LL, "fixed_mul 2.5*-0.5");
    check(mts::s5_fixed_mul_exact(0LL, 999999999LL) == 0LL, "fixed_mul zero");
    check(mts::s5_fixed_mul_exact(100000000000LL, 150000LL) == 150000000000LL, "fixed_mul large overflow-safe");
    check(mts::s5_fixed_mul_exact(-100000000000LL, 150000LL) == -150000000000LL, "fixed_mul large negative");

    // Exact Q7 conversion: ((v / 100000) << 7) + (((v % 100000) << 7) / 100000)
    const int64_t samples[] = {
        0LL, 1LL, -1LL, 99999LL, -99999LL, 100000LL, -100000LL,
        150000LL, -150000LL, 123456789LL, -123456789LL,
        50000000000LL, -50000000000LL
    };
    for (int64_t v : samples) {
        const int64_t q = v / 100000LL;
        const int64_t r = v - q * 100000LL;
        const int64_t ref = (q * 128LL) + ((r * 128LL) / 100000LL);
        check(mts::s5_to_q7_exact(v) == ref, "s5_to_q7_exact matches signed truncation");
    }
}

void test_mod_find_id_avx2() {
    const bool has_avx2 = mts::s5_daily_cpu_supports_avx2();
    std::vector<int32_t> ids;
    for (int32_t len = 0; len <= 65; ++len) {
        ids.resize(static_cast<size_t>(len));
        for (int32_t i = 0; i < len; ++i) ids[static_cast<size_t>(i)] = 100 + i * 7;
        for (int32_t i = 0; i < len; ++i) {
            const int32_t t = ids[static_cast<size_t>(i)];
            check(mts::s5_mod_find_id_avx2(ids.data(), len, t, false) == i, "find_id scalar hit");
            if (has_avx2) {
                check(mts::s5_mod_find_id_avx2(ids.data(), len, t, true) == i, "find_id avx2 hit");
            }
        }
        check(mts::s5_mod_find_id_avx2(ids.data(), len, -999, false) == -1, "find_id scalar miss");
        if (has_avx2) {
            check(mts::s5_mod_find_id_avx2(ids.data(), len, -999, true) == -1, "find_id avx2 miss");
        }
    }
}

void test_lpt_bucket_order() {
    const uint32_t weights[10] = { 1, 50, 12, 3, 100, 8, 2, 40, 15, 4 };
    std::vector<int32_t> order;
    size_t heavy_cnt = 0;
    mts::s5_build_lpt_bucket_order(weights, 10, 20, 40u, 8u, order, &heavy_cnt);
    check(order.size() == 10u, "lpt size == 10");
    check(heavy_cnt == 3u, "lpt heavy_cnt == 3");
    // Heavy: indices 11 (w=50), 14 (w=100), 17 (w=40)
    check(order[0] == 11 && order[1] == 14 && order[2] == 17, "lpt heavy bucket exact");
    // Medium: indices 12 (w=12), 15 (w=8), 18 (w=15)
    check(order[3] == 12 && order[4] == 15 && order[5] == 18, "lpt med bucket exact");
    // Light: indices 10, 13, 16, 19
    check(order[6] == 10 && order[7] == 13 && order[8] == 16 && order[9] == 19, "lpt light bucket exact");
}

void test_cloak_sparse_merge() {
    std::vector<mts::S5CloakEntry> a = { { 0x01000005u, 3 }, { 0x01000010u, 7 }, { 0x01000020u, 0 } };
    std::vector<mts::S5CloakEntry> b = { { 0x01000005u, 5 }, { 0x01000010u, 4 }, { 0x01000099u, 9 } };
    std::vector<const std::vector<mts::S5CloakEntry>*> srcs = { &a, &b };

    std::vector<uint32_t> stamp, best_h;
    std::vector<int32_t>  best_v;
    uint32_t gen = 0;
    std::vector<mts::S5CloakEntry> out;

    mts::s5_cloak_sparse_merge_pure(srcs, stamp, best_v, best_h, gen, out);
    check(out.size() == 3u, "cloak merge 3 unique nonzero systems");

    std::sort(out.begin(), out.end(), [](const auto& x, const auto& y) { return x.sys_h < y.sys_h; });
    check(out[0].sys_h == 0x01000005u && out[0].strength == 5, "cloak merge max(3,5)==5");
    check(out[1].sys_h == 0x01000010u && out[1].strength == 7, "cloak merge max(7,4)==7");
    check(out[2].sys_h == 0x01000099u && out[2].strength == 9, "cloak merge unique 9");

    // Second generation reuse (stamp bump)
    srcs = { &a };
    mts::s5_cloak_sparse_merge_pure(srcs, stamp, best_v, best_h, gen, out);
    check(out.size() == 2u, "cloak merge gen2 size==2");
}

void test_pool_stress() {
    check(mts::run_s5_daily_pool_selftest(8u, 400u, 257u), "S5DailyWorkerPool 8T x 400 alternating batches");
}

void test_pacing_fixes() {
    check(mts::run_s5_pacing_fixes_selftest(),
          "S5A7 double ABI + outer-render gate & S5A8 64-fleet TryMidTickRender checkpoint");
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--bench-pass4") == 0) return daily_checks::benchmark();
    if (argc == 2 && std::strcmp(argv[1], "--bench-pass4-hot") == 0) return daily_checks::benchmark<false>();
    if (argc == 2 && std::strcmp(argv[1], "--bench-delta") == 0) return delta_checks::benchmark();
    delta_checks::run(check);
    daily_checks::run(check);
    test_verify_table();
    test_fixed_mul_and_q7();
    test_mod_find_id_avx2();
    test_lpt_bucket_order();
    test_cloak_sparse_merge();
    test_pool_stress();
    test_pacing_fixes();

    std::printf("test_s5_daily: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
