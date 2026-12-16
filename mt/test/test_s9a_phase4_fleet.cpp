#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "s9a_batch_checks.h"
#include "../src/config.h"
#include "../src/hook.h"
#include "../src/opt_s9a_phase4_fleet.h"

#include <emmintrin.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check_cond(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("  [FAIL] %s\n", msg);
    }
}

// ============================================================================
// PE64 Discovery & Section Mapping Helpers (CI-Safe when stellaris.exe absent)
// ============================================================================

constexpr uint32_t kExpectedV462Timestamp = 0x6B12A621u;

std::wstring discover_v462_exe_path() {
    wchar_t env_buf[MAX_PATH] = {};
    for (const wchar_t* ev : { L"STELLARIS_V462_EXE", L"STELLARIS_EXE" }) {
        const DWORD n = GetEnvironmentVariableW(ev, env_buf, MAX_PATH);
        if (n > 0u && n < MAX_PATH && GetFileAttributesW(env_buf) != INVALID_FILE_ATTRIBUTES) {
            return std::wstring(env_buf);
        }
    }
    const wchar_t* candidates[] = {
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    for (const wchar_t* p : candidates) {
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) {
            return std::wstring(p);
        }
    }
    return {};
}

const uint8_t* rva_to_file_ptr(
    const uint8_t*              base,
    size_t                      file_size,
    const IMAGE_SECTION_HEADER* secs,
    uint16_t                    num_secs,
    uint32_t                    rva,
    size_t                      need_len)
{
    for (uint16_t i = 0; i < num_secs; ++i) {
        const uint32_t va   = secs[i].VirtualAddress;
        const uint32_t span = (std::max)(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            const uint32_t delta = rva - va;
            if (delta < secs[i].SizeOfRawData &&
                static_cast<size_t>(secs[i].PointerToRawData) + delta + need_len <= file_size)
            {
                return base + secs[i].PointerToRawData + delta;
            }
            return nullptr;
        }
    }
    return nullptr;
}

// ============================================================================
// [Test 1] PE64 .pdata, 12B Prologue, Stolen-Byte & RVA Non-Overlap Audit
// ============================================================================

void run_test_pe64_signatures_and_pic_parity() {
    std::printf("\n[Test 1] PE64 .pdata, 12B Prologue, Stolen-Byte & Native x64 PIC Parity\n");

    const mts::s9::S9aPhase4VerifyEntry* table = nullptr;
    const size_t count = mts::s9::get_s9a_phase4_fleet_verify_table(&table);
    check_cond(table != nullptr && count == 6u, "S9A verify table exposes exactly 6 detour sites");

    // Forbidden RVAs owned by opt_micro and sibling S9B/S9C/S9D modules
    const uint32_t forbidden_rvas[] = {
        0x002efbd3u, 0x002eee00u, 0x002f00ccu, 0x002f01cau,
        0x00bb8dd0u, 0x00bb920au, 0x00bb95c0u, 0x00bb8900u, 0x00bba0c0u, 0x00bba7ebu, 0x00bbeb50u,
        0x00dc4f40u, 0x00bb4f97u, 0x00bb4ef0u, 0x00bb5ef0u, 0x0072aa90u, 0x0071e6a0u, 0x00730500u, 0x00dc46a0u,
        0x010b5e80u, 0x010afe00u, 0x010ae7f0u, 0x010ae420u, 0x010aec1cu,
        0x00e95c14u // chained mid-function .pdata block (must never be hooked as function entry!)
    };

    bool any_overlap = false;
    for (size_t i = 0; i < count; ++i) {
        check_cond(!table[i].is_code_patch && table[i].len == 12u, "Verify entry is 12B function detour");
        for (size_t j = i + 1; j < count; ++j) {
            if (table[i].rva + 16u > table[j].rva && table[j].rva + 16u > table[i].rva) {
                any_overlap = true;
            }
        }
        for (uint32_t frva : forbidden_rvas) {
            if (table[i].rva + 16u > frva && frva + 16u > table[i].rva) {
                any_overlap = true;
            }
        }
    }
    check_cond(!any_overlap, "Zero pairwise or cross-module RVA overlap across all 6 Stage 9A sites");

    const std::wstring exe_path = discover_v462_exe_path();
    if (exe_path.empty()) {
        std::printf("  [SKIP] Local v4.6.2 stellaris.exe not present; skipping live PE64 & PIC cross-check.\n");
        return;
    }

    HANDLE hf = CreateFileW(
        exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] Could not open stellaris.exe; skipping live PE64 cross-check.\n");
        return;
    }

    LARGE_INTEGER fsz{};
    GetFileSizeEx(hf, &fsz);
    const size_t file_size = static_cast<size_t>(fsz.QuadPart);
    HANDLE hmap = CreateFileMappingW(hf, nullptr, PAGE_READONLY, 0, 0, nullptr);
    const uint8_t* raw = hmap ? static_cast<const uint8_t*>(MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0)) : nullptr;

    if (raw != nullptr && file_size > 0x1000u) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw);
        const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE &&
            nt->FileHeader.TimeDateStamp != kExpectedV462Timestamp)
        {
            std::printf("  [SKIP] Local stellaris.exe TimeDateStamp=0x%08x != v4.6.2 (0x6b12a621).\n",
                        nt->FileHeader.TimeDateStamp);
        } else if (nt->Signature == IMAGE_NT_SIGNATURE) {
            check_cond(nt->FileHeader.TimeDateStamp == kExpectedV462Timestamp,
                       "stellaris.exe TimeDateStamp matches v4.6.2 (0x6b12a621)");

            const IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
            const uint16_t num_secs = nt->FileHeader.NumberOfSections;

            const auto& pdata_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            const uint8_t* pdata_raw = rva_to_file_ptr(
                raw, file_size, secs, num_secs, pdata_dir.VirtualAddress, pdata_dir.Size);
            check_cond(pdata_raw != nullptr, ".pdata exception directory mapped");

            auto has_pdata_entry = [&](uint32_t target_rva) -> bool {
                if (!pdata_raw) return false;
                for (uint32_t off = 0; off + 12u <= pdata_dir.Size; off += 12u) {
                    uint32_t begin_rva = 0;
                    std::memcpy(&begin_rva, pdata_raw + off, sizeof(uint32_t));
                    if (begin_rva == target_rva) return true;
                }
                return false;
            };

            for (size_t i = 0; i < count; ++i) {
                const auto& e = table[i];
                const uint8_t* code = rva_to_file_ptr(raw, file_size, secs, num_secs, e.rva, 32u);
                char msg_pdata[160];
                std::snprintf(msg_pdata, sizeof(msg_pdata), "%s (0x%08x) is a .pdata BeginAddress", e.name, e.rva);
                check_cond(has_pdata_entry(e.rva), msg_pdata);

                char msg_sig[160];
                std::snprintf(msg_sig, sizeof(msg_sig), "%s (0x%08x) 12B prologue matches PE64", e.name, e.rva);
                check_cond(code != nullptr && std::memcmp(code, e.expected_bytes, e.len) == 0, msg_sig);

                if (code) {
                    size_t stolen = 0;
                    bool bad_insn = false;
                    while (stolen < 5u) {
                        const mts::DecodedInsn ins = mts::decode_x64_insn(code + stolen, 32u - stolen);
                        if (!ins.valid || ins.len == 0 || ins.is_short_br || ins.is_ret) {
                            bad_insn = true;
                            break;
                        }
                        stolen += ins.len;
                    }
                    char msg_stolen[160];
                    std::snprintf(msg_stolen, sizeof(msg_stolen),
                                  "%s (0x%08x) clean stolen-byte window (%zuB)", e.name, e.rva, stolen);
                    check_cond(!bad_insn && stolen >= 5u, msg_stolen);
                }
            }

            // ----------------------------------------------------------------
            // Real stellaris.exe PIC Machine-Code Parity Cross-Checks (300,000+ inputs!)
            // ----------------------------------------------------------------
            uint8_t* exec_page = static_cast<uint8_t*>(
                VirtualAlloc(nullptr, 0x2000u, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
            check_cond(exec_page != nullptr, "Allocated RWX page for real stellaris.exe PIC verification");

            if (exec_page) {
                std::mt19937_64 rng64(0x9A9A46209281ULL);

                // (A) Real 0x00bb5de0..0x00bb5ee6 (0x106 bytes, 100% PIC: ship combat val / 100.0)
                const uint8_t* pic_bb5de0 = rva_to_file_ptr(raw, file_size, secs, num_secs, 0x00bb5de0u, 0x106u);
                check_cond(pic_bb5de0 != nullptr, "Mapped real 0x00bb5de0 PIC routine");
                if (pic_bb5de0) {
                    std::memcpy(exec_page, pic_bb5de0, 0x106u);
                    FlushInstructionCache(GetCurrentProcess(), exec_page, 0x106u);
                    using RealBb5de0Fn = int64_t* (__fastcall*)(const uint8_t* rcx_base, int64_t* out_val);
                    auto real_bb5de0 = reinterpret_cast<RealBb5de0Fn>(exec_page);

                    alignas(16) uint8_t fake_ship_518[0x120]{};
                    int mm_5de0 = 0;
                    const int64_t edges[] = {
                        0LL, 1LL, -1LL, 100000LL, -100000LL, 10000000LL, -10000000LL,
                        0xb504f333LL, -0xb504f333LL, 0x53e2d6238da3LL, 0x53e2d6238da4LL,
                        -0x53e2d6238da3LL, -0x53e2d6238da4LL, LLONG_MAX / 4, LLONG_MIN / 4
                    };
                    for (int64_t v : edges) {
                        std::memcpy(fake_ship_518 + 0x110u, &v, sizeof(int64_t));
                        int64_t real_out = 0;
                        real_bb5de0(fake_ship_518, &real_out);
                        if (real_out != mts::s9::s9a_compute_ship_combat_val_div100(v)) ++mm_5de0;
                    }
                    for (int i = 0; i < 100000; ++i) {
                        int64_t v = static_cast<int64_t>(rng64());
                        // Cover both fast range and large > 0x53e2d6238da3 overflow range without signed UB in engine
                        if ((i & 1) == 0) v %= 0x1000000000000LL;
                        else              v %= (LLONG_MAX / 8);
                        std::memcpy(fake_ship_518 + 0x110u, &v, sizeof(int64_t));
                        int64_t real_out = 0;
                        real_bb5de0(fake_ship_518, &real_out);
                        if (real_out != mts::s9::s9a_compute_ship_combat_val_div100(v)) ++mm_5de0;
                    }
                    check_cond(mm_5de0 == 0, "0 / 100,015 mismatches vs REAL stellaris.exe 0x00bb5de0 machine code");
                }

                // (B) Real 0x00dd3500..0x00dd3605 (0x105 bytes, 100% PIC: hull ratio cur_hull / max_hull)
                const uint8_t* pic_dd3500 = rva_to_file_ptr(raw, file_size, secs, num_secs, 0x00dd3500u, 0x105u);
                check_cond(pic_dd3500 != nullptr, "Mapped real 0x00dd3500 PIC routine");
                if (pic_dd3500) {
                    std::memcpy(exec_page + 0x200u, pic_dd3500, 0x105u);
                    FlushInstructionCache(GetCurrentProcess(), exec_page + 0x200u, 0x105u);
                    using RealDd3500Fn = int64_t* (__fastcall*)(int64_t* out, const int64_t* cur_h, const int64_t* max_h);
                    auto real_dd3500 = reinterpret_cast<RealDd3500Fn>(exec_page + 0x200u);

                    int mm_3500 = 0;
                    for (int i = 0; i < 100000; ++i) {
                        int64_t cur_h = static_cast<int64_t>(rng64() % 0x20000000000000LL);
                        int64_t max_h = (i % 17 == 0)
                            ? -static_cast<int64_t>(rng64() % 1000000ULL)
                            : static_cast<int64_t>(rng64() % 0x20000000000000ULL);
                        if (i == 0) max_h = 0;
                        if (i == 1) { cur_h = 0x53e2d6238da4LL; max_h = 3500000000LL; }
                        if (i == 2) { cur_h = 0x53e2d6238da4LL; max_h = 0x300000000LL; }

                        int64_t real_out = -999;
                        real_dd3500(&real_out, &cur_h, &max_h);
                        const int64_t fast_out = (max_h <= 0) ? 0LL : mts::s9::s9a_fixed_div_exact(cur_h, max_h);
                        if (real_out != fast_out) ++mm_3500;
                    }
                    check_cond(mm_3500 == 0, "0 / 100,000 mismatches vs REAL stellaris.exe 0x00dd3500 machine code");
                }

                // (C) Real 0x01c3e086..0x01c3e0d2 (GetRandomInt hash kernel: part1=7B @ 0x01c3e086, part2=52B @ 0x01c3e09e)
                const uint8_t* rng_p1 = rva_to_file_ptr(raw, file_size, secs, num_secs, 0x01c3e086u, 7u);
                const uint8_t* rng_p2 = rva_to_file_ptr(raw, file_size, secs, num_secs, 0x01c3e09eu, 52u);
                check_cond(rng_p1 != nullptr && rng_p2 != nullptr, "Mapped real 0x01c3e010 hash kernel bytes");
                if (rng_p1 && rng_p2) {
                    uint8_t* stub = exec_page + 0x400u;
                    size_t p = 0;
                    stub[p++] = 0x53u;                                     // push rbx
                    stub[p++] = 0x44u; stub[p++] = 0x8Bu; stub[p++] = 0xC2u; // mov r8d, edx (count)
                    std::memcpy(stub + p, rng_p1, 7u);  p += 7u;           // imul eax, r8d, 0x4ad685b3
                    std::memcpy(stub + p, rng_p2, 52u); p += 52u;          // sub ecx, eax ... btr ebx, 0x1f
                    stub[p++] = 0x8Bu; stub[p++] = 0xC3u;                  // mov eax, ebx
                    stub[p++] = 0x5Bu;                                     // pop rbx
                    stub[p++] = 0xC3u;                                     // ret
                    FlushInstructionCache(GetCurrentProcess(), stub, p);

                    using RealGetRndFn = uint32_t (__fastcall*)(uint32_t seed, uint32_t count);
                    auto real_get_rnd = reinterpret_cast<RealGetRndFn>(stub);

                    int mm_rng = 0;
                    for (int i = 0; i < 100000; ++i) {
                        const uint32_t s = static_cast<uint32_t>(rng64());
                        const uint32_t c = static_cast<uint32_t>(rng64());
                        if (real_get_rnd(s, c) != mts::s9::s9a_eval_random_at(s, c)) {
                            ++mm_rng;
                        }
                    }
                    check_cond(mm_rng == 0, "0 / 100,000 mismatches vs REAL stellaris.exe 0x01c3e010 hash kernel");
                }

                // (D) Real 0x003e2220..0x003e2384 (0x164 bytes, 100% PIC: 2D CFixedPoint multiply)
                const uint8_t* pic_3e2220 = rva_to_file_ptr(raw, file_size, secs, num_secs, 0x003e2220u, 0x164u);
                check_cond(pic_3e2220 != nullptr, "Mapped real 0x003e2220 PIC CFixedPoint::operator* routine");
                if (pic_3e2220) {
                    std::memcpy(exec_page + 0x600u, pic_3e2220, 0x164u);
                    FlushInstructionCache(GetCurrentProcess(), exec_page + 0x600u, 0x164u);
                    using RealVec2MulFn = int64_t* (__fastcall*)(const int64_t* in_xy, int64_t* out_xy, const int64_t* scalar);
                    auto real_vec2_mul = reinterpret_cast<RealVec2MulFn>(exec_page + 0x600u);

                    int mm_mul = 0;
                    const int64_t mul_edges[] = {
                        0LL, 1LL, -1LL, 99999LL, -99999LL, 100000LL, -100000LL, 100001LL, -100001LL,
                        0xb504f332LL, 0xb504f333LL, 0xb504f334LL,
                        -0xb504f332LL, -0xb504f333LL, -0xb504f334LL,
                        5000000003LL, -5000000003LL, 1234567890123LL, -1234567890123LL
                    };
                    for (int64_t a : mul_edges) {
                        for (int64_t b : mul_edges) {
                            const int64_t in_v[2] = { a, -a };
                            int64_t out_v[2] = {};
                            real_vec2_mul(in_v, out_v, &b);
                            if (out_v[0] != mts::s9::s9a_fixed_mul_exact(a, b) ||
                                out_v[1] != mts::s9::s9a_fixed_mul_exact(-a, b))
                            {
                                ++mm_mul;
                            }
                        }
                    }
                    for (int i = 0; i < 100000; ++i) {
                        int64_t x0 = static_cast<int64_t>(rng64());
                        int64_t x1 = static_cast<int64_t>(rng64());
                        int64_t sc = static_cast<int64_t>(rng64());
                        const int mode = i & 3;
                        if (mode == 0) {
                            // Titan / Starbase regime: > 0xb504f333, product fits in int64_t
                            x0 %= 50000000000LL; x1 %= 50000000000LL; sc %= 50000000LL;
                        } else if (mode == 1) {
                            // Product > INT64_MAX (exercises 128-bit -> Clausewitz q/r fallback!)
                            x0 %= 500000000000LL; x1 %= 500000000000LL; sc %= 50000000000LL;
                        } else if (mode == 2) {
                            // Standard fast-path regime
                            x0 %= 3000000000LL; x1 %= 3000000000LL; sc %= 3000000000LL;
                        }
                        const int64_t in_v[2] = { x0, x1 };
                        int64_t out_v[2] = {};
                        real_vec2_mul(in_v, out_v, &sc);
                        if (out_v[0] != mts::s9::s9a_fixed_mul_exact(x0, sc) ||
                            out_v[1] != mts::s9::s9a_fixed_mul_exact(x1, sc))
                        {
                            ++mm_mul;
                        }
                    }
                    check_cond(mm_mul == 0, "0 / 200,722 mismatches vs REAL stellaris.exe 0x003e2220 _mul128 CFixedPoint::operator*");
                }

                VirtualFree(exec_page, 0, MEM_RELEASE);
            }
        }
    }

    if (raw) UnmapViewOfFile(raw);
    if (hmap) CloseHandle(hmap);
    CloseHandle(hf);
}

// ============================================================================
// [Test 2] Pure Math, Manhattan, Verify Parser & Disabled Contract
// ============================================================================

void run_test_pure_kernels_and_disabled_contract() {
    std::printf("\n[Test 2] Pure Fixed-Point / Manhattan / RNG Kernels & Disabled Module Contract\n");

    // Fixed-point boundary & Titan-scale checks (> 0xb504f333 = 3,037,000,499)
    check_cond(mts::s9::s9a_fixed_mul_exact(200000LL, 350000LL) == 700000LL, "2.0 * 3.5 == 7.0");
    check_cond(mts::s9::s9a_fixed_mul_exact(5000000000LL, 250000LL) == 12500000000LL,
               "Overflow-branch Titan fixed_mul_exact (> 0xb504f333)");
    check_cond(mts::s9::s9a_fixed_mul_exact(-5000000003LL, 33334LL) == (-5000000003LL / 100000LL) * 33334LL + ((-3LL * 33334LL) / 100000LL),
               "Signed negative overflow-branch fixed_mul_exact");
    check_cond(mts::s9::s9a_fixed_div_exact(123456LL, 0LL) == static_cast<int64_t>(0x00000000FFFFFFFFULL),
               "Division by zero returns zero-extended 0x00000000FFFFFFFFLL");
    check_cond(mts::s9::s9a_fixed_div_exact(500000LL, 200000LL) == 250000LL, "5.0 / 2.0 == 2.5");
    check_cond(mts::s9::s9a_fixed_div_exact(100000000000000LL, 200000LL) == 50000000000000LL,
               "Overflow-branch large numerator fixed_div_exact (> 0x53e2d6238da3)");

    // Manhattan distance exactness
    check_cond(mts::s9::s9a_exact_manhattan(100, -250, -50, 300) == 150 + 550,
               "s9a_exact_manhattan handles signed positive/negative coordinates");
    check_cond(mts::s9::s9a_exact_manhattan(-999999999LL, -888888888LL, -999999999LL, -888888888LL) == 0LL,
               "s9a_exact_manhattan zero on identical coordinates");

    // Verify limit parser
    check_cond(mts::s9::parse_s9a_verify_limit(nullptr) == 0u, "nullptr verify -> 0");
    check_cond(mts::s9::parse_s9a_verify_limit(L"0") == 0u, "'0' verify -> 0");
    check_cond(mts::s9::parse_s9a_verify_limit(L"off") == 0u, "'off' verify -> 0");
    check_cond(mts::s9::parse_s9a_verify_limit(L"1") == UINT64_MAX, "'1' verify -> UINT64_MAX");
    check_cond(mts::s9::parse_s9a_verify_limit(L"all") == UINT64_MAX, "'all' verify -> UINT64_MAX");
    check_cond(mts::s9::parse_s9a_verify_limit(L"512") == 512u, "'512' verify -> 512");

    // Disabled contract (MTS_OPT_S9A_PHASE4=0)
    SetEnvironmentVariableW(L"MTS_OPT_S9A_PHASE4", L"0");
    mts::MtContext ctx{};
    ctx.exe_base = 0x140000000ULL;
    ctx.physical_cores = 8;
    ctx.logical_processors = 16;
    const mts::OptModuleResult dis_res = mts::s9::init_s9a_phase4_fleet(ctx);
    check_cond(!dis_res.enabled && !dis_res.installed && dis_res.hooks_ok == 0u,
               "MTS_OPT_S9A_PHASE4=0 installs 0 hooks and reports enabled=false");

    char json_buf[256]{};
    size_t jpos = 0;
    mts::s9::append_s9a_phase4_fleet_json(json_buf, sizeof(json_buf), &jpos);
    check_cond(std::strstr(json_buf, "\"enabled\": false") != nullptr,
               "Disabled JSON reports {\"enabled\": false}");
    SetEnvironmentVariableW(L"MTS_OPT_S9A_PHASE4", nullptr);
}

// ============================================================================
// Hermetic Mock Clausewitz Combat World for Live Detour + VERIFY=all Testing
// ============================================================================

struct MockEntityPool {
    uint8_t              pad_00[0x18]{};
    const void* const*   slots    = nullptr; // +0x18 (pairs of [meta, entity_ptr])
    uint32_t             capacity = 0;       // +0x20
    std::vector<const void*> storage;

    void init(size_t cap) {
        capacity = static_cast<uint32_t>(cap);
        storage.assign(cap * 2u, nullptr);
        slots = storage.data();
    }
    void set(uint32_t idx, const void* ptr) {
        storage[static_cast<size_t>(idx) * 2u + 1u] = ptr;
    }
};

struct MockShipSize {
    uint8_t raw[0x6B0]{};
    void set_val(int64_t v) { std::memcpy(raw + 0x6A8u, &v, sizeof(int64_t)); }
};

struct MockShipDesign {
    uint8_t raw[0x140]{};
    struct SizeEntry {
        uint8_t pad[8]{};
        const MockShipSize* sz = nullptr;
        uint8_t tail[0x100]{};
    };
    std::vector<SizeEntry> entries;

    void init(const MockShipSize* sz, int32_t retarget_mode) {
        entries.resize(1);
        entries[0].sz = sz;
        const void* p_arr = entries.data();
        const int32_t cnt = 1;
        std::memcpy(raw + 0x20u, &p_arr, sizeof(void*));
        std::memcpy(raw + 0x2Cu, &cnt, sizeof(int32_t));
        std::memcpy(raw + 0x128u, &retarget_mode, sizeof(int32_t));
    }
};

struct MockCoord {
    uintptr_t vtable         = 0;
    int64_t   x              = 0; // +0x08
    int64_t   y              = 0; // +0x10
    int64_t   z              = 0; // +0x18
    uint32_t  gal_obj_handle = 0; // +0x20
    uint8_t   b24            = 1; // +0x24
    uint8_t   b25            = 0; // +0x25
    uint16_t  pad            = 0;
};

struct MockShip {
    alignas(16) uint8_t raw[0x1100]{};
    MockCoord           coord{};
    const MockShipDesign* design = nullptr;
    bool                valid_20 = true;
    bool                alive    = true;
    bool                exists   = true;
    int64_t             weapon_range = 5000000LL;
};

struct MockEnemyEntry {
    uintptr_t vtable         = 0;
    uint32_t  fleet_handle   = 0xFFFFFFFFu; // +0x08
    uint32_t  country_handle = 0xFFFFFFFFu; // +0x0C
};
static_assert(sizeof(MockEnemyEntry) == 0x10, "16B enemy entry");

struct MockHistoryEntry {
    uintptr_t vtable = 0;
    int32_t   type   = 0;           // +0x08
    uint32_t  handle = 0xFFFFFFFFu; // +0x0C
};
static_assert(sizeof(MockHistoryEntry) == 0x10, "16B history entry");

struct MockFleet {
    alignas(16) uint8_t           raw[0x1380]{};
    MockCoord                     coord{};
    std::vector<uint32_t>         ship_handles;
    std::vector<MockEnemyEntry>   enemies;
};

struct MockCountry {
    uint8_t  raw[0x3000]{};
    uint8_t  policy_sub[0x640]{};
    uint32_t country_val_620 = 100u;

    void init(uint32_t handle, uint32_t val_620) {
        country_val_620 = val_620;
        std::memcpy(raw + 0x20u, &handle, sizeof(uint32_t));
        void* p_sub = policy_sub;
        std::memcpy(raw + 0x2F28u, &p_sub, sizeof(void*));
        std::memcpy(policy_sub + 0x620u, &country_val_620, sizeof(uint32_t));
    }
};

struct MockGalObj {
    uint8_t               raw[0x1290]{};
    std::vector<uint32_t> fleet_handles;

    void init(uint32_t handle) {
        std::memcpy(raw + 0x08u, &handle, sizeof(uint32_t));
    }
    void bind_fleets() {
        const uint32_t* p = fleet_handles.empty() ? nullptr : fleet_handles.data();
        const int32_t cnt = static_cast<int32_t>(fleet_handles.size());
        std::memcpy(raw + 0x1268u, &p, sizeof(void*));
        std::memcpy(raw + 0x1274u, &cnt, sizeof(int32_t));
    }
};

// Virtual method implementations for MockShip & MockFleet
uint8_t __fastcall mock_ship_vfn_is_valid_20(const void* self) {
    const auto* s = reinterpret_cast<const MockShip*>(self);
    return s->valid_20 ? 1u : 0u;
}
const void* __fastcall mock_ship_tgt_get_coord(const void* iface_20) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(iface_20) - 0x20u);
    return &s->coord;
}
uint8_t __fastcall mock_ship_tgt_is_alive(const void* iface_20) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(iface_20) - 0x20u);
    return s->alive ? 1u : 0u;
}
uint8_t __fastcall mock_ship_tgt_exists(const void* iface_20) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(iface_20) - 0x20u);
    return s->exists ? 1u : 0u;
}
const void* __fastcall mock_ship_comp_get_design(const void* iface_518) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(iface_518) - 0x518u);
    return s->design ? s->design->raw : nullptr;
}
const void* __fastcall mock_fleet_get_coord(const void* iface_38) {
    const auto* f = reinterpret_cast<const MockFleet*>(static_cast<const uint8_t*>(iface_38) - 0x38u);
    return &f->coord;
}

uintptr_t g_mock_ship_vtbl[8]{};
uintptr_t g_mock_ship_tgt_vtbl[18]{};
uintptr_t g_mock_ship_comp_vtbl[6]{};
uintptr_t g_mock_fleet_coord_vtbl[4]{};

void init_mock_vtables() {
    g_mock_ship_vtbl[4]       = reinterpret_cast<uintptr_t>(&mock_ship_vfn_is_valid_20); // +0x20
    g_mock_ship_tgt_vtbl[1]   = reinterpret_cast<uintptr_t>(&mock_ship_tgt_get_coord);   // +0x08
    g_mock_ship_tgt_vtbl[14]  = reinterpret_cast<uintptr_t>(&mock_ship_tgt_is_alive);    // +0x70
    g_mock_ship_tgt_vtbl[15]  = reinterpret_cast<uintptr_t>(&mock_ship_tgt_exists);      // +0x78
    g_mock_ship_comp_vtbl[2]  = reinterpret_cast<uintptr_t>(&mock_ship_comp_get_design); // +0x10
    g_mock_fleet_coord_vtbl[1]= reinterpret_cast<uintptr_t>(&mock_fleet_get_coord);      // +0x08
}

// Global mock world state accessed by both reference vanilla functions and Stage 9A detours
struct MockCombatWorld {
    uint8_t        game_state[0x100]{};
    uint8_t*       p_game_state = game_state;

    MockEntityPool ship_pool;
    const uint8_t* p_ship_pool_raw = nullptr;
    MockShip       null_ship{};
    void*          p_null_ship = &null_ship;
    void*          p_null_target_iface = null_ship.raw + 0x20u;

    MockEntityPool fleet_pool;
    const uint8_t* p_fleet_pool_raw = nullptr;
    MockFleet      null_fleet{};
    void*          p_null_fleet = &null_fleet;

    MockEntityPool country_pool;
    const uint8_t* p_country_pool_raw = nullptr;
    MockCountry    null_country{};
    void*          p_null_country = &null_country;

    MockEntityPool galobj_pool;
    const uint8_t* p_galobj_pool_raw = nullptr;
    MockGalObj     null_galobj{};
    void*          p_null_galobj = &null_galobj;

    uint8_t        combat_buff_map[0x30]{};
    uint8_t        in_parallel_block = 0u;
    uint8_t        attack_all_fleets = 0u;

    uint32_t       rng_count         = 1000u;
    uint32_t       rng_seed          = 0x13579BDFu;
    uint32_t       rng_count_mirror  = 1000u;
    uint8_t        rng_allow_unsync  = 1u;
    uint8_t        rng_stack_log     = 0u;
    uint8_t        rng_file_log      = 0u;
    uint8_t        rng_chk_sync      = 0u;

    // Realistic Stellaris v4.6.2 combat targeting defines (scale = 100000)
    int64_t        def_escort_diff_min     = 200000LL;  // 2.0
    int64_t        def_escort_atk_min      = 400000LL;  // 4.0 (Cruisers/Battleships/Titans check escort screen)
    int64_t        def_no_shield_mult      = 150000LL;  // 1.5x vs unshielded
    int64_t        def_shielded_spec_mult  = 50000LL;   // 0.5x vs shielded spec 0x0a
    int64_t        def_low_hull_mult       = 200000LL;  // 2.0x finish-off bonus
    int64_t        def_dist_factor_floor   = 10000LL;   // 0.10 floor
    int64_t        def_dist_penalty_weight = 500LL;     // 0.005 per unit dist
    int64_t        def_size_diff_weight    = 50000LL;   // 0.50
    int64_t        def_atk_size_scale      = 100000LL;  // 1.0
    int64_t        def_low_hull_thresh     = 50000LL;   // 0.50 hull ratio
    int64_t        def_target_size_weight  = 25000LL;   // 0.25
    int64_t        def_target_size_cap     = 1600000LL; // 16.0
    int64_t        def_rng_jitter_weight   = 20000LL;   // 0.20 random jitter
    int64_t        def_sticky_target_mult  = 250000LL;  // 2.5x sticky bonus
    int64_t        def_history_target_mult = 20000LL;   // 0.2x retarget history penalty

    std::atomic<uint64_t> ref_par_for_item_evals{ 0 };
    std::atomic<uint64_t> ref_avg_range_evals{ 0 };
    std::atomic<uint64_t> stack_misaligned_count{ 0 };

    // Installed live detour call targets (fake_exe_base + RVA)
    mts::s9::S9aCombatTargetCache* (__fastcall* fn_build_cache)(mts::s9::S9aCombatTargetCache*, uint8_t*) = nullptr;
    void     (__fastcall* fn_par_for)(void*, void*) = nullptr;
    void     (__fastcall* fn_fleet_micro)(void*, const mts::s9::S9aCombatTargetCache*) = nullptr;
    int64_t* (__fastcall* fn_avg_range)(void*, int64_t*) = nullptr;
    mts::s9::S9aCombatTargetRef* (__fastcall* fn_pick_target)(
        void*, mts::s9::S9aCombatTargetRef*, uint8_t*, const mts::s9::S9aCombatTargetSlice*) = nullptr;
    uint8_t  (__fastcall* fn_score_target)(
        uint8_t*, const mts::s9::S9aTargetInfo64*, const mts::s9::S9aTargetAttr64*, int64_t*, uint8_t) = nullptr;
};

MockCombatWorld* g_world = nullptr;

// Helper to verify 16-byte Win64 ABI stack alignment inside live detoured functions
__forceinline void verify_win64_stack_alignment() noexcept {
    alignas(16) __m128i probe_local{};
    if ((reinterpret_cast<uintptr_t>(&probe_local) & 0xFu) != 0u) {
        g_world->stack_misaligned_count.fetch_add(1u, std::memory_order_relaxed);
    } else {
        _mm_store_si128(&probe_local, _mm_set1_epi32(0x46209281));
    }
}

void* __fastcall mock_operator_new(size_t sz) { return std::malloc(sz ? sz : 1u); }
void  __fastcall mock_operator_delete(void* p) { std::free(p); }

void __fastcall mock_combat_cache_dtor(mts::s9::S9aCombatTargetCache* c) {
    if (!c) return;
    auto f = [](mts::s9::S9aPdxArrayRaw& a) {
        if (a.data) { std::free(a.data); a.data = nullptr; }
        a.size = 0; a.capacity = 0;
    };
    f(c->target_attrs); f(c->target_infos);
    f(c->arr4); f(c->arr3); f(c->arr2); f(c->arr1); f(c->arr0);
}

MockShip* mock_lookup_ship(uint32_t handle) {
    const uint32_t idx = handle & 0x00FFFFFFu;
    if (idx < g_world->ship_pool.capacity) {
        auto* s = static_cast<MockShip*>(const_cast<void*>(g_world->ship_pool.slots[idx * 2u + 1u]));
        if (s && *reinterpret_cast<const uint32_t*>(s->raw + 0x18u) == handle) return s;
    }
    return &g_world->null_ship;
}

MockFleet* mock_lookup_fleet(uint32_t handle) {
    const uint32_t idx = handle & 0x00FFFFFFu;
    if (idx < g_world->fleet_pool.capacity) {
        auto* f = static_cast<MockFleet*>(const_cast<void*>(g_world->fleet_pool.slots[idx * 2u + 1u]));
        if (f && *reinterpret_cast<const uint32_t*>(f->raw + 0x30u) == handle) return f;
    }
    return &g_world->null_fleet;
}

MockCountry* mock_lookup_country(uint32_t handle) {
    const uint32_t idx = handle & 0x00FFFFFFu;
    if (idx < g_world->country_pool.capacity) {
        auto* c = static_cast<MockCountry*>(const_cast<void*>(g_world->country_pool.slots[idx * 2u + 1u]));
        if (c && *reinterpret_cast<const uint32_t*>(c->raw + 0x20u) == handle) return c;
    }
    return &g_world->null_country;
}

MockGalObj* mock_lookup_galobj(uint32_t handle) {
    const uint32_t idx = handle & 0x00FFFFFFu;
    if (idx < g_world->galobj_pool.capacity) {
        auto* g = static_cast<MockGalObj*>(const_cast<void*>(g_world->galobj_pool.slots[idx * 2u + 1u]));
        if (g && *reinterpret_cast<const uint32_t*>(g->raw + 0x08u) == handle) return g;
    }
    return &g_world->null_galobj;
}

void* __fastcall mock_resolve_target_iface(int32_t type, uint32_t id) {
    if (type == 0) {
        MockShip* s = mock_lookup_ship(id);
        return s->raw + 0x20u;
    }
    return g_world->p_null_target_iface;
}

void* __fastcall mock_ship_get_fleet(const void* ship) {
    const uint32_t fh = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(ship) + 0xA58u);
    return mock_lookup_fleet(fh)->raw;
}

uint32_t __fastcall mock_get_random_int(const char*, int32_t) {
    const uint32_t c = g_world->rng_count;
    const uint32_t val = mts::s9::s9a_eval_random_at(g_world->rng_seed, c);
    g_world->rng_count = c + 1u;
    g_world->rng_count_mirror = c + 1u;
    return val;
}

// ============================================================================
// Exact Reference Vanilla Implementations (Executed via Original Trampolines!)
// ============================================================================

struct RefParRange {
    void*   task_pool;
    int32_t grain_min;
    int32_t begin_idx;
    int32_t end_idx;
    int32_t num_threads;
    int32_t chunk_size;
    int32_t mode;
};

struct RefParClosure {
    void*                          p_target_infos;
    mts::s9::S9aCombatTargetCache* p_cache;
    const int64_t*                 p_fleet_xy;
};

void __fastcall ref_target_cache_parallel_for(void* range_desc, void* closure) {
    verify_win64_stack_alignment();
    const auto* rng = static_cast<const RefParRange*>(range_desc);
    const auto* cls = static_cast<const RefParClosure*>(closure);
    auto* infos = static_cast<mts::s9::S9aTargetInfo64*>(cls->p_cache->target_infos.data);
    auto* attrs = static_cast<mts::s9::S9aTargetAttr64*>(cls->p_cache->target_attrs.data);
    const int64_t fx = cls->p_fleet_xy[0];
    const int64_t fy = cls->p_fleet_xy[1];

    for (int32_t i = rng->begin_idx; i < rng->end_idx; ++i) {
        g_world->ref_par_for_item_evals.fetch_add(1u, std::memory_order_relaxed);
        MockShip* s = mock_lookup_ship(infos[i].ship_handle);
        const uint32_t cval  = attrs[i].country_val_38;
        const uint16_t cflag = attrs[i].cloak_flags_3c;

        // Exact 0x00bb5fc0
        const MockShipSize* sz = s->design ? s->design->entries[0].sz : nullptr;
        infos[i].p_ship_size    = sz ? sz->raw : nullptr;
        infos[i].coord_vtable   = 0x2534610ULL;
        infos[i].x              = s->coord.x;
        infos[i].y              = s->coord.y;
        infos[i].z              = s->coord.z;
        infos[i].gal_obj_handle = s->coord.gal_obj_handle;
        infos[i].coord_b24      = s->coord.b24;
        infos[i].coord_b25      = s->coord.b25;
        infos[i].pad_2e         = 0u;
        infos[i].manhattan_dist = mts::s9::s9a_exact_manhattan(fx, fy, s->coord.x, s->coord.y);
        infos[i].ship_handle    = *reinterpret_cast<const uint32_t*>(s->raw + 0x18u);
        infos[i].pad_3c         = 0u;

        // Exact 0x00bb5ef0
        std::memset(attrs[i].raw_00, 0, sizeof(attrs[i].raw_00));
        const int64_t ship_attr_f20 = *reinterpret_cast<const int64_t*>(s->raw + 0xF20u);
        attrs[i].attr_mult_30   = 100000LL + ship_attr_f20 + static_cast<int64_t>(cval) * 100LL;
        attrs[i].country_val_38 = cval;
        attrs[i].cloak_flags_3c = static_cast<uint16_t>(cflag | 0x40u);
        attrs[i].pad_3e         = 0u;
    }
}

mts::s9::S9aCombatTargetCache* __fastcall ref_build_combat_target_cache(
    mts::s9::S9aCombatTargetCache* out,
    uint8_t*                       fleet_raw)
{
    verify_win64_stack_alignment();
    auto init_empty_arr = [](mts::s9::S9aPdxArrayRaw& a, uintptr_t vt) {
        a.vtable = vt; a.data = nullptr; a.capacity = 0; a.size = 0;
    };
    init_empty_arr(out->arr0, 0x24e8370ULL);
    init_empty_arr(out->arr1, 0x24e8370ULL);
    init_empty_arr(out->arr2, 0x24e8370ULL);
    init_empty_arr(out->arr3, 0x24e8370ULL);
    init_empty_arr(out->arr4, 0x24e8370ULL);
    init_empty_arr(out->target_infos, 0x2537f10ULL);
    init_empty_arr(out->target_attrs, 0x2537ef0ULL);
    out->flags_a8 = 0u;

    if (!fleet_raw) return out;

    const uint32_t sys_h = *reinterpret_cast<const uint32_t*>(fleet_raw + 0x5A8u);
    MockGalObj* sys = mock_lookup_galobj(sys_h);

    int32_t total_ships = 0;
    for (uint32_t fh : sys->fleet_handles) {
        MockFleet* f = mock_lookup_fleet(fh);
        total_ships += *reinterpret_cast<const int32_t*>(f->raw + 0x32Cu);
    }

    const uint32_t my_owner = *reinterpret_cast<const uint32_t*>(fleet_raw + 0x448u);
    const uint32_t my_ctrl  = *reinterpret_cast<const uint32_t*>(fleet_raw + 0x44Cu);

    // Match vanilla 0x00bb60b0 pre-sized dummy prefix [0 .. total_ships)
    std::vector<mts::s9::S9aTargetInfo64> infos(static_cast<size_t>(total_ships));
    std::vector<mts::s9::S9aTargetAttr64> attrs(static_cast<size_t>(total_ships));
    for (int32_t i = 0; i < total_ships; ++i) {
        infos[static_cast<size_t>(i)].coord_vtable   = 0x2534610ULL;
        infos[static_cast<size_t>(i)].gal_obj_handle = 0xFFFFFFFFu;
        infos[static_cast<size_t>(i)].ship_handle    = 0xFFFFFFFFu;
        attrs[static_cast<size_t>(i)].country_val_38 = 0x25Fu;
        attrs[static_cast<size_t>(i)].cloak_flags_3c = 0u;
    }

    std::vector<uint32_t> v0, v1, v2, v3;
    uint16_t flags_a8 = 0x70u;

    const int32_t my_enemy_cnt = *reinterpret_cast<const int32_t*>(fleet_raw + 0x7B4u);
    const auto*   my_enemies   = *reinterpret_cast<const MockEnemyEntry* const*>(fleet_raw + 0x7A8u);

    for (uint32_t fh : sys->fleet_handles) {
        MockFleet* f = mock_lookup_fleet(fh);
        if (*reinterpret_cast<const int32_t*>(f->raw + 0x690u) == 4) continue;
        const uint8_t* other_810 = *reinterpret_cast<const uint8_t* const*>(f->raw + 0x810u);
        if (!other_810 || *reinterpret_cast<const int32_t*>(other_810 + 0x32Cu) == 0) continue;
        if (*reinterpret_cast<const int32_t*>(f->raw + 0x7B4u) == 0) continue;

        const int32_t f_ships = *reinterpret_cast<const int32_t*>(f->raw + 0x32Cu);
        if (f_ships != 0) {
            const int32_t rem  = f_ships - *reinterpret_cast<const int32_t*>(f->raw + 0x1340u);
            const int32_t dcnt = *reinterpret_cast<const int32_t*>(f->raw + 0x134Cu);
            if (dcnt > 0 && dcnt >= rem) continue;
        }

        const uint32_t other_fh = *reinterpret_cast<const uint32_t*>(f->raw + 0x30u);
        bool is_hostile = (g_world->attack_all_fleets != 0u);
        for (int32_t e = 0; e < my_enemy_cnt; ++e) {
            if (my_enemies[e].fleet_handle == other_fh) {
                is_hostile = true;
                break;
            }
        }

        const uint32_t other_owner = *reinterpret_cast<const uint32_t*>(f->raw + 0x448u);
        const uint32_t other_ctrl  = *reinterpret_cast<const uint32_t*>(f->raw + 0x44Cu);
        // Allied/friendly when same empire alliance group (owner % 2 == my_owner % 2 && !is_hostile && owner == my_owner)
        const bool is_friendly = (other_owner == my_owner);
        if (!is_hostile && !is_friendly && my_owner != other_owner && my_ctrl != other_ctrl) {
            continue;
        }

        MockCountry* oc = mock_lookup_country(other_owner);
        const uint32_t cval = oc->country_val_620;
        const uint16_t cloak_bit = ((f->raw[0x1278u] & 0xC0u) != 0u) ? 8u : 0u;
        const uint16_t pair_mask = static_cast<uint16_t>(2u | cloak_bit);
        flags_a8 = static_cast<uint16_t>(flags_a8 | pair_mask);

        const uint32_t* sh_arr = *reinterpret_cast<const uint32_t* const*>(f->raw + 0x320u);
        for (int32_t s_i = 0; s_i < f_ships; ++s_i) {
            MockShip* s = mock_lookup_ship(sh_arr[s_i]);
            if (!s->alive) continue;
            const uint32_t sf = *reinterpret_cast<const uint32_t*>(s->raw + 0x510u);
            if (((sf >> 5) & 1u) != 0u || ((sf >> 8) & 1u) != 0u) continue;

            const uint32_t idx = static_cast<uint32_t>(infos.size());
            mts::s9::S9aTargetInfo64 inf{};
            inf.coord_vtable   = 0x2534610ULL;
            inf.gal_obj_handle = 0xFFFFFFFFu;
            inf.ship_handle    = sh_arr[s_i];
            infos.push_back(inf);

            mts::s9::S9aTargetAttr64 att{};
            att.country_val_38 = cval;
            att.cloak_flags_3c = pair_mask;
            attrs.push_back(att);

            if (is_hostile)            v0.push_back(idx);
            if (is_friendly)           v1.push_back(idx);
            if (my_owner == other_owner) v2.push_back(idx);
            if (my_ctrl == other_ctrl)   v3.push_back(idx);
        }
    }

    auto assign_vec = [](mts::s9::S9aPdxArrayRaw& dst, uintptr_t vt, const auto& vec) {
        dst.vtable = vt;
        const int32_t n = static_cast<int32_t>(vec.size());
        if (n <= 0) { dst.data = nullptr; dst.capacity = 0; dst.size = 0; return; }
        const size_t nb = vec.size() * sizeof(vec[0]);
        dst.data = mock_operator_new(nb);
        std::memcpy(dst.data, vec.data(), nb);
        dst.capacity = n;
        dst.size     = n;
    };

    assign_vec(out->arr0, 0x24e8370ULL, v0);
    assign_vec(out->arr1, 0x24e8370ULL, v1);
    assign_vec(out->arr2, 0x24e8370ULL, v2);
    assign_vec(out->arr3, 0x24e8370ULL, v3);
    assign_vec(out->target_infos, 0x2537f10ULL, infos);
    assign_vec(out->target_attrs, 0x2537ef0ULL, attrs);
    out->flags_a8 = flags_a8;

    const auto* f_obj = reinterpret_cast<const MockFleet*>(fleet_raw);
    const int64_t fxy[2] = { f_obj->coord.x, f_obj->coord.y };

    RefParRange rng{};
    rng.grain_min   = 1;
    rng.begin_idx   = 0;
    rng.end_idx     = out->target_infos.size;
    rng.num_threads = 8;
    rng.chunk_size  = (std::max)(1, (rng.end_idx / 8) / 3);
    rng.mode        = 1;

    RefParClosure cls{};
    cls.p_target_infos = &out->target_infos;
    cls.p_cache        = out;
    cls.p_fleet_xy     = fxy;

    // Call through detoured 0x00bb9ab0 entry just like real 0x00bb60b0 -> 0x00bb712a!
    g_world->fn_par_for(&rng, &cls);

    // Check indiscriminate ship flag (bit 15) on fleet's own ships
    const int32_t my_scnt = *reinterpret_cast<const int32_t*>(fleet_raw + 0x32Cu);
    const uint32_t* my_sh = *reinterpret_cast<const uint32_t* const*>(fleet_raw + 0x320u);
    bool has_indisc = false;
    for (int32_t i = 0; i < my_scnt; ++i) {
        MockShip* ms = mock_lookup_ship(my_sh[i]);
        if (((*reinterpret_cast<const uint32_t*>(ms->raw + 0x510u) >> 15) & 1u) != 0u) {
            has_indisc = true;
            break;
        }
    }
    if (has_indisc) {
        std::vector<uint32_t> v4 = v0;
        v4.insert(v4.end(), v1.begin(), v1.end());
        assign_vec(out->arr4, 0x24e8370ULL, v4);
    }

    return out;
}

int64_t* __fastcall ref_get_avg_combat_range(void* comp, int64_t* out_range) {
    verify_win64_stack_alignment();
    g_world->ref_avg_range_evals.fetch_add(1u, std::memory_order_relaxed);
    const uint8_t* fleet_raw = *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(comp) + 0x78u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(fleet_raw + 0x32Cu);
    if (cnt == 0) {
        *out_range = static_cast<int64_t>(0x00000000FFFFFFFFULL);
        return out_range;
    }
    const uint32_t* sh = *reinterpret_cast<const uint32_t* const*>(fleet_raw + 0x320u);
    int64_t sum = 0;
    for (int32_t i = 0; i < cnt; ++i) {
        MockShip* s = mock_lookup_ship(sh[i]);
        sum += s->weapon_range;
    }
    *out_range = mts::s9::s9a_fixed_div_exact(sum, static_cast<int64_t>(cnt) * 100000LL);
    return out_range;
}

uint8_t __fastcall ref_score_primary_target(
    uint8_t*                        attacker_raw,
    const mts::s9::S9aTargetInfo64* info,
    const mts::s9::S9aTargetAttr64* attr,
    int64_t*                        out_score,
    uint8_t                         use_random_jitter)
{
    verify_win64_stack_alignment();
    MockShip* target = mock_lookup_ship(info->ship_handle);
    if (!target->alive) return 0u;
    const uint32_t tf = *reinterpret_cast<const uint32_t*>(target->raw + 0x510u);
    if (((tf >> 5) & 1u) != 0u || ((tf >> 8) & 1u) != 0u) return 0u;

    auto* attacker = reinterpret_cast<MockShip*>(attacker_raw);
    if (mock_lookup_galobj(target->coord.gal_obj_handle) != mock_lookup_galobj(attacker->coord.gal_obj_handle)) {
        return 0u;
    }

    const int32_t ct_type = *reinterpret_cast<const int32_t*>(attacker_raw + 0xF00u);
    const uint32_t ct_id  = *reinterpret_cast<const uint32_t*>(attacker_raw + 0xF04u);
    MockShip* cur_tgt = &g_world->null_ship;
    if (ct_type == 0 && ct_id != 0xFFFFFFFFu) {
        MockShip* cand = mock_lookup_ship(ct_id);
        if (cand->exists) cur_tgt = cand;
    }
    const bool is_cur_tgt = cur_tgt->valid_20 && (target == cur_tgt);

    const int64_t sz_val = info->p_ship_size
        ? *reinterpret_cast<const int64_t*>(static_cast<const uint8_t*>(info->p_ship_size) + 0x6A8u)
        : 0LL;
    const int64_t clamped_sz = (std::min)(sz_val, g_world->def_target_size_cap);
    int64_t denom1 = mts::s9::s9a_fixed_mul_exact(clamped_sz, g_world->def_target_size_weight) + 100000LL;
    if (denom1 < 100000LL) denom1 = 100000LL;
    int64_t score = (denom1 == 0) ? static_cast<int64_t>(0x00000000FFFFFFFFULL) : (0x2540be400LL / denom1);
    *out_score = score;

    const int64_t atk_val = mts::s9::s9a_fixed_mul_exact(
        *reinterpret_cast<const int64_t*>(attacker_raw + 0x8A8u), g_world->def_atk_size_scale);
    const int64_t tgt_val = mts::s9::s9a_compute_ship_combat_val_div100(
        *reinterpret_cast<const int64_t*>(target->raw + 0x628u));
    const int64_t diff = tgt_val - atk_val;

    if (diff > 0) {
        const MockShipSize* atk_sz = attacker->design ? attacker->design->entries[0].sz : nullptr;
        const int64_t atk_sz_6a8 = atk_sz ? *reinterpret_cast<const int64_t*>(atk_sz->raw + 0x6A8u) : 0LL;
        if (atk_sz_6a8 >= g_world->def_escort_atk_min && diff >= g_world->def_escort_diff_min) {
            MockFleet* tfleet = mock_lookup_fleet(*reinterpret_cast<const uint32_t*>(target->raw + 0xA58u));
            const int32_t fcnt = *reinterpret_cast<const int32_t*>(tfleet->raw + 0x32Cu);
            const uint32_t* fsh = *reinterpret_cast<const uint32_t* const*>(tfleet->raw + 0x320u);
            for (int32_t k = 0; k < fcnt; ++k) {
                MockShip* esc = mock_lookup_ship(fsh[k]);
                const int64_t ev = mts::s9::s9a_compute_ship_combat_val_div100(
                    *reinterpret_cast<const int64_t*>(esc->raw + 0x628u));
                if ((ev - atk_val) < g_world->def_escort_diff_min) {
                    return 0u;
                }
            }
        }
        int64_t denom2 = mts::s9::s9a_fixed_mul_exact(diff, g_world->def_size_diff_weight) + 100000LL;
        if (denom2 < 100000LL) denom2 = 100000LL;
        score = mts::s9::s9a_fixed_div_exact(score, denom2);
        *out_score = score;
    }

    int64_t dfac = 100000LL - mts::s9::s9a_fixed_mul_exact(info->manhattan_dist, g_world->def_dist_penalty_weight);
    if (dfac < g_world->def_dist_factor_floor) dfac = g_world->def_dist_factor_floor;
    score = mts::s9::s9a_fixed_mul_exact(score, dfac);
    score = mts::s9::s9a_fixed_mul_exact(score, attr->attr_mult_30);
    *out_score = score;

    const int64_t max_h = *reinterpret_cast<const int64_t*>(target->raw + 0xFB8u);
    const int64_t cur_h = *reinterpret_cast<const int64_t*>(target->raw + 0xB00u);
    const int64_t h_rat = (max_h <= 0) ? 0LL : mts::s9::s9a_fixed_div_exact(cur_h, max_h);
    if (h_rat < g_world->def_low_hull_thresh) {
        score = mts::s9::s9a_fixed_mul_exact(score, g_world->def_low_hull_mult);
        *out_score = score;
    }

    const int64_t cur_sh = *reinterpret_cast<const int64_t*>(target->raw + 0x5E8u);
    if (cur_sh <= 0) {
        score = mts::s9::s9a_fixed_mul_exact(score, g_world->def_no_shield_mult);
        *out_score = score;
    } else if (target->raw[0x980u] == 0x0Au && !is_cur_tgt) {
        score = mts::s9::s9a_fixed_mul_exact(score, g_world->def_shielded_spec_mult);
        *out_score = score;
    }

    if (use_random_jitter != 0u) {
        const uint32_t rnd = mock_get_random_int("targeting.cpp", 0x1BA);
        const int64_t rem  = static_cast<int64_t>(static_cast<int32_t>(rnd) % 100000);
        const int64_t jit  = mts::s9::s9a_fixed_mul_exact(g_world->def_rng_jitter_weight, rem) + 100000LL;
        score = mts::s9::s9a_fixed_mul_exact(score, jit);
        *out_score = score;
    }
    return 1u;
}

mts::s9::S9aCombatTargetRef* __fastcall ref_pick_ship_primary_target(
    void*                               target_history,
    mts::s9::S9aCombatTargetRef*        out_ref,
    uint8_t*                            attacker_raw,
    const mts::s9::S9aCombatTargetSlice* slice)
{
    verify_win64_stack_alignment();
    auto* attacker = reinterpret_cast<MockShip*>(attacker_raw);
    const uint32_t af = *reinterpret_cast<const uint32_t*>(attacker_raw + 0x510u);
    const int32_t retarget_mode = (((af >> 15) & 1u) != 0u)
        ? 1
        : *reinterpret_cast<const int32_t*>(attacker->design->raw + 0x128u);

    const int32_t ct_type = *reinterpret_cast<const int32_t*>(attacker_raw + 0xF00u);
    const uint32_t ct_id  = *reinterpret_cast<const uint32_t*>(attacker_raw + 0xF04u);
    MockShip* cur_tgt = &g_world->null_ship;
    if (ct_type == 0 && ct_id != 0xFFFFFFFFu) {
        MockShip* cand = mock_lookup_ship(ct_id);
        if (cand->exists) cur_tgt = cand;
    }

    bool has_valid_cur = false;
    if (cur_tgt->valid_20 && cur_tgt->alive) {
        const uint32_t ctf = *reinterpret_cast<const uint32_t*>(cur_tgt->raw + 0x510u);
        if (((ctf >> 5) & 1u) == 0u && ((ctf >> 8) & 1u) == 0u) {
            has_valid_cur = true;
            if (mock_lookup_galobj(cur_tgt->coord.gal_obj_handle) ==
                mock_lookup_galobj(attacker->coord.gal_obj_handle))
            {
                const uint32_t day_c = *reinterpret_cast<const uint32_t*>(g_world->game_state + 0xC4u);
                const uint32_t subt  = *reinterpret_cast<const uint32_t*>(g_world->game_state + 0x08u);
                const uint32_t atk_h = *reinterpret_cast<const uint32_t*>(attacker_raw + 0x18u);
                const uint32_t per   = (retarget_mode == 1) ? 50u : 10u;
                if (((day_c * 10u + subt + atk_h) % per) != 0u) {
                    out_ref->vtable = 0x2528b70ULL;
                    out_ref->type   = 0;
                    out_ref->handle = *reinterpret_cast<const uint32_t*>(cur_tgt->raw + 0x18u);
                    return out_ref;
                }
            }
        }
    }

    int64_t  best_score  = -100000LL;
    uint32_t best_handle = 0xFFFFFFFFu;
    const uint32_t atk_h = *reinterpret_cast<const uint32_t*>(attacker_raw + 0x18u);
    const uint32_t cur_h = *reinterpret_cast<const uint32_t*>(cur_tgt->raw + 0x18u);

    if (slice && slice->idx_begin != slice->idx_end) {
        for (const uint32_t* p = slice->idx_begin; p != slice->idx_end; ++p) {
            const int32_t cidx = static_cast<int32_t>(*p);
            const auto* inf = slice->infos_begin + cidx;
            if (inf->ship_handle == atk_h) continue;
            const auto* att = slice->attrs_begin + cidx;
            int64_t sc = 0;
            // Call through detoured 0x00bb7bd0 entry just like real 0x00bb7720 -> 0x00bb7975!
            if (g_world->fn_score_target(attacker_raw, inf, att, &sc, 1u) == 0u) continue;

            if (has_valid_cur && retarget_mode == 0 && inf->ship_handle == cur_h) {
                sc = mts::s9::s9a_fixed_mul_exact(sc, g_world->def_sticky_target_mult);
            }
            if (sc <= best_score) continue;

            if (retarget_mode == 1 && target_history) {
                const auto* hbase = static_cast<const uint8_t*>(target_history);
                const int32_t hcnt = *reinterpret_cast<const int32_t*>(hbase + 0x2Cu);
                const auto* entries = *reinterpret_cast<const MockHistoryEntry* const*>(hbase + 0x20u);
                bool found = false;
                for (int32_t k = 0; k < hcnt; ++k) {
                    if (entries[k].type == 0 && entries[k].handle == inf->ship_handle) {
                        found = true;
                        break;
                    }
                }
                if (found) {
                    sc = mts::s9::s9a_fixed_mul_exact(sc, g_world->def_history_target_mult);
                    if (sc <= best_score) continue;
                }
            }
            best_score  = sc;
            best_handle = inf->ship_handle;
        }
    }

    out_ref->vtable = 0x2528b70ULL;
    out_ref->type   = 0;
    out_ref->handle = best_handle;
    return out_ref;
}

void __fastcall ref_fleet_combat_micro_update(
    void*                                comp,
    const mts::s9::S9aCombatTargetCache* cache)
{
    verify_win64_stack_alignment();
    uint8_t* fleet_raw = *reinterpret_cast<uint8_t* const*>(static_cast<uint8_t*>(comp) + 0x78u);

    // 1. Mimic 0x00e955bd, 0x00e958b5, and 0x00e958d0..0x00e9593c quadratic GetAverageCombatRange calls!
    int64_t r_self1 = 0, r_self2 = 0;
    g_world->fn_avg_range(comp, &r_self1);
    g_world->fn_avg_range(comp, &r_self2);
    int64_t max_r = r_self2;
    const int32_t ecnt = *reinterpret_cast<const int32_t*>(fleet_raw + 0x7B4u);
    const auto*   enem = *reinterpret_cast<const MockEnemyEntry* const*>(fleet_raw + 0x7A8u);
    for (int32_t e = 0; e < ecnt; ++e) {
        MockFleet* ef = mock_lookup_fleet(enem[e].fleet_handle);
        int64_t er = 0;
        g_world->fn_avg_range(ef->raw + 0x798u, &er);
        if (er > max_r) max_r = er;
    }

    // 2. Mimic 0x00e95bc0 -> 0x00bb7720 across every ship in this fleet!
    const int32_t scnt = *reinterpret_cast<const int32_t*>(fleet_raw + 0x32Cu);
    const uint32_t* sh = *reinterpret_cast<const uint32_t* const*>(fleet_raw + 0x320u);
    for (int32_t i = 0; i < scnt; ++i) {
        MockShip* s = mock_lookup_ship(sh[i]);
        if (!s->valid_20 || !s->alive) continue;
        const uint32_t sf = *reinterpret_cast<const uint32_t*>(s->raw + 0x510u);
        if (((sf >> 5) & 1u) != 0u || ((sf >> 8) & 1u) != 0u) continue;
        if (*reinterpret_cast<const int32_t*>(s->raw + 0x1078u) != -1) continue;

        const bool indisc = (((sf >> 15) & 1u) != 0u);
        const auto& idx_arr = indisc ? cache->arr4 : cache->arr0;

        mts::s9::S9aCombatTargetSlice slice{};
        slice.idx_begin   = static_cast<const uint32_t*>(idx_arr.data);
        slice.idx_end     = slice.idx_begin + idx_arr.size;
        slice.infos_begin = static_cast<const mts::s9::S9aTargetInfo64*>(cache->target_infos.data);
        slice.infos_end   = slice.infos_begin + cache->target_infos.size;
        slice.attrs_begin = static_cast<const mts::s9::S9aTargetAttr64*>(cache->target_attrs.data);
        slice.attrs_end   = slice.attrs_begin + cache->target_attrs.size;

        mts::s9::S9aCombatTargetRef picked{};
        g_world->fn_pick_target(s->raw + 0xEF0u, &picked, s->raw, &slice);
        std::memcpy(s->raw + 0xF00u, &picked.type, sizeof(int32_t));
        std::memcpy(s->raw + 0xF04u, &picked.handle, sizeof(uint32_t));
    }
}

// ============================================================================
// Synthetic Executable Prologue Stub Emitter (Exact v4.6.2 12B Prologues!)
// ============================================================================

void write_prologue_stub(
    uint8_t*       base,
    uint32_t       rva,
    const uint8_t* sig12,
    const uint8_t* undo_bytes,
    size_t         undo_len,
    void*          target_fn)
{
    uint8_t* page = base + (rva & ~0xFFFu);
    VirtualAlloc(page, 0x2000u, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    uint8_t* dst = base + rva;
    std::memcpy(dst, sig12, 12u);
    size_t p = 12u;
    if (undo_len > 0) {
        std::memcpy(dst + p, undo_bytes, undo_len);
        p += undo_len;
    }
    // FF 25 00 00 00 00 <abs64>
    dst[p++] = 0xFFu;
    dst[p++] = 0x25u;
    dst[p++] = 0x00u;
    dst[p++] = 0x00u;
    dst[p++] = 0x00u;
    dst[p++] = 0x00u;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(target_fn);
    std::memcpy(dst + p, &addr, sizeof(uintptr_t));
    p += sizeof(uintptr_t);
    FlushInstructionCache(GetCurrentProcess(), dst, p);
}

// ============================================================================
// [Test 3] Full Live Detour Battle Simulation + Parallel Worker + VERIFY=all
// ============================================================================

void run_test_live_detours_parallel_battle_and_verify(bool batch, bool slots = false, bool verify = true) {
    std::printf("\n[Test 3] Synthetic battle, slot RNG=%d verification=%d\n", slots, verify);

    init_mock_vtables();
    auto world = std::make_unique<MockCombatWorld>();
    g_world = world.get();

    // Reserve 16 MB virtual address window and commit only the exact 6 detour pages (~24 KB RAM)
    uint8_t* fake_exe = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x01000000u, MEM_RESERVE, PAGE_NOACCESS));
    check_cond(fake_exe != nullptr, "Reserved synthetic 16MB PE window for exact-RVA detours");
    if (!fake_exe) return;
    mts::hook_engine_init(reinterpret_cast<uintptr_t>(fake_exe));

    const mts::s9::S9aPhase4VerifyEntry* vtable = nullptr;
    mts::s9::get_s9a_phase4_fleet_verify_table(&vtable);

    // Exact balanced undo sequences matching any push in bytes [5..11] of each 12-byte v4.6.2 prologue:
    //   0: 0x00bb60b0 -> byte 11 is `55` (push rbp) -> undo `5d` (pop rbp)
    //   1: 0x00bb9ab0 -> bytes 10..11 are `4c 89` -> complete `4c 24 20` (mov [rsp+20h], r9)
    //   2: 0x00e95320 -> bytes 5..11 push rbp,rsi,rdi,r12,r13 -> undo pop r13,r12,rdi,rsi,rbp
    //   3: 0x00e9ad60 -> bytes 10..11 push rsi,rdi -> undo pop rdi,rsi
    //   4: 0x00bb7720 -> bytes 10..11 push rbp,rdi -> undo pop rdi,rbp
    //   5: 0x00bb7bd0 -> bytes 10..11 push rbx,rdi -> undo pop rdi,rbx
    const uint8_t undo0[] = { 0x5Du };
    const uint8_t undo1[] = { 0x4Cu, 0x24u, 0x20u };
    const uint8_t undo2[] = { 0x41u, 0x5Du, 0x41u, 0x5Cu, 0x5Fu, 0x5Eu, 0x5Du };
    const uint8_t undo3[] = { 0x5Fu, 0x5Eu };
    const uint8_t undo4[] = { 0x5Fu, 0x5Du };
    const uint8_t undo5[] = { 0x5Fu, 0x5Bu };

    write_prologue_stub(fake_exe, vtable[0].rva, vtable[0].expected_bytes, undo0, sizeof(undo0), reinterpret_cast<void*>(&ref_build_combat_target_cache));
    write_prologue_stub(fake_exe, vtable[1].rva, vtable[1].expected_bytes, undo1, sizeof(undo1), reinterpret_cast<void*>(&ref_target_cache_parallel_for));
    write_prologue_stub(fake_exe, vtable[2].rva, vtable[2].expected_bytes, undo2, sizeof(undo2), reinterpret_cast<void*>(&ref_fleet_combat_micro_update));
    write_prologue_stub(fake_exe, vtable[3].rva, vtable[3].expected_bytes, undo3, sizeof(undo3), reinterpret_cast<void*>(&ref_get_avg_combat_range));
    write_prologue_stub(fake_exe, vtable[4].rva, vtable[4].expected_bytes, undo4, sizeof(undo4), reinterpret_cast<void*>(&ref_pick_ship_primary_target));
    write_prologue_stub(fake_exe, vtable[5].rva, vtable[5].expected_bytes, undo5, sizeof(undo5), reinterpret_cast<void*>(&ref_score_primary_target));

    world->fn_build_cache  = reinterpret_cast<decltype(world->fn_build_cache)>(fake_exe + vtable[0].rva);
    world->fn_par_for      = reinterpret_cast<decltype(world->fn_par_for)>(fake_exe + vtable[1].rva);
    world->fn_fleet_micro  = reinterpret_cast<decltype(world->fn_fleet_micro)>(fake_exe + vtable[2].rva);
    world->fn_avg_range    = reinterpret_cast<decltype(world->fn_avg_range)>(fake_exe + vtable[3].rva);
    world->fn_pick_target  = reinterpret_cast<decltype(world->fn_pick_target)>(fake_exe + vtable[4].rva);
    world->fn_score_target = reinterpret_cast<decltype(world->fn_score_target)>(fake_exe + vtable[5].rva);

    // Initialize null sentinels
    auto init_ship_vtbls = [](MockShip& s, uint32_t handle, bool valid_obj, bool is_alive, bool does_exist) {
        const uintptr_t* p_sv  = g_mock_ship_vtbl;
        const uintptr_t* p_tv  = g_mock_ship_tgt_vtbl;
        const uintptr_t* p_cv  = g_mock_ship_comp_vtbl;
        std::memcpy(s.raw + 0x00u, &p_sv, sizeof(void*));
        std::memcpy(s.raw + 0x18u, &handle, sizeof(uint32_t));
        std::memcpy(s.raw + 0x20u, &p_tv, sizeof(void*));
        int32_t tgt_type_0 = 0;
        std::memcpy(s.raw + 0x28u, &tgt_type_0, sizeof(int32_t));
        std::memcpy(s.raw + 0x518u, &p_cv, sizeof(void*));
        int32_t neg1 = -1;
        int32_t type3 = 3;
        uint32_t u_neg1 = 0xFFFFFFFFu;
        std::memcpy(s.raw + 0x1078u, &neg1, sizeof(int32_t));
        std::memcpy(s.raw + 0xF00u, &type3, sizeof(int32_t));
        std::memcpy(s.raw + 0xF04u, &u_neg1, sizeof(uint32_t));
        s.valid_20 = valid_obj;
        s.alive    = is_alive;
        s.exists   = does_exist;
    };

    MockShipSize size_corvette{}, size_cruiser{}, size_battleship{}, size_titan{};
    size_corvette.set_val(100000LL);    // 1.0
    size_cruiser.set_val(400000LL);     // 4.0
    size_battleship.set_val(800000LL);  // 8.0
    size_titan.set_val(1600000LL);      // 16.0

    MockShipDesign design_corv{}, design_cruis{}, design_bship{}, design_titan_hist{};
    design_corv.init(&size_corvette, 0);
    design_cruis.init(&size_cruiser, 0);
    design_bship.init(&size_battleship, 0);
    design_titan_hist.init(&size_titan, 1); // retarget_mode == 1 (uses target_history penalty!)

    init_ship_vtbls(world->null_ship, 0xFFFFFFFFu, false, false, false);
    world->null_ship.design = &design_corv;
    world->null_ship.coord.x = -1234500LL;
    world->null_ship.coord.y = 678900LL;
    world->null_ship.coord.gal_obj_handle = 0xFFFFFFFFu;
    int32_t null_type_3 = 3;
    std::memcpy(world->null_ship.raw + 0x28u, &null_type_3, sizeof(int32_t));

    const uintptr_t* p_fv = g_mock_fleet_coord_vtbl;
    std::memcpy(world->null_fleet.raw + 0x38u, &p_fv, sizeof(void*));
    uint32_t u_neg1 = 0xFFFFFFFFu;
    std::memcpy(world->null_fleet.raw + 0x30u, &u_neg1, sizeof(uint32_t));
    world->null_country.init(0xFFFFFFFFu, 0u);
    world->null_galobj.init(0xFFFFFFFFu);

    // Build 2 solar systems (sys 125 = active battle, sys 126 = adjacent system for out-of-sys rejection test)
    world->galobj_pool.init(256u);
    MockGalObj sys125{}, sys126{};
    sys125.init(0x0100007Du);
    sys126.init(0x0100007Eu);
    world->galobj_pool.set(0x7Du, sys125.raw);
    world->galobj_pool.set(0x7Eu, sys126.raw);

    // Build 6 empires x 6 fleets = 36 fleets, 20 ships/fleet = 720 ships (600 enemy targets per fleet >= 256!)
    constexpr int kNumEmpires      = 6;
    constexpr int kFleetsPerEmpire = 6;
    constexpr int kNumFleets       = kNumEmpires * kFleetsPerEmpire; // 36 fleets
    constexpr int kShipsPerFleet   = 20;
    constexpr int kNumShips        = kNumFleets * kShipsPerFleet;    // 720 ships

    std::vector<MockCountry> countries(kNumEmpires);
    world->country_pool.init(64u);
    for (int c = 0; c < kNumEmpires; ++c) {
        const uint32_t ch = 0x02000000u | static_cast<uint32_t>(c + 1);
        countries[static_cast<size_t>(c)].init(ch, static_cast<uint32_t>(100 + c * 35));
        world->country_pool.set(static_cast<uint32_t>(c + 1), countries[static_cast<size_t>(c)].raw);
    }

    std::vector<MockFleet> fleets(kNumFleets);
    std::vector<MockShip>  ships(kNumShips);
    std::vector<MockHistoryEntry> shared_history(4);

    // Use sparse ship handle indices (offset +500) to verify sparse CEntityPool capacity safety!
    world->fleet_pool.init(256u);
    world->ship_pool.init(4096u);

    std::mt19937_64 prng(0x46209A9AULL);

    for (int f = 0; f < kNumFleets; ++f) {
        const int emp = f / kFleetsPerEmpire;
        const int flt_in_emp = f % kFleetsPerEmpire;
        MockFleet& fl = fleets[static_cast<size_t>(f)];

        const uint32_t fh = 0x03000000u | static_cast<uint32_t>(f + 10);
        const uint32_t ch = 0x02000000u | static_cast<uint32_t>(emp + 1);
        std::memcpy(fl.raw + 0x30u, &fh, sizeof(uint32_t));
        std::memcpy(fl.raw + 0x38u, &p_fv, sizeof(void*));
        std::memcpy(fl.raw + 0x448u, &ch, sizeof(uint32_t));
        std::memcpy(fl.raw + 0x44Cu, &ch, sizeof(uint32_t));
        const uint32_t sys_h = 0x0100007Du;
        std::memcpy(fl.raw + 0x5A8u, &sys_h, sizeof(uint32_t));
        void* self_ptr = fl.raw;
        std::memcpy(fl.raw + 0x798u + 0x78u, &self_ptr, sizeof(void*));
        std::memcpy(fl.raw + 0x810u, &self_ptr, sizeof(void*));
        fl.raw[0x1278u] = (emp == 2) ? 0x80u : 0x00u; // cloaking flag on empire 2

        // Distinct coordinates per fleet even within the same empire!
        fl.coord.x = static_cast<int64_t>((emp - 3) * 8000000LL + flt_in_emp * 1250000LL);
        fl.coord.y = static_cast<int64_t>((flt_in_emp - 2) * 950000LL - emp * 600000LL);
        fl.coord.gal_obj_handle = sys_h;

        for (int s = 0; s < kShipsPerFleet; ++s) {
            const int s_global = f * kShipsPerFleet + s;
            MockShip& sh = ships[static_cast<size_t>(s_global)];
            const uint32_t slot_idx = static_cast<uint32_t>(500 + s_global * 2);
            const uint32_t sh_h = 0x04000000u | slot_idx;

            const bool is_alive = (s != 19); // 1 dead ship per fleet
            init_ship_vtbls(sh, sh_h, true, is_alive, true);

            // Vary ship classes: Fleet 0 of each empire is pure Battleships/Titans (no corvette escort!),
            // other fleets are mixed Corvettes + Cruisers + Battleships (exercises escort screening!)
            if (flt_in_emp == 0) {
                sh.design = (s < 4) ? &design_titan_hist : &design_bship;
            } else if (s < 8) {
                sh.design = &design_corv;
            } else if (s < 14) {
                sh.design = &design_cruis;
            } else {
                sh.design = &design_bship;
            }

            const int64_t sz_val = *reinterpret_cast<const int64_t*>(sh.design->entries[0].sz->raw + 0x6A8u);
            const int64_t val_628 = sz_val * 100LL; // so / 100.0 == sz_val
            std::memcpy(sh.raw + 0x628u, &val_628, sizeof(int64_t));
            std::memcpy(sh.raw + 0x8A8u, &sz_val, sizeof(int64_t));
            std::memcpy(sh.raw + 0xA58u, &fh, sizeof(uint32_t));

            // Hull (> 30,370 Titan scale values!) & Shield & flags
            const int64_t max_hull = 5000000000LL + static_cast<int64_t>(s) * 200000000LL; // 50,000+ hull (> 0xb504f333!)
            const int64_t cur_hull = (s % 4 == 0) ? (max_hull / 4) : ((max_hull * 9) / 10);
            const int64_t cur_shld = (s % 3 == 0) ? 0LL : 2500000000LL;
            std::memcpy(sh.raw + 0xFB8u, &max_hull, sizeof(int64_t));
            std::memcpy(sh.raw + 0xB00u, &cur_hull, sizeof(int64_t));
            std::memcpy(sh.raw + 0x5E8u, &cur_shld, sizeof(int64_t));
            sh.raw[0x980u] = (s % 5 == 0) ? 0x0Au : 0x01u;

            uint32_t flags_510 = 0u;
            if (s == 18) flags_510 |= (1u << 5); // MIA ship
            if (s == 17) flags_510 |= (1u << 8); // disabled ship
            if (f == 5 && s == 0) flags_510 |= (1u << 15); // indiscriminate ship on fleet 5 (tests arr4!)
            std::memcpy(sh.raw + 0x510u, &flags_510, sizeof(uint32_t));

            const int64_t attr_bonus = static_cast<int64_t>((prng() % 40000ULL)) - 10000LL;
            std::memcpy(sh.raw + 0xF20u, &attr_bonus, sizeof(int64_t));
            sh.weapon_range = 4000000LL + static_cast<int64_t>(s) * 150000LL;

            sh.coord.x = fl.coord.x + static_cast<int64_t>(s - 10) * 40000LL;
            sh.coord.y = fl.coord.y + static_cast<int64_t>(10 - s) * 35000LL;
            // Put ship 16 in adjacent system 126 to test cross-system target rejection!
            sh.coord.gal_obj_handle = (s == 16) ? 0x0100007Eu : sys_h;

            world->ship_pool.set(slot_idx, sh.raw);
            fl.ship_handles.push_back(sh_h);
        }

        const uint32_t* p_sh = fl.ship_handles.data();
        const int32_t   c_sh = static_cast<int32_t>(fl.ship_handles.size());
        std::memcpy(fl.raw + 0x320u, &p_sh, sizeof(void*));
        std::memcpy(fl.raw + 0x32Cu, &c_sh, sizeof(int32_t));

        world->fleet_pool.set(static_cast<uint32_t>(f + 10), fl.raw);
        sys125.fleet_handles.push_back(fh);
    }

    // Wire mutual hostility across all different empires (each fleet fights 30 enemy fleets = 600 enemy ships!)
    for (int f = 0; f < kNumFleets; ++f) {
        const int my_emp = f / kFleetsPerEmpire;
        MockFleet& fl = fleets[static_cast<size_t>(f)];
        for (int o = 0; o < kNumFleets; ++o) {
            if ((o / kFleetsPerEmpire) != my_emp) {
                MockEnemyEntry ee{};
                ee.fleet_handle   = *reinterpret_cast<const uint32_t*>(fleets[static_cast<size_t>(o)].raw + 0x30u);
                ee.country_handle = *reinterpret_cast<const uint32_t*>(fleets[static_cast<size_t>(o)].raw + 0x448u);
                fl.enemies.push_back(ee);
            }
        }
        const MockEnemyEntry* pe = fl.enemies.data();
        const int32_t ce = static_cast<int32_t>(fl.enemies.size());
        std::memcpy(fl.raw + 0x7A8u, &pe, sizeof(void*));
        std::memcpy(fl.raw + 0x7B4u, &ce, sizeof(int32_t));
    }

    // Pre-populate sticky current targets on half the ships and target_history on Titan ships
    const uint32_t sample_enemy_h0 = fleets[kFleetsPerEmpire].ship_handles[0];
    const uint32_t sample_enemy_h1 = fleets[kFleetsPerEmpire].ship_handles[1];
    shared_history[0].type = 0; shared_history[0].handle = sample_enemy_h0;
    shared_history[1].type = 0; shared_history[1].handle = sample_enemy_h1;
    shared_history[2].type = 1; shared_history[2].handle = sample_enemy_h0; // non-ship type (must be ignored!)
    shared_history[3].type = 0; shared_history[3].handle = fleets[0].ship_handles[0];

    for (int s_i = 0; s_i < kNumShips; ++s_i) {
        MockShip& sh = ships[static_cast<size_t>(s_i)];
        const MockHistoryEntry* ph = shared_history.data();
        const int32_t ch = static_cast<int32_t>(shared_history.size());
        std::memcpy(sh.raw + 0xEF0u + 0x20u, &ph, sizeof(void*));
        std::memcpy(sh.raw + 0xEF0u + 0x2Cu, &ch, sizeof(int32_t));

        if ((s_i % 3) == 0) {
            const int enemy_f = ((s_i / kShipsPerFleet) + kFleetsPerEmpire) % kNumFleets;
            const uint32_t tgt_h = fleets[static_cast<size_t>(enemy_f)].ship_handles[static_cast<size_t>(s_i % 12)];
            int32_t t0 = 0;
            std::memcpy(sh.raw + 0xF00u, &t0, sizeof(int32_t));
            std::memcpy(sh.raw + 0xF04u, &tgt_h, sizeof(uint32_t));
        }
    }

    sys125.bind_fleets();
    sys126.bind_fleets();

    world->p_ship_pool_raw    = reinterpret_cast<const uint8_t*>(&world->ship_pool);
    world->p_fleet_pool_raw   = reinterpret_cast<const uint8_t*>(&world->fleet_pool);
    world->p_country_pool_raw = reinterpret_cast<const uint8_t*>(&world->country_pool);
    world->p_galobj_pool_raw  = reinterpret_cast<const uint8_t*>(&world->galobj_pool);

    uint32_t subtick = 7u;
    int32_t  date_ticks = 43805000;
    uint32_t day_counter = 500u;
    std::memcpy(world->game_state + 0x08u, &subtick, sizeof(uint32_t));
    std::memcpy(world->game_state + 0xC0u, &date_ticks, sizeof(int32_t));
    std::memcpy(world->game_state + 0xC4u, &day_counter, sizeof(uint32_t));

    SetEnvironmentVariableW(L"MTS_OPT_S9A_BATCH", batch ? L"1" : L"0");
    SetEnvironmentVariableW(L"MTS_S9A_SLOT_RNG", slots ? L"1" : L"0");
    SetEnvironmentVariableW(L"MTS_OPT_S9A_PHASE4", L"1");
    SetEnvironmentVariableW(L"MTS_S9A_PAR_MIN_TARGETS", L"256");
    SetEnvironmentVariableW(L"MTS_S9A_THREADS", L"4");
    SetEnvironmentVariableW(L"MTS_S9_COMBAT_VERIFY", verify ? L"all" : L"0");

    mts::MtContext ctx{};
    ctx.exe_base             = reinterpret_cast<uintptr_t>(fake_exe);
    ctx.physical_cores       = 8u;
    ctx.logical_processors   = 16u;
    ctx.l3_group_count       = 2u;
    ctx.is_asymmetric_vcache = true;
    ctx.vcache_ccd_mask      = 0xFFULL;
    ctx.other_ccd_mask       = 0xFF00ULL;
    ctx.is_amd_cpu           = true;

    const mts::OptModuleResult init_res = mts::s9::init_s9a_phase4_fleet(ctx);
    check_cond(init_res.enabled && init_res.installed && init_res.hooks_ok == 6u && init_res.hooks_failed == 0u,
               "Installed all 6/6 Stage 9A detours cleanly");

    // Bind hermetic mock world
    mts::s9::S9aTestMockEnv menv{};
    menv.p_game_state              = &world->p_game_state;
    menv.p_ship_pool               = &world->p_ship_pool_raw;
    menv.p_null_ship               = &world->p_null_ship;
    menv.p_fleet_pool              = &world->p_fleet_pool_raw;
    menv.p_null_fleet              = &world->p_null_fleet;
    menv.p_country_pool            = &world->p_country_pool_raw;
    menv.p_null_country            = &world->p_null_country;
    menv.p_galobj_pool             = &world->p_galobj_pool_raw;
    menv.p_null_galobj             = &world->p_null_galobj;
    menv.p_null_target_iface       = &world->p_null_target_iface;
    menv.p_combat_buff_map         = world->combat_buff_map;
    menv.p_in_parallel_block       = &world->in_parallel_block;
    menv.p_attack_all_fleets       = &world->attack_all_fleets;

    menv.p_rng_count               = &world->rng_count;
    menv.p_rng_seed                = &world->rng_seed;
    menv.p_rng_count_mirror        = &world->rng_count_mirror;
    menv.p_rng_allow_unsync        = &world->rng_allow_unsync;
    menv.p_rng_stack_log           = &world->rng_stack_log;
    menv.p_rng_file_log            = &world->rng_file_log;
    menv.p_rng_check_thread_sync   = &world->rng_chk_sync;

    menv.p_def_escort_diff_min     = &world->def_escort_diff_min;
    menv.p_def_escort_atk_min      = &world->def_escort_atk_min;
    menv.p_def_no_shield_mult      = &world->def_no_shield_mult;
    menv.p_def_shielded_spec_mult  = &world->def_shielded_spec_mult;
    menv.p_def_low_hull_mult       = &world->def_low_hull_mult;
    menv.p_def_dist_factor_floor   = &world->def_dist_factor_floor;
    menv.p_def_dist_penalty_weight = &world->def_dist_penalty_weight;
    menv.p_def_size_diff_weight    = &world->def_size_diff_weight;
    menv.p_def_atk_size_scale      = &world->def_atk_size_scale;
    menv.p_def_low_hull_thresh     = &world->def_low_hull_thresh;
    menv.p_def_target_size_weight  = &world->def_target_size_weight;
    menv.p_def_target_size_cap     = &world->def_target_size_cap;
    menv.p_def_rng_jitter_weight   = &world->def_rng_jitter_weight;
    menv.p_def_sticky_target_mult  = &world->def_sticky_target_mult;
    menv.p_def_history_target_mult = &world->def_history_target_mult;

    menv.va_vtbl_pdx_array_u32     = 0x24e8370ULL;
    menv.va_vtbl_target_ref        = 0x2528b70ULL;
    menv.va_vtbl_coordinate        = 0x2534610ULL;
    menv.va_vtbl_pdx_array_info64  = 0x2537f10ULL;
    menv.va_vtbl_pdx_array_attr64  = 0x2537ef0ULL;
    menv.va_str_targeting_cpp      = "targeting.cpp";

    menv.fn_operator_new           = reinterpret_cast<void*>(&mock_operator_new);
    menv.fn_operator_delete        = reinterpret_cast<void*>(&mock_operator_delete);
    menv.fn_combat_cache_dtor      = reinterpret_cast<void*>(&mock_combat_cache_dtor);
    menv.fn_resolve_target_iface   = reinterpret_cast<void*>(&mock_resolve_target_iface);
    menv.fn_ship_get_fleet         = reinterpret_cast<void*>(&mock_ship_get_fleet);
    menv.fn_get_random_int         = reinterpret_cast<void*>(&mock_get_random_int);

    mts::s9::configure_s9a_test_mock_env(&menv);

    // Null-fleet BuildCombatTargetCache edge check
    mts::s9::S9aCombatTargetCache null_cache{};
    world->fn_build_cache(&null_cache, nullptr);
    check_cond(null_cache.arr0.size == 0 && null_cache.flags_a8 == 0u,
               "BuildCombatTargetCache(out, nullptr) initializes empty cache");

    // Empty-fleet GetAverageCombatRange edge check (0 ships -> 0x00000000FFFFFFFFLL)
    MockFleet empty_fleet{};
    void* p_ef = empty_fleet.raw;
    std::memcpy(empty_fleet.raw + 0x798u + 0x78u, &p_ef, sizeof(void*));
    int64_t empty_range = 0;
    world->fn_avg_range(empty_fleet.raw + 0x798u, &empty_range);
    check_cond(empty_range == static_cast<int64_t>(0x00000000FFFFFFFFULL),
               "GetAverageCombatRange on 0-ship fleet returns zero-extended 0x00000000FFFFFFFFLL");

    // Simulate micro_phase4_fast across all 36 fleets in shuffled empire order!
    int32_t map_count = 0;
    std::memcpy(world->combat_buff_map + 0x10u, &map_count, sizeof(int32_t));

    // Interleave empires (0, 1, 2, ..., 5, 0, 1, ...) just like real Stellaris fleet handle order!
    std::vector<int> phase4_order;
    for (int k = 0; k < kFleetsPerEmpire; ++k) {
        for (int e = 0; e < kNumEmpires; ++e) {
            phase4_order.push_back(e * kFleetsPerEmpire + k);
        }
    }

    for (int f_idx : phase4_order) {
        MockFleet& fl = fleets[static_cast<size_t>(f_idx)];
        mts::s9::S9aCombatTargetCache local_cache{};
        world->fn_build_cache(&local_cache, fl.raw);
        world->fn_fleet_micro(fl.raw + 0x798u, &local_cache);
        mock_combat_cache_dtor(&local_cache);

        ++map_count;
        std::memcpy(world->combat_buff_map + 0x10u, &map_count, sizeof(int32_t));
    }

    const mts::s9::S9aPhase4StatsSnapshot st1 = mts::s9::get_s9a_phase4_fleet_stats();
    std::printf(
        "  Phase-4 Pass 1 Stats: cache_hits=%llu/%llu dummy_elided=%llu range_hits=%llu/%llu "
        "par_sweeps=%llu slice_reuses=%llu hot_ships=%llu verify=%llu (mm=%llu)\n",
        static_cast<unsigned long long>(st1.target_cache_proto_hits),
        static_cast<unsigned long long>(st1.target_cache_calls),
        static_cast<unsigned long long>(st1.par_for_dummy_elided),
        static_cast<unsigned long long>(st1.avg_range_memo_hits),
        static_cast<unsigned long long>(st1.avg_range_calls),
        static_cast<unsigned long long>(st1.pick_target_parallel_sweeps),
        static_cast<unsigned long long>(st1.dense_slice_reuses),
        static_cast<unsigned long long>(st1.ship_hot_populates),
        static_cast<unsigned long long>(st1.verify_checks),
        static_cast<unsigned long long>(st1.verify_mismatches));

    std::printf("  Batch enabled=%d picks=%llu reused=%llu\n", batch ? 1 : 0,
                static_cast<unsigned long long>(st1.batch_picks),
                static_cast<unsigned long long>(st1.batch_row_hits));
    check_cond(batch ? st1.batch_picks > 0 && st1.batch_row_hits > 0 :
                       st1.batch_picks == 0 && st1.batch_row_hits == 0,
               "Opt-in scoring runs and shares base rows only when enabled");
    check_cond(world->stack_misaligned_count.load() == 0u,
               "Win64 16-byte stack alignment preserved across all 6 live detours & trampolines");
    check_cond((verify ? st1.verify_checks > 100u : st1.verify_checks == 0) && st1.verify_mismatches == 0u,
               "Verification follows the requested mode across the 36-fleet test");
    std::printf("  Slot RNG applied=%llu previewed=%llu changed=%llu counter_errors=%llu\n",
                static_cast<unsigned long long>(st1.slot_applied),
                static_cast<unsigned long long>(st1.slot_previews),
                static_cast<unsigned long long>(st1.slot_changed),
                static_cast<unsigned long long>(st1.slot_counter_errors));
    check_cond(st1.slot_applied == (slots && !verify ? st1.batch_picks : 0) &&
               st1.slot_previews == (slots && verify ? st1.batch_picks : 0) &&
               (!slots || !verify || st1.slot_changed > 0) && !st1.slot_counter_errors,
               "Preview only commits strict picks and the opt-in run applies the new sequence");
    static std::vector<uint32_t> original;
    static uint32_t original_rng_count = 0;
    std::vector<uint32_t> choices;
    for (const auto& s : ships) {
        uint32_t handle;
        std::memcpy(&handle, s.raw + 0xF04u, sizeof(handle));
        choices.push_back(handle);
    }
    if (!batch) { original = choices; original_rng_count = world->rng_count; }
    check_cond((choices == original) == !(slots && !verify) && original_rng_count == world->rng_count,
               "Only active slot mode changes choices and all first passes consume the same draws");
    check_cond(st1.target_cache_proto_hits == 30u && st1.target_cache_proto_misses == 6u,
               "S9A1 BuildCombatTargetCache hit 30/36 fleets (6 empires -> 6 builds + 30 clones)");
    check_cond(st1.par_for_dummy_elided >= static_cast<uint64_t>(6 * (kNumShips - 1)),
               "S9A2 TargetCacheParallelFor elided dummy 0xFFFFFFFF prefix across all 6 builds");
    check_cond(st1.avg_range_memo_hits >= 36u * 30u,
               "S9A4 GetAverageCombatRange memoized quadratic O(F^2) enemy range queries");
    check_cond(st1.pick_target_parallel_sweeps > 0u,
               "S9A5a PickShipPrimaryTarget executed multi-threaded parallel worker sweeps (N >= 256)");
    check_cond(st1.dense_slice_reuses > 0u,
               "S9A5a reused L2-resident dense candidate slice across ships of the same fleet");
    check_cond(world->rng_count == world->rng_count_mirror,
               "CRandom counter and mirror ([0x033660d8]/[0x0339af80]) stayed synchronized");

    // ------------------------------------------------------------------------
    // [Test 4] Mid-Phase-4 Combat Action Invalidation & Post-Combat Live Read
    // ------------------------------------------------------------------------
    std::printf("\n[Test 4] Mid-Phase-4 Fleet Combat Order Invalidation & Out-of-Phase Live Read Safety\n");

    // Advance to next subtick
    subtick = 8u;
    std::memcpy(world->game_state + 0x08u, &subtick, sizeof(uint32_t));
    map_count = 0;
    std::memcpy(world->combat_buff_map + 0x10u, &map_count, sizeof(int32_t));

    // Mark fleet 0 as having an active combat action ([fleet + 0x1224] = 1)
    int32_t action_cnt_1 = 1;
    std::memcpy(fleets[0].raw + 0x1224u, &action_cnt_1, sizeof(int32_t));

    mts::s9::S9aCombatTargetCache c_f0{};
    world->fn_build_cache(&c_f0, fleets[0].raw);
    world->fn_fleet_micro(fleets[0].raw + 0x798u, &c_f0);

    // Simulate fleet 0's combat action (0x00d7eb90) putting all ships of fleet 0 into Emergency FTL MIA (bit 5)!
    for (uint32_t sh_h : fleets[0].ship_handles) {
        MockShip* ms = mock_lookup_ship(sh_h);
        uint32_t f510 = *reinterpret_cast<const uint32_t*>(ms->raw + 0x510u) | (1u << 5);
        std::memcpy(ms->raw + 0x510u, &f510, sizeof(uint32_t));
    }
    int32_t action_cnt_0 = 0;
    std::memcpy(fleets[0].raw + 0x1224u, &action_cnt_0, sizeof(int32_t));
    ++map_count;
    std::memcpy(world->combat_buff_map + 0x10u, &map_count, sizeof(int32_t));

    // Next fleet of Empire 0 (fleets[1]) and Enemy Empire 1 (fleets[kFleetsPerEmpire]) run AFTER fleet 0's MIA jump:
    // VERIFY=all proves 0 stale-cache mismatches!
    mts::s9::S9aCombatTargetCache c_f1{}, c_enemy{};
    world->fn_build_cache(&c_f1, fleets[1].raw);
    world->fn_fleet_micro(fleets[1].raw + 0x798u, &c_f1);
    ++map_count;
    std::memcpy(world->combat_buff_map + 0x10u, &map_count, sizeof(int32_t));

    world->fn_build_cache(&c_enemy, fleets[kFleetsPerEmpire].raw);
    world->fn_fleet_micro(fleets[kFleetsPerEmpire].raw + 0x798u, &c_enemy);

    if (batch) {
        const auto before = mts::s9::get_s9a_phase4_fleet_stats();
        world->rng_file_log = 1u;
        for (auto handle : fleets[1].ship_handles) {
            const int32_t none = 3;
            std::memcpy(mock_lookup_ship(handle)->raw + 0xF00u, &none, sizeof(none));
        }
        world->fn_fleet_micro(fleets[1].raw + 0x798u, &c_f1);
        world->rng_file_log = 0u;
        const auto after = mts::s9::get_s9a_phase4_fleet_stats();
        check_cond(after.pick_target_parallel_sweeps > before.pick_target_parallel_sweeps &&
                   after.batch_picks == before.batch_picks && after.verify_mismatches == 0,
                   "In-phase RNG logging uses the ordered path with zero mismatches");
    }

    // Now simulate post-Phase-7 combat damage on the SAME subtick (outside 0x00e95320!),
    // killing half of Empire 1's targets and stripping shields on the rest, then calling
    // PickShipPrimaryTarget (0x00bb7720) and ScorePrimaryTarget (0x00bb7bd0) directly!
    for (int s = 0; s < kShipsPerFleet; ++s) {
        MockShip* es = mock_lookup_ship(fleets[kFleetsPerEmpire].ship_handles[static_cast<size_t>(s)]);
        if ((s & 1) == 0) {
            es->alive = false;
        } else {
            int64_t zero_sh = 0;
            int64_t low_h   = 100000LL;
            std::memcpy(es->raw + 0x5E8u, &zero_sh, sizeof(int64_t));
            std::memcpy(es->raw + 0xB00u, &low_h, sizeof(int64_t));
        }
    }

    mts::s9::S9aCombatTargetSlice post_slice{};
    post_slice.idx_begin   = static_cast<const uint32_t*>(c_f1.arr0.data);
    post_slice.idx_end     = post_slice.idx_begin + c_f1.arr0.size;
    post_slice.infos_begin = static_cast<const mts::s9::S9aTargetInfo64*>(c_f1.target_infos.data);
    post_slice.infos_end   = post_slice.infos_begin + c_f1.target_infos.size;
    post_slice.attrs_begin = static_cast<const mts::s9::S9aTargetAttr64*>(c_f1.target_attrs.data);
    post_slice.attrs_end   = post_slice.attrs_begin + c_f1.target_attrs.size;

    MockShip* probe_atk = mock_lookup_ship(fleets[1].ship_handles[0]);
    // Clear sticky target so full sweep runs out-of-phase
    int32_t type3 = 3;
    std::memcpy(probe_atk->raw + 0xF00u, &type3, sizeof(int32_t));
    mts::s9::S9aCombatTargetRef out_post{};
    world->fn_pick_target(probe_atk->raw + 0xEF0u, &out_post, probe_atk->raw, &post_slice);

    // Exercise serial and partial/full four-thread sweeps on the same pool.
    // Reorder candidates between sweeps so stale output cannot pass by reuse.
    {
        const auto before = mts::s9::get_s9a_phase4_fleet_stats();
        constexpr uint32_t counts[] = { 512, 256, 257, 255, 384, 511, 383, 513 };
        constexpr uint32_t rounds = 32;
        constexpr uint32_t per_round = sizeof(counts) / sizeof(counts[0]);
        check_cond(post_slice.idx_begin != post_slice.idx_end, "Mock battle has hostile targets");
        if (post_slice.idx_begin != post_slice.idx_end) {
            // Repeat valid indices to cover the 512 boundary even with cloaked or destroyed ships.
            std::vector<uint32_t> indices;
            while (indices.size() < 513u) {
                indices.insert(indices.end(), post_slice.idx_begin, post_slice.idx_end);
            }
            auto varying = post_slice;
            varying.idx_begin = indices.data();
            for (uint32_t r = 0; r < rounds; ++r) {
                if ((r % 8u) == 0u) Sleep(2); // Let helpers park before the next full-width job.
                for (uint32_t count : counts) {
                    std::rotate(indices.begin(), indices.begin() + 1, indices.end());
                    varying.idx_end = varying.idx_begin + count;
                    world->fn_pick_target(probe_atk->raw + 0xEF0u, &out_post, probe_atk->raw, &varying);
                }
            }
            const auto after = mts::s9::get_s9a_phase4_fleet_stats();
            check_cond(after.pick_target_parallel_sweeps - before.pick_target_parallel_sweeps == rounds * (per_round - 1u) &&
                       after.pick_target_serial_sweeps - before.pick_target_serial_sweeps == rounds,
                       "Alternating widths cross the serial threshold and dispatch all expected sweeps");
            check_cond(after.verify_checks - before.verify_checks == (verify ? rounds * per_round : 0) &&
                       after.verify_mismatches == before.verify_mismatches &&
                       world->rng_count == world->rng_count_mirror,
                       "Mixed widths preserve every target and RNG count, including after wake-up");
        }
    }

    // Direct ScorePrimaryTarget (0x00bb7bd0) call with both use_random_jitter=0 and use_random_jitter=1
    if (post_slice.idx_begin != post_slice.idx_end) {
        for (int k = 0; k < 10 && (post_slice.idx_begin + k) < post_slice.idx_end; ++k) {
            const uint32_t cidx = post_slice.idx_begin[k];
            int64_t sc0 = -777, sc1 = -888;
            world->fn_score_target(probe_atk->raw, post_slice.infos_begin + cidx, post_slice.attrs_begin + cidx, &sc0, 0u);
            world->fn_score_target(probe_atk->raw, post_slice.infos_begin + cidx, post_slice.attrs_begin + cidx, &sc1, 1u);
        }
    }

    // Also test random_file_log fallback path (rng_file_log = 1 -> calls fn_get_random_int in exact index order!)
    world->rng_file_log = 1u;
    mts::s9::S9aCombatTargetRef out_logged{};
    world->fn_pick_target(probe_atk->raw + 0xEF0u, &out_logged, probe_atk->raw, &post_slice);
    world->rng_file_log = 0u;

    mock_combat_cache_dtor(&c_enemy);
    mock_combat_cache_dtor(&c_f1);
    mock_combat_cache_dtor(&c_f0);

    const mts::s9::S9aPhase4StatsSnapshot st2 = mts::s9::get_s9a_phase4_fleet_stats();
    check_cond(st2.verify_mismatches == 0u,
               "0 verifier mismatches after mid-Phase-4 MIA invalidation, post-damage out-of-phase sweep & rng_log fallback");
    check_cond(st2.direct_score_calls >= 20u,
               "Direct ScorePrimaryTarget (0x00bb7bd0) calls tracked and shadow-verified with 0 mismatches");

    // Verify JSON telemetry formatting
    char json_buf[2048]{};
    size_t jpos = 0;
    mts::s9::append_s9a_phase4_fleet_json(json_buf, sizeof(json_buf), &jpos);
    check_cond(jpos > 100u && json_buf[0] == '{' && json_buf[jpos - 1] == '}' &&
               std::strstr(json_buf, "\"enabled\": true") != nullptr &&
               std::strstr(json_buf, "\"verify_mismatches\": 0") != nullptr,
               "append_s9a_phase4_fleet_json emits well-formed JSON with verify_mismatches=0");

    // Reset stats & clean teardown
    mts::s9::reset_s9a_phase4_fleet_stats();
    const mts::s9::S9aPhase4StatsSnapshot st_reset = mts::s9::get_s9a_phase4_fleet_stats();
    check_cond(st_reset.pick_target_calls == 0u && st_reset.target_cache_calls == 0u,
               "reset_s9a_phase4_fleet_stats zeroes counters cleanly");

    mts::s9::configure_s9a_test_mock_env(nullptr);
    mts::s9::shutdown_s9a_phase4_fleet(false);
    mts::mts_uninstall_all_detours();

    // [Test 5] Coupled group atomic rollback: tamper 6th detour (S9A5b ScorePrimaryTarget)
    // and verify all 5 previously installed detours (S9A1..S9A5a) roll back 100% in .text!
    {
        const uint32_t s9a_rvas[6] = {
            mts::s9::s9a_rva::kS9aBuildCombatTargetCache,
            mts::s9::s9a_rva::kS9aTargetCacheParallelFor,
            mts::s9::s9a_rva::kS9aFleetCombatMicroUpdate,
            mts::s9::s9a_rva::kS9aFleetGetAvgCombatRange,
            mts::s9::s9a_rva::kS9aPickShipPrimaryTarget,
            mts::s9::s9a_rva::kS9aScorePrimaryTarget,
        };
        uint8_t snaps[6][24] = {};
        for (int i = 0; i < 6; ++i) {
            std::memcpy(snaps[i], fake_exe + s9a_rvas[i], 24);
        }
        fake_exe[mts::s9::s9a_rva::kS9aScorePrimaryTarget + 2] ^= 0xFFu;

        const mts::OptModuleResult rb_res = mts::s9::init_s9a_phase4_fleet(ctx);
        check_cond(rb_res.enabled && !rb_res.installed && rb_res.hooks_ok == 0u && rb_res.hooks_failed >= 1u,
                   "S9A5b failure rolls back entire s9a_phase4_fleet module & reports installed=false");

        bool restored_ok = true;
        for (int i = 0; i < 5; ++i) {
            if (mts::mts_is_target_detoured(ctx.exe_base + s9a_rvas[i]) ||
                std::memcmp(fake_exe + s9a_rvas[i], snaps[i], 24) != 0) {
                restored_ok = false;
            }
        }
        check_cond(restored_ok, "All 5 prior Stage 9A detours (S9A1..S9A5a) restored 100% in .text");
        mts::s9::shutdown_s9a_phase4_fleet(false);
    }

    VirtualFree(fake_exe, 0, MEM_RELEASE);
    g_world = nullptr;

    SetEnvironmentVariableW(L"MTS_OPT_S9A_PHASE4", nullptr);
    SetEnvironmentVariableW(L"MTS_S9A_PAR_MIN_TARGETS", nullptr);
    SetEnvironmentVariableW(L"MTS_S9A_THREADS", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9A_BATCH", nullptr);
    SetEnvironmentVariableW(L"MTS_S9A_SLOT_RNG", nullptr);
    SetEnvironmentVariableW(L"MTS_S9_COMBAT_VERIFY", nullptr);
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::strcmp(argv[1], "--bench-slots") == 0) {
        const int width = std::atoi(argv[2]);
        return width > 0 && width <= 16 ? batch_checks::benchmark_slots(static_cast<uint32_t>(width)) : 1;
    }
    if (argc == 3 && std::strcmp(argv[1], "--bench-batch") == 0) {
        const int width = std::atoi(argv[2]);
        return width > 0 && width <= 16 ? batch_checks::benchmark(static_cast<uint32_t>(width)) : 1;
    }
    std::printf("=== Stage 9A (opt_s9a_phase4_fleet) Unit & Parity Test Suite ===\n");

    run_test_pe64_signatures_and_pic_parity();
    run_test_pure_kernels_and_disabled_contract();
    run_test_live_detours_parallel_battle_and_verify(false);
    run_test_live_detours_parallel_battle_and_verify(true);
    run_test_live_detours_parallel_battle_and_verify(true, true, true);
    run_test_live_detours_parallel_battle_and_verify(true, true, false);
    batch_checks::run(check_cond);

    std::printf("\n=== Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
