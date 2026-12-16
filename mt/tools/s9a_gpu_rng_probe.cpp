// Run from a Visual Studio x64 developer prompt.
// cl /nologo /O2 /EHsc /std:c++20 s9a_gpu_rng_probe.cpp d3d11.lib d3dcompiler.lib
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <windows.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <wrl/client.h>

using Microsoft::WRL::ComPtr;

namespace {

constexpr char shader_source[] = R"(
StructuredBuffer<uint> Counts : register(t0);
RWStructuredBuffer<uint> Draws : register(u0);
[numthreads(64, 1, 1)]
void main(uint3 tid : SV_DispatchThreadID) {
    uint x = 0x1234abcdu - Counts[tid.x] * 0x4ad685b3u;
    x = ((x >> 8) ^ x) + 0x68e31da4u;
    x = ((x << 8) ^ x) * 0x1b56c4e9u;
    x = ((x >> 8) ^ x) * 0x92d68ca2u;
    Draws[tid.x] = ((x >> 8) ^ x) & 0x7fffffffu;
}
)";

uint32_t draw(uint32_t count) {
    uint32_t x = 0x1234abcdu - count * 0x4ad685b3u;
    x = ((x >> 8) ^ x) + 0x68e31da4u;
    x = ((x << 8) ^ x) * 0x1b56c4e9u;
    x = ((x >> 8) ^ x) * 0x92d68ca2u;
    return ((x >> 8) ^ x) & 0x7fffffffu;
}

__declspec(noinline) void evaluate_cpu(const uint32_t* counts, uint32_t* result, size_t length) {
    for (size_t i = 0; i < length; ++i) result[i] = draw(counts[i]);
}

bool check(HRESULT hr, const char* step) {
    if (SUCCEEDED(hr)) return true;
    std::fprintf(stderr, "%s failed (0x%08lx)\n", step, static_cast<unsigned long>(hr));
    return false;
}

int probe(ID3D11Device* device, ID3D11DeviceContext* ctx, ID3D11ComputeShader* shader, uint32_t size) {
    using Clock = std::chrono::steady_clock;
    std::vector<uint32_t> counts(size), ref(size), gpu(size), cpu(size);
    for (uint32_t i = 0; i < size; ++i) counts[i] = UINT32_MAX - size / 2 + i;
    evaluate_cpu(counts.data(), ref.data(), size);

    D3D11_BUFFER_DESC desc{};
    desc.ByteWidth = size * sizeof(uint32_t);
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;
    desc.MiscFlags = D3D11_RESOURCE_MISC_BUFFER_STRUCTURED;
    desc.StructureByteStride = sizeof(uint32_t);
    D3D11_SUBRESOURCE_DATA initial{};
    initial.pSysMem = counts.data();
    ComPtr<ID3D11Buffer> input, output, staging;
    if (!check(device->CreateBuffer(&desc, &initial, &input), "Input buffer")) return 1;
    desc.BindFlags = D3D11_BIND_UNORDERED_ACCESS;
    if (!check(device->CreateBuffer(&desc, nullptr, &output), "Output buffer")) return 1;
    desc.Usage = D3D11_USAGE_STAGING;
    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    desc.BindFlags = desc.MiscFlags = desc.StructureByteStride = 0;
    if (!check(device->CreateBuffer(&desc, nullptr, &staging), "Staging buffer")) return 1;

    D3D11_SHADER_RESOURCE_VIEW_DESC sr{};
    sr.ViewDimension = D3D11_SRV_DIMENSION_BUFFER;
    sr.Buffer.NumElements = size;
    ComPtr<ID3D11ShaderResourceView> srv;
    if (!check(device->CreateShaderResourceView(input.Get(), &sr, &srv), "Input view")) return 1;
    D3D11_UNORDERED_ACCESS_VIEW_DESC ur{};
    ur.ViewDimension = D3D11_UAV_DIMENSION_BUFFER;
    ur.Buffer.NumElements = size;
    ComPtr<ID3D11UnorderedAccessView> uav;
    if (!check(device->CreateUnorderedAccessView(output.Get(), &ur, &uav), "Output view")) return 1;
    ctx->CSSetShader(shader, nullptr, 0);
    ctx->CSSetShaderResources(0, 1, srv.GetAddressOf());

    constexpr uint32_t cpu_reps = 512;
    for (uint32_t r = 0; r < 70; ++r) {
        double us[3]{};
        for (uint32_t k = 0; k < 3; ++k) {
            const auto mode = (r + k) % 3;
            const auto start = Clock::now();
            if (!mode) {
                for (uint32_t i = 0; i < cpu_reps; ++i) evaluate_cpu(counts.data(), cpu.data(), size);
            } else {
                if (mode == 2) ctx->UpdateSubresource(input.Get(), 0, nullptr, counts.data(), 0, 0);
                ctx->CSSetUnorderedAccessViews(0, 1, uav.GetAddressOf(), nullptr);
                ctx->Dispatch(size / 64u, 1, 1);
                ID3D11UnorderedAccessView* empty = nullptr;
                ctx->CSSetUnorderedAccessViews(0, 1, &empty, nullptr);
                ctx->CopyResource(staging.Get(), output.Get());
                D3D11_MAPPED_SUBRESOURCE map{};
                if (!check(ctx->Map(staging.Get(), 0, D3D11_MAP_READ, 0, &map), "Readback")) return 1;
                std::memcpy(gpu.data(), map.pData, desc.ByteWidth);
                ctx->Unmap(staging.Get(), 0);
            }
            us[mode] = std::chrono::duration<double, std::micro>(Clock::now() - start).count();
            if (mode ? gpu != ref : cpu != ref) {
                std::fputs("RNG output mismatch\n", stderr);
                return 2;
            }
        }
        if (r >= 10) std::printf("%u,%u,%.5f,%.5f,%.5f\n", size, r - 10, us[0] / cpu_reps, us[1], us[2]);
    }
    ID3D11ShaderResourceView* empty = nullptr;
    ctx->CSSetShaderResources(0, 1, &empty);
    return 0;
}

} // namespace

int main() {
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> ctx;
    D3D_FEATURE_LEVEL level{};
    if (!check(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0,
        D3D11_SDK_VERSION, &device, &level, &ctx), "Hardware device")) return 1;
    if (level < D3D_FEATURE_LEVEL_11_0) return 1;
    ComPtr<IDXGIDevice> dxgi;
    ComPtr<IDXGIAdapter> adapter;
    DXGI_ADAPTER_DESC adapter_desc{};
    if (!check(device.As(&dxgi), "DXGI device") ||
        !check(dxgi->GetAdapter(&adapter), "DXGI adapter") ||
        !check(adapter->GetDesc(&adapter_desc), "Adapter description")) return 1;
    std::fprintf(stderr, "Adapter %ls (vendor=%04x, device=%04x)\n",
                 adapter_desc.Description, adapter_desc.VendorId, adapter_desc.DeviceId);
    ComPtr<ID3DBlob> blob, errors;
    if (!check(D3DCompile(shader_source, sizeof(shader_source) - 1, "s9a_rng", nullptr, nullptr,
        "main", "cs_5_0", D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, &blob, &errors), "D3DCompile")) {
        if (errors) std::fputs(static_cast<const char*>(errors->GetBufferPointer()), stderr);
        return 1;
    }
    ComPtr<ID3D11ComputeShader> shader;
    if (!check(device->CreateComputeShader(blob->GetBufferPointer(), blob->GetBufferSize(), nullptr, &shader),
        "Create compute shader")) return 1;
    std::puts("draws,round,cpu_us,resident_gpu_us,upload_gpu_us");
    for (const auto n : {256u, 1024u, 4096u, 16384u}) if (const auto rc = probe(device.Get(), ctx.Get(), shader.Get(), n)) return rc;
    return 0;
}
