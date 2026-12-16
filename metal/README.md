# W201DS Metal 用户态

这条流水线用公开的 `Enceka/UniXNU-e5` 源清单重建 e5 的
`MaliMetal + metal2vulkan + Mesa PanVK` 用户态，并适配到 W201DS 的
macOS 27.3 arm64 环境。它不依赖 e5 的私有 `e5-xnu` 仓库。

## 源钉住

- `Enceka/UniXNU-e5` 参考：commit `4643951c8de27ee0a8f4291db4acdca7a46186b7`
- 由该仓库的 `scripts/gpu/user-stack-sources.json` 钉住：
  - Mesa: `FristOneRR-Admin/FristOneRR-Panvk-Source` @ `efd07bab401b263a9ac114560ecdb9a2934f5d43`
  - MaliMetal: `Ken-u/MaliMetal` @ `5fea8f85c564e1656b5f7920290b930ba5bd2848`
  - metal2vulkan: `steelbrain/metal2vulkan` @ `720ef1ce9ae2a2068999a8675717418b9416283e`
  - ArmCpu: `UniXNU/ArmCpu` @ `9066b53bbc82e92a98ec44a11dd50fd13eaf1a1b`
- 源清单中的 e5 补丁通过 SHA-256 校验并由 `prepare-e5-gpu-sources.py` 应用。

## 当前构建阶段

1. `build-native-bridge.sh`: 在 macOS 上为 `aarch64-apple-darwin` 构建
   e5-patched `metal2vulkan` 的 Rust 静态桥 `libnative_metal_bridge.a`。
   该脚本由 `.github/workflows/build-w201ds-metal-userland.yml` 调用，已成功。
2. `build-mesa-panvk.sh`: 用 `scripts/gpu/darwin-compat` 构建 e5-drmuapi 依赖，
   先在 macOS 上构建同源 host 工具（`mesa_clc`、`vtn_bindgen2`、
   `panfrost_compile`，启用 LLVM），再用 e5 manifest 的 `mesa-clc=system` /
   `precomp-compiler=system` / `llvm=disabled` 选项构建 PanVK ICD
   （`panfrost-kmds=e5`，IOKit 服务名 `E5MaliG1`）。
   该脚本由 `.github/workflows/build-w201ds-metal-mesa.yml` 调用，已在
   macOS CI 成功产出 `libvulkan_panfrost.dylib`（arm64 Mach-O，17,031,272 B，
   SHA-256 `d31826edeccf3777f44a3bf670c8ec608e64b45bcdedbb83df05f77271e0e096`）。
3. 后续：用同一份已打补丁的源构建 MaliMetal 前端与 macOS
   `IOGPUMetalDevice` shim，打包 Metal 插件并加入 NGPUADD2 部署与 TrustCache。

## 本地复现

```sh
git clone https://github.com/Enceka/UniXNU-e5.git e5
git -C e5 checkout 4643951c8de27ee0a8f4291db4acdca7a46186b7
python3 e5/scripts/prepare-e5-gpu-sources.py --output "$PWD/e5-sources"
E5_REPO="$PWD/e5" bash metal/build-native-bridge.sh "$PWD/e5-sources" "$PWD/bridge-build"
```

构建机需要 Xcode macOS SDK、Rust 1.98（含 `aarch64-apple-darwin` 标准库）和
最近的 `llvm-as`；Mesa 阶段还需要 Homebrew 的 LLVM 23、libclc、
spirv-tools、spirv-llvm-translator、glslang、bison 与 Meson。当前已验证
Rust 桥和 PanVK ICD 编译/链接；完整 Metal 插件与桌面验证尚未完成。
