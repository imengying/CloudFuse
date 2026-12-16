#!/usr/bin/env bash
# 使用校验过的官方源码包与项目锁文件，固定构建工具及其依赖。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
tool_version="0.9.0"
source_sha256="bdcd75703783317d833b09c6724d5e4f642ad23804d8d14e3ac362e990c7cab7"
tool_root="$ROOT/.tools/worker-build"
export PATH="$tool_root/bin:$PATH"
lock_file="$ROOT/scripts/worker-build.Cargo.lock"
lock_hash="$(node scripts/hash-file.ts "$lock_file")"
profile_stamp="opt0-dbg0"
stamp="$tool_version:$source_sha256:$lock_hash:$profile_stamp"
if [ -f "$tool_root/lock-stamp" ] && [ "$(cat "$tool_root/lock-stamp")" = "$stamp" ] &&
   [ "$("$tool_root/bin/worker-build" --version 2>/dev/null || true)" = "$tool_version" ]; then
  exit 0
fi

echo "安装 worker-build $tool_version（使用项目锁文件）"
tool_source="$(mktemp -d)"
trap 'rm -rf "$tool_source"' EXIT
curl --fail --location --silent --show-error --retry 3 --connect-timeout 15 --max-time 120 \
  "https://static.crates.io/crates/worker-build/worker-build-$tool_version.crate" \
  -o "$tool_source/source.crate"
if [ "$(node scripts/hash-file.ts "$tool_source/source.crate")" != "$source_sha256" ]; then
  echo "worker-build 源码校验失败，停止安装" >&2
  exit 1
fi
tar -xzf "$tool_source/source.crate" -C "$tool_source"
cp "$lock_file" "$tool_source/worker-build-$tool_version/Cargo.lock"

# worker-build 的 native-tls 依赖 OpenSSL；仅在 Debian/Ubuntu 多架构路径存在时显式注入，
# 兼容 Cloudflare Linux 构建镜像与 Arch/Fedora 等本地发行版。
if [ -d /usr/include/openssl ] && [ -d /usr/lib/x86_64-linux-gnu ]; then
  export OPENSSL_INCLUDE_DIR="${OPENSSL_INCLUDE_DIR:-/usr/include}"
  export OPENSSL_LIB_DIR="${OPENSSL_LIB_DIR:-/usr/lib/x86_64-linux-gnu}"
fi
export CARGO_TARGET_DIR="$ROOT/target/worker-build"
# worker-build 是编排型 CLI（绝大部分时间都在等待 cargo / wasm-opt / esbuild），
# 关闭编译优化与调试符号可大幅缩短 Workers Builds 首次编译耗时。
# 进入临时目录执行，避免触发项目根 rust-toolchain.toml 的隐式覆盖告警。
(
  cd "$tool_source/worker-build-$tool_version"
  CARGO_PROFILE_RELEASE_OPT_LEVEL=0 \
  CARGO_PROFILE_RELEASE_DEBUG=0 \
  cargo install --path . --bin worker-build --root "$tool_root" --locked --force
)
printf '%s\n' "$stamp" > "$tool_root/lock-stamp"
