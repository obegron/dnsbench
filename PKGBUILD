# Maintainer: local
pkgname=dnsbench
pkgver=0.1.7
pkgrel=1
pkgdesc='Qt6 desktop tool for benchmarking DNS resolvers'
arch=('x86_64' 'aarch64')
url='https://github.com/obegron/dnsbench'
license=('MIT')
depends=('curl' 'gcc-libs' 'glibc' 'hicolor-icon-theme' 'openssl' 'qt6-base' 'qt6-charts')
makedepends=('cmake' 'ninja' 'nlohmann-json')
optdepends=('qt6-wayland: native Wayland support')
options=('!debug')
source=()

# Builds the checked-out tree; CMakeLists.txt is the only place to set the version.
pkgver() {
  sed -nE 's/^ *VERSION ([0-9.]+)$/\1/p' "$startdir/CMakeLists.txt" | head -n1
}

build() {
  cmake -S "$startdir" -B "$startdir/build/makepkg" -G Ninja \
    -DCMAKE_BUILD_TYPE=None \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DCMAKE_SKIP_RPATH=ON
  cmake --build "$startdir/build/makepkg"
}

check() {
  ctest --test-dir "$startdir/build/makepkg" --output-on-failure -j"$(nproc)"
}

package() {
  DESTDIR="$pkgdir" cmake --install "$startdir/build/makepkg"
}
