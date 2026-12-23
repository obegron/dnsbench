#!/usr/bin/env bash
# Build a relocatable directory with dnsbench, Qt and other libraries that
# distributions do not reliably provide.
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <dnsbench-executable> <qt-plugin-directory> <destination>" >&2
    exit 2
fi

executable=$1
qt_plugins=$2
destination=$3
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)

[[ -x $executable ]] || { echo "not an executable: $executable" >&2; exit 1; }
[[ -d $qt_plugins ]] || { echo "no Qt plugin directory: $qt_plugins" >&2; exit 1; }

mkdir -p "$destination/lib" "$destination/plugins"
cp -L "$executable" "$destination/dnsbench"
chmod 755 "$destination/dnsbench"

# Wayland needs its shell integration and decoration plugins next to the platform.
for group in platforms platforminputcontexts tls sqldrivers networkinformation imageformats iconengines \
    xcbglintegrations wayland-shell-integration wayland-decoration-client wayland-graphics-integration-client; do
    if [[ -d $qt_plugins/$group ]]; then
        cp -aL "$qt_plugins/$group" "$destination/plugins/"
    fi
done
# The portal theme supplies native dialogs and colours without tying us to GTK or KDE.
if [[ -f $qt_plugins/platformthemes/libqxdgdesktopportal.so ]]; then
    mkdir -p "$destination/plugins/platformthemes"
    cp -L "$qt_plugins/platformthemes/libqxdgdesktopportal.so" "$destination/plugins/platformthemes/"
fi
# These pull in database servers and hardware back ends that the program never uses.
rm -f "$destination"/plugins/sqldrivers/libqsql{mysql,odbc,psql,ibase,oci,mimer}.so \
    "$destination"/plugins/platforms/libq{eglfs,linuxfb,vnc,vkkhrdisplay}.so

# Libraries that must come from the host: they talk to its kernel, graphics
# driver, display server or font setup. Close to the AppImage exclude list.
host_library() {
    case "$1" in
        ld-linux*|libc.so.*|libdl.so.*|libm.so.*|libpthread.so.*|librt.so.*|libresolv.so.*|libutil.so.*|libanl.so.*|\
        libstdc++.so.*|libgcc_s.so.*|\
        libGL.so.*|libGLX*.so.*|libEGL*.so.*|libGLdispatch.so.*|libOpenGL.so.*|libgbm.so.*|libdrm.so.*|libglapi.so.*|\
        libX11.so.*|libX11-xcb.so.*|libxcb.so.*|libICE.so.*|libSM.so.*|\
        libfontconfig.so.*|libfreetype.so.*|libharfbuzz.so.*|libexpat.so.*|libz.so.*|libp11-kit.so.*)
            return 0 ;;
    esac
    return 1
}

declare -A origins=()
collect() {
    local listing name path
    listing=$(ldd "$1")
    if grep -q 'not found' <<<"$listing"; then
        echo "unresolved dependencies of $1:" >&2
        grep 'not found' <<<"$listing" >&2
        exit 1
    fi
    # ldd already lists indirect dependencies.
    while read -r name path; do
        if host_library "$name" || [[ -n ${origins[$name]+x} ]]; then
            continue
        fi
        origins[$name]=$path
        cp -L "$path" "$destination/lib/$name"
    done < <(awk '/=> \// { print $1, $3 }' <<<"$listing")
}

collect "$executable"
while IFS= read -r plugin; do
    collect "$plugin"
done < <(find "$destination/plugins" -type f -name '*.so')

# Find everything relative to the program, so no launcher script is needed and
# LD_LIBRARY_PATH does not leak into programs we start, such as a browser.
patchelf --force-rpath --set-rpath '$ORIGIN/lib' "$destination/dnsbench"
find "$destination/lib" -type f -exec patchelf --force-rpath --set-rpath '$ORIGIN' {} \;
find "$destination/plugins" -type f -name '*.so' -exec patchelf --force-rpath --set-rpath '$ORIGIN/../../lib' {} \;
printf '[Paths]\nPrefix = .\nPlugins = plugins\n' > "$destination/qt.conf"

cp "$source_dir/packaging/linux/dnsbench.desktop" "$source_dir/resources/dnsbench.svg" "$source_dir/LICENSE" "$destination/"

# Licences of the bundled libraries, when built on a Debian-based system.
if command -v dpkg-query >/dev/null; then
    mkdir -p "$destination/licenses"
    for path in "${origins[@]}"; do
        dpkg-query -S "$(realpath "$path")" 2>/dev/null || dpkg-query -S "*/$(basename "$(realpath "$path")")" 2>/dev/null || true
    done | cut -d: -f1 | sort -u | while read -r package; do
        if [[ -f /usr/share/doc/$package/copyright ]]; then
            cp -L "/usr/share/doc/$package/copyright" "$destination/licenses/$package.txt"
        fi
    done
fi
