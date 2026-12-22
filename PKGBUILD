# Maintainer: István Molnár <molnaristvan81@proton.me>
# Note: build from the repository root (makepkg -Cf --clean).

pkgname=icloud-rs
pkgver=0.1.4
pkgrel=1
pkgdesc="Modular native Rust CLI and library for Apple iCloud webservices"
arch=('x86_64')
url="https://github.com/molnari811023/icloud-rs"
license=('GPL-3.0-or-later')
depends=(
  'gcc-libs'
  'glibc'
)
makedepends=(
  'rust'
)
options=('!lto')

build() {
  cd "${startdir}"
  export CARGO_TARGET_DIR="${srcdir}/target"
  cargo build --release --locked
}

check() {
  cd "${startdir}"
  export CARGO_TARGET_DIR="${srcdir}/target"
  cargo test --locked
}

package() {
  cd "${startdir}"
  install -Dm755 "${srcdir}/target/release/icloud-rs" "${pkgdir}/usr/bin/icloud-rs"

  install -dm755 \
    "${pkgdir}/usr/share/bash-completion/completions" \
    "${pkgdir}/usr/share/zsh/site-functions" \
    "${pkgdir}/usr/share/fish/vendor_completions.d"
  "${srcdir}/target/release/icloud-rs" completions bash > "${pkgdir}/usr/share/bash-completion/completions/icloud-rs"
  "${srcdir}/target/release/icloud-rs" completions zsh  > "${pkgdir}/usr/share/zsh/site-functions/_icloud-rs"
  "${srcdir}/target/release/icloud-rs" completions fish > "${pkgdir}/usr/share/fish/vendor_completions.d/icloud-rs.fish"
  install -Dm644 README.md "${pkgdir}/usr/share/doc/${pkgname}/README.md"
  install -Dm644 LICENSE "${pkgdir}/usr/share/licenses/${pkgname}/LICENSE"
}
