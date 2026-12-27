//! Garde-fou : chaque version sort pour Windows, Linux et macOS, avec ses nouveautés et son guide.

const RELEASE: &str = include_str!("../.github/workflows/release.yml");
const NOUVEAUTES: &str = include_str!("../NOUVEAUTES.md");
const GUIDE: &str = include_str!("../docs/installer.md");

#[test]
fn trois_systemes_a_chaque_version() {
    for a in ["windows-x64.zip", "linux-x64.tar.gz", "macos-arm64.tar.gz", "macos-x64.tar.gz"] {
        let nom = a.split('.').next().unwrap();
        assert!(RELEASE.contains(&format!("nom: {nom}")), "{nom} n'est plus fabriqué.");
        assert!(RELEASE.contains(a), "{a} n'est plus exigé avant la release.");
        assert!(GUIDE.contains(&format!("sw1tch-vX.Y.Z-{a}")), "docs/installer.md ne cite pas {a}.");
    }
}
#[test]
fn nouveautes_de_la_version() {
    let v = env!("CARGO_PKG_VERSION");
    let partie = NOUVEAUTES.split("\n## ").find(|p| p.split_whitespace().next() == Some(v)).unwrap_or_else(|| panic!("NOUVEAUTES.md n'a pas de partie « ## {v} »."));
    assert!(partie.contains("\n- "), "La partie {v} de NOUVEAUTES.md est vide.");
}
