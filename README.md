# MagiskPort Studio (Ubuntu 25.x)

Logiciel de bureau **100 % hors-ligne** pour **Ubuntu 25.x** (Python 3.13 / Qt6 PySide6, compatible Wayland et XCB) dédié à l'analyse croisée et à l'extraction **exhaustive** de **MiuiCamera / HyperOS Camera** et de tout son écosystème depuis des dossiers **MIO Kitchen** décompressés.

## Ce que le logiciel extrait sans exception

- **APKs MIUI & Framework transitifs (BFS multi-passes)** : `MiuiCamera.apk`, `miui.apk` (`com.miui.core`), `miuicamera-res.apk`, `miui-framework-res.apk`, `framework-ext-res.apk`, `miuisystem.apk`, services parallèles (`parallelservice`, `campostproc`, `mialgo`), modules compagnons (`mimoji`, `scanner`, `gallery`, etc.).
- **Framework JARs** : `zxing.jar`, `cloud-common.jar`, `miui-framework.jar`, etc. (les JARs noyau Android divergents sont protégés et placés dans `reference_only/` par défaut).
- **Libs natives & symlinks** : libs dans `app/*/lib/` et `priv-app/*/lib/` avec résolution réelle des liens symboliques (`readlink`), graphe récursif ELF32/ELF64 `DT_NEEDED`, plugins caméra, modules capteurs, DSP/Hexagon (`rfsa/adsp`).
- **Configuration & politique système** : VINTF XML, binaires HAL caméra (`bin/hw/`), scripts `init.rc`, `device_features/*.xml`, tuning/calibration, codecs/profils vidéo, overlays RRO, `public.libraries*.txt`, `privapp-permissions` (+ synthèse hors-ligne automatique si manquant) et propriétés multi-lens fusionnées.
- **Anti-bruit & Anti-bootloop factuel** : lit directement `config/*_fs_config` et `config/*_file_contexts` de MIO Kitchen (zéro label `/data`), filtre le bruit OEM étranger (Samsung/Knox/etc.), SoC opposé (MTK sur Qualcomm et vice versa) et les faux positifs regex DEX, et détecte les collisions de `packageName`.

## Triple export généré

1. **Module Magisk flashable (`.zip`)** prêt à tester sans risque de bootloop (scripts `customize.sh`, `sepolicy.rule`, `system.prop`, `module.prop`, rapport texte inclus).
2. **Arborescence `rom_integration/` pour MIO Kitchen** : `system/`, `vendor/`, `product/`, `system_ext/`, `odm/`, `mi_ext/`, plus `reference_only/` (fichiers noyau cible protégés), `fs_config.patch`, `file_contexts.patch`, `build.prop.patch`, `sepolicy_notes.te` et un guide Markdown.
3. **Rapports complets hors-ligne** : `TXT`, `JSON` et **`HTML` interactif** (onglets, recherche et filtres).

## Installation sur Ubuntu 25.x

```bash
chmod +x install_ubuntu.sh
./install_ubuntu.sh
./run_magiskport.sh
```

Le script respecte **PEP 668** (environnement virtuel `.venv` automatique) et installe les dépendances Qt6/Wayland nécessaires.

## Utilisation en ligne de commande (CLI)

```bash
# Inspecter un dossier MIO Kitchen
./run_magiskport.sh probe /chemin/vers/source_rom

# Analyser et générer les 3 exports
./run_magiskport.sh analyze \
  --source /chemin/vers/source_rom \
  --target /chemin/vers/target_rom \
  --output ~/MagiskPort_Exports \
  --mode safe \
  --export
```

## Téléchargements via GitHub Actions

Chaque push compile automatiquement un binaire autonome `magiskport-studio` et un paquet Debian `.deb` téléchargeables dans l'onglet **Actions** (artefact `magiskport-studio-ubuntu-x86_64`). Un tag `v*` crée également une Release GitHub prête à installer :

```bash
sudo apt install ./magiskport-studio_2.0.0_amd64.deb
```
