# MagiskPort

Application Android native (Kotlin + Jetpack Compose, Material 3 sombre technique) fonctionnant en **mode root (`su`) obligatoire** pour analyser des APKs issus d'une ROM déballée, effectuer une **comparaison croisée des partitions `vendor`**, et générer directement un **module Magisk flashable (`.zip`)**.

## Chemins préconfigurés

- `/data/local/UnpackerSystem/erofs/system/system/priv-app/MiuiCamera/MiuiCamera.apk`
- `/data/local/UnpackerSystem/erofs/system/system/app/miui/miui.apk`
- `/data/local/UnpackerSystem/erofs/system/system/framework/miuicamera-res.apk`
- Vendor source : `/data/local/UnpackerSystem/erofs/vendor/`
- Vendor cible : `/vendor/`
- Sortie ZIP & rapport unique TXT : `/sdcard/APPORTER/`

Tous les chemins sont modifiables et sauvegardés localement via Room.

## Couches d'analyse croisée

1. **Bibliothèques natives ELF & `DT_NEEDED`** : Parseur ELF32/ELF64 Kotlin autonome (fonctionne même sans `readelf`), découverte des libs adjacentes (`lib/arm64/`) et internes, résolution récursive `DT_NEEDED`, comparaison taille/SHA-256 entre le `vendor` source et `/vendor/`.
2. **Manifests VINTF, HALs & `init.rc`** : Comparaison des interfaces HIDL/AIDL caméra/constructeur, binaires `vendor/bin/hw/*` et scripts `vendor/etc/init/*.rc`.
3. **Configs XML, permissions & propriétés** : Détection de `privapp-permissions-*.xml`, `sysconfig/*.xml`, `public.libraries*.txt`, `framework/*.jar` (`<uses-library>`), `vendor/etc/camera/*` et propriétés `build.prop` (`persist.vendor.camera.*`, `ro.miui.*`, `ro.product.mod_device`).
4. **Contextes & règles SELinux** : Lecture des contextes `ls -Z` / `vendor_file_contexts` et génération commentée de `sepolicy.rule` et des `set_perm` dans `customize.sh`.

## Module Magisk généré

Chaque archive `.zip` contient :
- `META-INF/com/google/android/update-binary` & `updater-script`
- `module.prop`, `customize.sh`, `system.prop`, `sepolicy.rule` (+ `post-fs-data.sh` optionnel)
- `system/...` et overlays `system/vendor/...`
- `rapport_analyse_complet.txt` & `port_audit_report.json` pour faciliter l'intégration future directe dans une custom ROM déballée.

Un rapport texte complet unique (`rapport_analyse_<moduleId>.txt`) est également écrit directement dans `/sdcard/APPORTER/` à côté du module `.zip`.

## Prérequis appareil

- Appareil Android rooté (Magisk v20.4+, KernelSU ou APatch).
- Autoriser MagiskPort dans le gestionnaire Superutilisateur.

## Compilation automatique avec GitHub Actions

1. Poussez ce dépôt sur GitHub (`main` ou `master`).
2. Le workflow `.github/workflows/android-build.yml` exécute automatiquement :
   - `./gradlew :app:testDebugUnitTest`
   - `./gradlew :app:assembleDebug`
3. Téléchargez l'APK compilé dans l'onglet **Actions → MagiskPort-debug-apk**.
4. *(Optionnel)* Ajoutez les secrets `KEYSTORE_BASE64`, `STORE_PASSWORD` et `KEY_PASSWORD` pour activer la compilation Release signée.
