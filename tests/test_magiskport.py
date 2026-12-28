from __future__ import annotations

import json
import os
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from magiskport.analyzer.decision_engine import (
    detect_soc_family,
    is_opposite_soc,
    is_unrelated_oem_config,
)
from magiskport.analyzer.porting_analyzer import PortingAnalyzer
from magiskport.cli import main as cli_main
from magiskport.exporter.bundle_exporter import export_all
from magiskport.mio_kitchen import probe_mio_kitchen_project
from magiskport.models import (
    BootloopVerdict,
    DependencyKind,
    ExportDisposition,
    ExtractionMode,
    ModuleConfig,
    SocFamily,
    TargetOem,
)
from magiskport.parsers.apk_inspector import is_plausible_native_lib_name
from magiskport.parsers.elf_parser import parse_elf_bytes


def _build_minimal_elf64(soname: str, needed: list[str]) -> bytes:
    """Build a valid minimal little-endian AArch64 ELF64 shared object with PT_LOAD + PT_DYNAMIC."""
    strtab = bytearray(b"\x00")
    needed_offs = []
    for n in needed:
        needed_offs.append(len(strtab))
        strtab.extend(n.encode("utf-8") + b"\x00")
    soname_off = len(strtab)
    strtab.extend(soname.encode("utf-8") + b"\x00")

    ehdr_size = 64
    phdr_size = 56
    phnum = 2
    dyn_entries = len(needed_offs) + 4  # NEEDEDs + SONAME + STRTAB + STRSZ + NULL
    dyn_size = dyn_entries * 16

    dyn_off = ehdr_size + phdr_size * phnum
    strtab_off = dyn_off + dyn_size
    total_size = strtab_off + len(strtab)

    buf = bytearray(total_size)

    # ELF64 header
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16,
                     3,            # ET_DYN
                     183,          # EM_AARCH64
                     1,            # EV_CURRENT
                     0,            # e_entry
                     ehdr_size,    # e_phoff
                     0,            # e_shoff
                     0,            # e_flags
                     ehdr_size,    # e_ehsize
                     phdr_size,    # e_phentsize
                     phnum,        # e_phnum
                     0, 0, 0)

    # PT_LOAD (maps entire file at vaddr 0)
    struct.pack_into("<IIQQQQQQ", buf, ehdr_size,
                     1, 5, 0, 0, 0, total_size, total_size, 0x1000)

    # PT_DYNAMIC
    struct.pack_into("<IIQQQQQQ", buf, ehdr_size + phdr_size,
                     2, 6, dyn_off, dyn_off, dyn_off, dyn_size, dyn_size, 8)

    # Dynamic entries
    pos = dyn_off
    for off in needed_offs:
        struct.pack_into("<qQ", buf, pos, 1, off)  # DT_NEEDED
        pos += 16
    struct.pack_into("<qQ", buf, pos, 14, soname_off)  # DT_SONAME
    pos += 16
    struct.pack_into("<qQ", buf, pos, 5, strtab_off)   # DT_STRTAB
    pos += 16
    struct.pack_into("<qQ", buf, pos, 10, len(strtab)) # DT_STRSZ
    pos += 16
    struct.pack_into("<qQ", buf, pos, 0, 0)            # DT_NULL

    buf[strtab_off:strtab_off + len(strtab)] = strtab
    return bytes(buf)


def _write_apk(path: Path, manifest_xml: str, dex_bytes: bytes = b"", extra_files: dict[str, bytes] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml.encode("utf-8"))
        if dex_bytes:
            zf.writestr("classes.dex", dex_bytes)
        for k, v in (extra_files or {}).items():
            zf.writestr(k, v)


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class MagiskPortStudioTest(unittest.TestCase):
    def _create_synthetic_mio_roms(self, base: Path) -> tuple[Path, Path, Path]:
        src = base / "source_rom"
        tgt = base / "target_rom"
        out = base / "exports"

        # --- Source build.prop & MIO Kitchen config ---
        _write_text(
            src / "system" / "build.prop",
            "\n".join([
                "ro.product.device=tucana",
                "ro.board.platform=sm6150",
                "ro.product.brand=Xiaomi",
                "ro.product.model=Mi Note 10",
                "ro.build.version.release=14",
                "ro.build.version.sdk=34",
                "ro.product.cpu.abi=arm64-v8a",
                "vendor.camera.aux.packagelist=com.android.camera,org.codeaurora.snapcam",
                "persist.vendor.camera.privapp.list=com.android.camera",
            ]),
        )
        _write_text(
            src / "vendor" / "build.prop",
            "ro.product.vendor.device=tucana\nro.board.platform=sm6150\n",
        )
        _write_text(
            src / "config" / "system_fs_config",
            "system/priv-app/MiuiCamera/MiuiCamera.apk 0 0 0644\n"
            "system/app/miui/miui.apk 0 0 0644\n"
            "system/lib64/libmialgo_ambt.so 0 0 0644\n",
        )
        _write_text(
            src / "config" / "system_file_contexts",
            "/system/priv-app/MiuiCamera/MiuiCamera\\.apk u:object_r:system_file:s0\n"
            "/system/lib64/.*\\.so u:object_r:system_lib_file:s0\n",
        )
        _write_text(
            src / "config" / "vendor_file_contexts",
            "/vendor/lib64/camera/.*\\.so u:object_r:same_process_hal_file:s0\n"
            "/vendor/bin/hw/vendor\\.xiaomi\\.hardware\\.campostproc u:object_r:hal_camera_default_exec:s0\n",
        )

        # --- Target build.prop & MIO Kitchen config ---
        _write_text(
            tgt / "system" / "build.prop",
            "\n".join([
                "ro.product.device=tucana",
                "ro.board.platform=sm6150",
                "ro.product.brand=Xiaomi",
                "ro.product.model=Mi Note 10",
                "ro.build.version.release=14",
                "ro.build.version.sdk=34",
                "ro.product.cpu.abi=arm64-v8a",
                "vendor.camera.aux.packagelist=org.codeaurora.snapcam",
            ]),
        )
        _write_text(
            tgt / "config" / "system_file_contexts",
            "/system/priv-app/MiuiCamera/MiuiCamera\\.apk u:object_r:system_file:s0\n"
            "/system/lib64/libmialgo_ambt\\.so u:object_r:system_lib_file:s0\n",
        )
        _write_text(
            tgt / "config" / "vendor_file_contexts",
            "/vendor/lib64/rfsa/adsp/.* u:object_r:vendor_adsprpcd_file:s0\n",
        )

        # --- Source APKs & Framework JARs ---
        _write_apk(
            src / "system" / "priv-app" / "MiuiCamera" / "MiuiCamera.apk",
            """<manifest package="com.android.camera" versionName="5.0" versionCode="500">
                <uses-permission name="android.permission.CAMERA"/>
                <uses-permission name="com.miui.gallery.permission.BIND_SERVICE"/>
                <application>
                    <uses-library name="zxing"/>
                    <uses-library name="cloud-common"/>
                    <uses-library name="org.apache.http.legacy"/>
                </application>
            </manifest>""",
            dex_bytes=b"libmialgo_ambt.so libdualcamera.png.so libarcsoft_sn_mtk_apu.so com.miui.core support_bokeh_portrait",
            extra_files={"lib/arm64-v8a/libcamera_embedded.so": _build_minimal_elf64("libcamera_embedded.so", [])},
        )
        _write_apk(
            src / "system" / "app" / "miui" / "miui.apk",
            '<manifest package="com.miui.core" versionName="1.0"><application/></manifest>',
        )
        _write_apk(
            src / "system" / "app" / "miuicamera-res" / "miuicamera-res.apk",
            '<manifest package="com.miui.core" versionName="1.0"><application/></manifest>',
        )
        _write_apk(
            src / "system" / "app" / "miui-framework-res" / "miui-framework-res.apk",
            '<manifest package="miui" versionName="1.0"><application/></manifest>',
        )
        _write_apk(
            src / "system" / "framework" / "framework-ext-res.apk",
            '<manifest package="com.miui.ext" versionName="1.0"><application/></manifest>',
        )
        # Companion discovered transitively via custom permission BIND_SERVICE!
        _write_apk(
            src / "system" / "priv-app" / "MiuiGallery" / "MiuiGallery.apk",
            """<manifest package="com.miui.gallery" versionName="3.5">
                <permission name="com.miui.gallery.permission.BIND_SERVICE"/>
                <application/>
            </manifest>""",
        )

        # Framework JARs
        for jar_name in ("zxing.jar", "cloud-common.jar", "org.apache.http.legacy.jar"):
            _write_text(src / "system" / "framework" / jar_name, f"SRC_JAR:{jar_name}")
        # Divergent core JAR on target -> must go to reference_only/ in SAFE mode!
        _write_text(tgt / "system" / "framework" / "org.apache.http.legacy.jar", "TGT_JAR:different_version")

        # --- Native ELF64 libs + DT_NEEDED chain + symlink inside app/miui/lib/arm64 ---
        lib_ambt = _build_minimal_elf64("libmialgo_ambt.so", ["libmialgo_core.so"])
        lib_core = _build_minimal_elf64("libmialgo_core.so", [])
        lib_bridge = _build_minimal_elf64("libmiuicore_bridge.so", [])
        (src / "system" / "lib64").mkdir(parents=True, exist_ok=True)
        (src / "system" / "lib64" / "libmialgo_ambt.so").write_bytes(lib_ambt)
        (src / "system" / "lib64" / "libmialgo_core.so").write_bytes(lib_core)
        (src / "system" / "lib64" / "libmiuicore_bridge.so").write_bytes(lib_bridge)

        sym_dir = src / "system" / "app" / "miui" / "lib" / "arm64"
        sym_dir.mkdir(parents=True, exist_ok=True)
        os.symlink("/system/lib64/libmiuicore_bridge.so", sym_dir / "libmiuicore_bridge.so")

        # Opposite-SoC lib (must be filtered out on Qualcomm sm6150)
        (src / "vendor" / "lib64" / "camera").mkdir(parents=True, exist_ok=True)
        (src / "vendor" / "lib64" / "camera" / "libarcsoft_sn_mtk_apu.so").write_bytes(
            _build_minimal_elf64("libarcsoft_sn_mtk_apu.so", [])
        )
        (src / "vendor" / "lib64" / "camera" / "com.qti.sensor.imx586.so").write_bytes(
            _build_minimal_elf64("com.qti.sensor.imx586.so", [])
        )

        # DSP / tuning / device_features / VINTF / HAL / init.rc
        _write_text(src / "vendor" / "lib64" / "rfsa" / "adsp" / "libcamera_dsp.so", "dsp_blob")
        _write_text(src / "vendor" / "etc" / "camera" / "camxoverridesettings.txt", "multiCameraEnable=1\n")
        _write_text(
            src / "system" / "etc" / "device_features" / "tucana.xml",
            '<features><bool name="support_bokeh_portrait">true</bool><bool name="support_ultra_wide">true</bool></features>',
        )
        _write_text(
            src / "vendor" / "etc" / "vintf" / "manifest.xml",
            '<manifest version="2.0" type="device"><hal format="hidl"><name>vendor.xiaomi.hardware.campostproc</name><version>1.0</version></hal></manifest>',
        )
        _write_text(src / "vendor" / "bin" / "hw" / "vendor.xiaomi.hardware.campostproc", "#!/bin/sh\n")
        _write_text(src / "vendor" / "etc" / "init" / "vendor.xiaomi.hardware.campostproc.rc", "service campostproc /vendor/bin/hw/vendor.xiaomi.hardware.campostproc\n")

        # Samsung/Knox noise files (must be filtered out)
        _write_text(src / "system" / "etc" / "public.libraries-knox.samsung.txt", "libknox.so\n")
        _write_text(src / "system" / "etc" / "permissions" / "privapp-permissions-samsung.xml", "<permissions/>\n")

        return src, tgt, out

    def test_elf_parser_extracts_dt_needed_and_soname(self) -> None:
        raw = _build_minimal_elf64("libtest.so", ["libfoo.so", "libbar.so"])
        meta = parse_elf_bytes(raw)
        self.assertTrue(meta.is_valid)
        self.assertTrue(meta.is_64bit)
        self.assertEqual(meta.abi, "arm64-v8a")
        self.assertEqual(meta.soname, "libtest.so")
        self.assertEqual(meta.needed, ["libfoo.so", "libbar.so"])

    def test_noise_filters(self) -> None:
        self.assertFalse(is_plausible_native_lib_name("libdualcamera.png.so"))
        self.assertFalse(is_plausible_native_lib_name("libfoo.mode.enabled.so"))
        self.assertFalse(is_plausible_native_lib_name("libcam_ratio.so"))
        self.assertTrue(is_plausible_native_lib_name("libmialgo_ambt.so"))
        self.assertTrue(is_opposite_soc("libarcsoft_sn_mtk_apu.so", SocFamily.QUALCOMM))
        self.assertTrue(is_unrelated_oem_config("public.libraries-knox.samsung.txt", TargetOem.XIAOMI))

    def test_end_to_end_exhaustive_safe_and_triple_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir, tgt_dir, out_dir = self._create_synthetic_mio_roms(Path(tmp))
            src = probe_mio_kitchen_project(str(src_dir))
            tgt = probe_mio_kitchen_project(str(tgt_dir))

            self.assertTrue(src.is_valid)
            self.assertTrue(tgt.is_valid)
            self.assertTrue(src.has_fs_config)
            self.assertTrue(src.has_file_contexts)
            self.assertEqual(detect_soc_family(tgt), SocFamily.QUALCOMM)

            cfg = ModuleConfig(
                module_id="test_miuicamera",
                module_name="Test MiuiCamera",
                version="v2.0",
                output_dir=str(out_dir),
                extraction_mode=ExtractionMode.EXHAUSTIVE_SAFE,
            )
            report = PortingAnalyzer().analyze(src, tgt, cfg)

            apk_names = {os.path.basename(p.rel_path) for p in report.apk_profiles}
            # Transitive BFS MUST capture camera + all MIUI APKs + framework APKs + gallery + JARs
            for expected in (
                "MiuiCamera.apk",
                "miui.apk",
                "miuicamera-res.apk",
                "miui-framework-res.apk",
                "framework-ext-res.apk",
                "MiuiGallery.apk",
                "zxing.jar",
                "cloud-common.jar",
                "org.apache.http.legacy.jar",
            ):
                self.assertIn(expected, apk_names, f"Missing transitive APK/JAR: {expected}")

            # Duplicate packageName collision flagged (miui.apk + miuicamera-res.apk -> com.miui.core)
            self.assertTrue(any("com.miui.core" in w for w in report.warnings))

            # Symlink inside app/miui/lib/arm64/ resolved and recorded
            sym_recs = [d for d in report.dependencies if d.is_symlink and d.name == "libmiuicore_bridge.so"]
            self.assertTrue(sym_recs, "Expected resolved symlink libmiuicore_bridge.so")
            self.assertTrue(os.path.isfile(sym_recs[0].source_path))

            # DT_NEEDED chain resolved
            dep_names = {d.name for d in report.dependencies}
            self.assertIn("libmialgo_ambt.so", dep_names)
            self.assertIn("libmialgo_core.so", dep_names)

            # Noise filtered out (bogus DEX .so, MTK lib, Samsung/Knox configs)
            self.assertNotIn("libdualcamera.png.so", dep_names)
            self.assertNotIn("libarcsoft_sn_mtk_apu.so", dep_names)
            self.assertNotIn("public.libraries-knox.samsung.txt", dep_names)
            self.assertNotIn("privapp-permissions-samsung.xml", dep_names)
            self.assertGreater(report.filtered_noise_count, 0)

            # Zero /data SELinux contexts anywhere!
            for d in report.dependencies:
                self.assertNotIn("system_data_file", d.se_context)
                self.assertNotIn("app_data_file", d.se_context)
            self.assertNotIn("system_data_file", report.customize_sh)
            self.assertNotIn("system_data_file", report.file_contexts_patch)

            # Synthesized privapp-permissions for MiuiCamera
            priv_synth = [d for d in report.dependencies if d.kind == DependencyKind.PRIVAPP_PERMISSION and d.virtual_content]
            self.assertTrue(any("com.android.camera" in d.name for d in priv_synth))

            # Divergent core JAR placed in reference_only/ (protected in SAFE mode)
            legacy = next(d for d in report.dependencies if d.name == "org.apache.http.legacy.jar")
            self.assertEqual(legacy.disposition, ExportDisposition.EXTRACT_REFERENCE_ONLY)

            # Merged aux packagelist preserves target value + adds com.android.camera
            self.assertIn("org.codeaurora.snapcam", report.system_prop)
            self.assertIn("com.android.camera", report.system_prop)

            # Triple Export verification
            export_all(report, cfg)
            self.assertTrue(os.path.isfile(report.exported_zip_path))
            self.assertTrue(os.path.isdir(report.exported_rom_tree_dir))
            self.assertTrue(os.path.isfile(report.exported_report_txt))
            self.assertTrue(os.path.isfile(report.exported_report_json))
            self.assertTrue(os.path.isfile(report.exported_report_html))

            # Verify ZIP contents
            with zipfile.ZipFile(report.exported_zip_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("module.prop", names)
                self.assertIn("customize.sh", names)
                self.assertIn("sepolicy.rule", names)
                self.assertIn("system.prop", names)
                self.assertIn("rapport_analyse_complet.txt", names)
                self.assertIn("system/priv-app/MiuiCamera/MiuiCamera.apk", names)
                self.assertIn("system/app/miui/miui.apk", names)
                self.assertIn("system/framework/zxing.jar", names)
                self.assertNotIn("system/framework/org.apache.http.legacy.jar", names)

            # Verify ROM integration tree & reference_only/
            rom_dir = Path(report.exported_rom_tree_dir)
            self.assertTrue((rom_dir / "fs_config.patch").is_file())
            self.assertTrue((rom_dir / "file_contexts.patch").is_file())
            self.assertTrue((rom_dir / "build.prop.patch").is_file())
            self.assertTrue((rom_dir / "sepolicy_notes.te").is_file())
            self.assertTrue((rom_dir / "INTEGRATION_MIO_KITCHEN.md").is_file())
            self.assertTrue((rom_dir / "device_features_diff.xml").is_file())
            self.assertTrue((rom_dir / "apply_rom_integration.sh").is_file())
            self.assertTrue(os.access(rom_dir / "apply_rom_integration.sh", os.X_OK))
            self.assertTrue((rom_dir / "reference_only" / "system" / "framework" / "org.apache.http.legacy.jar").is_file())

            # Automatic collision resolution: miui.apk kept active, duplicate miuicamera-res.apk isolated in reference_only/
            miui_dep = next(d for d in report.dependencies if d.name == "miui.apk")
            cam_res_dep = next(d for d in report.dependencies if d.name == "miuicamera-res.apk")
            self.assertEqual(miui_dep.disposition, ExportDisposition.INCLUDE_IN_MAGISK)
            self.assertEqual(cam_res_dep.disposition, ExportDisposition.EXTRACT_REFERENCE_ONLY)
            self.assertTrue((rom_dir / "reference_only" / "system" / "app" / "miuicamera-res" / "miuicamera-res.apk").is_file())

            # Dry-run apply script works safely
            import subprocess
            dry = subprocess.run(
                ["bash", "-n", str(rom_dir / "apply_rom_integration.sh")],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            sim = subprocess.run(
                [str(rom_dir / "apply_rom_integration.sh"), str(tgt_dir), "--dry-run"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(sim.returncode, 0, sim.stderr)
            self.assertIn("SIMULATION", sim.stdout)

            # Verify JSON & HTML report validity
            parsed_json = json.loads(Path(report.exported_report_json).read_text(encoding="utf-8"))
            self.assertEqual(parsed_json["summary_counts"]["apks_total"], len(report.apk_profiles))
            html_txt = Path(report.exported_report_html).read_text(encoding="utf-8")
            self.assertIn("MagiskPort Studio", html_txt)
            self.assertIn("com.miui.core", html_txt)

            # EXHAUSTIVE_FULL includes protected core JAR and escalates verdict to RISKY
            cfg_full = ModuleConfig(extraction_mode=ExtractionMode.EXHAUSTIVE_FULL)
            report_full = PortingAnalyzer().analyze(src, tgt, cfg_full)
            legacy_full = next(d for d in report_full.dependencies if d.name == "org.apache.http.legacy.jar")
            self.assertEqual(legacy_full.disposition, ExportDisposition.INCLUDE_IN_MAGISK)
            self.assertEqual(report_full.bootloop_verdict, BootloopVerdict.RISKY)

            # CLI probe & analyze smoke test
            self.assertEqual(cli_main(["probe", str(src_dir)]), 0)

    def test_gui_settings_contract(self) -> None:
        mw_src = Path("magiskport/gui/main_window.py").read_text(encoding="utf-8")
        self.assertNotIn("self._settings.get(", mw_src)
        self.assertNotIn("self._settings[", mw_src)


if __name__ == "__main__":
    unittest.main()
